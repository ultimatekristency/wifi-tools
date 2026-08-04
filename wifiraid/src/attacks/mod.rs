//! Pluggable attack modules behind an [`Attack`] trait.
//!
//! The contract is modelled on wifiphisher's extension interface (see
//! `docs/WIFIPHISHER_IDEAS.md`): an attack is pure logic that receives sniffed
//! frames, emits frames to inject, advances on a timer, and reports progress
//! as [`LogLine`]s. Attacks never touch the TUI; the manager forwards their
//! output onto the event bus.
//!
//! Adding a module is a one-file change: implement [`Attack`], then
//! `Registry::register("name", build)`. Nothing in core or UI is edited.

pub mod deauth;
pub mod evil_twin;
pub mod handshake_capture;

use tokio::sync::mpsc;

use crate::config::Config;
use crate::core::event::{AttackKind, LogLine, StatusEvent};
use crate::model::{Frame, Target};

/// Signature for an attack factory: builds a fresh attack for a target.
pub type AttackFactory = fn(target: Target, config: &Config) -> Box<dyn Attack>;

/// The extensibility contract every attack module implements.
pub trait Attack: Send + Sync {
    /// Human-readable attack name.
    fn name(&self) -> &str;

    /// Channels this attack needs to listen on.
    fn channels(&self) -> Vec<u8>;

    /// React to a sniffed frame, returning frames to inject.
    fn on_packet(&mut self, frame: &Frame) -> Vec<Frame>;

    /// Time-based work (bursts, retries, housekeeping), returning frames to
    /// inject.
    fn on_tick(&mut self) -> Vec<Frame>;

    /// Progress lines accumulated since the last drain.
    fn output(&self) -> Vec<LogLine>;

    /// Forget already-emitted progress lines.
    fn clear_output(&mut self);

    /// Release any resources on shutdown.
    fn cleanup(&mut self);
}

/// Named attack constructors. Modules self-register; no core edits needed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registry {
    factories: std::collections::BTreeMap<&'static str, AttackFactory>,
}

impl Registry {
    /// A registry with every built-in module preloaded.
    pub fn builtin() -> Self {
        let mut registry = Self::default();
        registry.register("deauth", deauth::build);
        registry.register("handshake_capture", handshake_capture::build);
        registry.register("evil_twin", evil_twin::build);
        registry
    }

    /// Register an attack module under a name.
    pub fn register(&mut self, name: &'static str, factory: AttackFactory) {
        self.factories.insert(name, factory);
    }

    /// All registered module names.
    pub fn names(&self) -> Vec<&'static str> {
        self.factories.keys().copied().collect()
    }

    /// Whether a module is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.factories.contains_key(name)
    }

    /// Build an attack, if the module is registered.
    pub fn create(&self, name: &str, target: Target, config: &Config) -> Option<Box<dyn Attack>> {
        let factory = self.factories.get(name)?;
        Some(factory(target, config))
    }
}

/// Errors from driving attacks through a [`Manager`].
#[derive(Debug, thiserror::Error)]
pub enum ManagerError {
    /// The requested attack kind has no module.
    #[error("no module registered for attack {kind:?}")]
    Unsupported {
        /// The requested kind.
        kind: AttackKind,
    },
    /// The attack is already running.
    #[error("attack {kind:?} is already running")]
    AlreadyRunning {
        /// The kind already running.
        kind: AttackKind,
    },
    /// The attack is not running.
    #[error("attack {kind:?} is not running")]
    NotRunning {
        /// The kind not running.
        kind: AttackKind,
    },
}

/// Runs attacks, forwarding their output to the event bus.
///
/// Owns a [`Registry`] for construction and a [`Config`] for module options.
/// Holds only the status sender — it never needs a control sender, so the
/// control channel can close cleanly when the UI goes away. All methods are
/// synchronous so the engine can drive it from a tokio task without holding a
/// lock across an await.
pub struct Manager {
    registry: Registry,
    config: Config,
    status_tx: mpsc::Sender<StatusEvent>,
    running: Vec<(AttackKind, Box<dyn Attack>)>,
}

impl Manager {
    /// A manager with the given registry and configuration.
    pub fn new(registry: Registry, config: Config, status_tx: mpsc::Sender<StatusEvent>) -> Self {
        Self {
            registry,
            config,
            status_tx,
            running: Vec::new(),
        }
    }

    /// Start an attack of `kind` against `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Unsupported`] if no module implements `kind`
    /// and [`ManagerError::AlreadyRunning`] if it is already active.
    pub fn start(&mut self, kind: AttackKind, target: Target) -> Result<(), ManagerError> {
        let name = kind
            .registry_name()
            .ok_or(ManagerError::Unsupported { kind })?;
        if self.is_running(kind) {
            return Err(ManagerError::AlreadyRunning { kind });
        }
        let attack = self
            .registry
            .create(name, target, &self.config)
            .ok_or(ManagerError::Unsupported { kind })?;
        self.running.push((kind, attack));
        let _ = self.status_tx.try_send(StatusEvent::AttackStarted { kind });
        Ok(())
    }

    /// Stop a running attack.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::NotRunning`] if the attack is not active.
    pub fn stop(&mut self, kind: AttackKind) -> Result<(), ManagerError> {
        let index = self
            .running
            .iter()
            .position(|(running_kind, _)| *running_kind == kind)
            .ok_or(ManagerError::NotRunning { kind })?;
        let (_, mut attack) = self.running.swap_remove(index);
        attack.cleanup();
        let _ = self.status_tx.try_send(StatusEvent::AttackStopped { kind });
        Ok(())
    }

    /// Whether an attack of `kind` is running.
    pub fn is_running(&self, kind: AttackKind) -> bool {
        self.running
            .iter()
            .any(|(running_kind, _)| *running_kind == kind)
    }

    /// Kinds of currently running attacks.
    pub fn running_kinds(&self) -> Vec<AttackKind> {
        self.running.iter().map(|(kind, _)| *kind).collect()
    }

    /// Advance every running attack one tick, collecting frames to inject, and
    /// forward each attack's output.
    pub fn tick(&mut self) -> Vec<Frame> {
        let mut to_inject = Vec::new();
        for (_, attack) in &mut self.running {
            to_inject.extend(attack.on_tick());
            forward_output(&self.status_tx, attack.as_mut());
        }
        to_inject
    }

    /// Feed a sniffed frame to every running attack, collecting frames to
    /// inject.
    pub fn on_packet(&mut self, frame: &Frame) -> Vec<Frame> {
        let mut to_inject = Vec::new();
        for (_, attack) in &mut self.running {
            to_inject.extend(attack.on_packet(frame));
            forward_output(&self.status_tx, attack.as_mut());
        }
        to_inject
    }

    /// Tear down every running attack on shutdown.
    pub fn shutdown(&mut self) {
        for (_, mut attack) in self.running.drain(..) {
            attack.cleanup();
        }
    }
}

/// Drain an attack's output onto the event bus (droppable, non-blocking).
fn forward_output(status_tx: &mpsc::Sender<StatusEvent>, attack: &mut dyn Attack) {
    for line in attack.output() {
        let _ = status_tx.try_send(StatusEvent::Log { line });
    }
    attack.clear_output();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::event::{EventBus, LogLevel};

    /// A fake attack whose behaviour is fully scripted, proving the trait and
    /// manager plumbing without touching the real deauth module.
    struct FakeAttack {
        ticks: u64,
        output: Vec<LogLine>,
    }

    impl Attack for FakeAttack {
        fn name(&self) -> &str {
            "fake"
        }

        fn channels(&self) -> Vec<u8> {
            vec![6]
        }

        fn on_packet(&mut self, _frame: &Frame) -> Vec<Frame> {
            self.output.push(LogLine::info("packet handled"));
            Vec::new()
        }

        fn on_tick(&mut self) -> Vec<Frame> {
            self.ticks += 1;
            self.output
                .push(LogLine::info(format!("tick {}", self.ticks)));
            Vec::new()
        }

        fn output(&self) -> Vec<LogLine> {
            self.output.clone()
        }

        fn clear_output(&mut self) {
            self.output.clear();
        }

        fn cleanup(&mut self) {}
    }

    fn fake_build(_target: Target, _config: &Config) -> Box<dyn Attack> {
        Box::new(FakeAttack {
            ticks: 0,
            output: Vec::new(),
        })
    }

    fn target() -> Target {
        Target::new(
            "iPhone",
            crate::model::Channel(6),
            "A2:DB:22:AF:08:A0".parse().unwrap(),
        )
    }

    fn test_manager() -> (Manager, tokio::sync::mpsc::Receiver<StatusEvent>) {
        // Override the built-in "deauth" slot so every manager test drives the
        // scripted fake instead of the real deauth module.
        let mut registry = Registry::builtin();
        registry.register("deauth", fake_build);
        let (bus, _control_rx, status_rx) = EventBus::new();
        (
            Manager::new(registry, Config::default(), bus.status_tx()),
            status_rx,
        )
    }

    #[test]
    fn builtin_registry_contains_deauth() {
        let registry = Registry::builtin();
        assert!(registry.contains("deauth"));
        assert!(registry.names().contains(&"deauth"));
    }

    #[tokio::test]
    async fn fake_attack_emits_events_on_tick() {
        let (mut manager, mut status_rx) = test_manager();

        manager.start(AttackKind::Deauth, target()).unwrap();
        manager.tick();
        manager.tick();

        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::AttackStarted {
                kind: AttackKind::Deauth,
            }
        );
        // First tick drains the initial output lines.
        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::Log {
                line: LogLine {
                    level: LogLevel::Info,
                    message: "tick 1".into(),
                }
            }
        );
    }

    #[tokio::test]
    async fn start_stop_emits_lifecycle_events() {
        let (mut manager, mut status_rx) = test_manager();

        manager.start(AttackKind::Deauth, target()).unwrap();
        assert!(manager.is_running(AttackKind::Deauth));
        assert_eq!(manager.running_kinds(), vec![AttackKind::Deauth]);

        manager.stop(AttackKind::Deauth).unwrap();
        assert!(!manager.is_running(AttackKind::Deauth));

        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::AttackStarted {
                kind: AttackKind::Deauth,
            }
        );
        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::AttackStopped {
                kind: AttackKind::Deauth,
            }
        );
    }

    #[test]
    fn unsupported_kind_is_typed_error() {
        // A registry with no modules at all: even a kind with a registry key
        // (like evil_twin) has no factory behind it.
        let (bus, _control_rx, status_rx) = EventBus::new();
        let mut manager = Manager::new(Registry::default(), Config::default(), bus.status_tx());
        let _ = status_rx;
        let err = manager.start(AttackKind::EvilTwin, target()).unwrap_err();
        assert!(matches!(
            err,
            ManagerError::Unsupported {
                kind: AttackKind::EvilTwin
            }
        ));
    }

    #[test]
    fn double_start_errors() {
        let (mut manager, _status_rx) = test_manager();
        manager.start(AttackKind::Deauth, target()).unwrap();
        let err = manager.start(AttackKind::Deauth, target()).unwrap_err();
        assert!(matches!(err, ManagerError::AlreadyRunning { .. }));
    }

    #[test]
    fn stop_not_running_errors() {
        let (mut manager, _status_rx) = test_manager();
        let err = manager.stop(AttackKind::Deauth).unwrap_err();
        assert!(matches!(err, ManagerError::NotRunning { .. }));
    }

    #[test]
    fn on_packet_collects_injected_frames() {
        let (mut manager, _status_rx) = test_manager();
        manager.start(AttackKind::Deauth, target()).unwrap();
        let frame = Frame {
            raw: vec![],
            addr1: None,
            addr2: None,
            addr3: None,
            subtype: None,
            channel: None,
        };
        let injected = manager.on_packet(&frame);
        assert!(injected.is_empty());
    }

    #[test]
    fn shutdown_cleans_up_running_attacks() {
        let (mut manager, _status_rx) = test_manager();
        manager.start(AttackKind::Deauth, target()).unwrap();
        manager.shutdown();
        assert!(manager.running_kinds().is_empty());
    }
}
