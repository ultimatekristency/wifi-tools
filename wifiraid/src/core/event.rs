//! Typed event bus between the UI and the engine.
//!
//! Two one-way `tokio::sync::mpsc` channels carry traffic:
//!
//! - [`ControlEvent`] flows *UI → engine* (commands: start scan, pick a
//!   target, launch an attack, quit).
//! - [`StatusEvent`] flows *engine → UI* (observations: interfaces detected,
//!   scan updates, log lines, attack state).
//!
//! Both channels are bounded ([`EVENT_BUS_CAPACITY`]) so a slow consumer
//! applies backpressure instead of growing memory without limit.

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::core::platform::{Interface, ToolStatus};
use crate::model::{Network, Target};

/// Backlog allowed in each bus channel before senders backpressure.
pub const EVENT_BUS_CAPACITY: usize = 256;

/// An attack the engine knows how to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AttackKind {
    /// Deauthentication / disconnect attack.
    Deauth,
    /// Rogue AP with a captive portal.
    EvilTwin,
    /// Passive handshake capture.
    HandshakeCapture,
}

impl AttackKind {
    /// The registry key of the attack module implementing this kind.
    ///
    /// Returns `None` for kinds without a module yet; the manager turns that
    /// into a typed error rather than panicking.
    pub fn registry_name(&self) -> Option<&'static str> {
        match self {
            Self::Deauth => Some("deauth"),
            Self::HandshakeCapture => Some("handshake_capture"),
            Self::EvilTwin => Some("evil_twin"),
        }
    }
}

/// A command from the UI to the engine.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ControlEvent {
    /// Begin an active scan.
    StartScan,
    /// Stop the active scan.
    StopScan,
    /// Launch an attack of the given kind against the target.
    StartAttack {
        /// Which attack to run.
        kind: AttackKind,
        /// The locked-on target.
        target: Target,
    },
    /// Stop the given running attack.
    StopAttack(AttackKind),
    /// Lock onto a target.
    SelectTarget(Target),
    /// Put an interface into (or out of) monitor mode.
    SetInterfaceMonitor {
        /// Interface name.
        iface: String,
        /// Whether monitor mode should be enabled.
        enabled: bool,
    },
    /// Shut the application down.
    Quit,
}

/// Severity of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Routine progress.
    Info,
    /// Something the operator should notice.
    Warning,
    /// A successful milestone (e.g. handshake captured).
    Success,
    /// A failure or fault.
    Error,
}

/// A line destined for the TUI log panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Severity.
    pub level: LogLevel,
    /// Human-readable message.
    pub message: String,
}

impl LogLine {
    /// A routine progress line.
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            level: LogLevel::Info,
            message: message.into(),
        }
    }

    /// A warning line.
    pub fn warning(message: impl Into<String>) -> Self {
        Self {
            level: LogLevel::Warning,
            message: message.into(),
        }
    }

    /// A success line.
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            level: LogLevel::Success,
            message: message.into(),
        }
    }

    /// An error line.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            level: LogLevel::Error,
            message: message.into(),
        }
    }
}

/// An observation from the engine to the UI.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum StatusEvent {
    /// Interfaces were (re)detected.
    InterfacesDetected {
        /// The detected interfaces with capabilities.
        interfaces: Vec<Interface>,
    },
    /// Availability of required external tools.
    ToolStatus {
        /// Per-tool availability.
        statuses: Vec<ToolStatus>,
    },
    /// An active scan started.
    ScanStarted,
    /// Fresh scan results.
    ScanUpdate {
        /// Networks currently in range.
        networks: Vec<Network>,
    },
    /// An attack started.
    AttackStarted {
        /// Which attack.
        kind: AttackKind,
    },
    /// An attack stopped.
    AttackStopped {
        /// Which attack.
        kind: AttackKind,
    },
    /// A target was locked on.
    TargetSelected {
        /// The selected target.
        target: Target,
    },
    /// A log line for the TUI log panel.
    Log {
        /// The line to append.
        line: LogLine,
    },
}

/// Handle for pushing events onto the bus.
///
/// Clone it freely — every clone is just a cheap sender. The bus closes a
/// channel the moment the last sender for it is dropped, which is how the
/// engine learns the UI has quit.
#[derive(Debug, Clone)]
pub struct EventBus {
    control_tx: mpsc::Sender<ControlEvent>,
    status_tx: mpsc::Sender<StatusEvent>,
}

impl EventBus {
    /// Create a bus and hand out the two receivers.
    ///
    /// The engine consumes `control_rx`; the UI consumes `status_rx`.
    pub fn new() -> (
        Self,
        mpsc::Receiver<ControlEvent>,
        mpsc::Receiver<StatusEvent>,
    ) {
        let (control_tx, control_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let (status_tx, status_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        (
            Self {
                control_tx,
                status_tx,
            },
            control_rx,
            status_rx,
        )
    }

    /// A sender for control events (UI → engine).
    pub fn control_tx(&self) -> mpsc::Sender<ControlEvent> {
        self.control_tx.clone()
    }

    /// A sender for status events (engine → UI).
    pub fn status_tx(&self) -> mpsc::Sender<StatusEvent> {
        self.status_tx.clone()
    }

    /// Send a control event, awaiting capacity.
    ///
    /// # Errors
    ///
    /// Returns the event back if the receiver has been dropped (engine gone).
    pub async fn send_control(
        &self,
        event: ControlEvent,
    ) -> Result<(), mpsc::error::SendError<ControlEvent>> {
        self.control_tx.send(event).await
    }

    /// Send a status event, awaiting capacity.
    ///
    /// # Errors
    ///
    /// Returns the event back if the receiver has been dropped (UI gone).
    pub async fn send_status(
        &self,
        event: StatusEvent,
    ) -> Result<(), mpsc::error::SendError<StatusEvent>> {
        self.status_tx.send(event).await
    }

    /// Send a status event without blocking; drops it if the bus is full.
    ///
    /// Useful for high-frequency, droppable notifications (scan updates).
    pub fn try_send_status(
        &self,
        event: StatusEvent,
    ) -> Result<(), mpsc::error::TrySendError<StatusEvent>> {
        self.status_tx.try_send(event)
    }
}

impl Default for EventBus {
    fn default() -> Self {
        let (bus, _control_rx, _status_rx) = Self::new();
        bus
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_events_flow_ui_to_engine() {
        let (bus, mut control_rx, _status_rx) = EventBus::new();
        let tx = bus.control_tx();

        tx.send(ControlEvent::StartScan).await.unwrap();

        let received = control_rx.recv().await.unwrap();
        assert_eq!(received, ControlEvent::StartScan);
    }

    #[tokio::test]
    async fn status_events_flow_engine_to_ui() {
        let (bus, _control_rx, mut status_rx) = EventBus::new();
        let tx = bus.status_tx();

        tx.send(StatusEvent::ScanStarted).await.unwrap();

        let received = status_rx.recv().await.unwrap();
        assert_eq!(received, StatusEvent::ScanStarted);
    }

    #[tokio::test]
    async fn send_control_and_send_status_roundtrip() {
        let (bus, mut control_rx, mut status_rx) = EventBus::new();

        bus.send_control(ControlEvent::Quit).await.unwrap();
        bus.send_status(StatusEvent::Log {
            line: LogLine::info("hello"),
        })
        .await
        .unwrap();

        assert_eq!(control_rx.recv().await.unwrap(), ControlEvent::Quit);
        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::Log {
                line: LogLine::info("hello"),
            }
        );
    }

    #[tokio::test]
    async fn channel_closes_when_bus_dropped() {
        let (bus, mut control_rx, mut status_rx) = EventBus::new();
        drop(bus);

        assert!(control_rx.recv().await.is_none());
        assert!(status_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn try_send_fails_after_receiver_dropped() {
        let (bus, _control_rx, status_rx) = EventBus::new();
        drop(status_rx);

        assert!(bus.try_send_status(StatusEvent::ScanStarted).is_err());
    }

    #[tokio::test]
    async fn engine_echo_roundtrip_core_to_ui() {
        // Simulates the F4 contract: the engine consumes control events and
        // emits status events back, proving events flow core ↔ UI.
        let (bus, mut control_rx, mut status_rx) = EventBus::new();
        let engine_bus = bus.clone();

        let engine = tokio::spawn(async move {
            while let Some(event) = control_rx.recv().await {
                let response = match event {
                    ControlEvent::StartScan => StatusEvent::ScanStarted,
                    ControlEvent::SelectTarget(target) => StatusEvent::TargetSelected { target },
                    ControlEvent::Quit => break,
                    other => {
                        engine_bus
                            .send_status(StatusEvent::Log {
                                line: LogLine::warning(format!("unhandled: {other:?}")),
                            })
                            .await
                            .unwrap();
                        continue;
                    }
                };
                engine_bus.send_status(response).await.unwrap();
            }
        });

        let target = Target::new(
            "iPhone",
            crate::model::Channel(6),
            "A2:DB:22:AF:08:A0".parse().unwrap(),
        );

        bus.send_control(ControlEvent::StartScan).await.unwrap();
        assert_eq!(status_rx.recv().await.unwrap(), StatusEvent::ScanStarted);

        bus.send_control(ControlEvent::SelectTarget(target.clone()))
            .await
            .unwrap();
        assert_eq!(
            status_rx.recv().await.unwrap(),
            StatusEvent::TargetSelected { target }
        );

        bus.send_control(ControlEvent::Quit).await.unwrap();
        engine.await.unwrap();
    }

    #[test]
    fn default_bus_is_usable() {
        let bus = EventBus::default();
        let _ = bus.control_tx();
        let _ = bus.status_tx();
    }

    #[test]
    fn log_line_levels() {
        assert_eq!(LogLine::info("a").level, LogLevel::Info);
        assert_eq!(LogLine::warning("a").level, LogLevel::Warning);
        assert_eq!(LogLine::success("a").level, LogLevel::Success);
        assert_eq!(LogLine::error("a").level, LogLevel::Error);
    }
}
