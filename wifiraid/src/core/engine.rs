//! The engine: connects the event bus, platform, attack manager, and session.
//!
//! The engine owns the two bus receivers and is the single place where status
//! events are recorded into the [`Session`]. Commands from the control channel
//! are acted on (scan, attacks, monitor toggles); everything observable is
//! recorded and forwarded, so the headless tests exercise exactly what the UI
//! will see later.
//!
//! On shutdown the engine tears down running attacks and restores any
//! interfaces it put into monitor mode, then finishes the session.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::attacks::evil_twin::{EvilTwin, EvilTwinRunner};
use crate::attacks::{Manager, Registry};
use crate::config::Config;
use crate::core::capture::CaptureSource;
use crate::core::event::{AttackKind, ControlEvent, LogLine, StatusEvent};
use crate::core::injector::Injector;
use crate::core::platform::{Interface, InterfaceMode, Platform};
use crate::core::scanner::ScanSource;
use crate::core::service::ServiceController;
use crate::core::session::Session;
use crate::model::{Frame, Network, Target};

/// How often the manager advances running attacks.
pub const TICK_INTERVAL: Duration = Duration::from_millis(500);

/// The engine that drives a wifiraid run.
///
/// Holds only the status sender. The control sender lives exclusively with the
/// external caller, so when that caller drops its bus the control channel
/// closes and the engine shuts down cleanly.
#[allow(clippy::struct_field_names)]
pub struct Engine {
    config: Config,
    platform: Box<dyn Platform>,
    manager: Manager,
    scan: Box<dyn ScanSource>,
    capture: Box<dyn CaptureSource>,
    injector: Box<dyn Injector>,
    scan_active: bool,
    capture_active: bool,
    capture_channel: u8,
    session: Session,
    status_tx: mpsc::Sender<StatusEvent>,
    control_rx: mpsc::Receiver<ControlEvent>,
    status_rx: mpsc::Receiver<StatusEvent>,
    forward: mpsc::Sender<StatusEvent>,
    interfaces: Vec<Interface>,
    toggled_interfaces: Vec<String>,
    last_scan: Vec<Network>,
    /// The evil-twin orchestrator, while one is running.
    twin: Option<EvilTwinRunner>,
    /// Physical service controller for the twin (hostapd/dnsmasq/iptables).
    twin_services: Option<Arc<dyn ServiceController>>,
}

impl Engine {
    /// Build an engine. `forward` receives every status event after recording;
    /// in a future milestone this is the TUI's channel.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        platform: Box<dyn Platform>,
        scan: Box<dyn ScanSource>,
        capture: Box<dyn CaptureSource>,
        injector: Box<dyn Injector>,
        status_tx: mpsc::Sender<StatusEvent>,
        control_rx: mpsc::Receiver<ControlEvent>,
        status_rx: mpsc::Receiver<StatusEvent>,
        forward: mpsc::Sender<StatusEvent>,
    ) -> Self {
        let manager = Manager::new(Registry::builtin(), config.clone(), status_tx.clone());
        Self {
            config,
            platform,
            manager,
            scan,
            capture,
            injector,
            scan_active: false,
            capture_active: false,
            capture_channel: 0,
            session: Session::start(),
            status_tx,
            control_rx,
            status_rx,
            forward,
            interfaces: Vec::new(),
            toggled_interfaces: Vec::new(),
            last_scan: Vec::new(),
            twin: None,
            twin_services: None,
        }
    }

    /// Attach a physical evil-twin service controller so StartAttack(EvilTwin)
    /// brings up hostapd + dnsmasq + iptables alongside the portal.
    pub fn set_twin_services(&mut self, services: Arc<dyn ServiceController>) {
        self.twin_services = Some(services);
    }

    /// Run the engine until a quit command or the control channel closes.
    ///
    /// Returns the finished session, whose history covers every recorded
    /// status event of the run.
    ///
    /// # Errors
    ///
    /// Returns an error only if something unexpected happens while tearing
    /// down; recoverable platform errors are recorded, not propagated.
    pub async fn run(mut self) -> anyhow::Result<Session> {
        self.emit_log(LogLine::info("wifiraid engine started"));
        self.detect_interfaces();
        self.report_tools();

        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        loop {
            tokio::select! {
                event = self.status_rx.recv() => {
                    if let Some(event) = event {
                        self.record_and_forward(event);
                    }
                }
                command = self.control_rx.recv() => match command {
                    Some(command) => {
                        if self.handle_command(command).await {
                            break;
                        }
                    }
                    // All control senders dropped (e.g. UI closed) → shut down.
                    None => break,
                },
                _ = ticker.tick() => {
                    let injected = self.manager.tick();
                    self.inject_frames(injected);
                    self.poll_scan();
                    self.poll_capture();
                    self.poll_twin().await;
                }
            }
        }

        self.teardown();
        Ok(self.session)
    }

    /// The config in use.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Record a status event in the session and forward it downstream.
    fn record_and_forward(&mut self, event: StatusEvent) {
        self.session.record_status(event.clone());
        let _ = self.forward.try_send(event);
    }

    /// Queue a status event through the bus so it is recorded and forwarded.
    fn emit(&mut self, event: StatusEvent) {
        let _ = self.status_tx.try_send(event);
    }

    /// Queue a log line as a status event.
    fn emit_log(&mut self, line: LogLine) {
        self.emit(StatusEvent::Log { line });
    }

    /// Detect interfaces and report them with capabilities.
    fn detect_interfaces(&mut self) {
        match self.platform.list_interfaces() {
            Ok(interfaces) => {
                self.interfaces = interfaces.clone();
                self.emit(StatusEvent::InterfacesDetected {
                    interfaces: interfaces.clone(),
                });
                for iface in &interfaces {
                    let mac = iface
                        .mac
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "??:??:??:??:??:??".to_string());
                    self.emit_log(LogLine::info(format!(
                        "{} {} {}",
                        iface.name,
                        mac,
                        iface.capability()
                    )));
                }
            }
            Err(err) => self.emit_log(LogLine::error(format!("interface detection failed: {err}"))),
        }
    }

    /// Probe required tools and warn about anything missing.
    fn report_tools(&mut self) {
        let statuses = self.platform.tool_status();
        self.emit(StatusEvent::ToolStatus {
            statuses: statuses.clone(),
        });
        for status in &statuses {
            if !status.available {
                self.emit_log(LogLine::warning(format!("missing tool: {}", status.name)));
            }
        }
    }

    /// Handle a control command. Returns `true` when the engine should quit.
    async fn handle_command(&mut self, command: ControlEvent) -> bool {
        match command {
            ControlEvent::Quit => true,
            ControlEvent::StartScan => {
                self.start_scan();
                false
            }
            ControlEvent::StopScan => {
                self.stop_scan();
                false
            }
            ControlEvent::SelectTarget(target) => {
                self.emit(StatusEvent::TargetSelected { target });
                false
            }
            ControlEvent::StartAttack { kind, target } => {
                if kind == AttackKind::EvilTwin {
                    self.start_evil_twin(target);
                } else {
                    match self.manager.start(kind, target.clone()) {
                        Ok(()) => {
                            self.emit(StatusEvent::TargetSelected {
                                target: target.clone(),
                            });
                        }
                        Err(err) => self.emit_log(LogLine::error(format!("{err}"))),
                    }
                    if kind == AttackKind::HandshakeCapture {
                        self.ensure_capture(target.id.channel.0);
                    }
                }
                false
            }
            ControlEvent::StopAttack(kind) => {
                if kind == AttackKind::EvilTwin {
                    if self.twin.take().is_some() {
                        self.emit(StatusEvent::AttackStopped { kind });
                        self.emit_log(LogLine::info("evil twin stopped"));
                    } else {
                        self.emit_log(LogLine::warning("evil twin is not running"));
                    }
                } else if let Err(err) = self.manager.stop(kind) {
                    self.emit_log(LogLine::warning(format!("{err}")));
                }
                if !self.capture_in_use() {
                    self.stop_capture();
                }
                false
            }
            ControlEvent::SetInterfaceMonitor { iface, enabled } => {
                match self.platform.set_monitor(&iface, enabled) {
                    Ok(()) => {
                        if enabled {
                            self.toggled_interfaces.push(iface.clone());
                        }
                        let mode = if enabled { "monitor" } else { "managed" };
                        self.emit_log(LogLine::success(format!("{iface} -> {mode}")));
                        self.detect_interfaces();
                    }
                    Err(err) => self.emit_log(LogLine::error(format!("{err}"))),
                }
                false
            }
        }
    }

    /// Start an active scan on the best available monitor interface.
    fn start_scan(&mut self) {
        if self.scan_active {
            self.emit_log(LogLine::warning("scan already active"));
            return;
        }
        let Some(iface) = self.scan_interface() else {
            self.emit_log(LogLine::warning("no monitor-capable interface to scan on"));
            return;
        };
        match self.scan.start(&iface) {
            Ok(()) => {
                self.scan_active = true;
                self.emit(StatusEvent::ScanStarted);
                self.emit_log(LogLine::info(format!("scan started on {iface}")));
                self.poll_scan();
            }
            Err(err) => self.emit_log(LogLine::error(format!("scan failed to start: {err}"))),
        }
    }

    /// Stop the active scan, if any.
    fn stop_scan(&mut self) {
        if !self.scan_active {
            return;
        }
        self.scan.stop();
        self.scan_active = false;
        self.last_scan.clear();
        self.emit_log(LogLine::info("scan stopped"));
    }

    /// Re-read the capture file and emit a [`StatusEvent::ScanUpdate`] when the
    /// network list changed.
    fn poll_scan(&mut self) {
        if !self.scan_active {
            return;
        }
        match self.scan.poll_networks() {
            Ok(networks) => {
                if networks != self.last_scan {
                    self.last_scan = networks.clone();
                    self.emit(StatusEvent::ScanUpdate { networks });
                }
            }
            Err(err) => self.emit_log(LogLine::warning(format!("scan poll failed: {err}"))),
        }
    }

    /// An interface to scan on: prefers one already in monitor mode, then any
    /// interface that supports it.
    fn scan_interface(&self) -> Option<String> {
        self.interfaces
            .iter()
            .find(|iface| iface.current_type == InterfaceMode::Monitor)
            .or_else(|| {
                self.interfaces
                    .iter()
                    .find(|iface| iface.supported.contains(&InterfaceMode::Monitor))
            })
            .map(|iface| iface.name.clone())
    }

    /// Start the evil-twin orchestrator against `target`.
    fn start_evil_twin(&mut self, target: Target) {
        if self.twin.is_some() {
            self.emit_log(LogLine::warning("evil twin is already running"));
            return;
        }
        self.emit(StatusEvent::TargetSelected {
            target: target.clone(),
        });
        let twin = EvilTwin::from_config(target.clone(), &self.config, self.twin_interface());
        let bind_addr = format!("{}:{}", twin.router_ip(), twin.portal_port());
        let mut runner = EvilTwinRunner::new(twin, bind_addr, self.status_tx.clone());
        if let Some(services) = self.twin_services.clone() {
            runner = runner.with_services(services);
        }
        self.twin = Some(runner);
        self.emit(StatusEvent::AttackStarted {
            kind: AttackKind::EvilTwin,
        });
        self.emit_log(LogLine::info(format!(
            "evil twin started against {}",
            target.id.ssid
        )));
        self.ensure_capture(target.id.channel.0);
    }

    /// The interface hostapd would serve the twin on, if any.
    fn twin_interface(&self) -> String {
        self.interfaces
            .iter()
            .find(|iface| iface.supported.contains(&InterfaceMode::Ap))
            .map(|iface| iface.name.clone())
            .unwrap_or_default()
    }

    /// Advance the evil-twin orchestrator, stopping it after a captured
    /// password when the config says to shut down.
    async fn poll_twin(&mut self) {
        let Some(runner) = &mut self.twin else {
            return;
        };
        runner.poll().await;
        if runner.is_finished() {
            self.emit(StatusEvent::AttackStopped {
                kind: AttackKind::EvilTwin,
            });
            self.emit_log(LogLine::info("evil twin shut down after correct password"));
            self.twin = None;
            if !self.capture_in_use() {
                self.stop_capture();
            }
        }
    }

    /// Whether any running attack still needs captured frames.
    fn capture_in_use(&self) -> bool {
        self.manager.is_running(AttackKind::HandshakeCapture) || self.twin.is_some()
    }

    /// Start capturing on a monitor interface, if not already doing so.
    fn ensure_capture(&mut self, channel: u8) {
        if self.capture_active {
            self.capture_channel = channel;
            return;
        }
        let Some(iface) = self.scan_interface() else {
            self.emit_log(LogLine::warning("no monitor interface to capture on"));
            return;
        };
        match self.capture.start(&iface, channel) {
            Ok(()) => {
                self.capture_active = true;
                self.capture_channel = channel;
                self.emit_log(LogLine::info(format!(
                    "capturing on {iface} channel {channel}"
                )));
            }
            Err(err) => self.emit_log(LogLine::error(format!("capture failed to start: {err}"))),
        }
    }

    /// Stop the active capture, if any.
    fn stop_capture(&mut self) {
        if !self.capture_active {
            return;
        }
        self.capture.stop();
        self.capture_active = false;
        self.capture_channel = 0;
        self.emit_log(LogLine::info("capture stopped"));
    }

    /// Drain captured frames into the running attacks and the twin.
    fn poll_capture(&mut self) {
        if !self.capture_active {
            return;
        }
        match self.capture.poll() {
            Ok(frames) => {
                if frames.is_empty() {
                    return;
                }
                self.emit_log(LogLine::info(format!(
                    "processed {} captured frames",
                    frames.len()
                )));
                for frame in &frames {
                    if let Some(twin) = &mut self.twin {
                        twin.feed_frame(frame);
                    }
                    let injected = self.manager.on_packet(frame);
                    self.inject_frames(injected);
                }
            }
            Err(err) => self.emit_log(LogLine::warning(format!("capture poll failed: {err}"))),
        }
    }

    /// Transmit frames crafted by attacks through the injector.
    fn inject_frames(&mut self, frames: Vec<Frame>) {
        if frames.is_empty() {
            return;
        }
        let mut failures = 0;
        for frame in &frames {
            if let Err(err) = self.injector.inject(frame) {
                failures += 1;
                self.emit_log(LogLine::warning(format!("injection failed: {err}")));
            }
        }
        self.emit_log(LogLine::info(format!(
            "injected {} frames ({} failed)",
            frames.len(),
            failures
        )));
    }

    /// Tear down attacks, stop the scan, restore interfaces, and finish.
    fn teardown(&mut self) {
        self.stop_scan();
        self.stop_capture();
        self.twin = None;
        self.manager.shutdown();
        for iface in self.toggled_interfaces.drain(..) {
            match self.platform.set_monitor(&iface, false) {
                Ok(()) => self.session.record_status(StatusEvent::Log {
                    line: LogLine::info(format!("restored {iface} to managed")),
                }),
                Err(err) => self.session.record_status(StatusEvent::Log {
                    line: LogLine::error(format!("failed to restore {iface}: {err}")),
                }),
            }
        }
        self.session.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capture::test_support::FakeCapture;
    use crate::core::error::CoreError;
    use crate::core::event::{AttackKind, EVENT_BUS_CAPACITY, EventBus};
    use crate::core::injector::test_support::FakeInjector;
    use crate::core::platform::InterfaceMode;
    use crate::core::platform::mock::MockPlatform;
    use crate::core::scanner::ScanSource;
    use crate::core::session::SessionRecord;
    use crate::core::wpa::tests::test_helpers;
    use crate::model::{Channel, MacAddress, Target};

    /// A scripted scan source used by engine tests so no real capture process
    /// (or hardware) is involved.
    #[derive(Default)]
    struct FakeScan {
        networks: Vec<Network>,
        started: Vec<String>,
        stopped: bool,
    }

    impl FakeScan {
        fn with_networks(networks: Vec<Network>) -> Self {
            Self {
                networks,
                ..Self::default()
            }
        }
    }

    impl ScanSource for FakeScan {
        fn start(&mut self, iface: &str) -> Result<(), CoreError> {
            self.started.push(iface.to_string());
            Ok(())
        }

        fn poll_networks(&self) -> Result<Vec<Network>, CoreError> {
            Ok(self.networks.clone())
        }

        fn stop(&mut self) {
            self.stopped = true;
        }
    }

    fn iface(name: &str, phy_id: u32, modes: Vec<InterfaceMode>) -> Interface {
        Interface {
            name: name.to_string(),
            phy_id,
            mac: Some(MacAddress([0; 6])),
            current_type: InterfaceMode::Managed,
            supported: modes,
        }
    }

    fn wlan_setup() -> (MockPlatform, MockPlatform) {
        let wlan0 = iface(
            "wlan0",
            0,
            vec![
                InterfaceMode::Managed,
                InterfaceMode::Ap,
                InterfaceMode::Monitor,
            ],
        );
        let wlan1 = iface(
            "wlan1",
            1,
            vec![InterfaceMode::Managed, InterfaceMode::Monitor],
        );
        (
            MockPlatform::with_interfaces(vec![wlan0]),
            MockPlatform::with_interfaces(vec![wlan1]),
        )
    }

    async fn spawn_engine(
        platform: MockPlatform,
    ) -> (
        tokio::task::JoinHandle<anyhow::Result<Session>>,
        EventBus,
        mpsc::Receiver<StatusEvent>,
    ) {
        spawn_engine_with_scan(platform, FakeScan::default()).await
    }

    async fn spawn_engine_with_scan(
        platform: MockPlatform,
        scan: FakeScan,
    ) -> (
        tokio::task::JoinHandle<anyhow::Result<Session>>,
        EventBus,
        mpsc::Receiver<StatusEvent>,
    ) {
        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, forward_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let engine = Engine::new(
            Config::default(),
            Box::new(platform),
            Box::new(scan),
            Box::new(FakeCapture::with_frames(Vec::new())),
            Box::new(FakeInjector::default()),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        (tokio::spawn(engine.run()), bus, forward_rx)
    }

    async fn wait_for(
        forward_rx: &mut mpsc::Receiver<StatusEvent>,
        timeout: Duration,
    ) -> Option<StatusEvent> {
        tokio::time::timeout(timeout, forward_rx.recv())
            .await
            .ok()
            .flatten()
    }

    #[tokio::test]
    async fn detects_and_records_interfaces_on_start() {
        let (platform, _) = wlan_setup();
        let (handle, bus, mut forward_rx) = spawn_engine(platform).await;

        let mut detected = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                detected = true;
                break;
            }
        }
        assert!(detected, "expected InterfacesDetected on startup");

        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();

        assert!(session.is_finished());
        assert!(
            session
                .records()
                .iter()
                .any(|r| matches!(r.record, SessionRecord::InterfacesDetected { .. }))
        );
        assert!(
            session
                .records()
                .iter()
                .any(|r| matches!(r.record, SessionRecord::ToolStatus { .. }))
        );
        assert!(!session.is_empty());
    }

    #[tokio::test]
    async fn runs_attack_and_records_lifecycle() {
        let (platform, _) = wlan_setup();
        let (handle, bus, mut forward_rx) = spawn_engine(platform).await;

        // Let startup detection flow through.
        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        let target = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        bus.send_control(ControlEvent::StartAttack {
            kind: AttackKind::Deauth,
            target: target.clone(),
        })
        .await
        .unwrap();

        let mut saw_started = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if matches!(
                event,
                StatusEvent::AttackStarted {
                    kind: AttackKind::Deauth
                }
            ) {
                saw_started = true;
                break;
            }
        }
        assert!(saw_started, "expected AttackStarted for deauth");

        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();

        assert!(session.records().iter().any(|r| matches!(
            r.record,
            SessionRecord::AttackStarted {
                kind: AttackKind::Deauth
            }
        )));
        assert!(
            session
                .records()
                .iter()
                .any(|r| matches!(r.record, SessionRecord::TargetSelected { .. }))
        );
    }

    #[tokio::test]
    async fn toggling_monitor_restores_interface_on_shutdown() {
        let (platform, _) = wlan_setup();
        let (handle, bus, mut forward_rx) = spawn_engine(platform).await;

        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        bus.send_control(ControlEvent::SetInterfaceMonitor {
            iface: "wlan0".into(),
            enabled: true,
        })
        .await
        .unwrap();

        // Wait for the toggle log so teardown happens after it.
        let mut toggled = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if matches!(
                event,
                StatusEvent::Log { line } if line.message.contains("wlan0 -> monitor")
            ) {
                toggled = true;
                break;
            }
        }
        assert!(toggled);

        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();

        // Teardown logs are recorded straight into the session.
        assert!(
            session.records().iter().any(|r| matches!(
                &r.record,
                SessionRecord::Log { message, .. } if message.contains("restored wlan0")
            )),
            "expected interface restore recorded on shutdown"
        );
    }

    #[tokio::test]
    async fn scan_emits_update_and_stops() {
        let (platform, _) = wlan_setup();
        let network = Network {
            bssid: "00:11:22:33:44:55".parse().unwrap(),
            ssid: "HomeWiFi".into(),
            channel: Channel(6),
            encryption: crate::model::Encryption::Wpa2,
            signal: crate::model::Signal(-45),
            client_count: 2,
        };
        let (handle, bus, mut forward_rx) =
            spawn_engine_with_scan(platform, FakeScan::with_networks(vec![network.clone()])).await;

        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        bus.send_control(ControlEvent::StartScan).await.unwrap();

        let mut saw_started = false;
        let mut saw_update = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            match event {
                StatusEvent::ScanStarted => saw_started = true,
                StatusEvent::ScanUpdate { networks }
                    if networks.contains(&network) && saw_started =>
                {
                    saw_update = true
                }
                _ => {}
            }
            if saw_started && saw_update {
                break;
            }
        }
        assert!(saw_started, "expected ScanStarted");
        assert!(saw_update, "expected ScanUpdate carrying the network");

        bus.send_control(ControlEvent::StopScan).await.unwrap();
        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();

        assert!(
            session
                .records()
                .iter()
                .any(|r| matches!(r.record, SessionRecord::ScanStarted))
        );
        assert!(
            session
                .records()
                .iter()
                .any(|r| matches!(r.record, SessionRecord::ScanUpdate { .. }))
        );
    }

    #[tokio::test]
    async fn evil_twin_lifecycle_is_recorded() {
        // Accept-everything mode: the twin is immediately ready, so the engine
        // attempts to open the portal (on 10.0.0.1:80, which will not bind in
        // tests — the failure is recorded, not fatal). We assert the lifecycle
        // is driven and recorded; the portal I/O itself is covered by the
        // runner's own tests.
        let (platform, _) = wlan_setup();
        let config = Config {
            portal: crate::config::PortalConfig {
                mode: crate::config::PortalMode::AcceptEverything,
                ..crate::config::PortalConfig::default()
            },
            ..Config::default()
        };
        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, mut forward_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let engine = Engine::new(
            config,
            Box::new(platform),
            Box::new(FakeScan::default()),
            Box::new(FakeCapture::with_frames(Vec::new())),
            Box::new(FakeInjector::default()),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        let handle = tokio::spawn(engine.run());

        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        let target = Target::new("HomeWiFi", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        bus.send_control(ControlEvent::StartAttack {
            kind: AttackKind::EvilTwin,
            target: target.clone(),
        })
        .await
        .unwrap();

        let mut saw_started = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if matches!(
                event,
                StatusEvent::AttackStarted {
                    kind: AttackKind::EvilTwin
                }
            ) {
                saw_started = true;
                break;
            }
        }
        assert!(saw_started, "expected AttackStarted for evil twin");

        bus.send_control(ControlEvent::StopAttack(AttackKind::EvilTwin))
            .await
            .unwrap();

        let mut saw_stopped = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if matches!(
                event,
                StatusEvent::AttackStopped {
                    kind: AttackKind::EvilTwin
                }
            ) {
                saw_stopped = true;
                break;
            }
        }
        assert!(saw_stopped, "expected AttackStopped for evil twin");

        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();

        assert!(
            session.records().iter().any(|r| matches!(
                r.record,
                SessionRecord::AttackStarted {
                    kind: AttackKind::EvilTwin
                }
            )),
            "expected evil twin AttackStarted in session"
        );
        assert!(
            session.records().iter().any(|r| matches!(
                r.record,
                SessionRecord::AttackStopped {
                    kind: AttackKind::EvilTwin
                }
            )),
            "expected evil twin AttackStopped in session"
        );
    }

    #[tokio::test]
    async fn evil_twin_verify_captures_handshake_via_capture_source() {
        // The full headless pipeline: StartAttack(EvilTwin) starts a capture on
        // a monitor interface; the capture source replays a real M1 + M2
        // exchange; the twin's verify mode turns that into a verifiable
        // handshake and unlocks the portal.
        let (platform, _) = wlan_setup();
        let config = Config {
            portal: crate::config::PortalConfig {
                mode: crate::config::PortalMode::VerifyHandshake,
                ..crate::config::PortalConfig::default()
            },
            ..Config::default()
        };
        let bssid: MacAddress = "A2:DB:22:AF:08:A0".parse().unwrap();
        let target = Target::new("HomeWiFi", Channel(6), bssid);
        let client: MacAddress = "AA:BB:CC:DD:EE:FF".parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let m2 =
            test_helpers::m2_frame(bssid, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce).0;
        let frames = vec![test_helpers::m1_frame(bssid, client, anonce), m2];

        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, mut forward_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let engine = Engine::new(
            config,
            Box::new(platform),
            Box::new(FakeScan::default()),
            Box::new(FakeCapture::with_frames(frames)),
            Box::new(FakeInjector::default()),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        let handle = tokio::spawn(engine.run());

        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        bus.send_control(ControlEvent::StartAttack {
            kind: AttackKind::EvilTwin,
            target: target.clone(),
        })
        .await
        .unwrap();

        let mut saw_capture_started = false;
        let mut saw_handshake = false;
        let mut saw_frames_processed = false;
        for _ in 0..24 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if let StatusEvent::Log { line } = event {
                if line.message.contains("capturing on wlan0 channel 6") {
                    saw_capture_started = true;
                }
                if line.message.contains("processed 2 captured frames") {
                    saw_frames_processed = true;
                }
                if line.message.contains("handshake captured for HomeWiFi")
                    && line.level == crate::core::event::LogLevel::Success
                {
                    saw_handshake = true;
                    break;
                }
            }
        }
        assert!(
            saw_capture_started,
            "expected capture to start on the monitor interface"
        );
        assert!(
            saw_frames_processed,
            "expected captured frames to reach the engine"
        );
        assert!(
            saw_handshake,
            "expected the twin to capture the replayed handshake"
        );

        bus.send_control(ControlEvent::Quit).await.unwrap();
        let session = handle.await.unwrap().unwrap();
        assert!(
            session.records().iter().any(|r| matches!(
                &r.record,
                SessionRecord::Log { message, .. } if message.contains("handshake captured for HomeWiFi")
            )),
            "expected the handshake-capture log recorded in the session"
        );
    }

    #[tokio::test]
    async fn deauth_bursts_flow_through_the_injector() {
        // Time-based deauth bursts are injected on every tick; verify the
        // frames crafted by the attack actually reach the injector.
        let (platform, _) = wlan_setup();
        let injector = FakeInjector::default();
        let injected = injector.shared();
        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, mut forward_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let engine = Engine::new(
            Config::default(),
            Box::new(platform),
            Box::new(FakeScan::default()),
            Box::new(FakeCapture::with_frames(Vec::new())),
            Box::new(injector),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        let handle = tokio::spawn(engine.run());

        while let Some(event) = wait_for(&mut forward_rx, Duration::from_secs(2)).await {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        let target = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        bus.send_control(ControlEvent::StartAttack {
            kind: AttackKind::Deauth,
            target,
        })
        .await
        .unwrap();

        let mut saw_injection = false;
        for _ in 0..16 {
            let event = wait_for(&mut forward_rx, Duration::from_secs(1))
                .await
                .unwrap();
            if let StatusEvent::Log { line } = event
                && line.message.contains("injected 50 frames")
            {
                saw_injection = true;
                break;
            }
        }
        assert!(
            saw_injection,
            "expected deauth bursts to reach the injector"
        );

        bus.send_control(ControlEvent::Quit).await.unwrap();
        handle.await.unwrap().unwrap();

        let frames = injected.lock().unwrap();
        assert_eq!(frames.len(), 50);
        let bssid: MacAddress = "A2:DB:22:AF:08:A0".parse().unwrap();
        for frame in frames.iter() {
            assert!(frame.is_deauth());
            assert_eq!(frame.addr2, Some(bssid));
            assert_eq!(frame.addr3, Some(bssid));
        }
    }

    #[tokio::test]
    async fn closing_control_channel_shuts_down() {
        let (platform, _) = wlan_setup();
        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, _forward_rx) = mpsc::channel(EVENT_BUS_CAPACITY);
        let engine = Engine::new(
            Config::default(),
            Box::new(platform),
            Box::new(FakeScan::default()),
            Box::new(FakeCapture::with_frames(Vec::new())),
            Box::new(FakeInjector::default()),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        let handle = tokio::spawn(engine.run());

        // Drop the bus → the only control sender is gone → engine shuts down.
        drop(bus);

        let session = tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("engine should exit when control channel closes")
            .unwrap()
            .unwrap();
        assert!(session.is_finished());
    }

    #[test]
    fn session_exports_json_after_run() {
        // Full "run → JSON parses" contract at the engine level.
        let mut session = Session::start();
        session.record_status(StatusEvent::InterfacesDetected {
            interfaces: wlan_setup().0.interfaces.lock().unwrap().clone(),
        });
        session.record_status(StatusEvent::ScanStarted);
        session.finish();

        let json = session.export_json().unwrap();
        let parsed: Session = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.records.len(), session.records.len());
    }
}
