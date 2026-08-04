//! Integration tests — verify the library crate is usable from outside.
//!
//! These tests prove the `proj-lib-main-split` layout: logic lives in the
//! library crate (`src/lib.rs`) and is reachable from integration tests,
//! which cannot access binary-only code in `src/main.rs`.

use wifiraid::model::{Channel, Encryption};
use wifiraid::model::{MacAddress, Target};

#[test]
fn mac_roundtrips_through_library() {
    let mac: MacAddress = "A2:DB:22:AF:08:A0".parse().unwrap();
    assert_eq!(mac.to_string(), "A2:DB:22:AF:08:A0");
    assert!(mac.is_locally_administered());
}

#[test]
fn target_tracks_rotation() {
    let mut t = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
    t.rotate_to("E4:FA:5C:AA:BB:CC".parse().unwrap(), 0.87);
    assert_eq!(t.rotation_count, 1);
    assert_eq!(t.known_bssids.len(), 2);
}

#[test]
fn run_entry_point_returns_ok() {
    assert!(wifiraid::run().is_ok());
}

#[test]
fn encryption_handshake_support() {
    assert!(Encryption::Wpa2.supports_handshake_verify());
    assert!(!Encryption::Wpa3.supports_handshake_verify());
}

// L3 live hardware test. Runs only with WIFIRAID_LIVE=1 (see `make live-test`).
// Never modifies system state — detection is read-only.
#[test]
#[ignore = "requires real hardware and WIFIRAID_LIVE=1"]
fn live_real_platform_detects_interfaces() {
    use wifiraid::core::{Interface, InterfaceMode, Platform, RealPlatform};

    let platform = RealPlatform;
    let ifaces = platform.list_interfaces().expect("iw must be available");

    assert!(
        ifaces
            .iter()
            .any(|i: &Interface| i.name.starts_with("wlan")),
        "no wlan interface found: {ifaces:?}"
    );
    assert!(
        ifaces
            .iter()
            .any(|i: &Interface| i.supports(&InterfaceMode::Monitor)),
        "no monitor-capable interface found: {ifaces:?}"
    );

    let statuses = platform.tool_status();
    assert!(
        statuses.iter().any(|t| t.name == "iw" && t.available),
        "iw must be detected"
    );
}

// Full radio loopback: inject a deauth frame on a monitor interface and
// confirm the driver hears its own transmission back through the socket.
// Runs only with WIFIRAID_LIVE=1 (see `make live-test`). Mutates the chosen
// interface (monitor on, then back to managed on drop).
#[test]
#[ignore = "requires real hardware and WIFIRAID_LIVE=1"]
fn live_packet_capture_inject_roundtrip() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use wifiraid::core::{
        CaptureSource, Injector, MonitorCapture, Platform, RealPlatform, SocketInjector,
    };

    struct ResetGuard {
        platform: RealPlatform,
        name: String,
    }
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let _ = self.platform.set_monitor(&self.name, false);
        }
    }

    let platform = RealPlatform;
    let ifaces = platform.list_interfaces().expect("iw must be available");
    let iface = ifaces
        .iter()
        // Prefer the external adapter so a plugged-in dongle (wlan1) is used
        // instead of the machine's own NIC (wlan0), which may carry the link.
        .find(|i| i.supports_monitor() && i.name != "wlan0")
        .or_else(|| ifaces.iter().find(|i| i.supports_monitor()))
        .expect("a monitor-capable interface is required");
    let name = iface.name.clone();
    let _guard = ResetGuard {
        platform,
        name: name.clone(),
    };

    let mut capture = MonitorCapture::new(Arc::new(RealPlatform));
    capture.start(&name, 6).expect("capture must start");
    let mut injector = SocketInjector::new(&name).expect("injector must bind");

    let bssid: wifiraid::model::MacAddress = "02:00:00:00:00:10".parse().unwrap();
    let frame = deauth_frame(bssid);
    injector.inject(&frame).expect("injection must succeed");

    // Poll for up to two seconds for the echoed transmission.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut heard = false;
    while Instant::now() < deadline {
        let frames = capture.poll().expect("poll must not fail");
        if frames
            .iter()
            .any(|f| f.subtype == Some(12) && f.addr2 == Some(bssid))
        {
            heard = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    capture.stop();

    assert!(
        heard,
        "injected deauth frame was not heard back on the monitor interface"
    );
}

// Boot the real engine wired to the real packet layer (AF_PACKET sockets) and
// drive a deauth burst over the air. The interface is put into monitor mode
// and restored on drop. Runs only with WIFIRAID_LIVE=1 (see `make live-test`).
#[test]
#[ignore = "requires real hardware and WIFIRAID_LIVE=1"]
fn live_engine_drives_real_packet_layer() {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use wifiraid::core::{
        AttackKind, ControlEvent, Engine, EventBus, MonitorCapture, Platform, RealPlatform,
        SocketInjector, StatusEvent,
    };

    struct ResetGuard {
        platform: RealPlatform,
        name: String,
    }
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let _ = self.platform.set_monitor(&self.name, false);
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let platform: Arc<dyn Platform> = Arc::new(RealPlatform);
        let ifaces = platform.list_interfaces().expect("iw must be available");
        let name = ifaces
            .iter()
            .find(|i| i.supports_monitor() && i.name != "wlan0")
            .or_else(|| ifaces.iter().find(|i| i.supports_monitor()))
            .expect("a monitor-capable interface is required")
            .name
            .clone();
        let _guard = ResetGuard {
            platform: RealPlatform,
            name: name.clone(),
        };

        let (bus, control_rx, status_rx) = EventBus::new();
        let (forward_tx, mut forward_rx) = mpsc::channel(64);
        let engine = Engine::new(
            wifiraid::config::Config::default(),
            Box::new(RealPlatform),
            Box::new(wifiraid::core::AirodumpScan::new(
                std::env::temp_dir().join("wifiraid-live-scan"),
            )),
            Box::new(MonitorCapture::new(platform)),
            Box::new(SocketInjector::new(&name).expect("injector must bind")),
            bus.status_tx(),
            control_rx,
            status_rx,
            forward_tx,
        );
        let handle = tokio::spawn(engine.run());

        // Wait for startup detection to flow through before starting the attack.
        while let Some(event) = tokio::time::timeout(Duration::from_secs(2), forward_rx.recv())
            .await
            .expect("startup events")
        {
            if matches!(event, StatusEvent::InterfacesDetected { .. }) {
                break;
            }
        }

        let bssid: wifiraid::model::MacAddress = "02:00:00:00:00:10".parse().unwrap();
        bus.send_control(ControlEvent::StartAttack {
            kind: AttackKind::Deauth,
            target: wifiraid::model::Target::new("live-probe", wifiraid::model::Channel(6), bssid),
        })
        .await
        .expect("send start");

        // Deauth bursts fire every tick; expect at least one transmission log.
        let mut injected = false;
        for _ in 0..20 {
            let event = tokio::time::timeout(Duration::from_secs(2), forward_rx.recv())
                .await
                .expect("engine alive")
                .expect("channel open");
            if let StatusEvent::Log { line } = event
                && line.message.contains("injected")
            {
                injected = true;
                break;
            }
        }
        assert!(
            injected,
            "engine never transmitted a deauth burst over the air"
        );

        bus.send_control(ControlEvent::Quit)
            .await
            .expect("send quit");
        handle.await.expect("engine task").expect("engine run ok");
    });
}

// Build a raw 802.11 deauthentication frame (management subtype 12) for live
// injection.
fn deauth_frame(bssid: wifiraid::model::MacAddress) -> wifiraid::model::Frame {
    let mut raw = Vec::new();
    raw.extend_from_slice(&0x00c0u16.to_le_bytes()); // mgmt, subtype deauth
    raw.extend_from_slice(&[0x00, 0x00]); // duration
    raw.extend_from_slice(&[0xff; 6]); // addr1 broadcast
    raw.extend_from_slice(&bssid.0); // addr2 (transmitter)
    raw.extend_from_slice(&bssid.0); // addr3 (BSSID)
    raw.extend_from_slice(&[0x00, 0x00]); // seq
    raw.extend_from_slice(&[0x07, 0x00]); // reason: class-3 non-associated

    wifiraid::model::Frame {
        raw,
        addr1: Some(wifiraid::model::MacAddress::BROADCAST),
        addr2: Some(bssid),
        addr3: Some(bssid),
        subtype: Some(12),
        channel: Some(6),
    }
}

// The live tests below need root and real (or virtual) radios; they run under
// `make live-test` with WIFIRAID_LIVE=1.

/// Drive the real evil-twin service layer end to end on the mac80211_hwsim
/// virtual radios: start hostapd + dnsmasq + iptables on a virtual AP, verify
/// the rogue AP actually comes up, then tear everything down again.
#[test]
#[ignore = "requires root + hostapd/dnsmasq/iptables and loads mac80211_hwsim"]
fn live_evil_twin_services_up_and_down() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use wifiraid::attacks::evil_twin::EvilTwin;
    use wifiraid::config::{Config, PortalConfig, PortalMode};
    use wifiraid::core::{RealController, ServiceController, TwinRuntime};

    fn iface_names() -> Vec<String> {
        let out = Command::new("iw")
            .args(["dev"])
            .output()
            .expect("run iw dev");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().strip_prefix("Interface ").map(String::from))
            .collect()
    }

    /// Interfaces backed by the virtual radio simulator (`mac80211_hwsim`).
    fn hwsim_ifaces() -> Vec<String> {
        iface_names()
            .into_iter()
            .filter(|n| {
                Command::new("sh")
                    .arg("-c")
                    .arg(format!(
                        "[ \"$(basename \"$(readlink -f \
                          /sys/class/net/{n}/device/driver)\")\" = \
                          mac80211_hwsim ]"
                    ))
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
            .collect()
    }

    // Make sure the virtual radio simulator is loaded, then grab its two
    // radios however they may already be named.
    let load = Command::new("modprobe")
        .args(["mac80211_hwsim"])
        .output()
        .expect("run modprobe");
    assert!(load.status.success(), "modprobe mac80211_hwsim: {load:?}");

    let mut radios = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while radios.len() < 2 && Instant::now() < deadline {
        radios = hwsim_ifaces();
        if radios.len() < 2 {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    assert!(
        radios.len() >= 2,
        "hwsim did not provide two radios: {radios:?}"
    );
    let ap_iface = radios[0].clone();

    let target = Target::new(
        "wifiraid-live",
        Channel(1),
        "02:00:00:00:00:01".parse().unwrap(),
    );
    let twin = EvilTwin::from_config(
        target,
        &Config {
            portal: PortalConfig {
                mode: PortalMode::AcceptEverything,
                ..PortalConfig::default()
            },
            ..Config::default()
        },
        ap_iface.clone(),
    );
    let runtime = TwinRuntime {
        hostapd_conf: twin.hostapd_config(),
        dnsmasq_conf: twin.dnsmasq_config(),
        iptables: twin.iptables_rules(),
        iface: ap_iface.clone(),
        router_ip: twin.router_ip().into(),
    };

    let controller = RealController::new();
    // Tear everything down (and unload the simulator) even on assertion panic.
    struct Guard {
        controller: RealController,
        runtime: TwinRuntime,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.controller.stop_twin(&self.runtime);
            let _ = Command::new("modprobe")
                .args(["-r", "mac80211_hwsim"])
                .output();
        }
    }
    let _guard = Guard {
        controller,
        runtime,
    };

    _guard
        .controller
        .start_twin(&_guard.runtime)
        .expect("start hostapd + dnsmasq + iptables");

    // hostapd must have taken the virtual radio into AP mode.
    let mut up = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !up && Instant::now() < deadline {
        let out = Command::new("iw")
            .args(["dev", &ap_iface, "info"])
            .output()
            .expect("run iw dev info");
        up = String::from_utf8_lossy(&out.stdout).contains("type AP");
        if !up {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    assert!(up, "hostapd did not bring {ap_iface} up as an AP");

    // hostapd and dnsmasq are running against our config files.
    let hostapd_conf = _guard
        .controller
        .workdir()
        .join("hostapd.conf")
        .to_string_lossy()
        .to_string();
    let hp = Command::new("pgrep")
        .args(["-f", &hostapd_conf])
        .output()
        .expect("run pgrep hostapd");
    assert!(
        hp.status.success(),
        "hostapd not running against {hostapd_conf}"
    );
    let dnsmasq_conf = _guard
        .controller
        .workdir()
        .join("dnsmasq.conf")
        .to_string_lossy()
        .to_string();
    let dm = Command::new("pgrep")
        .args(["-f", &dnsmasq_conf])
        .output()
        .expect("run pgrep dnsmasq");
    assert!(
        dm.status.success(),
        "dnsmasq not running against {dnsmasq_conf}"
    );

    // The portal redirect rule is live in the nat table.
    let rules = twin.iptables_rules();
    assert!(!rules.is_empty(), "twin generated no iptables rules");
    let check = format!("{} >/dev/null 2>&1", rules[0].replacen("-A", "-C", 1));
    let present = Command::new("sh")
        .args(["-c", &check])
        .status()
        .expect("run iptables check");
    assert!(present.success(), "portal redirect not installed: {check}");

    // Teardown is clean: services stop and the redirect disappears.
    _guard
        .controller
        .stop_twin(&_guard.runtime)
        .expect("tear down services");
    let hp = Command::new("pgrep")
        .args(["-f", &hostapd_conf])
        .output()
        .expect("run pgrep hostapd");
    assert!(!hp.status.success(), "hostapd still running after teardown");
    let dm = Command::new("pgrep")
        .args(["-f", &dnsmasq_conf])
        .output()
        .expect("run pgrep dnsmasq");
    assert!(!dm.status.success(), "dnsmasq still running after teardown");
    let present = Command::new("sh")
        .args(["-c", &check])
        .status()
        .expect("run iptables check");
    assert!(!present.success(), "portal redirect still installed");
}
