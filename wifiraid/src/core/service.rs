//! Service orchestration for the physical evil twin.
//!
//! A rogue AP is more than the portal server: it needs `hostapd` serving the
//! twin SSID, `dnsmasq` handing out DHCP/DNS pointing at the portal, and
//! `iptables` redirecting captive clients there. All of that is OS-coupled and
//! sits behind a [`ServiceController`] so the attack logic stays testable
//! without touching real radios or processes.
//!
//! [`RealController`] shells out to the real tools; tests use
//! [`MockController`] to record the calls.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::core::error::CoreError;
use crate::core::platform::tools::check_tool;

/// Everything the twin's services need to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinRuntime {
    /// hostapd configuration file contents.
    pub hostapd_conf: String,
    /// dnsmasq configuration file contents.
    pub dnsmasq_conf: String,
    /// Full `iptables` command lines to add on start.
    pub iptables: Vec<String>,
    /// The interface hostapd serves the twin on.
    pub iface: String,
    /// The twin's gateway / portal address.
    pub router_ip: String,
}

/// Brings up and tears down the twin's network services.
pub trait ServiceController: Send + Sync {
    /// Start hostapd + dnsmasq and apply the iptables redirects.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if any tool is missing, a config cannot be
    /// written, or a service fails to start.
    fn start_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError>;

    /// Stop hostapd + dnsmasq, remove the iptables rules, and drop the
    /// router IP. Idempotent: safe to call twice.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if a teardown step fails.
    fn stop_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError>;
}

/// Production controller backed by hostapd, dnsmasq, iptables, ip and pkill.
///
/// Config files are written to a per-process work directory under the system
/// temp dir so nothing is left behind after teardown.
pub struct RealController {
    workdir: PathBuf,
}

impl Default for RealController {
    fn default() -> Self {
        Self::new()
    }
}

impl RealController {
    /// A controller writing its configs to a unique temp work directory.
    pub fn new() -> Self {
        let workdir = std::env::temp_dir().join(format!("wifiraid-twin-{}", std::process::id()));
        Self { workdir }
    }

    /// The work directory the config files live in.
    pub fn workdir(&self) -> &PathBuf {
        &self.workdir
    }
}

impl ServiceController for RealController {
    fn start_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError> {
        check_tool("hostapd")?;
        check_tool("dnsmasq")?;
        check_tool("iptables")?;

        fs::create_dir_all(&self.workdir)?;
        let hostapd_path = self.workdir.join("hostapd.conf");
        let dnsmasq_path = self.workdir.join("dnsmasq.conf");
        fs::write(&hostapd_path, &runtime.hostapd_conf)?;
        fs::write(&dnsmasq_path, &runtime.dnsmasq_conf)?;

        // Assign the gateway address and bring the AP interface up; hostapd
        // itself takes the interface into AP mode.
        let _ = shell(&format!(
            "ip addr add {ip}/24 dev {iface} 2>/dev/null; ip link set {iface} up",
            ip = runtime.router_ip,
            iface = runtime.iface,
        ));

        shell(&format!("hostapd -B {}", hostapd_path.display()))?;
        shell(&format!("dnsmasq -C {}", dnsmasq_path.display()))?;

        for rule in &runtime.iptables {
            shell(rule)?;
        }
        Ok(())
    }

    fn stop_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError> {
        // Reverse the iptables rules (append -> delete).
        for rule in &runtime.iptables {
            let delete = rule.replacen(" -A ", " -D ", 1);
            if delete != *rule {
                let _ = shell(&delete);
            }
        }
        // Kill only the processes started from our config files.
        let hostapd_conf = self.workdir.join("hostapd.conf");
        let dnsmasq_conf = self.workdir.join("dnsmasq.conf");
        let _ = shell(&format!(
            "pkill -f '{}' 2>/dev/null || true",
            hostapd_conf.display()
        ));
        let _ = shell(&format!(
            "pkill -f '{}' 2>/dev/null || true",
            dnsmasq_conf.display()
        ));

        let _ = shell(&format!(
            "ip addr del {ip}/24 dev {iface} 2>/dev/null || true",
            ip = runtime.router_ip,
            iface = runtime.iface,
        ));
        let _ = fs::remove_dir_all(&self.workdir);
        Ok(())
    }
}

/// Test double that records the start/stop lifecycle without spawning anything.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Mutex;

    use super::*;

    /// A [`ServiceController`] that records every call.
    #[derive(Debug, Default)]
    pub struct MockController {
        /// Every runtime handed to `start_twin`.
        pub started: Mutex<Vec<TwinRuntime>>,
        /// Every runtime handed to `stop_twin`.
        pub stopped: Mutex<Vec<TwinRuntime>>,
    }

    impl ServiceController for MockController {
        fn start_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError> {
            self.started
                .lock()
                .expect("mock mutex poisoned")
                .push(runtime.clone());
            Ok(())
        }

        fn stop_twin(&self, runtime: &TwinRuntime) -> Result<(), CoreError> {
            self.stopped
                .lock()
                .expect("mock mutex poisoned")
                .push(runtime.clone());
            Ok(())
        }
    }
}

/// Run a shell command with the sbin dirs on PATH (they are not always there).
fn shell(command: &str) -> Result<String, CoreError> {
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    path.push(":/sbin:/usr/sbin:/usr/local/sbin");
    let output = Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("PATH", path)
        .output()
        .map_err(CoreError::Io)?;
    if !output.status.success() {
        return Err(CoreError::ToolFailed {
            tool: "sh",
            status: output.status,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::test_support::MockController;
    use super::*;

    fn runtime() -> TwinRuntime {
        TwinRuntime {
            hostapd_conf: "interface=wlan0\nssid=Fake\n".into(),
            dnsmasq_conf: "interface=wlan0\n".into(),
            iptables: vec!["iptables -t nat -A PREROUTING -i wlan0 --dport 80 -j DNAT".into()],
            iface: "wlan0".into(),
            router_ip: "10.0.0.1".into(),
        }
    }

    #[test]
    fn mock_records_start_and_stop() {
        let controller = MockController::default();
        controller.start_twin(&runtime()).unwrap();
        controller.stop_twin(&runtime()).unwrap();

        assert_eq!(controller.started.lock().unwrap().len(), 1);
        assert_eq!(controller.stopped.lock().unwrap().len(), 1);
        assert_eq!(controller.started.lock().unwrap()[0].router_ip, "10.0.0.1");
    }
}
