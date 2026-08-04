//! Platform abstraction: everything OS-coupled lives behind a [`Platform`]
//! trait so pure engine logic stays unit-testable without real hardware.
//!
//! [`RealPlatform`] shells out to `iw`/`ip`; tests use the in-crate
//! [`mock::MockPlatform`].

pub mod interface;
pub mod tools;

pub use interface::{
    Capability, Interface, InterfaceMode, merge_supported, parse_iw_dev, parse_iw_phy_supported,
};
pub use tools::{REQUIRED_TOOLS, ToolStatus, check_tool, required_tool_status};

use tools::run_cmd;

use crate::core::error::CoreError;

/// The operating-system surface wifiraid talks to.
///
/// Implementations must be cheap to mock; the trait methods are the only place
/// subprocesses and raw system access are allowed.
pub trait Platform: Send + Sync {
    /// List wireless interfaces with their current and supported modes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ToolMissing`] if `iw` is unavailable or
    /// [`CoreError::ToolFailed`] if it errors.
    fn list_interfaces(&self) -> Result<Vec<Interface>, CoreError>;

    /// Put an interface into (or out of) monitor mode.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if the interface cannot be reconfigured.
    fn set_monitor(&self, name: &str, enabled: bool) -> Result<(), CoreError>;

    /// Tune the interface to a 2.4/5 GHz channel.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if the interface cannot be retuned.
    fn set_channel(&self, name: &str, channel: u8) -> Result<(), CoreError>;

    /// Report availability of every required external tool.
    fn tool_status(&self) -> Vec<ToolStatus>;
}

/// Production implementation backed by `iw` and `ip`.
pub struct RealPlatform;

impl Platform for RealPlatform {
    fn list_interfaces(&self) -> Result<Vec<Interface>, CoreError> {
        let dev = run_cmd("iw", &["dev"])?;
        let phy = run_cmd("iw", &["phy"])?;
        let mut ifaces = parse_iw_dev(&dev);
        let supported = parse_iw_phy_supported(&phy);
        merge_supported(&mut ifaces, &supported);
        Ok(ifaces)
    }

    fn set_monitor(&self, name: &str, enabled: bool) -> Result<(), CoreError> {
        let mode = if enabled { "monitor" } else { "managed" };
        run_cmd("ip", &["link", "set", name, "down"])?;
        run_cmd("iw", &["dev", name, "set", "type", mode])?;
        run_cmd("ip", &["link", "set", name, "up"])?;
        Ok(())
    }

    fn set_channel(&self, name: &str, channel: u8) -> Result<(), CoreError> {
        run_cmd("iw", &["dev", name, "set", "channel", &channel.to_string()])?;
        Ok(())
    }

    fn tool_status(&self) -> Vec<ToolStatus> {
        required_tool_status()
    }
}

/// Test double implementing [`Platform`] without any subprocesses.
#[cfg(test)]
pub mod mock {
    use std::sync::Mutex;

    use super::*;

    /// A configurable fake [`Platform`] for engine unit tests.
    #[derive(Debug, Default)]
    pub struct MockPlatform {
        /// Interfaces returned by `list_interfaces`.
        pub interfaces: Mutex<Vec<Interface>>,
        /// `(name, enabled)` recorded by every `set_monitor` call.
        pub monitor_calls: Mutex<Vec<(String, bool)>>,
        /// `(name, channel)` recorded by every `set_channel` call.
        pub channel_calls: Mutex<Vec<(String, u8)>>,
        /// Tool statuses returned by `tool_status`.
        pub tool_statuses: Mutex<Vec<ToolStatus>>,
    }

    impl MockPlatform {
        /// Create a mock that reports the given interfaces.
        pub fn with_interfaces(ifaces: Vec<Interface>) -> Self {
            Self {
                interfaces: Mutex::new(ifaces),
                monitor_calls: Mutex::new(Vec::new()),
                channel_calls: Mutex::new(Vec::new()),
                tool_statuses: Mutex::new(Vec::new()),
            }
        }
    }

    impl Platform for MockPlatform {
        fn list_interfaces(&self) -> Result<Vec<Interface>, CoreError> {
            Ok(self.interfaces.lock().expect("mock mutex poisoned").clone())
        }

        fn set_monitor(&self, name: &str, enabled: bool) -> Result<(), CoreError> {
            self.monitor_calls
                .lock()
                .expect("mock mutex poisoned")
                .push((name.to_string(), enabled));
            Ok(())
        }

        fn set_channel(&self, name: &str, channel: u8) -> Result<(), CoreError> {
            self.channel_calls
                .lock()
                .expect("mock mutex poisoned")
                .push((name.to_string(), channel));
            Ok(())
        }

        fn tool_status(&self) -> Vec<ToolStatus> {
            self.tool_statuses
                .lock()
                .expect("mock mutex poisoned")
                .clone()
        }
    }
}
