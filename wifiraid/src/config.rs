//! Application configuration.
//!
//! wifiraid is configured by a `wifiraid.toml` file. Configuration is a
//! first-class citizen: every tunable behavior lives here, defaults are
//! sensible, and the file is validated at load time. Missing sections fall
//! back to defaults so older config files keep working as the tool grows.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::Channel;

/// Result type for configuration operations.
pub type Result<T> = std::result::Result<T, ConfigError>;

/// Errors that can occur while loading or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The config file could not be read.
    #[error("failed to read config file {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The config file could not be parsed as TOML.
    #[error("failed to parse config file {path}: {source}")]
    Parse {
        /// Path that failed to parse.
        path: PathBuf,
        /// Underlying TOML error.
        source: toml::de::Error,
    },
    /// The config contents were semantically invalid.
    #[error("invalid configuration: {message}")]
    Invalid {
        /// Human-readable description of the problem.
        message: String,
    },
}

/// Top-level application configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// BSSID rotation handling (see `docs/ROTATION.md`).
    pub rotation: RotationConfig,
    /// Notification behavior for events such as BSSID rotation.
    pub notification: NotificationConfig,
    /// Captive portal / evil twin behavior (see `docs/EVIL_TWIN.md`).
    pub portal: PortalConfig,
    /// Deauthentication behavior.
    pub deauth: DeauthConfig,
    /// Passive WPA/WPA2 handshake capture behavior.
    pub handshake: HandshakeConfig,
}

impl Config {
    /// Load configuration from a TOML file, validating the result.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Read`] if the file cannot be read,
    /// [`ConfigError::Parse`] if it is not valid TOML, and
    /// [`ConfigError::Invalid`] if values are semantically wrong.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Config = toml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration from a TOML string, validating the result.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] for malformed TOML and
    /// [`ConfigError::Invalid`] for semantically wrong values.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let config: Config = toml::from_str(raw).map_err(|source| ConfigError::Parse {
            path: PathBuf::from("<inline>"),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Serialize to a TOML string.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the config cannot be represented.
    pub fn to_toml_string(&self) -> std::result::Result<String, toml::ser::Error> {
        toml::to_string(self)
    }

    /// Validate semantic constraints, returning an error describing the first
    /// problem found.
    pub fn validate(&self) -> Result<()> {
        self.rotation.validate()?;
        self.notification.validate()?;
        self.portal.validate()?;
        self.deauth.validate()?;
        self.handshake.validate()?;
        Ok(())
    }
}

/// BSSID rotation handling configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RotationConfig {
    /// Master switch for BSSID-rotation auto-follow.
    pub enabled: bool,
    /// Seconds between attack pauses used to re-verify the target BSSID.
    pub recheck_interval_secs: u64,
    /// Correlation score (0.0–1.0) required to auto-follow a rotation.
    pub confirm_threshold: f32,
    /// Seconds to keep looking for a new BSSID before warning the operator.
    pub watch_window_secs: u64,
    /// Resume the attack immediately once a rotation is confirmed.
    pub restart_immediately: bool,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            recheck_interval_secs: 120,
            confirm_threshold: 0.70,
            watch_window_secs: 60,
            restart_immediately: true,
        }
    }
}

impl RotationConfig {
    /// Validate rotation values.
    pub fn validate(&self) -> Result<()> {
        if self.recheck_interval_secs == 0 {
            return Err(ConfigError::Invalid {
                message: "rotation.recheck_interval_secs must be greater than zero".into(),
            });
        }
        if self.watch_window_secs == 0 {
            return Err(ConfigError::Invalid {
                message: "rotation.watch_window_secs must be greater than zero".into(),
            });
        }
        if !(0.0..=1.0).contains(&self.confirm_threshold) {
            return Err(ConfigError::Invalid {
                message: "rotation.confirm_threshold must be between 0.0 and 1.0".into(),
            });
        }
        Ok(())
    }
}

/// Sound used for notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationSound {
    /// Terminal bell / beep.
    #[default]
    Bip,
    /// Silent.
    None,
}

/// Notification behavior.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationConfig {
    /// Sound to play on notable events.
    pub sound: NotificationSound,
    /// Show a non-blocking TUI popup on notable events.
    pub popup: bool,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            sound: NotificationSound::Bip,
            popup: true,
        }
    }
}

impl NotificationConfig {
    /// Validate notification values.
    pub fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// How the captive portal treats submitted passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalMode {
    /// A handshake must be captured first; only the real password passes.
    #[default]
    VerifyHandshake,
    /// Every submitted password is logged and treated as valid.
    AcceptEverything,
    /// Compare against a known password.
    Hardcoded,
}

/// Behavior when the portal succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnSuccess {
    /// Stop the attack and tear down everything.
    #[default]
    Shutdown,
    /// Keep running to harvest more credentials.
    KeepHarvesting,
}

/// Captive portal / evil twin configuration.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortalConfig {
    /// How submitted passwords are treated.
    pub mode: PortalMode,
    /// What happens on a correct password.
    pub on_success: OnSuccess,
    /// Known password used only in `Hardcoded` mode.
    pub hardcoded_password: Option<String>,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            mode: PortalMode::VerifyHandshake,
            on_success: OnSuccess::Shutdown,
            hardcoded_password: None,
        }
    }
}

impl std::fmt::Debug for PortalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalConfig")
            .field("mode", &self.mode)
            .field("on_success", &self.on_success)
            .field(
                "hardcoded_password",
                &self.hardcoded_password.as_deref().map(|_| "***redacted***"),
            )
            .finish()
    }
}

impl PortalConfig {
    /// Validate portal values.
    pub fn validate(&self) -> Result<()> {
        if self.mode == PortalMode::Hardcoded
            && self.hardcoded_password.as_deref().is_none_or(str::is_empty)
        {
            return Err(ConfigError::Invalid {
                message: "portal.hardcoded_password is required in Hardcoded mode".into(),
            });
        }
        Ok(())
    }
}

/// Deauth targeting strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeauthTarget {
    /// Deauth the whole network (broadcast).
    #[default]
    Broadcast,
    /// Deauth specific clients only.
    Targeted,
}

/// Channel selection strategy for the attack interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelMode {
    /// Follow the target AP's channel.
    #[default]
    Auto,
    /// Stay on a fixed channel.
    Fixed,
}

/// Deauthentication configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeauthConfig {
    /// Broadcast or targeted deauth.
    pub target: DeauthTarget,
    /// Channel selection strategy.
    pub channel: ChannelMode,
    /// Fixed channel used only when `channel` is `Fixed`.
    pub fixed_channel: Option<Channel>,
    /// Number of deauth packets per burst.
    pub burst_size: u32,
}

impl Default for DeauthConfig {
    fn default() -> Self {
        Self {
            target: DeauthTarget::Broadcast,
            channel: ChannelMode::Auto,
            fixed_channel: None,
            burst_size: 50,
        }
    }
}

impl DeauthConfig {
    /// Validate deauth values.
    pub fn validate(&self) -> Result<()> {
        if self.channel == ChannelMode::Fixed && self.fixed_channel.is_none() {
            return Err(ConfigError::Invalid {
                message: "deauth.fixed_channel is required when channel is Fixed".into(),
            });
        }
        if self.burst_size == 0 {
            return Err(ConfigError::Invalid {
                message: "deauth.burst_size must be greater than zero".into(),
            });
        }
        Ok(())
    }
}

/// Passive WPA/WPA2 handshake capture configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HandshakeConfig {
    /// Channel selection strategy. Only `Auto` is supported today; the
    /// capture always listens on the target AP's channel.
    pub channel: ChannelMode,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            channel: ChannelMode::Auto,
        }
    }
}

impl HandshakeConfig {
    /// Validate handshake capture values.
    pub fn validate(&self) -> Result<()> {
        if self.channel == ChannelMode::Fixed {
            return Err(ConfigError::Invalid {
                message: "handshake.channel must be 'auto' (fixed is not supported yet)".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = Config::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn parses_valid_toml() {
        let raw = r#"
            [rotation]
            enabled = true
            recheck_interval_secs = 90
            confirm_threshold = 0.80
            watch_window_secs = 45
            restart_immediately = true

            [notification]
            sound = "bip"
            popup = false

            [portal]
            mode = "accept_everything"
            on_success = "keep_harvesting"

            [deauth]
            target = "broadcast"
            channel = "auto"
            burst_size = 100
        "#;
        let config = Config::from_toml_str(raw).unwrap();
        assert_eq!(config.rotation.recheck_interval_secs, 90);
        assert_eq!(config.rotation.confirm_threshold, 0.80);
        assert_eq!(config.notification.sound, NotificationSound::Bip);
        assert_eq!(config.portal.mode, PortalMode::AcceptEverything);
        assert_eq!(config.portal.on_success, OnSuccess::KeepHarvesting);
        assert_eq!(config.deauth.burst_size, 100);
    }

    #[test]
    fn missing_sections_fall_back_to_defaults() {
        let raw = "[deauth]\nburst_size = 5";
        let config = Config::from_toml_str(raw).unwrap();
        assert_eq!(config.rotation, RotationConfig::default());
        assert_eq!(config.notification, NotificationConfig::default());
        assert_eq!(config.deauth.burst_size, 5);
    }

    #[test]
    fn rejects_invalid_threshold() {
        let raw = "[rotation]\nconfirm_threshold = 1.5";
        let err = Config::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }));
    }

    #[test]
    fn rejects_zero_recheck_interval() {
        let raw = "[rotation]\nrecheck_interval_secs = 0";
        let err = Config::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }));
    }

    #[test]
    fn fixed_channel_requires_value() {
        let raw = "[deauth]\nchannel = \"fixed\"";
        let err = Config::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }));
    }

    #[test]
    fn hardcoded_mode_requires_password() {
        let raw = "[portal]\nmode = \"hardcoded\"";
        let err = Config::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }));
    }

    #[test]
    fn hardcoded_mode_with_password_is_valid() {
        let raw = "[portal]\nmode = \"hardcoded\"\nhardcoded_password = \"hunter2\"";
        assert!(Config::from_toml_str(raw).is_ok());
    }

    #[test]
    fn fixed_channel_with_value_is_valid() {
        let raw = "[deauth]\nchannel = \"fixed\"\nfixed_channel = 6";
        let config = Config::from_toml_str(raw).unwrap();
        assert_eq!(config.deauth.fixed_channel, Some(Channel(6)));
    }

    #[test]
    fn malformed_toml_is_parse_error() {
        let raw = "not [valid toml";
        let err = Config::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn debug_redacts_hardcoded_password() {
        let config = Config {
            portal: PortalConfig {
                mode: PortalMode::Hardcoded,
                hardcoded_password: Some("supersecret".into()),
                ..PortalConfig::default()
            },
            ..Config::default()
        };
        let dbg = format!("{config:?}");
        assert!(!dbg.contains("supersecret"));
        assert!(dbg.contains("***redacted***"));
    }

    #[test]
    fn serde_roundtrip_preserves_values() {
        let config = Config::default();
        let toml_str = config.to_toml_string().unwrap();
        let back = Config::from_toml_str(&toml_str).unwrap();
        assert_eq!(config, back);
    }
}
