use serde::{Deserialize, Serialize};

use super::mac::MacAddress;
use super::types::{Channel, Encryption, Signal};

/// A discovered Access Point / network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub bssid: MacAddress,
    pub ssid: String,
    pub channel: Channel,
    pub encryption: Encryption,
    pub signal: Signal,
    /// Number of clients currently associated (live).
    pub client_count: usize,
}

/// A client (station) associated with a network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Client {
    pub mac: MacAddress,
    pub ip: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    pub signal: Signal,
}

impl Network {
    pub fn ssid_visible(&self) -> &str {
        if self.ssid.is_empty() {
            "<hidden>"
        } else {
            &self.ssid
        }
    }

    pub fn has_clients(&self) -> bool {
        self.client_count > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Network {
        Network {
            bssid: "00:11:22:33:44:55".parse().unwrap(),
            ssid: "HomeWiFi".into(),
            channel: Channel(6),
            encryption: Encryption::Wpa2,
            signal: Signal(-45),
            client_count: 3,
        }
    }

    #[test]
    fn visible_ssid() {
        assert_eq!(net().ssid_visible(), "HomeWiFi");
        let hidden = Network {
            ssid: String::new(),
            ..net()
        };
        assert_eq!(hidden.ssid_visible(), "<hidden>");
    }

    #[test]
    fn client_count_drives_flags() {
        assert!(net().has_clients());
        let empty = Network {
            client_count: 0,
            ..net()
        };
        assert!(!empty.has_clients());
    }
}
