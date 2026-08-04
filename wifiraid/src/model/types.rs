use serde::{Deserialize, Serialize};

/// A WiFi channel number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Channel(pub u8);

/// Signal strength in dBm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Signal(pub i8);

/// Encryption/protection type of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Encryption {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    #[default]
    Unknown,
}

impl Encryption {
    pub fn as_str(&self) -> &'static str {
        match self {
            Encryption::Open => "OPN",
            Encryption::Wep => "WEP",
            Encryption::Wpa => "WPA",
            Encryption::Wpa2 => "WPA2",
            Encryption::Wpa3 => "WPA3",
            Encryption::Unknown => "???",
        }
    }

    /// Whether handshake-verified portal works for this encryption.
    pub fn supports_handshake_verify(&self) -> bool {
        matches!(self, Encryption::Wpa | Encryption::Wpa2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_verify_supported() {
        assert!(Encryption::Wpa2.supports_handshake_verify());
        assert!(Encryption::Wpa.supports_handshake_verify());
        assert!(!Encryption::Wpa3.supports_handshake_verify());
        assert!(!Encryption::Open.supports_handshake_verify());
    }
}
