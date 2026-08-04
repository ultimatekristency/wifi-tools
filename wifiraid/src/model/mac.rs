use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const BROADCAST: MacAddress = MacAddress([0xFF; 6]);

    /// The locally-administered bit (second-least-significant bit of byte 0).
    /// Set on randomized MACs — a fingerprint for MAC-rotation detection.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// First three bytes (OUI / vendor prefix).
    pub fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    pub fn is_broadcast(&self) -> bool {
        self.0.iter().all(|b| *b == 0xFF)
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddress {
    type Err = MacParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: Vec<u8> = s
            .split([':', '-'])
            .map(|part| u8::from_str_radix(part, 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MacParseError(s.to_string()))?;

        if hex.len() != 6 {
            return Err(MacParseError(s.to_string()));
        }
        Ok(MacAddress([hex[0], hex[1], hex[2], hex[3], hex[4], hex[5]]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address: {0}")]
pub struct MacParseError(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colon_format() {
        let mac: MacAddress = "A2:DB:22:AF:08:A0".parse().unwrap();
        assert_eq!(mac.to_string(), "A2:DB:22:AF:08:A0");
    }

    #[test]
    fn parses_dash_format() {
        let mac: MacAddress = "aa-bb-cc-dd-ee-ff".parse().unwrap();
        assert_eq!(mac.to_string(), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn rejects_bad_length() {
        assert!("AA:BB".parse::<MacAddress>().is_err());
        assert!("GG:BB:CC:DD:EE:FF".parse::<MacAddress>().is_err());
    }

    #[test]
    fn detects_locally_administered() {
        let random: MacAddress = "A2:DB:22:AF:08:A0".parse().unwrap();
        assert!(random.is_locally_administered());

        let hardware: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        assert!(!hardware.is_locally_administered());
    }

    #[test]
    fn broadcast_detection() {
        assert!(MacAddress::BROADCAST.is_broadcast());
        let normal: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        assert!(!normal.is_broadcast());
    }
}
