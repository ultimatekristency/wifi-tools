use serde::{Deserialize, Serialize};

use super::mac::MacAddress;

/// An 802.11 frame — either sniffed from the monitor interface or crafted
/// for injection. The raw-bytes payload is filled in by the packet layer
/// (pnet / raw sockets) in a later phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    /// Raw 802.11 frame bytes (radio-tap stripped by capture layer).
    pub raw: Vec<u8>,
    /// Address 1 (receiver).
    pub addr1: Option<MacAddress>,
    /// Address 2 (transmitter).
    pub addr2: Option<MacAddress>,
    /// Address 3 (BSSID or station, per To-DS/From-DS).
    pub addr3: Option<MacAddress>,
    /// Frame subtype (e.g. 12 = deauth, 8 = beacon, 10 = disassoc).
    pub subtype: Option<u8>,
    /// The channel the frame was heard on (for injection targeting).
    pub channel: Option<u8>,
}

impl Frame {
    pub fn is_deauth(&self) -> bool {
        matches!(self.subtype, Some(10) | Some(12))
    }

    pub fn is_beacon(&self) -> bool {
        self.subtype == Some(8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(subtype: u8) -> Frame {
        Frame {
            raw: vec![],
            addr1: Some(MacAddress::BROADCAST),
            addr2: Some("00:11:22:33:44:55".parse().unwrap()),
            addr3: Some("66:77:88:99:AA:BB".parse().unwrap()),
            subtype: Some(subtype),
            channel: Some(6),
        }
    }

    #[test]
    fn deauth_detection() {
        assert!(frame(12).is_deauth());
        assert!(frame(10).is_deauth());
        assert!(!frame(8).is_deauth());
    }

    #[test]
    fn beacon_detection() {
        assert!(frame(8).is_beacon());
        assert!(!frame(12).is_beacon());
    }
}
