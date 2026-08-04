use serde::{Deserialize, Serialize};

use super::mac::MacAddress;
use super::types::Channel;

/// A tracked target's *stable* identity.
///
/// MAC-rotation handling (see docs/ROTATION.md) tracks a target by
/// SSID + channel and treats the BSSID as a mutable attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetId {
    pub ssid: String,
    pub channel: Channel,
}

/// A live target under attack. The BSSID may change on rotation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Target {
    pub id: TargetId,
    pub bssid: MacAddress,
    /// All BSSIDs this target has been seen with (rotation history).
    pub known_bssids: Vec<MacAddress>,
    /// Correlation confidence for the current BSSID (0..1).
    pub confidence: f32,
    pub rotation_count: u32,
}

impl Target {
    pub fn new(ssid: impl Into<String>, channel: Channel, bssid: MacAddress) -> Self {
        Target {
            id: TargetId {
                ssid: ssid.into(),
                channel,
            },
            bssid,
            known_bssids: vec![bssid],
            confidence: 1.0,
            rotation_count: 0,
        }
    }

    /// Update to a rotated BSSID, recording history.
    pub fn rotate_to(&mut self, new_bssid: MacAddress, confidence: f32) {
        if new_bssid != self.bssid {
            self.bssid = new_bssid;
            self.known_bssids.push(new_bssid);
            self.confidence = confidence;
            self.rotation_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_target_tracks_identity() {
        let t = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        assert_eq!(t.id.ssid, "iPhone");
        assert_eq!(t.id.channel, Channel(6));
        assert_eq!(t.known_bssids.len(), 1);
        assert_eq!(t.rotation_count, 0);
    }

    #[test]
    fn rotation_records_history() {
        let mut t = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        t.rotate_to("E4:FA:5C:AA:BB:CC".parse().unwrap(), 0.87);
        assert_eq!(t.rotation_count, 1);
        assert_eq!(t.known_bssids.len(), 2);
        assert_eq!(t.confidence, 0.87);
        assert_eq!(t.bssid.to_string(), "E4:FA:5C:AA:BB:CC");
    }

    #[test]
    fn same_bssid_does_not_rotate() {
        let mut t = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        t.rotate_to("A2:DB:22:AF:08:A0".parse().unwrap(), 0.5);
        assert_eq!(t.rotation_count, 0);
    }
}
