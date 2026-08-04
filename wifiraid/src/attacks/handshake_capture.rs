//! Passive WPA/WPA2 4-way handshake capture.
//!
//! Pure logic for F-capture: no RF is touched here (that lands with the
//! capture layer). The module parses sniffed EAPOL-Key frames, assembles the
//! Message 1 + Message 2 pair into a verifiable [`WpaHandshake`], and reports
//! a [`LogLine::success`] the moment one is captured — the signal the evil-twin
//! portal verification consumes.

use super::Attack;
use crate::config::{Config, HandshakeConfig};
use crate::core::event::LogLine;
use crate::core::wpa::{EapolKey, KeyMessage, WpaHandshake, extract_handshake, parse_eapol_key};
use crate::model::{Frame, MacAddress, Target};

/// Passive handshake capture against a target AP.
pub struct HandshakeCapture {
    target: Target,
    _config: HandshakeConfig,
    /// Whether a handshake has been captured.
    captured: bool,
    /// The verifiable handshake, once captured.
    handshake: Option<WpaHandshake>,
    /// The AP's Message 1 (ANonce).
    m1: Option<EapolKey>,
    /// A client's Message 2 (SNonce + MIC).
    m2: Option<EapolKey>,
    /// Number of ticks the module has been monitoring.
    ticks: u64,
    pending_output: Vec<LogLine>,
}

/// Factory used by the registry.
pub fn build(target: Target, config: &Config) -> Box<dyn Attack> {
    Box::new(HandshakeCapture::new(target, config.handshake))
}

impl HandshakeCapture {
    /// Create a capture for a target from a handshake configuration.
    pub fn new(target: Target, config: HandshakeConfig) -> Self {
        Self {
            target,
            _config: config,
            captured: false,
            handshake: None,
            m1: None,
            m2: None,
            ticks: 0,
            pending_output: Vec::new(),
        }
    }

    /// Whether a handshake has been captured.
    pub fn captured(&self) -> bool {
        self.captured
    }

    /// The verifiable handshake, once captured.
    pub fn handshake(&self) -> Option<&WpaHandshake> {
        self.handshake.as_ref()
    }

    /// The client MAC identified in the exchange, if one was seen.
    pub fn client(&self) -> Option<MacAddress> {
        self.handshake.as_ref().map(|h| h.client_mac())
    }
}

/// Whether a sniffed frame is likely part of a WPA handshake: it carries the
/// EAPOL ethertype (0x888e) after the 802.11/LLC headers.
pub fn is_eapol(frame: &Frame) -> bool {
    frame.raw.windows(2).any(|pair| pair == [0x88, 0x8e])
}

impl Attack for HandshakeCapture {
    fn name(&self) -> &str {
        "handshake_capture"
    }

    fn channels(&self) -> Vec<u8> {
        vec![self.target.id.channel.0]
    }

    fn on_packet(&mut self, frame: &Frame) -> Vec<Frame> {
        if self.captured || !is_eapol(frame) {
            return Vec::new();
        }
        let bssid = self.target.bssid;
        let involves_target = [frame.addr1, frame.addr2, frame.addr3]
            .iter()
            .flatten()
            .any(|addr| *addr == bssid);
        if !involves_target {
            return Vec::new();
        }
        let Some(key) = parse_eapol_key(frame, bssid) else {
            return Vec::new();
        };

        match key.message {
            KeyMessage::M1 if key.from_ap => {
                if self.m1.is_none() {
                    self.m1 = Some(key);
                }
            }
            KeyMessage::M2 if !key.from_ap => self.m2 = Some(key),
            _ => {}
        }

        if let (Some(m1), Some(m2)) = (&self.m1, &self.m2)
            && let Some(handshake) = extract_handshake(&self.target.id.ssid, bssid, m1, m2)
        {
            let client = handshake.client_mac().to_string();
            self.handshake = Some(handshake);
            self.captured = true;
            self.pending_output.push(LogLine::success(format!(
                "WPA handshake captured for {} ({}) client {client}",
                self.target.id.ssid, self.target.bssid
            )));
        }
        Vec::new()
    }

    fn on_tick(&mut self) -> Vec<Frame> {
        self.ticks += 1;
        if self.captured || !self.ticks.is_multiple_of(20) {
            return Vec::new();
        }
        self.pending_output.push(LogLine::info(format!(
            "capturing handshake for {} ({})...",
            self.target.id.ssid, self.target.bssid
        )));
        Vec::new()
    }

    fn output(&self) -> Vec<LogLine> {
        self.pending_output.clone()
    }

    fn clear_output(&mut self) {
        self.pending_output.clear();
    }

    fn cleanup(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wpa::tests::test_helpers;
    use crate::model::Channel;

    const BSSID: &str = "A2:DB:22:AF:08:A0";
    const CLIENT: &str = "AA:BB:CC:DD:EE:FF";

    fn target() -> Target {
        Target::new("HomeWiFi", Channel(6), BSSID.parse().unwrap())
    }

    fn capture() -> HandshakeCapture {
        HandshakeCapture::new(target(), HandshakeConfig::default())
    }

    #[test]
    fn detects_eapol_ethertype() {
        let frame = test_helpers::m1_frame(
            BSSID.parse().unwrap(),
            CLIENT.parse().unwrap(),
            [0x11u8; 32],
        );
        assert!(is_eapol(&frame));
        let plain = Frame {
            raw: vec![0x08, 0x00, 0xaa, 0xaa, 0x03, 0x00],
            ..frame
        };
        assert!(!is_eapol(&plain));
    }

    #[test]
    fn captures_and_extracts_verifiable_handshake() {
        let mut capture = capture();
        let ap = BSSID.parse().unwrap();
        let client: MacAddress = CLIENT.parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];

        // AP → client (M1), then client → AP (M2).
        capture.on_packet(&test_helpers::m1_frame(ap, client, anonce));
        assert!(!capture.captured());
        let (m2_frame, _) =
            test_helpers::m2_frame(ap, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce);
        capture.on_packet(&m2_frame);

        assert!(capture.captured());
        assert_eq!(capture.client(), Some(client));
        let handshake = capture.handshake().expect("handshake stored");
        assert!(handshake.verify("S3cret-Pass!"));
        assert!(!handshake.verify("wrong-password"));
        assert_eq!(capture.output().len(), 1);
        assert!(
            capture.output()[0]
                .message
                .contains("WPA handshake captured")
        );
    }

    #[test]
    fn ignores_eapol_not_involving_target() {
        let mut capture = capture();
        let other = "66:77:88:99:AA:BB".parse().unwrap();
        let client = "11:22:33:44:55:66".parse().unwrap();
        capture.on_packet(&test_helpers::m1_frame(other, client, [0x11u8; 32]));
        assert!(capture.output().is_empty());
    }

    #[test]
    fn ignores_non_eapol_packets() {
        let mut capture = capture();
        let frame = Frame {
            raw: vec![1, 2, 3],
            addr1: None,
            addr2: None,
            addr3: None,
            subtype: None,
            channel: Some(6),
        };
        assert!(capture.on_packet(&frame).is_empty());
        assert!(!capture.captured());
    }

    #[test]
    fn captures_only_once() {
        let mut capture = capture();
        let ap = BSSID.parse().unwrap();
        let client = CLIENT.parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        for _ in 0..3 {
            capture.on_packet(&test_helpers::m1_frame(ap, client, anonce));
            let (m2_frame, _) =
                test_helpers::m2_frame(ap, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce);
            capture.on_packet(&m2_frame);
        }
        assert_eq!(capture.output().len(), 1);
    }

    #[test]
    fn channel_follows_target() {
        let capture = capture();
        assert_eq!(capture.channels(), vec![6]);
    }
}
