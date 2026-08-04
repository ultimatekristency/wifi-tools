//! Wireless interface detection via `iw`.
//!
//! This module knows how to parse the output of `iw dev` and `iw phy` into
//! typed [`Interface`] records carrying the modes each interface *currently*
//! runs in and the modes it *supports*. Parsing is best-effort and tolerant:
//! an odd line never fails the whole scan, because interface output format can
//! drift between `iw` versions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::MacAddress;

/// A wireless interface mode understood by wifiraid.
///
/// The [`Unknown`](InterfaceMode::Unknown) variant keeps parsing forward
/// compatible when future `iw` versions emit new mode strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceMode {
    /// IBSS (ad-hoc).
    Ibss,
    /// Managed (client/station).
    Managed,
    /// Access point.
    Ap,
    /// Access point with VLANs.
    ApVlan,
    /// Monitor (promiscuous) mode.
    Monitor,
    /// P2P client (Wi-Fi Direct).
    P2pClient,
    /// P2P group owner.
    P2pGo,
    /// P2P device interface.
    P2pDevice,
    /// Mesh point.
    MeshPoint,
    /// Wireless distribution system.
    Wds,
    /// Anything not yet classified.
    Unknown(String),
}

impl InterfaceMode {
    /// Parse a mode string exactly as `iw` prints it.
    pub fn parse(s: &str) -> Self {
        match s {
            "IBSS" => Self::Ibss,
            "managed" => Self::Managed,
            "AP" => Self::Ap,
            "AP/VLAN" => Self::ApVlan,
            "monitor" => Self::Monitor,
            "P2P-client" => Self::P2pClient,
            "P2P-GO" => Self::P2pGo,
            "P2P-device" => Self::P2pDevice,
            "mesh point" => Self::MeshPoint,
            "WDS" => Self::Wds,
            other => Self::Unknown(other.to_string()),
        }
    }

    /// The mode name as printed by `iw`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Ibss => "IBSS",
            Self::Managed => "managed",
            Self::Ap => "AP",
            Self::ApVlan => "AP/VLAN",
            Self::Monitor => "monitor",
            Self::P2pClient => "P2P-client",
            Self::P2pGo => "P2P-GO",
            Self::P2pDevice => "P2P-device",
            Self::MeshPoint => "mesh point",
            Self::Wds => "WDS",
            Self::Unknown(s) => s,
        }
    }
}

/// Capability badge describing which attack roles an interface can fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Can run in monitor mode only.
    Monitor,
    /// Can host an access point only.
    Ap,
    /// Can do both monitor and access point.
    Both,
    /// Supports neither role needed by wifiraid.
    None,
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Monitor => write!(f, "[MON]"),
            Self::Ap => write!(f, "[AP]"),
            Self::Both => write!(f, "[BOTH]"),
            Self::None => write!(f, "[-]"),
        }
    }
}

/// A detected wireless interface and its capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    /// Kernel interface name, e.g. `wlan0`.
    pub name: String,
    /// Index of the owning wiphy (`iw dev` `phy#N`).
    pub phy_id: u32,
    /// Current hardware address, if reported.
    pub mac: Option<MacAddress>,
    /// The mode the interface is running in right now.
    pub current_type: InterfaceMode,
    /// Modes this hardware supports (from `iw phy`).
    pub supported: Vec<InterfaceMode>,
}

impl Interface {
    /// Whether this hardware supports the given mode.
    pub fn supports(&self, mode: &InterfaceMode) -> bool {
        self.supported.contains(mode)
    }

    /// Whether this hardware can run monitor mode.
    pub fn supports_monitor(&self) -> bool {
        self.supports(&InterfaceMode::Monitor)
    }

    /// Whether this hardware can host an access point.
    pub fn supports_ap(&self) -> bool {
        self.supports(&InterfaceMode::Ap)
    }

    /// Whether the interface is currently in monitor mode.
    pub fn in_monitor(&self) -> bool {
        self.current_type == InterfaceMode::Monitor
    }

    /// The capability badge for this interface.
    pub fn capability(&self) -> Capability {
        match (self.supports_monitor(), self.supports_ap()) {
            (true, true) => Capability::Both,
            (true, false) => Capability::Monitor,
            (false, true) => Capability::Ap,
            (false, false) => Capability::None,
        }
    }
}

/// Parse the output of `iw dev` into interface records.
///
/// `supported` is left empty; call [`merge_supported`] with the output of
/// [`parse_iw_phy_supported`] to fill it in.
pub fn parse_iw_dev(output: &str) -> Vec<Interface> {
    let mut phy_id: Option<u32> = None;
    let mut in_skipped_block = false;
    let mut ifaces: Vec<Interface> = Vec::new();

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("phy#") {
            phy_id = rest.trim().parse().ok();
            in_skipped_block = false;
        } else if line
            .trim_start()
            .starts_with("Unnamed/non-netdev interface")
        {
            in_skipped_block = true;
        } else if let Some(rest) = line.trim_start().strip_prefix("Interface ") {
            in_skipped_block = false;
            if let Some(id) = phy_id {
                ifaces.push(Interface {
                    name: rest.trim().to_string(),
                    phy_id: id,
                    mac: None,
                    current_type: InterfaceMode::Unknown(String::new()),
                    supported: Vec::new(),
                });
            }
        } else if let Some(iface) = ifaces.last_mut() {
            if in_skipped_block {
                continue;
            }
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("addr ") {
                iface.mac = rest.trim().parse().ok();
            } else if let Some(rest) = trimmed.strip_prefix("type ") {
                iface.current_type = InterfaceMode::parse(rest.trim());
            }
        }
    }

    ifaces
}

/// Parse the output of `iw phy` into `wiphy index → supported modes`.
pub fn parse_iw_phy_supported(output: &str) -> BTreeMap<u32, Vec<InterfaceMode>> {
    let mut result: BTreeMap<u32, Vec<InterfaceMode>> = BTreeMap::new();
    let mut current_phy: Option<u32> = None;
    let mut in_modes = false;

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("Wiphy phy") {
            current_phy = rest.trim().parse().ok();
            in_modes = false;
            continue;
        }
        if in_modes {
            if let Some(rest) = line.trim_start().strip_prefix("* ") {
                if let Some(phy) = current_phy {
                    result
                        .entry(phy)
                        .or_default()
                        .push(InterfaceMode::parse(rest));
                }
            } else {
                in_modes = false;
            }
            continue;
        }
        if line.trim_start() == "Supported interface modes:" {
            in_modes = true;
        }
    }

    result
}

/// Fill each interface's `supported` modes from its wiphy's capabilities.
pub fn merge_supported(ifaces: &mut [Interface], supported: &BTreeMap<u32, Vec<InterfaceMode>>) {
    for iface in ifaces {
        if let Some(modes) = supported.get(&iface.phy_id) {
            iface.supported = modes.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IW_DEV_SAMPLE: &str = "\
phy#16
\tInterface wlan1
\t\tifindex 19
\t\twdev 0x1000000001
\t\taddr d2:15:94:86:90:f3
\t\ttype managed
\t\ttxpower 20.00 dBm
phy#2
\tUnnamed/non-netdev interface
\t\twdev 0x200000004
\t\taddr 84:1b:77:90:b2:3f
\t\ttype P2P-device
\tInterface wlan0
\t\tifindex 5
\t\twdev 0x200000001
\t\taddr 84:1b:77:90:b2:3f
\t\ttype managed
\t\tchannel 7 (2442 MHz), width: 20 MHz, center1: 2442 MHz
\t\ttxpower 22.00 dBm
";

    const IW_PHY_SAMPLE: &str = "\
Wiphy phy16
\twiphy index: 16
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * monitor
\tBand 1:
\tsoftware interface modes (can always be added):
\t\t * monitor
Wiphy phy2
\twiphy index: 2
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * AP/VLAN
\t\t * monitor
\t\t * P2P-client
\t\t * P2P-GO
\t\t * P2P-device
\tBand 1:
";

    #[test]
    fn parses_iw_dev_interfaces() {
        let ifaces = parse_iw_dev(IW_DEV_SAMPLE);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "wlan1");
        assert_eq!(ifaces[0].phy_id, 16);
        assert_eq!(ifaces[0].mac.unwrap().to_string(), "D2:15:94:86:90:F3");
        assert_eq!(ifaces[0].current_type, InterfaceMode::Managed);
        assert_eq!(ifaces[1].name, "wlan0");
        assert_eq!(ifaces[1].phy_id, 2);
        assert_eq!(ifaces[1].current_type, InterfaceMode::Managed);
        assert_eq!(ifaces[1].mac.unwrap().to_string(), "84:1B:77:90:B2:3F");
    }

    #[test]
    fn unnamed_blocks_do_not_bleed_into_previous_interface() {
        let ifaces = parse_iw_dev(IW_DEV_SAMPLE);
        assert_eq!(ifaces[0].mac.unwrap().to_string(), "D2:15:94:86:90:F3");
        assert_eq!(ifaces[1].mac.unwrap().to_string(), "84:1B:77:90:B2:3F");
    }

    #[test]
    fn parses_iw_phy_supported_modes() {
        let modes = parse_iw_phy_supported(IW_PHY_SAMPLE);
        assert_eq!(modes.len(), 2);
        assert_eq!(
            modes[&16],
            vec![
                InterfaceMode::Ibss,
                InterfaceMode::Managed,
                InterfaceMode::Monitor
            ]
        );
        assert!(modes[&2].contains(&InterfaceMode::Ap));
        assert!(modes[&2].contains(&InterfaceMode::Monitor));
    }

    #[test]
    fn merge_links_phy_capabilities_to_interfaces() {
        let mut ifaces = parse_iw_dev(IW_DEV_SAMPLE);
        let supported = parse_iw_phy_supported(IW_PHY_SAMPLE);
        merge_supported(&mut ifaces, &supported);

        assert!(ifaces[0].supports_monitor());
        assert!(!ifaces[0].supports_ap());
        assert_eq!(ifaces[0].capability(), Capability::Monitor);

        assert!(ifaces[1].supports_monitor());
        assert!(ifaces[1].supports_ap());
        assert_eq!(ifaces[1].capability(), Capability::Both);
    }

    #[test]
    fn empty_phy_output_is_tolerated() {
        assert!(parse_iw_phy_supported("").is_empty());
        assert!(parse_iw_dev("").is_empty());
    }

    #[test]
    fn garbage_lines_do_not_panic() {
        let ifaces = parse_iw_dev("not iw output at all\n=== weird\n");
        assert!(ifaces.is_empty());
        let modes = parse_iw_phy_supported("garbage\nWiphy phy3\nnot modes\n");
        assert!(modes.is_empty());
    }

    #[test]
    fn capability_badges_format() {
        assert_eq!(Capability::Both.to_string(), "[BOTH]");
        assert_eq!(Capability::Monitor.to_string(), "[MON]");
        assert_eq!(Capability::Ap.to_string(), "[AP]");
        assert_eq!(Capability::None.to_string(), "[-]");
    }

    #[test]
    fn interface_mode_roundtrips() {
        for s in [
            "IBSS",
            "managed",
            "AP",
            "AP/VLAN",
            "monitor",
            "P2P-client",
            "P2P-GO",
            "P2P-device",
        ] {
            assert_eq!(InterfaceMode::parse(s).as_str(), s);
        }
    }
}
