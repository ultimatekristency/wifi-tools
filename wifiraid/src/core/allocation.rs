//! Interface allocation (propose-with-confirm).
//!
//! Detection produces facts about hardware; this module turns those facts into
//! a proposed role assignment. The proposal is convenience, never a lockout —
//! the operator always gets a chance to override it (confirm prompt in the
//! TUI, deferred to the UI milestone).

use crate::core::platform::Interface;

/// An attack role an interface can fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Packet injection / monitor duties (deauth, handshake capture).
    Deauth,
    /// Hosting the rogue access point / captive portal.
    Ap,
}

/// A proposed assignment of interfaces to roles.
///
/// Either slot may be `None` when no suitable interface exists. The proposal
/// is only usable when [`AllocationProposal::is_complete`] holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationProposal {
    /// Interface proposed for the deauth/monitor role.
    pub deauth: Option<String>,
    /// Interface proposed for the AP role.
    pub ap: Option<String>,
}

impl AllocationProposal {
    /// Whether both roles are assigned to distinct interfaces.
    pub fn is_complete(&self) -> bool {
        match (&self.deauth, &self.ap) {
            (Some(deauth), Some(ap)) => deauth != ap,
            _ => false,
        }
    }

    /// The assigned interface for a role, if any.
    pub fn for_role(&self, role: Role) -> Option<&str> {
        match role {
            Role::Deauth => self.deauth.as_deref(),
            Role::Ap => self.ap.as_deref(),
        }
    }
}

/// Propose an interface assignment from detected hardware.
///
/// The deauth role prefers an interface that supports monitor mode, giving
/// preference to one already in monitor mode. The AP role prefers an interface
/// that supports AP mode, distinct from the deauth pick.
pub fn propose(interfaces: &[Interface]) -> AllocationProposal {
    let mut monitor_candidates: Vec<&Interface> =
        interfaces.iter().filter(|i| i.supports_monitor()).collect();
    monitor_candidates.sort_by_key(|i| std::cmp::Reverse(i.in_monitor()));

    let deauth = monitor_candidates.first().map(|i| i.name.clone());

    let ap = interfaces
        .iter()
        .filter(|i| i.supports_ap() && Some(i.name.as_str()) != deauth.as_deref())
        .map(|i| i.name.clone())
        .next();

    AllocationProposal { deauth, ap }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::InterfaceMode;
    use crate::model::MacAddress;

    fn iface(
        name: &str,
        phy_id: u32,
        supported: Vec<InterfaceMode>,
        current: InterfaceMode,
    ) -> Interface {
        Interface {
            name: name.to_string(),
            phy_id,
            mac: Some(MacAddress([0; 6])),
            current_type: current,
            supported,
        }
    }

    fn monitor_managed(name: &str) -> Interface {
        iface(
            name,
            0,
            vec![InterfaceMode::Managed, InterfaceMode::Monitor],
            InterfaceMode::Managed,
        )
    }

    fn monitor_now(name: &str) -> Interface {
        iface(
            name,
            0,
            vec![InterfaceMode::Managed, InterfaceMode::Monitor],
            InterfaceMode::Monitor,
        )
    }

    fn ap_only(name: &str) -> Interface {
        iface(
            name,
            0,
            vec![InterfaceMode::Managed, InterfaceMode::Ap],
            InterfaceMode::Managed,
        )
    }

    fn both(name: &str) -> Interface {
        iface(
            name,
            0,
            vec![
                InterfaceMode::Managed,
                InterfaceMode::Ap,
                InterfaceMode::Monitor,
            ],
            InterfaceMode::Managed,
        )
    }

    #[test]
    fn proposes_distinct_interfaces_for_two_roles() {
        let proposal = propose(&[monitor_managed("wlan1"), ap_only("wlan0")]);
        assert_eq!(proposal.deauth.as_deref(), Some("wlan1"));
        assert_eq!(proposal.ap.as_deref(), Some("wlan0"));
        assert!(proposal.is_complete());
    }

    #[test]
    fn prefers_interface_already_in_monitor() {
        let proposal = propose(&[monitor_managed("wlan1"), monitor_now("wlan2")]);
        assert_eq!(proposal.deauth.as_deref(), Some("wlan2"));
    }

    #[test]
    fn single_dual_role_interface_leaves_ap_unassigned() {
        let proposal = propose(&[both("wlan0")]);
        assert_eq!(proposal.deauth.as_deref(), Some("wlan0"));
        assert_eq!(proposal.ap, None);
        assert!(!proposal.is_complete());
    }

    #[test]
    fn no_suitable_interfaces_yields_empty_proposal() {
        let proposal = propose(&[]);
        assert_eq!(proposal.deauth, None);
        assert_eq!(proposal.ap, None);
        assert!(!proposal.is_complete());
    }

    #[test]
    fn ap_pick_never_reuses_deauth_interface() {
        let proposal = propose(&[both("wlan0"), ap_only("wlan1")]);
        assert_eq!(proposal.deauth.as_deref(), Some("wlan0"));
        assert_eq!(proposal.ap.as_deref(), Some("wlan1"));
        assert!(proposal.is_complete());
    }

    #[test]
    fn role_lookup() {
        let proposal = AllocationProposal {
            deauth: Some("wlan1".into()),
            ap: Some("wlan0".into()),
        };
        assert_eq!(proposal.for_role(Role::Deauth), Some("wlan1"));
        assert_eq!(proposal.for_role(Role::Ap), Some("wlan0"));
    }
}
