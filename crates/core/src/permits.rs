//! The fixed permits installed together with block-all in allow-list mode, as pure data.
//!
//! Without them block-all would cut the machine off (no address lease, no name lookups, no
//! IPv6 neighbour discovery, no local services). The wfp layer turns each entry into one filter;
//! keeping the list here lets tests check its contents without Windows.

/// The four ALE layers we filter at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitLayer {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
}

impl PermitLayer {
    pub const ALL: [PermitLayer; 4] = [
        Self::ConnectV4,
        Self::ConnectV6,
        Self::RecvAcceptV4,
        Self::RecvAcceptV6,
    ];

    pub fn is_v6(self) -> bool {
        matches!(self, Self::ConnectV6 | Self::RecvAcceptV6)
    }
}

/// One permit filter: every condition that is set must match (AND). No app condition: it applies to
/// every application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPermit {
    pub name: &'static str,
    pub layer: PermitLayer,
    /// IP protocol number (6 TCP, 17 UDP, 58 ICMPv6).
    pub protocol: Option<u8>,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    /// Match only loopback traffic (`FWP_CONDITION_FLAG_IS_LOOPBACK`).
    pub loopback: bool,
}

const UDP: u8 = 17;
const TCP: u8 = 6;
const ICMPV6: u8 = 58;

fn permit(name: &'static str, layer: PermitLayer) -> FixedPermit {
    FixedPermit {
        name,
        layer,
        protocol: None,
        remote_port: None,
        local_port: None,
        loopback: false,
    }
}

/// Every fixed permit. DNS (port 53) is permitted for every app, a documented v1 decision.
pub fn fixed_permits() -> Vec<FixedPermit> {
    use PermitLayer::*;
    let mut v = Vec::new();
    for layer in PermitLayer::ALL {
        v.push(FixedPermit {
            loopback: true,
            ..permit("loopback", layer)
        });
    }
    // DHCPv4: request goes to server port 67, the reply arrives on local port 68.
    v.push(FixedPermit {
        protocol: Some(UDP),
        remote_port: Some(67),
        ..permit("dhcpv4 out", ConnectV4)
    });
    v.push(FixedPermit {
        protocol: Some(UDP),
        local_port: Some(68),
        ..permit("dhcpv4 in", RecvAcceptV4)
    });
    // DHCPv6: server port 547, client port 546.
    v.push(FixedPermit {
        protocol: Some(UDP),
        remote_port: Some(547),
        ..permit("dhcpv6 out", ConnectV6)
    });
    v.push(FixedPermit {
        protocol: Some(UDP),
        local_port: Some(546),
        ..permit("dhcpv6 in", RecvAcceptV6)
    });
    for layer in [ConnectV4, ConnectV6] {
        for (proto, name) in [(UDP, "dns udp"), (TCP, "dns tcp")] {
            v.push(FixedPermit {
                protocol: Some(proto),
                remote_port: Some(53),
                ..permit(name, layer)
            });
        }
    }
    // ICMPv6: neighbour discovery and router advertisements; IPv6 breaks without it.
    for layer in [ConnectV6, RecvAcceptV6] {
        v.push(FixedPermit {
            protocol: Some(ICMPV6),
            ..permit("icmpv6", layer)
        });
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(f: impl Fn(&FixedPermit) -> bool) -> Vec<FixedPermit> {
        fixed_permits().into_iter().filter(|p| f(p)).collect()
    }

    #[test]
    fn loopback_on_all_four_layers() {
        let l = find(|p| p.loopback);
        assert_eq!(l.len(), 4);
        for layer in PermitLayer::ALL {
            assert!(l.iter().any(|p| p.layer == layer));
        }
        assert!(l.iter().all(|p| p.protocol.is_none()));
    }

    #[test]
    fn dhcp_on_the_right_layers_and_ports() {
        let has = |layer, remote, local| {
            find(|p| {
                p.layer == layer
                    && p.protocol == Some(17)
                    && p.remote_port == remote
                    && p.local_port == local
            })
            .len()
                == 1
        };
        assert!(has(PermitLayer::ConnectV4, Some(67), None));
        assert!(has(PermitLayer::RecvAcceptV4, None, Some(68)));
        assert!(has(PermitLayer::ConnectV6, Some(547), None));
        assert!(has(PermitLayer::RecvAcceptV6, None, Some(546)));
    }

    #[test]
    fn dns_udp_and_tcp_on_both_connect_layers_only() {
        let d = find(|p| p.remote_port == Some(53));
        assert_eq!(d.len(), 4);
        for layer in [PermitLayer::ConnectV4, PermitLayer::ConnectV6] {
            for proto in [6u8, 17] {
                assert!(d
                    .iter()
                    .any(|p| p.layer == layer && p.protocol == Some(proto)));
            }
        }
    }

    #[test]
    fn icmpv6_only_on_v6_layers() {
        let i = find(|p| p.protocol == Some(58));
        assert_eq!(i.len(), 2);
        assert!(i.iter().all(|p| p.layer.is_v6()));
        assert!(i.iter().any(|p| p.layer == PermitLayer::ConnectV6));
        assert!(i.iter().any(|p| p.layer == PermitLayer::RecvAcceptV6));
    }

    #[test]
    fn no_permit_is_unconditional() {
        // An unconditional permit would defeat block-all.
        for p in fixed_permits() {
            assert!(
                p.loopback || p.protocol.is_some(),
                "{} has no condition",
                p.name
            );
        }
    }

    #[test]
    fn port_without_protocol_never_happens() {
        for p in fixed_permits() {
            if p.remote_port.is_some() || p.local_port.is_some() {
                assert!(p.protocol.is_some());
            }
        }
    }

    #[test]
    fn the_family_of_each_layer() {
        use PermitLayer::*;
        assert!(!ConnectV4.is_v6() && !RecvAcceptV4.is_v6());
        assert!(ConnectV6.is_v6() && RecvAcceptV6.is_v6());
    }
}
