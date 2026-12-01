//! Rule model and validation.

use crate::path::{validate_exe_path, PathError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppId {
    /// Absolute path of an executable.
    Exe(String),
    /// UWP package family name.
    Package(String),
    /// Windows service name (resolved to a service SID by the wfp layer).
    Service(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
}

/// Optional narrowing of a rule. Defaults match everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// A typo such as `remote_prt` must be an error: ignoring it would silently widen the rule.
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub protocol: Protocol,
    pub remote_port: Option<(u16, u16)>,
    pub remote_addr: Option<IpAddr>,
}

impl Default for Scope {
    fn default() -> Self {
        Self {
            protocol: Protocol::Any,
            remote_port: None,
            remote_addr: None,
        }
    }
}

/// IP family of a WFP layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// One extra filter condition derived from a [`Scope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeCondition {
    /// IP protocol number (6 = TCP, 17 = UDP).
    Protocol(u8),
    /// Remote port, inclusive range (`lo == hi` is a single port).
    RemotePort(u16, u16),
    /// Remote address; its family always matches the layer it was produced for.
    RemoteAddr(IpAddr),
}

/// Conditions the scope adds to a filter on a layer of `family`, or `None` when the scope can
/// never match on that layer (a remote address of the other family): the caller then adds no
/// filter on that layer at all. A scope without an address applies to both families.
pub fn scope_conditions(scope: &Scope, family: Family) -> Option<Vec<ScopeCondition>> {
    let mut out = Vec::new();
    match scope.protocol {
        Protocol::Any => {}
        Protocol::Tcp => out.push(ScopeCondition::Protocol(6)),
        Protocol::Udp => out.push(ScopeCondition::Protocol(17)),
    }
    if let Some((lo, hi)) = scope.remote_port {
        out.push(ScopeCondition::RemotePort(lo, hi));
    }
    if let Some(addr) = scope.remote_addr {
        let same = matches!(
            (addr, family),
            (IpAddr::V4(_), Family::V4) | (IpAddr::V6(_), Family::V6)
        );
        if !same {
            return None;
        }
        out.push(ScopeCondition::RemoteAddr(addr));
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// Same reason as `Scope`: a misspelt `scope` or `expires_at` must not turn into a wider rule.
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u64,
    pub app: AppId,
    pub direction: Direction,
    pub action: RuleAction,
    #[serde(default)]
    pub scope: Scope,
    /// Unix seconds after which the rule no longer applies; `None` = permanent.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RuleError {
    Path(PathError),
    BadName(&'static str),
    PortRange,
    PortWithoutProtocol,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(e) => write!(f, "invalid path: {e}"),
            Self::BadName(w) => write!(f, "invalid {w} name"),
            Self::PortRange => write!(f, "port range is empty or starts at 0"),
            Self::PortWithoutProtocol => write!(f, "a port needs protocol tcp or udp"),
        }
    }
}

impl std::error::Error for RuleError {}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Rule {
    /// Validate and normalise in place (the exe path is rewritten to its clean form).
    pub fn validate(&mut self) -> Result<(), RuleError> {
        match &mut self.app {
            AppId::Exe(p) => *p = validate_exe_path(p).map_err(RuleError::Path)?,
            AppId::Package(n) if !valid_name(n) => return Err(RuleError::BadName("package")),
            AppId::Service(n) if !valid_name(n) => return Err(RuleError::BadName("service")),
            _ => {}
        }
        // `::ffff:1.2.3.4` is the IPv4 address 1.2.3.4; as a V6 condition it would match nothing.
        if let Some(IpAddr::V6(a)) = self.scope.remote_addr {
            if let Some(v4) = a.to_ipv4_mapped() {
                self.scope.remote_addr = Some(IpAddr::V4(v4));
            }
        }
        if let Some((lo, hi)) = self.scope.remote_port {
            if lo == 0 || lo > hi {
                return Err(RuleError::PortRange);
            }
            if self.scope.protocol == Protocol::Any {
                return Err(RuleError::PortWithoutProtocol);
            }
        }
        Ok(())
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }

    /// Temporary rule lasting `minutes` from `now`; `checked_*` because the input is untrusted.
    pub fn expiry_after_minutes(now: u64, minutes: u64) -> Option<u64> {
        now.checked_add(minutes.checked_mul(60)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(app: AppId) -> Rule {
        Rule {
            id: 1,
            app,
            direction: Direction::Outbound,
            action: RuleAction::Block,
            scope: Scope::default(),
            expires_at: None,
        }
    }

    #[test]
    fn normalises_exe_path() {
        let mut r = rule(AppId::Exe("c:/x/a.exe".into()));
        r.validate().unwrap();
        assert_eq!(r.app, AppId::Exe("C:\\x\\a.exe".into()));
    }

    #[test]
    fn rejects_bad_exe_and_names() {
        assert!(rule(AppId::Exe("..\\a.exe".into())).validate().is_err());
        assert_eq!(
            rule(AppId::Package("a b".into())).validate(),
            Err(RuleError::BadName("package"))
        );
        assert!(rule(AppId::Service("Dnscache".into())).validate().is_ok());
    }

    #[test]
    fn port_rules() {
        let mut r = rule(AppId::Service("x".into()));
        r.scope.remote_port = Some((80, 80));
        assert_eq!(r.validate(), Err(RuleError::PortWithoutProtocol));
        r.scope.protocol = Protocol::Tcp;
        assert_eq!(r.validate(), Ok(()));
        r.scope.remote_port = Some((0, 5));
        assert_eq!(r.validate(), Err(RuleError::PortRange));
        r.scope.remote_port = Some((9, 5));
        assert_eq!(r.validate(), Err(RuleError::PortRange));
    }

    #[test]
    fn default_scope_adds_no_conditions() {
        for f in [Family::V4, Family::V6] {
            assert_eq!(scope_conditions(&Scope::default(), f), Some(vec![]));
        }
    }

    #[test]
    fn protocol_and_port_conditions() {
        let tcp = Scope {
            protocol: Protocol::Tcp,
            remote_port: Some((443, 443)),
            remote_addr: None,
        };
        let want = vec![
            ScopeCondition::Protocol(6),
            ScopeCondition::RemotePort(443, 443),
        ];
        assert_eq!(scope_conditions(&tcp, Family::V4), Some(want.clone()));
        assert_eq!(scope_conditions(&tcp, Family::V6), Some(want));
        let udp = Scope {
            protocol: Protocol::Udp,
            remote_port: Some((5000, 5010)),
            remote_addr: None,
        };
        assert_eq!(
            scope_conditions(&udp, Family::V4),
            Some(vec![
                ScopeCondition::Protocol(17),
                ScopeCondition::RemotePort(5000, 5010)
            ])
        );
        let tcp_only = Scope {
            protocol: Protocol::Tcp,
            ..Scope::default()
        };
        assert_eq!(
            scope_conditions(&tcp_only, Family::V6),
            Some(vec![ScopeCondition::Protocol(6)])
        );
    }

    #[test]
    fn a_mapped_ipv6_address_becomes_the_ipv4_it_names() {
        let mut r = Rule {
            id: 0,
            app: AppId::Exe(r"C:\a.exe".into()),
            direction: Direction::Both,
            action: RuleAction::Block,
            scope: Scope {
                remote_addr: Some("::ffff:1.2.3.4".parse().unwrap()),
                ..Scope::default()
            },
            expires_at: None,
        };
        r.validate().unwrap();
        assert_eq!(r.scope.remote_addr, Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn address_applies_only_to_its_own_family() {
        let v4: IpAddr = "10.1.2.3".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let s4 = Scope {
            remote_addr: Some(v4),
            ..Scope::default()
        };
        assert_eq!(
            scope_conditions(&s4, Family::V4),
            Some(vec![ScopeCondition::RemoteAddr(v4)])
        );
        assert_eq!(scope_conditions(&s4, Family::V6), None);
        let s6 = Scope {
            protocol: Protocol::Udp,
            remote_port: Some((53, 53)),
            remote_addr: Some(v6),
        };
        assert_eq!(scope_conditions(&s6, Family::V4), None);
        assert_eq!(
            scope_conditions(&s6, Family::V6),
            Some(vec![
                ScopeCondition::Protocol(17),
                ScopeCondition::RemotePort(53, 53),
                ScopeCondition::RemoteAddr(v6)
            ])
        );
    }

    #[test]
    fn expiry() {
        let mut r = rule(AppId::Service("x".into()));
        assert!(!r.is_expired(u64::MAX));
        r.expires_at = Some(100);
        assert!(!r.is_expired(99));
        assert!(r.is_expired(100));
        assert_eq!(Rule::expiry_after_minutes(10, 2), Some(130));
        assert_eq!(Rule::expiry_after_minutes(u64::MAX, 1), None);
        assert_eq!(Rule::expiry_after_minutes(0, u64::MAX), None);
    }

    #[test]
    fn misspelt_fields_are_rejected_not_ignored() {
        let ok = r#"{"id":1,"app":{"kind":"exe","value":"a.exe"},"direction":"both","action":"block","scope":{"protocol":"tcp","remote_port":[80,80],"remote_addr":null},"expires_at":null}"#;
        assert!(serde_json::from_str::<Rule>(ok).is_ok());
        // `scop` would silently drop the scope and block the whole app.
        let typo = ok.replace("\"scope\"", "\"scop\"");
        assert!(serde_json::from_str::<Rule>(&typo).is_err());
        let typo = ok.replace("remote_port", "remote_prt");
        assert!(serde_json::from_str::<Rule>(&typo).is_err());
        let typo = ok.replace("expires_at", "expire_at");
        assert!(serde_json::from_str::<Rule>(&typo).is_err());
    }
}
