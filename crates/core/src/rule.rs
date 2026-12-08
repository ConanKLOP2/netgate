//! Rule model and validation.

use crate::addr::{deserialize_addr_list, AddrError, AddrSpec, MAX_ADDRS};
use crate::blocklist::{refused, Refused};
use crate::path::{validate_exe_path, PathError};
use crate::schedule::{Schedule, ScheduleError};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppId {
    /// Absolute path of an executable.
    Exe(String),
    /// UWP package family name.
    Package(String),
    /// Windows service name (resolved to a service SID by the wfp layer).
    Service(String),
    /// Every application: only for blocking given remote addresses (see `blocklist`).
    Any,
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
    /// ICMP (IPv4) and ICMPv6, whichever the layer is.
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
}

/// Optional narrowing of a rule. Defaults match everything.
///
/// Address lists and the two sides are ANDed with each other; the entries of one list are ORed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// A typo such as `remote_prt` must be an error: ignoring it would silently widen the rule.
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub protocol: Protocol,
    pub remote_port: Option<(u16, u16)>,
    /// Remote addresses, blocks or ranges; empty = any. Files written before lists existed hold
    /// `null` or one string here, both still read.
    #[serde(default, deserialize_with = "deserialize_addr_list")]
    pub remote_addr: Vec<AddrSpec>,
    #[serde(default)]
    pub local_port: Option<(u16, u16)>,
    #[serde(default, deserialize_with = "deserialize_addr_list")]
    pub local_addr: Vec<AddrSpec>,
}

impl Default for Scope {
    fn default() -> Self {
        Self {
            protocol: Protocol::Any,
            remote_port: None,
            remote_addr: Vec::new(),
            local_port: None,
            local_addr: Vec::new(),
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
    /// IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, 58 = ICMPv6).
    Protocol(u8),
    /// Remote port, inclusive range (`lo == hi` is a single port).
    RemotePort(u16, u16),
    LocalPort(u16, u16),
    /// Remote address matcher; its family always matches the layer it was produced for. Several of
    /// these in one filter are alternatives (WFP ORs conditions on the same field).
    RemoteAddr(AddrSpec),
    LocalAddr(AddrSpec),
}

/// Conditions the scope adds to a filter on a layer of `family`, or `None` when the scope can
/// never match on that layer (a non-empty address list without an entry of that family): the
/// caller then adds no filter on that layer at all. A scope without addresses applies to both.
pub fn scope_conditions(scope: &Scope, family: Family) -> Option<Vec<ScopeCondition>> {
    let mut out = Vec::new();
    match (scope.protocol, family) {
        (Protocol::Any, _) => {}
        (Protocol::Tcp, _) => out.push(ScopeCondition::Protocol(6)),
        (Protocol::Udp, _) => out.push(ScopeCondition::Protocol(17)),
        (Protocol::Icmp, Family::V4) => out.push(ScopeCondition::Protocol(1)),
        (Protocol::Icmp, Family::V6) => out.push(ScopeCondition::Protocol(58)),
    }
    if let Some((lo, hi)) = scope.remote_port {
        out.push(ScopeCondition::RemotePort(lo, hi));
    }
    if let Some((lo, hi)) = scope.local_port {
        out.push(ScopeCondition::LocalPort(lo, hi));
    }
    for (list, make) in [
        (
            &scope.remote_addr,
            ScopeCondition::RemoteAddr as fn(AddrSpec) -> ScopeCondition,
        ),
        (
            &scope.local_addr,
            ScopeCondition::LocalAddr as fn(AddrSpec) -> ScopeCondition,
        ),
    ] {
        if list.is_empty() {
            continue;
        }
        let want_v4 = family == Family::V4;
        let same: Vec<_> = list.iter().filter(|a| a.is_v4() == want_v4).collect();
        if same.is_empty() {
            return None;
        }
        out.extend(same.into_iter().map(|a| make(*a)));
    }
    Some(out)
}

impl Scope {
    /// Whether any layer can match: false when one address list is IPv4 only and the other IPv6
    /// only. Not part of [`Rule::validate`]: a stored rule like that must not make the whole
    /// config unreadable.
    pub fn can_match(&self) -> bool {
        [Family::V4, Family::V6]
            .into_iter()
            .any(|f| scope_conditions(self, f).is_some())
    }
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
    /// SHA-256 (64 hex digits) of the program file this rule trusts; exe rules only. An allow
    /// rule grants nothing while the file at its path does not have this content. Left out of the
    /// file when unset, so files without pins stay readable by older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// Name of a group; the rules of a group can be switched off and on together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Weekly window outside which the rule has no effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
}

/// Longest group name.
pub const MAX_GROUP: usize = 64;

/// Group names are compared ignoring ASCII case.
pub fn valid_group(s: &str) -> bool {
    valid_name(s) && s.len() <= MAX_GROUP
}

/// Length of a pin: a SHA-256 digest in hex.
pub const PIN_LEN: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum RuleError {
    Path(PathError),
    BadName(&'static str),
    PortRange,
    PortWithoutProtocol,
    /// Ports mean nothing for ICMP.
    PortWithIcmp,
    TooManyAddrs,
    Addr(AddrError),
    /// A pin is not 64 hex digits.
    BadPin,
    /// Only an exe rule has a file to pin.
    PinNotExe,
    Schedule(ScheduleError),
    /// A rule for every application may only block.
    AnyAllows,
    /// ... and only given addresses.
    AnyWithoutAddress,
    AnyAddress(AddrSpec, Refused),
    /// One address list is IPv4 only and the other IPv6 only (see [`Scope::can_match`]).
    AddrFamilies,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(e) => write!(f, "invalid path: {e}"),
            Self::BadName(w) => write!(f, "invalid {w} name"),
            Self::PortRange => write!(f, "port range is empty or starts at 0"),
            Self::PortWithoutProtocol => write!(f, "a port needs protocol tcp or udp"),
            Self::PortWithIcmp => write!(f, "icmp has no ports"),
            Self::Addr(e) => write!(f, "{e}"),
            Self::BadPin => write!(f, "a pin is {PIN_LEN} hex digits (SHA-256)"),
            Self::PinNotExe => write!(f, "only an exe rule can be pinned to a file"),
            Self::Schedule(e) => write!(f, "schedule: {e}"),
            Self::AnyAllows => write!(f, "a rule for every application can only block"),
            Self::AnyWithoutAddress => {
                write!(f, "a rule for every application needs remote addresses")
            }
            Self::AnyAddress(a, why) => {
                write!(f, "{a} cannot be blocked for every application: it {why}")
            }
            Self::TooManyAddrs => write!(f, "at most {MAX_ADDRS} addresses per list"),
            Self::AddrFamilies => write!(
                f,
                "the remote and local addresses are of different IP versions, so the rule could never match"
            ),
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
        if matches!(self.app, AppId::Any) {
            if self.action != RuleAction::Block {
                return Err(RuleError::AnyAllows);
            }
            if self.scope.remote_addr.is_empty() {
                return Err(RuleError::AnyWithoutAddress);
            }
            for a in &self.scope.remote_addr {
                // The canonical form (a mapped address is the IPv4 address it names).
                let a: AddrSpec = a.to_string().parse().map_err(RuleError::Addr)?;
                if let Some(why) = refused(&a) {
                    return Err(RuleError::AnyAddress(a, why));
                }
            }
        }
        if self.group.as_deref().is_some_and(|g| !valid_group(g)) {
            return Err(RuleError::BadName("group"));
        }
        if let Some(s) = &self.schedule {
            s.validate().map_err(RuleError::Schedule)?;
        }
        if let Some(pin) = &mut self.pin {
            if !matches!(self.app, AppId::Exe(_)) {
                return Err(RuleError::PinNotExe);
            }
            if pin.len() != PIN_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(RuleError::BadPin);
            }
            pin.make_ascii_lowercase();
        }
        for list in [&self.scope.remote_addr, &self.scope.local_addr] {
            if list.len() > MAX_ADDRS {
                return Err(RuleError::TooManyAddrs);
            }
        }
        // Canonical form of every entry (a mapped IPv6 address becomes the IPv4 it names), then no
        // repeats (a rule must not grow filters for the same address twice); order is kept.
        for list in [&mut self.scope.remote_addr, &mut self.scope.local_addr] {
            for a in list.iter_mut() {
                *a = a.to_string().parse().map_err(RuleError::Addr)?;
            }
            let mut seen = Vec::with_capacity(list.len());
            list.retain(|a| {
                let new = !seen.contains(a);
                seen.push(*a);
                new
            });
        }
        for (lo, hi) in [self.scope.remote_port, self.scope.local_port]
            .into_iter()
            .flatten()
        {
            if lo == 0 || lo > hi {
                return Err(RuleError::PortRange);
            }
            match self.scope.protocol {
                Protocol::Any => return Err(RuleError::PortWithoutProtocol),
                Protocol::Icmp => return Err(RuleError::PortWithIcmp),
                Protocol::Tcp | Protocol::Udp => {}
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
    use std::net::IpAddr;

    #[test]
    fn a_rule_error_says_what_is_wrong() {
        assert_eq!(
            RuleError::PortRange.to_string(),
            "port range is empty or starts at 0"
        );
    }

    fn rule(app: AppId) -> Rule {
        Rule {
            id: 1,
            app,
            direction: Direction::Outbound,
            action: RuleAction::Block,
            scope: Scope::default(),
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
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
    fn group_and_schedule_are_checked_and_left_out_when_unset() {
        let mut r = rule(AppId::Service("x".into()));
        let json = serde_json::to_string(&r).unwrap();
        assert!(
            !json.contains("group") && !json.contains("schedule"),
            "{json}"
        );
        for bad in ["", "a b", &"g".repeat(MAX_GROUP + 1)] {
            r.group = Some(bad.to_string());
            assert_eq!(r.validate(), Err(RuleError::BadName("group")), "{bad:?}");
        }
        r.group = Some("games".into());
        r.schedule = Some(Schedule {
            days: 0,
            start: 0,
            end: 1,
            utc_offset: 0,
        });
        assert!(matches!(r.validate(), Err(RuleError::Schedule(_))));
        let typo = r#"{"id":1,"app":{"kind":"service","value":"x"},"direction":"both","action":"block","schedule":{"days":1,"start":0,"end":1,"utc_offset":0,"ofset":1}}"#;
        assert!(serde_json::from_str::<Rule>(typo).is_err());
    }

    #[test]
    fn a_pin_is_hex_lower_cased_and_only_for_exes() {
        let mut r = rule(AppId::Exe(r"C:\x\a.exe".into()));
        r.pin = Some("AB".repeat(32));
        r.validate().unwrap();
        assert_eq!(r.pin, Some("ab".repeat(32)));
        for bad in ["", "ab", &"g".repeat(64), &"a".repeat(65)] {
            r.pin = Some(bad.to_string());
            assert_eq!(r.validate(), Err(RuleError::BadPin), "{bad:?}");
        }
        let mut s = rule(AppId::Service("x".into()));
        s.pin = Some("a".repeat(64));
        assert_eq!(s.validate(), Err(RuleError::PinNotExe));
    }

    #[test]
    fn an_unpinned_rule_is_written_without_the_pin_field() {
        let r = rule(AppId::Exe(r"C:\x\a.exe".into()));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("pin"), "{json}");
        assert_eq!(serde_json::from_str::<Rule>(&json).unwrap(), r);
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
            ..Scope::default()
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
            ..Scope::default()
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn spec(s: &str) -> AddrSpec {
        s.parse().unwrap()
    }

    #[test]
    fn a_mapped_ipv6_address_becomes_the_ipv4_it_names() {
        let mut r = Rule {
            id: 0,
            app: AppId::Exe(r"C:\a.exe".into()),
            direction: Direction::Both,
            action: RuleAction::Block,
            scope: Scope {
                // Built by hand, not parsed: validate must still normalise it.
                remote_addr: vec![AddrSpec::Single(ip("::ffff:1.2.3.4"))],
                ..Scope::default()
            },
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
        };
        r.validate().unwrap();
        assert_eq!(r.scope.remote_addr, vec![spec("1.2.3.4")]);
    }

    #[test]
    fn address_applies_only_to_its_own_family() {
        let v4 = spec("10.1.2.3");
        let v6 = spec("2001:db8::1");
        let s4 = Scope {
            remote_addr: vec![v4],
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
            remote_addr: vec![v6],
            ..Scope::default()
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
    fn a_mixed_list_gives_each_layer_its_own_entries() {
        let s = Scope {
            remote_addr: vec![
                spec("10.0.0.0/8"),
                spec("2001:db8::/32"),
                spec("1.1.1.1-1.1.1.9"),
            ],
            ..Scope::default()
        };
        assert_eq!(
            scope_conditions(&s, Family::V4),
            Some(vec![
                ScopeCondition::RemoteAddr(spec("10.0.0.0/8")),
                ScopeCondition::RemoteAddr(spec("1.1.1.1-1.1.1.9")),
            ])
        );
        assert_eq!(
            scope_conditions(&s, Family::V6),
            Some(vec![ScopeCondition::RemoteAddr(spec("2001:db8::/32"))])
        );
    }

    #[test]
    fn address_lists_need_a_common_family() {
        let scope = |remote: &[&str], local: &[&str]| Scope {
            remote_addr: remote.iter().map(|a| spec(a)).collect(),
            local_addr: local.iter().map(|a| spec(a)).collect(),
            ..Scope::default()
        };
        assert!(scope(&[], &[]).can_match());
        assert!(scope(&["1.2.3.4"], &[]).can_match());
        assert!(scope(&[], &["2001:db8::1"]).can_match());
        assert!(scope(&["1.2.3.4", "2001:db8::1"], &["::1"]).can_match());
        assert!(!scope(&["1.2.3.4"], &["::1"]).can_match());
        assert!(!scope(&["2001:db8::/32"], &["10.0.0.0/8"]).can_match());
        // Such a rule stays valid: a config that holds one must still load.
        let mut r = rule(AppId::Service("x".into()));
        r.scope = scope(&["1.2.3.4"], &["::1"]);
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn local_side_and_icmp() {
        let s = Scope {
            protocol: Protocol::Tcp,
            local_port: Some((8000, 8100)),
            local_addr: vec![spec("192.168.0.0/16")],
            ..Scope::default()
        };
        assert_eq!(
            scope_conditions(&s, Family::V4),
            Some(vec![
                ScopeCondition::Protocol(6),
                ScopeCondition::LocalPort(8000, 8100),
                ScopeCondition::LocalAddr(spec("192.168.0.0/16")),
            ])
        );
        assert_eq!(scope_conditions(&s, Family::V6), None);
        let icmp = Scope {
            protocol: Protocol::Icmp,
            ..Scope::default()
        };
        assert_eq!(
            scope_conditions(&icmp, Family::V4),
            Some(vec![ScopeCondition::Protocol(1)])
        );
        assert_eq!(
            scope_conditions(&icmp, Family::V6),
            Some(vec![ScopeCondition::Protocol(58)])
        );
    }

    #[test]
    fn validate_checks_the_new_scope_fields() {
        let mut r = rule(AppId::Service("x".into()));
        r.scope.protocol = Protocol::Icmp;
        r.scope.remote_port = Some((80, 80));
        assert_eq!(r.validate(), Err(RuleError::PortWithIcmp));
        r.scope.remote_port = None;
        r.scope.local_port = Some((0, 5));
        assert_eq!(r.validate(), Err(RuleError::PortRange));
        r.scope.protocol = Protocol::Any;
        r.scope.local_port = Some((5, 9));
        assert_eq!(r.validate(), Err(RuleError::PortWithoutProtocol));
        r.scope.local_port = None;
        r.scope.remote_addr = vec![spec("1.2.3.4"); MAX_ADDRS + 1];
        // The cap is on what was sent, before repeats collapse.
        assert_eq!(r.validate(), Err(RuleError::TooManyAddrs));
        r.scope.remote_addr = vec![spec("1.2.3.4"), spec("1.2.3.4"), spec("5.6.7.8")];
        r.validate().unwrap();
        assert_eq!(r.scope.remote_addr.len(), 2, "repeats are dropped");
    }

    #[test]
    fn old_files_with_null_or_one_address_still_load() {
        let one = r#"{"protocol":"tcp","remote_port":[80,80],"remote_addr":"1.2.3.4"}"#;
        let s: Scope = serde_json::from_str(one).unwrap();
        assert_eq!(s.remote_addr, vec![spec("1.2.3.4")]);
        let null = r#"{"protocol":"any","remote_port":null,"remote_addr":null}"#;
        assert!(serde_json::from_str::<Scope>(null)
            .unwrap()
            .remote_addr
            .is_empty());
        let list = r#"{"protocol":"any","remote_port":null,"remote_addr":["10.0.0.0/8","::1"],"local_port":null}"#;
        assert_eq!(
            serde_json::from_str::<Scope>(list)
                .unwrap()
                .remote_addr
                .len(),
            2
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
