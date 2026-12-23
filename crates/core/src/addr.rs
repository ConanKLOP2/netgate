//! Address matchers for a rule scope: one address, a CIDR block or an inclusive range.
//!
//! Text forms (CLI, JSON): `1.2.3.4`, `10.0.0.0/8`, `fe80::/10`, `1.1.1.1-1.1.1.9`. Pure, no I/O.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Most address entries one scope may carry (each becomes a condition of every filter).
pub const MAX_ADDRS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrSpec {
    Single(IpAddr),
    /// Network address (host bits cleared) and prefix length (0..=32 or 0..=128).
    Cidr(IpAddr, u8),
    /// Inclusive range, both ends of the same family, `lo <= hi`.
    Range(IpAddr, IpAddr),
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddrError {
    Syntax(String),
    Prefix,
    Mixed,
    Order,
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(s) => write!(f, "not an address, block or range: {s:?}"),
            Self::Prefix => write!(f, "prefix length is too large for the address family"),
            Self::Mixed => write!(f, "both ends of a range must be of the same family"),
            Self::Order => write!(f, "the range starts after it ends"),
        }
    }
}

impl std::error::Error for AddrError {}

fn is_v4(a: IpAddr) -> bool {
    a.is_ipv4()
}

/// `::ffff:1.2.3.4` is the IPv4 address 1.2.3.4; as a V6 condition it would match nothing.
fn unmap(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(a, IpAddr::V4),
        v4 => v4,
    }
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl AddrSpec {
    pub fn is_v4(&self) -> bool {
        match self {
            Self::Single(a) | Self::Cidr(a, _) | Self::Range(a, _) => is_v4(*a),
        }
    }

    /// Builds a block; the host bits of `addr` are cleared (`10.1.2.3/8` is `10.0.0.0/8`).
    pub fn cidr(addr: IpAddr, prefix: u8) -> Result<Self, AddrError> {
        // A mapped address with a long enough prefix names an IPv4 block.
        if let IpAddr::V6(v6) = addr {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return match prefix.checked_sub(96) {
                    Some(p) => Self::cidr(IpAddr::V4(v4), p),
                    None => Err(AddrError::Prefix),
                };
            }
        }
        match addr {
            IpAddr::V4(a) => {
                if prefix > 32 {
                    return Err(AddrError::Prefix);
                }
                let net = u32::from(a) & mask_v4(prefix);
                Ok(Self::Cidr(IpAddr::V4(Ipv4Addr::from(net)), prefix))
            }
            IpAddr::V6(a) => {
                if prefix > 128 {
                    return Err(AddrError::Prefix);
                }
                let net = u128::from(a) & mask_v6(prefix);
                Ok(Self::Cidr(IpAddr::V6(Ipv6Addr::from(net)), prefix))
            }
        }
    }

    pub fn range(lo: IpAddr, hi: IpAddr) -> Result<Self, AddrError> {
        let (lo, hi) = (unmap(lo), unmap(hi));
        if is_v4(lo) != is_v4(hi) {
            return Err(AddrError::Mixed);
        }
        let ordered = match (lo, hi) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a <= b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a <= b,
            _ => false,
        };
        if !ordered {
            return Err(AddrError::Order);
        }
        Ok(if lo == hi {
            Self::Single(lo)
        } else {
            Self::Range(lo, hi)
        })
    }

    /// True when `ip` is matched (used by tests only; WFP does the real matching).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        match (self, ip) {
            (Self::Single(a), ip) => *a == ip,
            (Self::Cidr(IpAddr::V4(n), p), IpAddr::V4(a)) => {
                u32::from(a) & mask_v4(*p) == u32::from(*n)
            }
            (Self::Cidr(IpAddr::V6(n), p), IpAddr::V6(a)) => {
                u128::from(a) & mask_v6(*p) == u128::from(*n)
            }
            (Self::Range(IpAddr::V4(l), IpAddr::V4(h)), IpAddr::V4(a)) => *l <= a && a <= *h,
            (Self::Range(IpAddr::V6(l), IpAddr::V6(h)), IpAddr::V6(a)) => *l <= a && a <= *h,
            _ => false,
        }
    }
}

impl FromStr for AddrSpec {
    type Err = AddrError;

    fn from_str(s: &str) -> Result<Self, AddrError> {
        let s = s.trim();
        let bad = || AddrError::Syntax(s.chars().take(60).collect());
        if let Some((a, p)) = s.split_once('/') {
            let addr: IpAddr = a.trim().parse().map_err(|_| bad())?;
            let prefix: u8 = p.trim().parse().map_err(|_| bad())?;
            return Self::cidr(addr, prefix);
        }
        // IPv6 text never contains '-', so a dash can only separate a range.
        if let Some((a, b)) = s.split_once('-') {
            let lo: IpAddr = a.trim().parse().map_err(|_| bad())?;
            let hi: IpAddr = b.trim().parse().map_err(|_| bad())?;
            return Self::range(lo, hi);
        }
        let addr: IpAddr = s.parse().map_err(|_| bad())?;
        Ok(Self::Single(unmap(addr)))
    }
}

impl fmt::Display for AddrSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single(a) => write!(f, "{a}"),
            Self::Cidr(a, p) => write!(f, "{a}/{p}"),
            Self::Range(a, b) => write!(f, "{a}-{b}"),
        }
    }
}

impl Serialize for AddrSpec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Parses straight from the borrowed text: a list may hold thousands of addresses.
struct AddrVisitor;

impl de::Visitor<'_> for AddrVisitor {
    type Value = AddrSpec;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an address, block or range")
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<AddrSpec, E> {
        s.parse().map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for AddrSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(AddrVisitor)
    }
}

/// Not an untagged enum: that would buffer the whole list once more before reading it.
struct AddrListVisitor;

impl<'de> de::Visitor<'de> for AddrListVisitor {
    type Value = Vec<AddrSpec>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("null, an address or a list of addresses")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Vec::new())
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
        Ok(vec![AddrVisitor.visit_str(s)?])
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // The announced length is only a hint from untrusted input: cap what it reserves.
        let mut list = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_ADDRS));
        while let Some(a) = seq.next_element()? {
            list.push(a);
        }
        Ok(list)
    }
}

/// Reads `null`, one address string (the first file format) or a list of them.
pub fn deserialize_addr_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<AddrSpec>, D::Error> {
    d.deserialize_any(AddrListVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_the_three_forms_and_prints_them_back() {
        for (text, shown) in [
            ("1.2.3.4", "1.2.3.4"),
            ("10.1.2.3/8", "10.0.0.0/8"),
            ("fe80::1/10", "fe80::/10"),
            ("1.1.1.1-1.1.1.9", "1.1.1.1-1.1.1.9"),
            ("::1-::5", "::1-::5"),
            ("2.2.2.2-2.2.2.2", "2.2.2.2"),
            (" 8.8.8.8 ", "8.8.8.8"),
        ] {
            let a: AddrSpec = text.parse().unwrap();
            assert_eq!(a.to_string(), shown, "{text}");
            assert_eq!(a.to_string().parse::<AddrSpec>().unwrap(), a);
        }
    }

    #[test]
    fn refuses_nonsense() {
        for t in [
            "",
            "x",
            "1.2.3",
            "1.2.3.4/33",
            "::/129",
            "1.2.3.4/-1",
            "1.2.3.4/",
            "1.1.1.9-1.1.1.1",
            "1.1.1.1-::1",
            "1.1.1.1-",
            "-1.1.1.1",
            "1.2.3.4/8/8",
            "1.1.1.1-2.2.2.2-3.3.3.3",
        ] {
            assert!(t.parse::<AddrSpec>().is_err(), "{t:?}");
        }
        assert_eq!("1.1.1.9-1.1.1.1".parse::<AddrSpec>(), Err(AddrError::Order));
        assert_eq!("1.1.1.1-::1".parse::<AddrSpec>(), Err(AddrError::Mixed));
        assert_eq!("1.2.3.4/33".parse::<AddrSpec>(), Err(AddrError::Prefix));
    }

    #[test]
    fn a_mapped_address_is_the_ipv4_it_names() {
        assert_eq!(
            "::ffff:1.2.3.4".parse::<AddrSpec>().unwrap(),
            AddrSpec::Single(ip("1.2.3.4"))
        );
        assert_eq!(
            "::ffff:10.0.0.0/104"
                .parse::<AddrSpec>()
                .unwrap()
                .to_string(),
            "10.0.0.0/8"
        );
        // A mapped address with a short prefix is no IPv4 block: refused, not widened.
        assert_eq!(
            "::ffff:10.0.0.0/64".parse::<AddrSpec>(),
            Err(AddrError::Prefix)
        );
        let r = AddrSpec::range(ip("::ffff:1.0.0.1"), ip("::ffff:1.0.0.9")).unwrap();
        assert!(r.is_v4());
    }

    #[test]
    fn contains_matches_edges_and_family() {
        let net: AddrSpec = "192.168.0.0/16".parse().unwrap();
        assert!(net.contains(ip("192.168.255.255")) && net.contains(ip("192.168.0.0")));
        assert!(!net.contains(ip("192.169.0.0")) && !net.contains(ip("fe80::1")));
        let all: AddrSpec = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("8.8.8.8")) && !all.contains(ip("::1")));
        let r: AddrSpec = "10.0.0.5-10.0.0.7".parse().unwrap();
        assert!(!r.contains(ip("10.0.0.4")) && r.contains(ip("10.0.0.5")));
        assert!(r.contains(ip("10.0.0.7")) && !r.contains(ip("10.0.0.8")));
        let v6: AddrSpec = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains(ip("2001:db8:ffff::1")) && !v6.contains(ip("2001:db9::")));
        assert!(AddrSpec::Single(ip("1.2.3.4")).contains(ip("::ffff:1.2.3.4")));
        let host: AddrSpec = "1.2.3.4/32".parse().unwrap();
        assert!(host.contains(ip("1.2.3.4")) && !host.contains(ip("1.2.3.5")));
    }

    #[test]
    fn json_accepts_null_one_string_or_a_list() {
        #[derive(Deserialize)]
        struct T(#[serde(deserialize_with = "deserialize_addr_list")] Vec<AddrSpec>);
        let get = |j: &str| serde_json::from_str::<T>(j).map(|t| t.0);
        assert_eq!(get("null").unwrap(), vec![]);
        assert_eq!(get(r#""1.2.3.4""#).unwrap().len(), 1);
        assert_eq!(get(r#"["1.2.3.4","10.0.0.0/8"]"#).unwrap().len(), 2);
        assert_eq!(get("[]").unwrap(), vec![]);
        // An escaped string cannot be borrowed from the input; it reads the same.
        assert_eq!(
            get(r#""1.2.3.\u0034""#).unwrap(),
            get(r#""1.2.3.4""#).unwrap()
        );
        assert!(get(r#"["1.2.3.4","nope"]"#).is_err());
        for bad in [
            "5",
            "true",
            "{}",
            r#""nope""#,
            "[5]",
            "[null]",
            r#"[["1.2.3.4"]]"#,
        ] {
            assert!(get(bad).is_err(), "{bad}");
        }
    }

    /// `Request` and `Response` are internally tagged, so serde hands the list over from its own
    /// buffer and not from the JSON reader.
    #[test]
    fn address_lists_read_the_same_through_rules_and_tagged_messages() {
        use crate::proto::{Request, Response};
        use serde_json::{json, Value};

        let one: AddrSpec = "1.2.3.4".parse().unwrap();
        let net: AddrSpec = "10.0.0.0/8".parse().unwrap();
        let rule = crate::blocklist::rules_for("bl.t", &[one]).remove(0);
        let cases: [(Value, Option<Vec<AddrSpec>>); 6] = [
            (Value::Null, Some(vec![])),
            (json!("1.2.3.4"), Some(vec![one])),
            (json!(["1.2.3.4", "10.0.0.0/8"]), Some(vec![one, net])),
            (json!([]), Some(vec![])),
            (json!(["1.2.3.4", "nope"]), None),
            (json!(5), None),
        ];
        for (value, want) in cases {
            let mut raw = serde_json::to_value(&rule).unwrap();
            raw["scope"]["remote_addr"] = value.clone();
            raw["scope"]["local_addr"] = value.clone();
            let request = json!({"cmd": "add", "rule": raw}).to_string();
            let response =
                json!({"status": "state", "mode": rule_mode(), "rules": [raw]}).to_string();

            let direct = serde_json::from_str::<crate::Rule>(&raw.to_string()).ok();
            let added = match serde_json::from_str::<Request>(&request) {
                Ok(Request::Add { rule }) => Some(rule),
                Ok(other) => panic!("{other:?}"),
                Err(_) => None,
            };
            let listed = match serde_json::from_str::<Response>(&response) {
                Ok(Response::State { mut rules, .. }) => Some(rules.remove(0)),
                Ok(other) => panic!("{other:?}"),
                Err(_) => None,
            };
            for got in [direct, added, listed] {
                let got = got.map(|r| (r.scope.remote_addr, r.scope.local_addr));
                assert_eq!(got, want.clone().map(|w| (w.clone(), w)), "{value}");
            }
        }
    }

    fn rule_mode() -> serde_json::Value {
        serde_json::to_value(crate::Mode::BlockList).unwrap()
    }
}
