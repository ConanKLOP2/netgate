//! Address blocklists: reading a list of IP addresses, blocks and ranges, and turning it into
//! block rules for every application. Pure.
//!
//! A list comes from somewhere else, so it must not be able to cut the machine off or take the
//! local network away: entries that touch private, loopback, link-local or multicast space are
//! skipped, very wide entries are skipped, and a list that covers a large share of the internet
//! is refused. The wfp layer never lets these filters cover port 53, so name lookups keep working
//! even when the list names the resolver in use (encrypted DNS on other ports is not spared). (The fixed permits only exist in allow-list
//! mode.)

use crate::addr::{AddrSpec, MAX_ADDRS};
use crate::rule::{AppId, Direction, Rule, RuleAction, Scope};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

/// Largest list text read.
pub const MAX_LIST_BYTES: usize = 2 * 1024 * 1024;
/// Most entries one list may have (after skipping).
pub const MAX_ENTRIES: usize = 10_000;
/// Group names of blocklists start with this.
pub const GROUP_PREFIX: &str = "bl.";
/// Widest entry: an IPv4 /8, an IPv6 /16.
const MAX_V4_SIZE: u128 = 1 << 24;
const MAX_V6_SIZE: u128 = 1 << 112;
/// Most of each address space one list may cover: a quarter of IPv4, and for IPv6 an eighth of
/// the global unicast space `2000::/3` (the only part that is really in use).
const MAX_V4_TOTAL: u128 = 1 << 30;
const MAX_V6_TOTAL: u128 = 1 << 122;

/// Space no list may block, as (first, prefix length).
const RESERVED_V4: [(u32, u8); 9] = [
    (0x0000_0000, 8),
    (0x0A00_0000, 8),
    (0x6440_0000, 10),
    (0x7F00_0000, 8),
    (0xA9FE_0000, 16),
    (0xAC10_0000, 12),
    (0xC0A8_0000, 16),
    (0xE000_0000, 4),
    (0xF000_0000, 4),
];
const RESERVED_V6: [(u128, u8); 4] = [
    // Unspecified, loopback and the IPv4-mapped space.
    (0, 8),
    (0xfc00 << 112, 7),
    (0xfe80 << 112, 10),
    (0xff00 << 112, 8),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Reserved,
    TooWide,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved => write!(
                f,
                "touches private, loopback, link-local or multicast space"
            ),
            Self::TooWide => write!(f, "is wider than an IPv4 /8 or an IPv6 /16"),
        }
    }
}

/// First and last address of an entry as numbers, and whether it is IPv4.
fn bounds(a: &AddrSpec) -> (bool, u128, u128) {
    let num = |ip: IpAddr| match ip {
        IpAddr::V4(v) => u128::from(u32::from(v)),
        IpAddr::V6(v) => u128::from(v),
    };
    match *a {
        AddrSpec::Single(ip) => (ip.is_ipv4(), num(ip), num(ip)),
        AddrSpec::Range(lo, hi) => (lo.is_ipv4(), num(lo), num(hi)),
        AddrSpec::Cidr(ip, prefix) => {
            let width = if ip.is_ipv4() { 32u32 } else { 128 };
            let host = width.saturating_sub(u32::from(prefix));
            let span = 1u128.checked_shl(host).map_or(u128::MAX, |s| s - 1);
            let lo = num(ip);
            (ip.is_ipv4(), lo, lo.saturating_add(span))
        }
    }
}

/// Why an entry may not be blocked for every application, if it may not.
pub fn refused(a: &AddrSpec) -> Option<Refused> {
    let (v4, lo, hi) = bounds(a);
    let size = hi.saturating_sub(lo);
    if size >= if v4 { MAX_V4_SIZE } else { MAX_V6_SIZE } {
        return Some(Refused::TooWide);
    }
    let hit = |first: u128, host: u32| {
        let last = first + ((1u128 << host) - 1);
        lo <= last && hi >= first
    };
    let reserved = if v4 {
        RESERVED_V4
            .iter()
            .any(|&(f, p)| hit(u128::from(f), 32 - u32::from(p)))
    } else {
        RESERVED_V6.iter().any(|&(f, p)| hit(f, 128 - u32::from(p)))
    };
    reserved.then_some(Refused::Reserved)
}

/// Whether the entries together cover more than one list may. Overlaps are counted twice, which
/// only errs on the careful side.
pub fn covers_too_much<'a>(entries: impl IntoIterator<Item = &'a AddrSpec>) -> bool {
    let (mut v4_total, mut v6_total) = (0u128, 0u128);
    for a in entries {
        let (v4, lo, hi) = bounds(a);
        let size = hi.saturating_sub(lo).saturating_add(1);
        if v4 {
            v4_total = v4_total.saturating_add(size);
        } else {
            v6_total = v6_total.saturating_add(size);
        }
    }
    v4_total > MAX_V4_TOTAL || v6_total > MAX_V6_TOTAL
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Usable entries without repeats, IPv4 first, in address order.
    pub entries: Vec<AddrSpec>,
    pub skipped_reserved: usize,
    pub skipped_wide: usize,
    /// Lines that are no address (domain names, headers, anything else).
    pub skipped_unreadable: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ListError {
    TooLarge,
    TooMany,
    Nothing,
    CoversTooMuch,
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the list is larger than {MAX_LIST_BYTES} bytes"),
            Self::TooMany => write!(f, "the list has more than {MAX_ENTRIES} entries"),
            Self::Nothing => write!(f, "the list has no usable address"),
            Self::CoversTooMuch => write!(
                f,
                "the list covers more than a quarter of IPv4 or an eighth of the global IPv6 space: refused"
            ),
        }
    }
}

impl std::error::Error for ListError {}

/// One entry per line: an address, CIDR block or range; `#` and `;` start comments; further
/// words on a line are ignored. A hosts-file line (`0.0.0.0 name`) is not an address to block.
pub fn parse(text: &str) -> Result<Parsed, ListError> {
    if text.len() > MAX_LIST_BYTES {
        return Err(ListError::TooLarge);
    }
    let mut out = Parsed::default();
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let Some(word) = line.split_whitespace().next() else {
            continue;
        };
        let Ok(a) = word.parse::<AddrSpec>() else {
            out.skipped_unreadable += 1;
            continue;
        };
        match refused(&a) {
            Some(Refused::Reserved) => out.skipped_reserved += 1,
            Some(Refused::TooWide) => out.skipped_wide += 1,
            None => {
                let (v4, lo, hi) = bounds(&a);
                if seen.insert((!v4, lo, hi)) {
                    if seen.len() > MAX_ENTRIES {
                        return Err(ListError::TooMany);
                    }
                    entries.push(((!v4, lo, hi), a));
                }
            }
        }
    }
    entries.sort_by_key(|(k, _)| *k);
    out.entries = entries.into_iter().map(|(_, a)| a).collect();
    if out.entries.is_empty() {
        return Err(ListError::Nothing);
    }
    if covers_too_much(&out.entries) {
        return Err(ListError::CoversTooMuch);
    }
    Ok(out)
}

/// The group of the list called `name`.
pub fn group_of(name: &str) -> String {
    format!("{GROUP_PREFIX}{name}")
}

/// The block rules of a list: every application, outbound and inbound, [`MAX_ADDRS`] addresses
/// of one family per rule (so that each rule makes filters only on the layers of its family).
pub fn rules_for(group: &str, entries: &[AddrSpec]) -> Vec<Rule> {
    let rule = |chunk: &[AddrSpec]| Rule {
        id: 0,
        app: AppId::Any,
        direction: Direction::Both,
        action: RuleAction::Block,
        scope: Scope {
            remote_addr: chunk.to_vec(),
            ..Scope::default()
        },
        expires_at: None,
        pin: None,
        group: Some(group.to_string()),
        schedule: None,
    };
    let (v4, v6): (Vec<AddrSpec>, Vec<AddrSpec>) = entries.iter().partition(|a| a.is_v4());
    v4.chunks(MAX_ADDRS)
        .chain(v6.chunks(MAX_ADDRS))
        .map(rule)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> AddrSpec {
        s.parse().unwrap()
    }

    #[test]
    fn reserved_and_wide_entries_are_refused() {
        for s in [
            "10.1.2.3",
            "127.0.0.1",
            "192.168.1.0/24",
            "172.31.255.255",
            "100.64.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "9.255.255.0-10.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
        ] {
            assert_eq!(refused(&a(s)), Some(Refused::Reserved), "{s}");
        }
        for s in [
            "1.0.0.0/7",
            "1.0.0.0-3.0.0.0",
            "2000::/15",
            "0.0.0.0/0",
            "::/0",
        ] {
            assert_eq!(refused(&a(s)), Some(Refused::TooWide), "{s}");
        }
        for s in [
            "1.1.1.1",
            "11.0.0.0/8",
            "172.32.0.1",
            "192.169.0.0/16",
            "203.0.113.0-203.0.113.255",
            "2001:db8::/32",
            "2606:4700::1111",
        ] {
            assert_eq!(refused(&a(s)), None, "{s}");
        }
    }

    #[test]
    fn parses_a_typical_list() {
        let text = "\u{feff}# title\n; other\n1.1.1.1 ; comment\n\n8.8.8.0/24\n1.1.1.1\n10.0.0.1\n0.0.0.0 ads.example\nexample.com\n1.0.0.0/4\n2001:db8::5\n";
        let p = parse(text).unwrap();
        assert_eq!(
            p.entries,
            vec![a("1.1.1.1"), a("8.8.8.0/24"), a("2001:db8::5")]
        );
        assert_eq!(
            (p.skipped_reserved, p.skipped_wide, p.skipped_unreadable),
            (2, 1, 1)
        );
    }

    #[test]
    fn refuses_empty_huge_and_sweeping_lists() {
        assert_eq!(parse("# nothing\n10.0.0.1\n"), Err(ListError::Nothing));
        assert_eq!(
            parse(&"x".repeat(MAX_LIST_BYTES + 1)),
            Err(ListError::TooLarge)
        );
        let many: String = (0..=MAX_ENTRIES as u32)
            .map(|i| format!("{}\n", std::net::Ipv4Addr::from(0x0B00_0000 + i)))
            .collect();
        assert_eq!(parse(&many), Err(ListError::TooMany));
        // 70 blocks of /8 are more than a quarter of IPv4.
        let sweeping: String = (11..81).map(|i| format!("{i}.0.0.0/8\n")).collect();
        assert_eq!(parse(&sweeping), Err(ListError::CoversTooMuch));
    }

    #[test]
    fn many_ipv6_blocks_cannot_take_all_of_global_unicast() {
        let sweeping: String = (0x2000..0x4000u32)
            .map(|i| format!("{i:x}::/16\n"))
            .collect();
        assert_eq!(parse(&sweeping), Err(ListError::CoversTooMuch));
        let some: String = (0x2000..0x2040u32)
            .map(|i| format!("{i:x}::/16\n"))
            .collect();
        assert!(parse(&some).is_ok());
    }

    #[test]
    fn rules_hold_one_family_each_and_validate() {
        let mut entries: Vec<AddrSpec> = (0..150).map(|i| a(&format!("11.0.0.{i}"))).collect();
        entries.push(a("2001:db8::1"));
        let rules = rules_for("bl.test", &entries);
        assert_eq!(rules.len(), 4);
        for r in &rules {
            let mut c = r.clone();
            c.validate().unwrap();
            let v4 = r.scope.remote_addr[0].is_v4();
            assert!(r.scope.remote_addr.iter().all(|x| x.is_v4() == v4));
        }
        let total: usize = rules.iter().map(|r| r.scope.remote_addr.len()).sum();
        assert_eq!(total, 151);
    }

    #[test]
    fn a_rule_for_every_application_needs_safe_addresses() {
        let mut ok = rules_for("bl.x", &[a("1.2.3.4")]).remove(0);
        assert!(ok.validate().is_ok());
        let mut none = ok.clone();
        none.scope.remote_addr.clear();
        assert!(none.validate().is_err(), "would block everything");
        let mut lan = ok.clone();
        lan.scope.remote_addr = vec![a("192.168.1.1")];
        assert!(lan.validate().is_err());
        let mut allow = ok.clone();
        allow.action = RuleAction::Allow;
        assert!(allow.validate().is_err());
    }
}
