//! Which blocked connections are worth a notification, and what may be offered for them. Pure.
//!
//! Only drops that no rule decided (allow-list mode's block-all) are reported: a program the user
//! blocked is working as asked. Any program of any user causes drops, so the rate is limited.

use crate::model::is_service_host;
use netgate_core::{
    is_deceptive, validate_exe_path, AppId, Cause, Direction, EventKind, LoggedEvent, Rule,
    RuleAction, Scope,
};
use std::collections::HashMap;
use std::net::IpAddr;

/// Older events are history (the first page after connecting), not news.
const FRESH_SECS: u64 = 60;
/// A program is reported at most this often.
const PER_APP_SECS: u64 = 600;
/// And all programs together at most this often.
const BETWEEN_SECS: u64 = 15;
/// Most programs remembered for [`PER_APP_SECS`].
const MAX_REMEMBERED: usize = 500;
/// How long the "allow for a while" rule lasts.
pub const ALLOW_MINUTES: u64 = 10;

/// A program whose connection was dropped for want of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub path: String,
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
}

/// Why a temporary allow rule is not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The path has characters that can make it read as another one.
    Deceptive,
    /// Allowing `svchost.exe` would allow every service in it.
    ServiceHost,
    /// A rule pins the program's content; a plain allow rule would get around that.
    Pinned,
}

pub fn refusal(rules: &[Rule], path: &str) -> Option<Refusal> {
    if path.chars().any(is_deceptive) {
        Some(Refusal::Deceptive)
    } else if is_service_host(path) {
        Some(Refusal::ServiceHost)
    } else if rules.iter().any(|r| r.pin.is_some() && names(r, path)) {
        Some(Refusal::Pinned)
    } else {
        None
    }
}

fn names(rule: &Rule, path: &str) -> bool {
    matches!(&rule.app, AppId::Exe(p) if p.eq_ignore_ascii_case(path))
}

/// Whether a rule in force lets all of the program's outbound connections out. Other rules of the
/// program (inbound, narrower, switched off, `held` back for its pin) do not decide such a drop.
pub fn allowed_out(rules: &[Rule], held: &[u64], path: &str, now: u64) -> bool {
    in_force_out(rules, held, path, now, RuleAction::Allow)
}

/// Whether a rule in force blocks all of them: an allow rule would then change nothing.
pub fn blocked_out(rules: &[Rule], held: &[u64], path: &str, now: u64) -> bool {
    in_force_out(rules, held, path, now, RuleAction::Block)
}

fn in_force_out(rules: &[Rule], held: &[u64], path: &str, now: u64, action: RuleAction) -> bool {
    rules.iter().any(|r| {
        names(r, path)
            && r.action == action
            && r.direction != Direction::Inbound
            && r.scope == Scope::default()
            && !r.is_expired(now)
            && !held.contains(&r.id)
    })
}

#[derive(Debug, Default)]
pub struct Notifier {
    /// Lower-cased path to the time it was last reported.
    reported: HashMap<String, u64>,
    last: Option<u64>,
}

impl Notifier {
    /// The program to report for this event, if any. `now` is the wall clock; `held` names the
    /// rules without effect right now.
    ///
    /// The overall limit means a program that keeps getting blocked under new paths can crowd out
    /// others; the log and the statistics still show them.
    pub fn consider(
        &mut self,
        e: &LoggedEvent,
        rules: &[Rule],
        held: &[u64],
        now: u64,
    ) -> Option<Blocked> {
        if e.event.kind != EventKind::Drop || e.cause != Some(Cause::NoRule) {
            return None;
        }
        if now.abs_diff(e.event.time) > FRESH_SECS {
            return None;
        }
        // Only what a rule can name: drops of the system itself have no usable path.
        let raw = e.event.app.as_deref()?;
        let path = match validate_exe_path(raw) {
            Ok(p) => p,
            // A path that cannot become a rule because of a hidden character is still reported.
            Err(_) if raw.chars().any(is_deceptive) => raw.to_string(),
            Err(_) => return None,
        };
        // A drop from just before the rule that allows it.
        if allowed_out(rules, held, &path, now) {
            return None;
        }
        if self.last.is_some_and(|t| now.abs_diff(t) < BETWEEN_SECS) {
            return None;
        }
        let key = path.to_ascii_lowercase();
        self.reported.retain(|_, t| now.abs_diff(*t) < PER_APP_SECS);
        if self.reported.contains_key(&key) || self.reported.len() >= MAX_REMEMBERED {
            return None;
        }
        self.reported.insert(key, now);
        self.last = Some(now);
        Some(Blocked {
            path,
            remote: e.event.remote,
            remote_port: e.event.remote_port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netgate_core::NetEvent;

    fn ev(app: &str, cause: Option<Cause>, time: u64) -> LoggedEvent {
        LoggedEvent {
            seq: 1,
            event: NetEvent {
                time,
                kind: EventKind::Drop,
                app: Some(app.into()),
                protocol: 6,
                remote: None,
                remote_port: 443,
                local_port: 0,
                filter_id: None,
            },
            cause,
        }
    }

    const NO_RULE: Option<Cause> = Some(Cause::NoRule);

    fn allow(id: u64, path: &str) -> Rule {
        let mut r = crate::model::block_rule(path, Direction::Outbound, None, 0).unwrap();
        r.id = id;
        r.action = RuleAction::Allow;
        r
    }

    #[test]
    fn only_fresh_drops_without_a_rule_are_reported() {
        let mut n = Notifier::default();
        let now = 10_000;
        for cause in [None, Some(Cause::Other), Some(Cause::Rule { id: 1 })] {
            assert_eq!(
                n.consider(&ev(r"C:\a.exe", cause, now), &[], &[], now),
                None
            );
        }
        assert_eq!(
            n.consider(&ev(r"C:\a.exe", NO_RULE, 1), &[], &[], now),
            None
        );
        assert_eq!(n.consider(&ev("System", NO_RULE, now), &[], &[], now), None);
        let rules = [allow(4, r"c:\A.exe")];
        let e = ev(r"C:\a.exe", NO_RULE, now);
        assert_eq!(n.consider(&e, &rules, &[], now), None);
        // The same rule without effect does not silence the report.
        let got = n.consider(&e, &rules, &[4], now).unwrap();
        assert_eq!((got.path.as_str(), got.remote_port), (r"C:\a.exe", 443));
    }

    #[test]
    fn only_a_wide_outbound_allow_in_force_counts() {
        let p = r"C:\a.exe";
        assert!(allowed_out(&[allow(1, p)], &[], p, 5));
        let mut inbound = allow(1, p);
        inbound.direction = Direction::Inbound;
        let mut over = allow(1, p);
        over.expires_at = Some(4);
        let mut block = allow(1, p);
        block.action = RuleAction::Block;
        let mut narrow = allow(1, p);
        narrow.scope.protocol = netgate_core::Protocol::Tcp;
        for r in [inbound, over, block, narrow] {
            assert!(!allowed_out(&[r], &[], p, 5));
        }
    }

    #[test]
    fn the_rate_is_limited_per_program_and_overall() {
        let mut n = Notifier::default();
        let at = |n: &mut Notifier, app: &str, t: u64| {
            n.consider(&ev(app, NO_RULE, t), &[], &[], t).is_some()
        };
        assert!(at(&mut n, r"C:\a.exe", 1000));
        assert!(!at(&mut n, r"C:\b.exe", 1000 + BETWEEN_SECS - 1));
        assert!(at(&mut n, r"C:\b.exe", 1000 + BETWEEN_SECS));
        assert!(!at(&mut n, r"c:\A.EXE", 1000 + PER_APP_SECS - 1));
        assert!(at(&mut n, r"C:\a.exe", 1000 + PER_APP_SECS));
    }

    #[test]
    fn no_allow_for_the_service_host_or_a_deceptive_path() {
        assert_eq!(
            refusal(&[], r"C:\Windows\System32\svchost.exe"),
            Some(Refusal::ServiceHost)
        );
        assert_eq!(refusal(&[], "C:\\a\u{202e}.exe"), Some(Refusal::Deceptive));
        assert_eq!(refusal(&[], r"C:\a.exe"), None);
        let mut pinned = allow(1, r"C:\a.exe");
        pinned.pin = Some("0".repeat(64));
        assert_eq!(refusal(&[pinned], r"c:\A.exe"), Some(Refusal::Pinned));
        let mut n = Notifier::default();
        assert!(n
            .consider(&ev("C:\\a\u{202e}.exe", NO_RULE, 5), &[], &[], 5)
            .is_some());
    }
}
