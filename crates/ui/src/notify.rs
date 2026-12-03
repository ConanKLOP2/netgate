//! Which blocked connections are worth a notification, and what may be offered for them. Pure.
//!
//! Only drops that no rule decided (allow-list mode's block-all) are reported: a program the user
//! blocked is working as asked. Any program of any user causes drops, so the rate is limited.

use crate::model::is_service_host;
use netgate_core::{is_deceptive, validate_exe_path, AppId, Cause, EventKind, LoggedEvent, Rule};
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
}

pub fn refusal(path: &str) -> Option<Refusal> {
    if path.chars().any(is_deceptive) {
        Some(Refusal::Deceptive)
    } else if is_service_host(path) {
        Some(Refusal::ServiceHost)
    } else {
        None
    }
}

/// Whether an unexpired exe rule names the program.
pub fn has_rule(rules: &[Rule], path: &str, now: u64) -> bool {
    rules.iter().any(|r| {
        !r.is_expired(now) && matches!(&r.app, AppId::Exe(p) if p.eq_ignore_ascii_case(path))
    })
}

#[derive(Debug, Default)]
pub struct Notifier {
    /// Lower-cased path to the time it was last reported.
    reported: HashMap<String, u64>,
    last: Option<u64>,
}

impl Notifier {
    /// The program to report for this event, if any. `now` is the wall clock.
    pub fn consider(&mut self, e: &LoggedEvent, rules: &[Rule], now: u64) -> Option<Blocked> {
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
        if has_rule(rules, &path, now) {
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

    #[test]
    fn only_fresh_drops_without_a_rule_are_reported() {
        let mut n = Notifier::default();
        let now = 10_000;
        for cause in [None, Some(Cause::Other), Some(Cause::Rule { id: 1 })] {
            assert_eq!(n.consider(&ev(r"C:\a.exe", cause, now), &[], now), None);
        }
        assert_eq!(n.consider(&ev(r"C:\a.exe", NO_RULE, 1), &[], now), None);
        assert_eq!(n.consider(&ev("System", NO_RULE, now), &[], now), None);
        let rule =
            crate::model::block_rule(r"c:\A.exe", netgate_core::Direction::Outbound, None, 0)
                .unwrap();
        assert_eq!(
            n.consider(&ev(r"C:\a.exe", NO_RULE, now), &[rule], now),
            None
        );
        let got = n
            .consider(&ev(r"C:\a.exe", NO_RULE, now), &[], now)
            .unwrap();
        assert_eq!((got.path.as_str(), got.remote_port), (r"C:\a.exe", 443));
    }

    #[test]
    fn the_rate_is_limited_per_program_and_overall() {
        let mut n = Notifier::default();
        let at = |n: &mut Notifier, app: &str, t: u64| {
            n.consider(&ev(app, NO_RULE, t), &[], t).is_some()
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
            refusal(r"C:\Windows\System32\svchost.exe"),
            Some(Refusal::ServiceHost)
        );
        assert_eq!(refusal("C:\\a\u{202e}.exe"), Some(Refusal::Deceptive));
        assert_eq!(refusal(r"C:\a.exe"), None);
        let mut n = Notifier::default();
        assert!(n
            .consider(&ev("C:\\a\u{202e}.exe", NO_RULE, 5), &[], 5)
            .is_some());
    }
}
