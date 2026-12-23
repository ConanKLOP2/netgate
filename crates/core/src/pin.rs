//! Pinned rules: an exe rule may name the SHA-256 of the program it trusts.
//!
//! WFP selects a program by its path, so a pin cannot make a filter follow a renamed or moved
//! file. What it does: an *allow* rule grants nothing while the file at its path is not the pinned
//! one (replaced, updated, missing, unreadable: all fail closed), and both kinds of rule report it.
//! Block filters stay installed whatever the verdict.
//!
//! Verdicts are not persisted: they are taken again after every start, and until then a pinned
//! allow rule grants nothing. The service reads files without holding the controller: for the
//! periodic check ([`Controller::pin_targets`] then [`Controller::apply_pin_result`]) and, for
//! the two requests that take a pin from a file, before they are handled
//! ([`Controller::path_to_read`]).

use crate::config::Mode;
use crate::gate::{Filters, Installed};
use crate::proto::{Controller, Enforcer, Request};
use crate::rule::{AppId, Rule, RuleAction};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Most rules named in the warning text; the full list travels in `Response::State`.
const NAMED_IN_SUMMARY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinKind {
    /// The file has other content than the pinned one.
    Changed,
    /// The file is missing or cannot be read.
    Unreadable,
    /// An allow rule whose program has not been read yet (just after a start, an `add` with a
    /// pin, an import or entering allow-list mode).
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinProblem {
    pub id: u64,
    pub kind: PinKind,
    /// The new digest, or why the file could not be read; empty when not read yet.
    pub detail: String,
    /// An allow permit that should be gone could not be withdrawn yet (retried).
    #[serde(default)]
    pub still_allowed: bool,
}

/// One file the periodic check has to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinTarget {
    pub id: u64,
    pub path: String,
    pub pin: String,
    /// The result is dropped when the rule's verdict was set or cleared in the meantime by
    /// something newer than this reading.
    pub generation: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PinState {
    /// `None` until the file was looked at; treated like a mismatch.
    problem: Option<(PinKind, String)>,
    checked: bool,
    generation: u64,
}

impl PinState {
    fn good(&self) -> bool {
        self.checked && self.problem.is_none()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Pins {
    map: HashMap<u64, PinState>,
    /// Source of [`PinState::generation`]: never goes back, so a forgotten and re-made state
    /// cannot repeat a number.
    last_generation: u64,
}

impl Pins {
    /// Whether an allow permit may be installed for this rule now.
    pub(crate) fn may_grant(&self, r: &Rule) -> bool {
        r.pin.is_none() || self.map.get(&r.id).is_some_and(PinState::good)
    }

    /// Readings of this rule's file that are under way are now stale.
    pub(crate) fn looked(&mut self, id: u64) {
        self.last_generation = self.last_generation.wrapping_add(1);
        self.map.entry(id).or_default().generation = self.last_generation;
    }

    fn generation(&self, id: u64) -> u64 {
        self.map.get(&id).map_or(0, |s| s.generation)
    }

    /// Entering allow-list mode: a permit is only given for a reading made from now on.
    pub(crate) fn forget_verdicts(&mut self, rules: &[Rule]) {
        for r in rules
            .iter()
            .filter(|r| r.pin.is_some() && r.action == RuleAction::Allow)
        {
            self.looked(r.id);
            if let Some(s) = self.map.get_mut(&r.id) {
                s.checked = false;
                s.problem = None;
            }
        }
    }

    pub(crate) fn is_good(&self, id: u64) -> bool {
        self.map.get(&id).is_some_and(PinState::good)
    }

    pub(crate) fn forget(&mut self, id: u64) {
        self.map.remove(&id);
    }

    pub(crate) fn retain(&mut self, rules: &[Rule]) {
        if self.map.is_empty() {
            return;
        }
        let ids: HashSet<u64> = rules.iter().map(|r| r.id).collect();
        self.map.retain(|id, _| ids.contains(id));
    }

    /// Records what reading the file gave. Returns a line for the log when the verdict changed.
    pub(crate) fn set_verdict(
        &mut self,
        id: u64,
        read: Result<String, String>,
        pin: &str,
    ) -> Option<String> {
        let problem = match read {
            Ok(d) if d.eq_ignore_ascii_case(pin) => None,
            Ok(d) => Some((PinKind::Changed, d)),
            Err(e) => Some((PinKind::Unreadable, e)),
        };
        let s = self.map.entry(id).or_default();
        let was_good = s.good();
        let first = !s.checked;
        let kind_changed = s.problem.as_ref().map(|p| p.0) != problem.as_ref().map(|p| p.0);
        s.checked = true;
        s.problem = problem;
        match &s.problem {
            Some((PinKind::Changed, d)) if first || kind_changed => Some(format!(
                "rule {id}: the pinned program has changed (now {d})"
            )),
            Some((PinKind::Unreadable, e)) if first || kind_changed => Some(format!(
                "rule {id}: the pinned program cannot be read ({e})"
            )),
            None if !first && !was_good => {
                Some(format!("rule {id}: the pinned program matches again"))
            }
            _ => None,
        }
    }

    pub(crate) fn problems(&self, rules: &[Rule], filters: &Filters) -> Vec<PinProblem> {
        rules
            .iter()
            .filter(|r| r.pin.is_some())
            .filter_map(|r| {
                let allow = r.action == RuleAction::Allow;
                let s = self.map.get(&r.id);
                let (kind, detail) = match s {
                    Some(s) if s.checked => s.problem.clone()?,
                    // A block rule is in force without a reading.
                    _ if allow => (PinKind::Unchecked, String::new()),
                    _ => return None,
                };
                Some(PinProblem {
                    id: r.id,
                    kind,
                    detail,
                    still_allowed: allow && filters.of(r.id) != Installed::Nothing,
                })
            })
            .collect()
    }

    /// One sentence for `status` and the warning banner.
    pub(crate) fn summary(&self, rules: &[Rule], filters: &Filters) -> Option<String> {
        let p = self.problems(rules, filters);
        if p.is_empty() {
            return None;
        }
        let mut ids: Vec<String> = p
            .iter()
            .take(NAMED_IN_SUMMARY)
            .map(|x| x.id.to_string())
            .collect();
        if p.len() > NAMED_IN_SUMMARY {
            ids.push("...".into());
        }
        let mut s = format!(
            "the pinned program of {} rule(s) changed, cannot be read or is not checked yet (rule {}): allow rules among them grant nothing, block rules may no longer cover the program",
            p.len(),
            ids.join(", ")
        );
        let stuck = p.iter().filter(|x| x.still_allowed).count();
        if stuck > 0 {
            s.push_str(&format!(
                "; {stuck} permit(s) could NOT be withdrawn yet (retrying, `netgate panic` also works)"
            ));
        }
        Some(s)
    }
}

/// Whether this request can leave a pinned rule waiting for a reading: the service wakes its
/// periodic check after it, whatever the reply. That check rests while no rule is pinned, so
/// every request that can make the first pin belongs here. No catch-all arm on purpose: a new
/// request has to be judged.
pub fn may_leave_pins_unread(req: &Request) -> bool {
    match req {
        Request::Add { .. }
        | Request::AddPinned { .. }
        | Request::Pin { .. }
        | Request::Import { .. }
        | Request::SetMode { .. } => true,
        Request::Status
        | Request::List
        | Request::Remove { .. }
        | Request::ConfirmMode
        | Request::Panic
        | Request::Events { .. }
        | Request::Stats
        | Request::StatsClear
        | Request::LogFile { .. }
        | Request::Apps
        | Request::AppsTrack { .. }
        | Request::AppsIgnore { .. }
        | Request::AppsUnignore { .. }
        | Request::AppsClear
        | Request::GroupSet { .. }
        | Request::GroupRemove { .. }
        // Only rules for every application, which cannot be pinned.
        | Request::GroupReplace { .. } => false,
    }
}

impl<E: Enforcer> Controller<E> {
    /// The files the periodic check should read (without holding the controller).
    pub fn pin_targets(&self, now: u64) -> Vec<PinTarget> {
        self.cfg
            .rules
            .iter()
            .filter(|r| !r.is_expired(now))
            .filter_map(|r| match (&r.app, &r.pin) {
                (AppId::Exe(path), Some(pin)) => Some(PinTarget {
                    id: r.id,
                    path: path.clone(),
                    pin: pin.clone(),
                    generation: self.pins.generation(r.id),
                }),
                _ => None,
            })
            .collect()
    }

    /// Whether a permit can depend on the readings: only allow-list mode has permits. In that
    /// mode every pin counts, also of a rule that is switched off now: its schedule switches it
    /// on without any request, and it is granted by its last verdict.
    ///
    /// Slow readings are safe otherwise because entering allow-list mode forgets every verdict.
    pub fn pins_gate_permits(&self) -> bool {
        self.cfg.mode == Mode::AllowList
    }

    /// Takes the result of reading one [`PinTarget`] and withdraws or restores the permit.
    /// Stale results (the rule was removed or re-pinned, or the controller read the files itself
    /// since) are dropped. Returns lines for the service log.
    pub fn apply_pin_result(
        &mut self,
        target: &PinTarget,
        read: Result<String, String>,
        now: u64,
    ) -> Vec<String> {
        let current = self
            .cfg
            .rules
            .iter()
            .any(|r| r.id == target.id && r.pin.as_deref() == Some(target.pin.as_str()));
        if !current || target.generation != self.pins.generation(target.id) {
            return Vec::new();
        }
        let mut log: Vec<String> = self
            .pins
            .set_verdict(target.id, read, &target.pin)
            .into_iter()
            .collect();
        // Before any filter changes: a drop is attributed to the filters that were in force.
        self.observe_events(now);
        log.extend(self.reconcile(target.id, now));
        log
    }

    /// Reply to a successful add: says so when the pin of the rule has not been checked.
    pub(crate) fn added_message(&self, id: u64) -> String {
        match self.cfg.rules.iter().find(|r| r.id == id) {
            Some(r) => match &r.pin {
                Some(p) if self.pins.is_good(id) => format!("rule {id} added, pinned to {p}"),
                Some(_) => format!(
                    "rule {id} added, pin not checked yet: an allow rule grants nothing until its program has been read (see `netgate list`)"
                ),
                None => format!("rule {id} added"),
            },
            None => format!("rule {id} added"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Cause, EventKind, NetEvent};
    use crate::proto::tests::{ctl, exe_rule, Fake};
    use crate::proto::{Request, Response};

    const APP: &str = r"C:\a.exe";

    fn digest(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn allow_rule(p: &str) -> Rule {
        let mut r = exe_rule(p);
        r.action = RuleAction::Allow;
        r
    }

    fn with_file(content: char) -> Controller<Fake> {
        let mut c = ctl();
        c.enforcer.files.insert(APP.into(), digest(content));
        c
    }

    fn enter(c: &mut Controller<Fake>) -> String {
        match c
            .handle(
                Request::SetMode {
                    mode: Mode::AllowList,
                    confirm: true,
                },
                0,
            )
            .0
        {
            Response::Ok { message } => {
                // The service wakes its periodic check right after this request.
                check(c, 0);
                message
            }
            other => panic!("{other:?}"),
        }
    }

    fn check(c: &mut Controller<Fake>, now: u64) -> Vec<String> {
        let mut log = Vec::new();
        for t in c.pin_targets(now) {
            let read = c.enforcer.digest(&t.path);
            log.extend(c.apply_pin_result(&t, read, now));
        }
        log
    }

    fn problems(c: &mut Controller<Fake>) -> Vec<PinProblem> {
        match c.handle(Request::List, 0).0 {
            Response::State { pin_problems, .. } => pin_problems,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_requests_that_can_make_or_need_a_reading_wake_the_check() {
        let rule = allow_rule(APP);
        for req in [
            Request::Add { rule: rule.clone() },
            Request::AddPinned { rule: rule.clone() },
            Request::Pin {
                id: 1,
                expect: None,
            },
            Request::Import {
                rules: vec![rule.clone()],
            },
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
        ] {
            assert!(may_leave_pins_unread(&req), "{req:?}");
        }
        let (path, name) = (APP.to_string(), "g".to_string());
        for req in [
            Request::Status,
            Request::List,
            Request::Remove { id: 1 },
            Request::ConfirmMode,
            Request::Panic,
            Request::Events { after: 0 },
            Request::Stats,
            Request::StatsClear,
            Request::LogFile { on: true },
            Request::Apps,
            Request::AppsTrack { on: true },
            Request::AppsIgnore { path: path.clone() },
            Request::AppsUnignore { path },
            Request::AppsClear,
            Request::GroupSet {
                name: name.clone(),
                enabled: true,
            },
            Request::GroupRemove { name: name.clone() },
            Request::GroupReplace {
                name,
                rules: Vec::new(),
            },
        ] {
            assert!(!may_leave_pins_unread(&req), "{req:?}");
        }
    }

    #[test]
    fn a_blocklist_cannot_bring_a_pin() {
        let mut c = ctl();
        let entries = ["1.2.3.4".parse().unwrap()];
        let mut rules = crate::blocklist::rules_for("bl.x", &entries);
        rules[0].pin = Some(digest('1'));
        c.handle(
            Request::GroupReplace {
                name: "bl.x".into(),
                rules,
            },
            0,
        );
        assert!(c.pin_targets(0).is_empty());
    }

    #[test]
    fn add_pinned_takes_the_digest_of_the_file() {
        let mut c = with_file('1');
        // Whatever the client put in `pin` is replaced.
        let mut r = allow_rule(APP);
        r.pin = Some(digest('f'));
        let (resp, changed) = c.handle(Request::AddPinned { rule: r }, 0);
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.cfg.rules[0].pin, Some(digest('1')));
        assert!(problems(&mut c).is_empty());
    }

    #[test]
    fn add_pinned_is_refused_without_a_file_or_for_a_service() {
        let mut c = ctl();
        let (resp, changed) = c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        assert!(!changed && matches!(resp, Response::Error { .. }));
        let mut s = allow_rule(APP);
        s.app = AppId::Service("Dnscache".into());
        let (resp, changed) = c.handle(Request::AddPinned { rule: s }, 0);
        assert!(!changed && matches!(resp, Response::Error { .. }));
        assert!(c.cfg.rules.is_empty());
    }

    #[test]
    fn a_replaced_program_loses_its_permit_and_gets_it_back() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        assert!(c.enforcer.live.contains(&1));
        c.enforcer.files.insert(APP.into(), digest('2'));
        assert_eq!(check(&mut c, 1).len(), 1);
        assert!(!c.enforcer.live.contains(&1), "permit withdrawn");
        assert_eq!(problems(&mut c)[0].kind, PinKind::Changed);
        assert!(!problems(&mut c)[0].still_allowed);
        // Quiet while nothing changes.
        assert!(check(&mut c, 2).is_empty());
        c.enforcer.files.remove(APP);
        check(&mut c, 3);
        assert_eq!(problems(&mut c)[0].kind, PinKind::Unreadable);
        c.enforcer.files.insert(APP.into(), digest('1'));
        check(&mut c, 4);
        assert!(c.enforcer.live.contains(&1), "the trusted file is back");
        assert!(problems(&mut c).is_empty());
    }

    #[test]
    fn entering_allow_list_grants_a_pinned_rule_only_after_a_new_reading() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        let old = c.pin_targets(0).remove(0);
        let (resp, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            0,
        );
        assert!(matches!(resp, Response::Ok { ref message } if message.contains("NOT granted")));
        assert!(c.enforcer.live.is_empty());
        assert_eq!(problems(&mut c)[0].kind, PinKind::Unchecked);
        // A reading that was under way before does not count.
        assert!(c.apply_pin_result(&old, Ok(digest('1')), 0).is_empty());
        assert!(c.enforcer.live.is_empty());
        check(&mut c, 0);
        assert!(c.enforcer.live.contains(&1));
        assert!(problems(&mut c).is_empty());
    }

    #[test]
    fn a_pin_request_does_not_drop_the_readings_of_other_rules() {
        let mut c = with_file('1');
        c.enforcer.files.insert(r"C:\b.exe".into(), digest('5'));
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        let other = c.pin_targets(0).remove(0);
        c.handle(
            Request::AddPinned {
                rule: allow_rule(r"C:\b.exe"),
            },
            0,
        );
        let log = c.apply_pin_result(&other, Ok(digest('2')), 0);
        assert_eq!(log.len(), 1, "{log:?}");
    }

    #[test]
    fn a_changed_program_is_not_granted_when_allow_list_starts() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        c.enforcer.files.insert(APP.into(), digest('2'));
        check(&mut c, 0);
        let message = enter(&mut c);
        assert!(message.contains("NOT granted"), "{message}");
        assert!(c.enforcer.live.is_empty());
        assert_eq!(problems(&mut c)[0].kind, PinKind::Changed);
        let (resp, _) = c.handle(Request::Status, 0);
        assert!(matches!(resp, Response::Ok { ref message } if message.contains("pinned program")));
    }

    #[test]
    fn a_pin_sent_by_a_client_grants_nothing_before_the_file_was_read() {
        let mut c = with_file('1');
        enter(&mut c);
        let mut r = allow_rule(APP);
        r.pin = Some(digest('9'));
        let (resp, changed) = c.handle(Request::Add { rule: r.clone() }, 0);
        assert!(changed);
        assert!(
            matches!(resp, Response::Ok { ref message } if message.contains("not checked yet"))
        );
        assert!(c.enforcer.live.is_empty());
        check(&mut c, 1);
        assert!(c.enforcer.live.is_empty(), "another file");
        // The right pin is granted by the check, not before.
        r.pin = Some(digest('1'));
        c.handle(Request::Add { rule: r }, 2);
        assert!(c.enforcer.live.is_empty());
        check(&mut c, 3);
        assert_eq!(c.enforcer.live.iter().copied().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn pin_accepts_the_new_file() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.files.insert(APP.into(), digest('2'));
        check(&mut c, 1);
        let (resp, changed) = c.handle(
            Request::Pin {
                id: 1,
                expect: None,
            },
            2,
        );
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.cfg.rules[0].pin, Some(digest('2')));
        assert!(c.enforcer.live.contains(&1));
        assert!(problems(&mut c).is_empty());
    }

    #[test]
    fn pin_with_an_expected_digest_refuses_a_file_that_moved_on() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.files.insert(APP.into(), digest('3'));
        let (resp, changed) = c.handle(
            Request::Pin {
                id: 1,
                expect: Some(digest('2')),
            },
            1,
        );
        assert!(
            !changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        assert_eq!(c.cfg.rules[0].pin, Some(digest('1')));
        let (resp, changed) = c.handle(
            Request::Pin {
                id: 1,
                expect: Some(digest('3').to_ascii_uppercase()),
            },
            1,
        );
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
    }

    #[test]
    fn pinning_a_granted_rule_keeps_its_permit_until_the_file_changes() {
        let mut c = with_file('1');
        c.handle(
            Request::Add {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        let (resp, _) = c.handle(
            Request::Pin {
                id: 1,
                expect: None,
            },
            0,
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert!(c.enforcer.live.contains(&1));
        c.enforcer.files.insert(APP.into(), digest('2'));
        check(&mut c, 1);
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn a_permit_that_cannot_be_withdrawn_is_reported_and_retried() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.files.insert(APP.into(), digest('2'));
        c.enforcer.fail_unblock = true;
        let log = check(&mut c, 1);
        assert!(
            log.iter().any(|l| l.contains("could not withdraw")),
            "{log:?}"
        );
        assert!(problems(&mut c)[0].still_allowed);
        c.enforcer.fail_unblock = false;
        check(&mut c, 2);
        assert!(c.enforcer.live.is_empty());
        assert!(!problems(&mut c)[0].still_allowed);
    }

    #[test]
    fn a_bad_pin_needs_the_timer_only_until_its_permit_is_gone() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        assert!(!c.needs_timer(0), "block-list mode");
        enter(&mut c);
        c.handle(Request::ConfirmMode, 0);
        assert!(!c.needs_timer(0), "granted");
        c.enforcer.files.insert(APP.into(), digest('2'));
        c.enforcer.fail_unblock = true;
        check(&mut c, 1);
        assert!(c.needs_timer(1), "the permit is still there");
        c.enforcer.fail_unblock = false;
        c.tick(2);
        assert!(c.enforcer.live.is_empty());
        assert!(!c.needs_timer(2), "withdrawn, the file is still wrong");
    }

    #[test]
    fn drops_are_attributed_before_a_pin_result_changes_the_filters() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.origins.insert(10, Cause::Rule { id: 1 });
        c.enforcer.forget_origins_on_unblock = true;
        c.events.lock().unwrap().push(NetEvent {
            time: 1,
            kind: EventKind::Drop,
            app: Some(APP.into()),
            protocol: 6,
            remote: None,
            remote_port: 443,
            local_port: 1,
            filter_id: Some(10),
        });
        let t = c.pin_targets(1).remove(0);
        c.apply_pin_result(&t, Ok(digest('2')), 1);
        assert!(c.enforcer.live.is_empty() && c.enforcer.origins.is_empty());
        let Response::Events { events } = c.handle(Request::Events { after: 0 }, 2).0 else {
            panic!()
        };
        assert_eq!(events[0].cause, Some(Cause::Rule { id: 1 }));
    }

    #[test]
    fn a_block_rule_stays_enforced_whatever_the_file_does() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: exe_rule(APP),
            },
            0,
        );
        c.enforcer.files.remove(APP);
        check(&mut c, 1);
        assert!(c.enforcer.live.contains(&1));
        assert_eq!(problems(&mut c).len(), 1);
    }

    #[test]
    fn a_result_older_than_the_controllers_own_look_is_dropped() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.files.insert(APP.into(), digest('2'));
        check(&mut c, 0);
        // The periodic check read the restored file; before its answer arrives the file changes
        // again and a `pin` that expects something else reads it. The older "good" answer must
        // not grant a permit.
        let old = c.pin_targets(0).remove(0);
        c.enforcer.files.insert(APP.into(), digest('3'));
        let (resp, changed) = c.handle(
            Request::Pin {
                id: 1,
                expect: Some(digest('2')),
            },
            1,
        );
        assert!(
            !changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        assert!(c.apply_pin_result(&old, Ok(digest('1')), 1).is_empty());
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn a_refused_pin_withdraws_the_permit_of_the_changed_file_at_once() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.enforcer.files.remove(APP);
        let (resp, _) = c.handle(
            Request::Pin {
                id: 1,
                expect: None,
            },
            1,
        );
        assert!(matches!(resp, Response::Error { .. }));
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn only_the_two_pin_requests_name_a_file_to_read() {
        let mut c = with_file('1');
        let mut r = allow_rule("c:/a.exe");
        r.pin = Some("junk".into());
        let add = Request::AddPinned { rule: r };
        assert_eq!(c.path_to_read(&add).as_deref(), Some(r"C:\a.exe"));
        c.handle(
            Request::Add {
                rule: allow_rule(APP),
            },
            0,
        );
        let pin = Request::Pin {
            id: 1,
            expect: None,
        };
        assert_eq!(c.path_to_read(&pin).as_deref(), Some(APP));
        assert_eq!(c.path_to_read(&Request::Status), None);
        assert_eq!(
            c.path_to_read(&Request::Add {
                rule: allow_rule(APP)
            }),
            None
        );
    }

    #[test]
    fn a_result_for_a_removed_or_repinned_rule_is_ignored() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        let mut t = c.pin_targets(0).remove(0);
        t.pin = digest('7');
        assert!(c.apply_pin_result(&t, Err("x".into()), 0).is_empty());
        c.handle(Request::Remove { id: 1 }, 0);
        t.pin = digest('1');
        assert!(c.apply_pin_result(&t, Err("x".into()), 0).is_empty());
        assert!(c.pin_targets(0).is_empty());
    }

    #[test]
    fn startup_in_allow_list_mode_grants_pinned_rules_only_after_the_first_check() {
        let mut c = with_file('2');
        let mut r = allow_rule(APP);
        r.pin = Some(digest('1'));
        c.cfg.add(r).unwrap();
        c.cfg.mode = Mode::AllowList;
        c.cfg.allow_list_at_start = true;
        assert!(c.startup(0).is_empty());
        assert!(c.enforcer.live.is_empty());
        assert!(check(&mut c, 0).iter().any(|w| w.contains("changed")));
        assert!(c.enforcer.live.is_empty());
        c.enforcer.files.insert(APP.into(), digest('1'));
        check(&mut c, 1);
        assert!(c.enforcer.live.contains(&1));
    }

    #[test]
    fn permits_depend_on_pins_in_allow_list_mode_only() {
        let mut c = with_file('1');
        let mut r = allow_rule(APP);
        r.group = Some("g".into());
        c.handle(Request::AddPinned { rule: r }, 0);
        assert!(!c.pins_gate_permits());
        enter(&mut c);
        assert!(c.pins_gate_permits());
        // Switched off: it can come back without a new reading.
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        assert!(c.pins_gate_permits());
        c.handle(
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
            0,
        );
        assert!(!c.pins_gate_permits());
    }

    #[test]
    fn leaving_allow_list_forgets_the_permits() {
        let mut c = with_file('1');
        c.handle(
            Request::AddPinned {
                rule: allow_rule(APP),
            },
            0,
        );
        enter(&mut c);
        c.handle(
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
            0,
        );
        // Nothing to do in block-list mode, and no permit appears.
        check(&mut c, 1);
        assert!(c.enforcer.live.is_empty());
        enter(&mut c);
        assert!(c.enforcer.live.contains(&1));
    }

    #[test]
    fn retaining_drops_only_the_verdicts_of_rules_that_are_gone() {
        let mut p = Pins::default();
        p.retain(&[]);
        for id in 1..=3 {
            p.set_verdict(id, Ok(digest('1')), &digest('1'));
        }
        let mut kept = allow_rule(APP);
        kept.id = 2;
        p.retain(&[kept]);
        assert_eq!(p.map.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(p.is_good(2));
        p.retain(&[]);
        assert!(p.map.is_empty());
    }

    #[test]
    fn at_most_max_pinned_rules() {
        let mut c = with_file('1');
        for _ in 0..crate::config::MAX_PINNED {
            let (r, _) = c.handle(
                Request::AddPinned {
                    rule: exe_rule(APP),
                },
                0,
            );
            assert!(matches!(r, Response::Ok { .. }));
        }
        let (r, _) = c.handle(
            Request::AddPinned {
                rule: exe_rule(APP),
            },
            0,
        );
        assert!(matches!(r, Response::Error { .. }));
    }
}
