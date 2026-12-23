//! Which rules should have filters right now, and bringing the system in line with that.
//!
//! Most rules have their filters from the moment they are added. A *managed* rule's filters come
//! and go while it exists: it has a schedule, belongs to a group (which can be switched off), or
//! is a pinned allow rule. For those the controller remembers what is installed and
//! [`Controller::reconcile`] adds or removes filters; a failure is kept and retried.

use crate::blocklist::{covers_too_much, ListError, GROUP_PREFIX};
use crate::config::{address_count, Mode, MAX_DISABLED_GROUPS, MAX_TOTAL_ADDRS};
use crate::proto::{Controller, Enforcer, Response};
use crate::rule::{valid_group, AppId, Rule, RuleAction};
use crate::transfer::MAX_RULES;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Longest pause between two tries to install the filters of a rule that keeps failing.
const MAX_BACKOFF_SECS: u64 = 60;
/// Most failed installations in one round: each can take as long as a path that does not answer,
/// while `panic` and the revert timer wait for the controller.
const FAILURES_PER_ROUND: usize = 3;
/// Most rules named in the warning text.
const NAMED_IN_SUMMARY: usize = 8;

/// What is installed for a managed rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Installed {
    #[default]
    Nothing,
    Filters,
    /// A change failed: some filters may be live. Rebuilt from nothing before they count.
    Unsure,
}

#[derive(Debug, Default)]
pub(crate) struct Filters {
    state: HashMap<u64, Installed>,
    /// Rules whose last change failed, with the reason.
    failed: BTreeMap<u64, String>,
    /// For rules whose installation failed: when to try again, and the pause used.
    wait: HashMap<u64, (u64, u64)>,
}

impl Filters {
    pub(crate) fn of(&self, id: u64) -> Installed {
        self.state.get(&id).copied().unwrap_or_default()
    }

    pub(crate) fn set(&mut self, id: u64, s: Installed) {
        self.state.insert(id, s);
        if s != Installed::Unsure {
            self.failed.remove(&id);
            self.wait.remove(&id);
        }
    }

    /// A delete of the rule's filters failed part way: whatever is left has to be rebuilt.
    pub(crate) fn damaged(&mut self, id: u64, why: &str) {
        self.fail(id, format!("rule {id}: {why}"));
    }

    fn install_failed(&mut self, id: u64, why: String, now: u64) {
        let pause = self
            .wait
            .get(&id)
            .map_or(1, |(_, p)| p.saturating_mul(2).min(MAX_BACKOFF_SECS));
        self.wait.insert(id, (now.saturating_add(pause), pause));
        self.fail(id, why);
    }

    fn waiting(&self, id: u64, now: u64) -> bool {
        self.wait.get(&id).is_some_and(|(at, _)| now < *at)
    }

    /// When the rule's installation is due (0 = it has not failed).
    fn due_since(&self, id: u64) -> u64 {
        self.wait.get(&id).map_or(0, |(at, _)| *at)
    }

    /// The user asked for something: try at once.
    pub(crate) fn try_now(&mut self, id: u64) {
        self.wait.remove(&id);
    }

    /// Whether a change of filters failed and is still to be tried again.
    fn unsettled(&self) -> bool {
        !self.failed.is_empty() || !self.wait.is_empty()
    }

    fn fail(&mut self, id: u64, why: String) {
        self.state.insert(id, Installed::Unsure);
        self.failed.insert(id, why);
    }

    /// Allow-list mode was left: no allow filter exists any more.
    pub(crate) fn permits_gone(&mut self, rules: &[Rule]) {
        for r in rules.iter().filter(|r| r.action == RuleAction::Allow) {
            if self.state.contains_key(&r.id) {
                self.set(r.id, Installed::Nothing);
            }
        }
    }

    pub(crate) fn forget(&mut self, id: u64) {
        self.state.remove(&id);
        self.failed.remove(&id);
        self.wait.remove(&id);
    }

    pub(crate) fn retain(&mut self, rules: &[Rule]) {
        if self.state.is_empty() && self.failed.is_empty() && self.wait.is_empty() {
            return;
        }
        let ids: HashSet<u64> = rules.iter().map(|r| r.id).collect();
        self.state.retain(|id, _| ids.contains(id));
        self.failed.retain(|id, _| ids.contains(id));
        self.wait.retain(|id, _| ids.contains(id));
    }

    pub(crate) fn summary(&self) -> Option<String> {
        if self.failed.is_empty() {
            return None;
        }
        let mut ids: Vec<String> = self
            .failed
            .keys()
            .take(NAMED_IN_SUMMARY)
            .map(ToString::to_string)
            .collect();
        if self.failed.len() > NAMED_IN_SUMMARY {
            ids.push("...".into());
        }
        let first = self.failed.values().next().cloned().unwrap_or_default();
        Some(format!(
            "{} rule(s) could not be put in or out of force (rule {}): {first}; retrying, `netgate panic` also works",
            self.failed.len(),
            ids.join(", ")
        ))
    }
}

pub(crate) fn managed(r: &Rule) -> bool {
    r.schedule.is_some() || r.group.is_some() || (r.pin.is_some() && r.action == RuleAction::Allow)
}

impl<E: Enforcer> Controller<E> {
    /// Sets the wall clock schedules are judged by. Without it the time of the request is used.
    pub fn set_wall_clock(&mut self, unix: u64) {
        self.wall = Some(unix);
    }

    /// Whether the rule's schedule and group let it be in force now.
    pub(crate) fn switched_on(&self, r: &Rule, now: u64) -> bool {
        let in_window = r
            .schedule
            .is_none_or(|s| s.active_at(self.wall.unwrap_or(now)));
        let group_on = r
            .group
            .as_ref()
            .is_none_or(|g| !self.cfg.is_group_disabled(g));
        in_window && group_on
    }

    /// Whether the rule should have filters now.
    pub(crate) fn wanted(&self, r: &Rule, now: u64) -> bool {
        !r.is_expired(now)
            && self.switched_on(r, now)
            && (r.action == RuleAction::Block
                || (self.cfg.mode == Mode::AllowList && self.pins.may_grant(r)))
    }

    /// Whether [`Self::tick`] has to run every second: something ends, opens, is retried or waits
    /// to be written. While this is false only a request, a pin result or new network events can
    /// give the timer work, and whoever brings those wakes it.
    ///
    /// Anything with a time counts from the start, however far off it is: a long sleep towards a
    /// deadline would be stretched by a suspend, and a permit would outlive its end.
    pub fn needs_timer(&self, now: u64) -> bool {
        self.pending_secs_left(now).is_some()
            || self.panic_unfinished()
            || self.cfg.log_to_file
            || self.journal.is_waiting()
            || self.apps.tracking()
            || self.apps.is_dirty()
            || self.filters.unsettled()
            || self.cfg.rules.iter().any(|r| {
                r.expires_at.is_some()
                    || r.schedule.is_some()
                    || match self.filters.of(r.id) {
                        Installed::Unsure => true,
                        have => managed(r) && (have == Installed::Filters) != self.wanted(r, now),
                    }
            })
    }

    /// Ids of stored rules that are off because of their schedule or group.
    pub(crate) fn switched_off(&self, now: u64) -> Vec<u64> {
        self.cfg
            .rules
            .iter()
            .filter(|r| !self.switched_on(r, now))
            .map(|r| r.id)
            .collect()
    }

    /// Brings the filters of one managed rule in line with [`Self::wanted`]. Returns why that
    /// failed, if it did (the next round retries).
    pub(crate) fn reconcile(&mut self, id: u64, now: u64) -> Option<String> {
        let rule = self
            .cfg
            .rules
            .iter()
            .find(|r| r.id == id && (managed(r) || self.filters.of(id) == Installed::Unsure))?
            .clone();
        // An expired rule belongs to `tick`.
        if rule.is_expired(now) {
            return None;
        }
        let have = self.filters.of(id);
        if !self.wanted(&rule, now) {
            if have == Installed::Nothing {
                return None;
            }
            return match self.enforcer.unblock(id) {
                Ok(()) => {
                    self.filters.set(id, Installed::Nothing);
                    None
                }
                Err(e) => {
                    let why = format!("rule {id}: could not withdraw its filters: {e}");
                    self.filters.fail(id, why.clone());
                    Some(why)
                }
            };
        }
        if have == Installed::Filters {
            return None;
        }
        if let Some(why) = self.refusal(&rule, now) {
            return Some(why);
        }
        if self.filters.waiting(id, now) {
            return None;
        }
        // Start from nothing: a failed change may have left some of the filters.
        let done = self.enforcer.unblock(id).and_then(|()| match rule.action {
            RuleAction::Block => self.enforcer.block(&rule),
            RuleAction::Allow => self.enforcer.allow(&rule),
        });
        match done {
            Ok(()) => {
                self.filters.set(id, Installed::Filters);
                None
            }
            Err(e) => {
                let why = format!("rule {id}: could not install its filters: {e}");
                self.filters.install_failed(id, why.clone(), now);
                Some(why)
            }
        }
    }

    /// Reconciles every rule whose filters differ from what is wanted. Returns the failures.
    ///
    /// Withdrawals all run first: they touch no path, and a filter that should be gone must not
    /// queue behind installations. Only failed installations count against the round's limit,
    /// and the one that has been due longest goes first, so that none is starved.
    pub(crate) fn reconcile_all(&mut self, now: u64) -> Vec<String> {
        // One pass over the rules; only those with something to do are looked at again.
        let mut withdraw = Vec::new();
        let mut install = Vec::new();
        for r in &self.cfg.rules {
            let have = self.filters.of(r.id);
            if have != Installed::Unsure && !managed(r) {
                continue;
            }
            if r.is_expired(now) {
                continue;
            }
            if !self.wanted(r, now) {
                if have != Installed::Nothing {
                    withdraw.push(r.id);
                }
            } else if have != Installed::Filters
                && !self.filters.waiting(r.id, now)
                && self.refusal(r, now).is_none()
            {
                install.push(r.id);
            }
        }
        let mut failures: Vec<String> = withdraw
            .into_iter()
            .filter_map(|id| self.reconcile(id, now))
            .collect();
        install.sort_by_key(|id| self.filters.due_since(*id));
        let mut failed = 0;
        for id in install {
            if let Some(f) = self.reconcile(id, now) {
                failures.push(f);
                failed += 1;
                if failed >= FAILURES_PER_ROUND {
                    break;
                }
            }
        }
        failures
    }

    /// Why a wanted rule may not be installed at the moment.
    fn refusal(&self, rule: &Rule, now: u64) -> Option<String> {
        // Never add permits while allow-list mode is on its way out, and nothing at all while a
        // panic that did not finish waits to be run again.
        if rule.action == RuleAction::Allow && self.pending_secs_left(now) == Some(0) {
            return Some(format!(
                "rule {}: not granted, allow-list mode is reverting",
                rule.id
            ));
        }
        self.panic_unfinished().then(|| {
            format!(
                "rule {}: not installed, the last panic did not finish",
                rule.id
            )
        })
    }

    /// Allow-list filters were just installed for `granted`.
    pub(crate) fn mark_entered(&mut self, granted: &[Rule]) {
        for r in granted.iter().filter(|r| managed(r)) {
            self.filters.set(r.id, Installed::Filters);
        }
    }

    /// `GroupSet`: switch every rule of a group on or off.
    pub(crate) fn group_set(&mut self, name: &str, enabled: bool, now: u64) -> (Response, bool) {
        let members: Vec<u64> = self.cfg.group_members(name);
        if members.is_empty() {
            return (Response::err(format!("no rule is in group {name}")), false);
        }
        let was = self.cfg.is_group_disabled(name);
        if enabled {
            self.cfg
                .disabled_groups
                .retain(|g| !g.eq_ignore_ascii_case(name));
        } else if !was {
            if self.cfg.disabled_groups.len() >= MAX_DISABLED_GROUPS {
                return (
                    Response::err(format!(
                        "at most {MAX_DISABLED_GROUPS} groups can be switched off"
                    )),
                    false,
                );
            }
            self.cfg.disabled_groups.push(name.to_string());
        }
        let failures: Vec<String> = members
            .iter()
            .filter_map(|id| {
                self.filters.try_now(*id);
                self.reconcile(*id, now)
            })
            .collect();
        let word = if enabled { "on" } else { "off" };
        let message = format!("group {name} {word}: {} rule(s)", members.len());
        match failures.first() {
            Some(f) => (Response::err(format!("{message}; {f}")), was == enabled),
            None => (Response::ok(message), was == enabled),
        }
    }

    /// `GroupReplace`: see the request.
    pub(crate) fn group_replace(
        &mut self,
        name: &str,
        rules: Vec<Rule>,
        now: u64,
    ) -> (Response, bool) {
        if let Err(why) = self.check_replacement(name, &rules) {
            return (Response::err(why), false);
        }
        let old = self.cfg.group_members(name);
        let saved_next_id = self.cfg.next_id;
        let mut added = Vec::new();
        for rule in rules {
            match self.add_rule(rule, false, now) {
                Ok(id) => added.push(id),
                Err(e) => {
                    // Their drops are told apart while their filters are still known.
                    self.observe_events(now);
                    let (stuck, _) = self.drop_rules(&added);
                    if stuck == 0 {
                        self.cfg.next_id = saved_next_id;
                    }
                    let left = if stuck == 0 {
                        "nothing was changed".to_string()
                    } else {
                        format!("{stuck} new rule(s) could not be removed again and stay")
                    };
                    return (
                        Response::err(format!("group {name} not replaced: {e}; {left}")),
                        stuck > 0,
                    );
                }
            }
        }
        self.observe_events(now);
        let (stuck, _) = self.drop_rules(&old);
        self.cfg.prune_groups();
        let message = format!(
            "group {name} replaced: {} rule(s), {} old one(s) removed",
            added.len(),
            old.len() - stuck
        );
        if stuck > 0 {
            return (
                Response::err(format!(
                    "{message}; {stuck} old rule(s) could NOT be removed (try again)"
                )),
                true,
            );
        }
        (Response::ok(message), true)
    }

    fn check_replacement(&self, name: &str, rules: &[Rule]) -> Result<(), String> {
        if !name.starts_with(GROUP_PREFIX) || !valid_group(name) {
            return Err(format!(
                "a blocklist group is called {GROUP_PREFIX}<name> (letters, digits, . _ -)"
            ));
        }
        if rules.is_empty() {
            return Err("no rules given: use group remove to drop a list".into());
        }
        if self.cfg.rules.len().saturating_add(rules.len()) > MAX_RULES {
            return Err(format!(
                "at most {MAX_RULES} rules, counting old and new while the list is replaced"
            ));
        }
        let ours = |r: &Rule| {
            matches!(r.app, AppId::Any)
                && r.group
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(name))
        };
        if !rules.iter().all(|r| ours(r) && r.expires_at.is_none()) {
            return Err("every rule of a blocklist blocks addresses for every application, in that group, without an end".into());
        }
        let members = self.cfg.group_members(name);
        if !self
            .cfg
            .rules
            .iter()
            .filter(|r| members.contains(&r.id))
            .all(|r| matches!(r.app, AppId::Any))
        {
            return Err(format!(
                "group {name} holds other rules too: it is not replaced"
            ));
        }
        let others = self.cfg.rules.iter().filter(|r| !members.contains(&r.id));
        if address_count(others).saturating_add(address_count(rules)) > MAX_TOTAL_ADDRS {
            return Err(format!(
                "the rules may name at most {MAX_TOTAL_ADDRS} addresses together: this list does not fit"
            ));
        }
        if covers_too_much(rules.iter().flat_map(|r| &r.scope.remote_addr)) {
            return Err(ListError::CoversTooMuch.to_string());
        }
        Ok(())
    }

    /// Removes rules, filters first. Returns how many stay because a delete failed, and the
    /// last of those failures.
    fn drop_rules(&mut self, ids: &[u64]) -> (usize, Option<String>) {
        let mut stuck = 0;
        let mut last = None;
        for id in ids {
            match self.enforcer.unblock(*id) {
                Ok(()) => {
                    let _ = self.cfg.remove(*id);
                    self.pins.forget(*id);
                    self.filters.forget(*id);
                }
                Err(e) => {
                    self.filters
                        .damaged(*id, &format!("could not delete its filters: {e}"));
                    stuck += 1;
                    last = Some(format!("rule {id}: {e}"));
                }
            }
        }
        (stuck, last)
    }

    /// `GroupRemove`: remove every rule of a group; one whose filters stay is kept.
    pub(crate) fn group_remove(&mut self, name: &str) -> (Response, bool) {
        let members = self.cfg.group_members(name);
        if members.is_empty() {
            return (Response::err(format!("no rule is in group {name}")), false);
        }
        let (stuck, kept) = self.drop_rules(&members);
        let removed = members.len() - stuck;
        self.cfg.prune_groups();
        let message = format!("group {name}: {removed} rule(s) removed");
        match kept {
            Some(k) => (
                Response::err(format!(
                    "{message}, {stuck} NOT removed, their filters could not be deleted (try again): {k}"
                )),
                removed > 0,
            ),
            None => (Response::ok(message), true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::tests::{ctl, exe_rule, Fake};
    use crate::proto::Request;
    use crate::schedule::Schedule;

    /// Monday 2026-11-30 00:00 UTC.
    const MONDAY: u64 = 1_795_996_800;

    fn hours(h: &str) -> Schedule {
        let (start, end) = Schedule::parse_hours(h).unwrap();
        Schedule {
            days: crate::schedule::ALL_DAYS,
            start,
            end,
            utc_offset: 0,
        }
    }

    fn scheduled(action: RuleAction) -> Rule {
        let mut r = exe_rule(r"C:\a.exe");
        r.action = action;
        r.schedule = Some(hours("08:00-09:00"));
        r
    }

    fn grouped(p: &str, g: &str) -> Rule {
        let mut r = exe_rule(p);
        r.group = Some(g.into());
        r
    }

    fn add(c: &mut Controller<Fake>, r: Rule, now: u64) {
        let (resp, _) = c.handle(Request::Add { rule: r }, now);
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
    }

    fn enter(c: &mut Controller<Fake>, now: u64) {
        let (resp, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            now,
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        c.handle(Request::ConfirmMode, now);
    }

    #[test]
    fn nothing_needs_the_timer_with_plain_rules() {
        let mut c = ctl();
        assert!(!c.needs_timer(0), "the default config");
        add(&mut c, exe_rule(r"C:\a.exe"), 0);
        add(&mut c, grouped(r"C:\b.exe", "g"), 0);
        assert!(!c.needs_timer(0));
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        assert!(!c.needs_timer(0), "switched off and withdrawn");
    }

    #[test]
    fn an_unconfirmed_allow_list_needs_the_timer() {
        let mut c = ctl();
        let start = Request::SetMode {
            mode: Mode::AllowList,
            confirm: true,
        };
        c.handle(start.clone(), 0);
        assert!(c.needs_timer(0) && c.needs_timer(1_000), "also when due");
        c.handle(Request::ConfirmMode, 1);
        assert!(!c.needs_timer(1), "confirmed");
        c.handle(
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
            2,
        );
        c.handle(start, 3);
        assert!(c.needs_timer(3));
        c.tick(1_000);
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.needs_timer(1_000), "reverted");
    }

    #[test]
    fn a_failed_panic_needs_the_timer() {
        for allow_list in [false, true] {
            let mut c = ctl();
            if allow_list {
                enter(&mut c, 0);
            }
            c.enforcer.fail_panic = true;
            c.handle(Request::Panic, 1);
            assert!(c.needs_timer(1));
            c.enforcer.fail_panic = false;
            c.handle(Request::Panic, 2);
            assert!(!c.needs_timer(2));
        }
    }

    #[test]
    fn the_log_file_needs_the_timer_until_its_last_line_is_taken() {
        let mut c = ctl();
        c.handle(Request::LogFile { on: true }, 0);
        c.journal.take(0);
        assert!(c.needs_timer(0), "on, although no line waits");
        c.handle(Request::LogFile { on: false }, 1);
        assert!(c.needs_timer(1), "its last line waits");
        c.journal.take(1);
        assert!(!c.needs_timer(1));
        c.journal.unwritten("a line\n");
        assert!(c.needs_timer(1), "a lost line is reported");
        c.journal.take(2);
        assert!(!c.needs_timer(2));
    }

    #[test]
    fn tracking_and_an_unsaved_program_list_need_the_timer() {
        let mut c = ctl();
        c.handle(Request::AppsTrack { on: true }, 0);
        assert!(c.apps.take_save(0).is_some());
        assert!(c.needs_timer(0), "on, although all is saved");
        c.handle(Request::AppsTrack { on: false }, 1);
        assert!(c.needs_timer(1), "not saved yet");
        assert!(c.apps.take_save(1).is_some());
        assert!(!c.needs_timer(1));
        c.apps.save_failed();
        assert!(c.needs_timer(2), "the save is retried");
    }

    #[test]
    fn a_rule_with_an_end_or_a_schedule_always_needs_the_timer() {
        let mut ends = exe_rule(r"C:\a.exe");
        ends.expires_at = Some(MONDAY + 1_000_000);
        for rule in [
            ends,
            scheduled(RuleAction::Block),
            scheduled(RuleAction::Allow),
        ] {
            let mut c = ctl();
            add(&mut c, rule, MONDAY);
            assert!(c.needs_timer(MONDAY), "however far off");
            c.handle(Request::Remove { id: 1 }, MONDAY);
            assert!(!c.needs_timer(MONDAY));
        }
    }

    #[test]
    fn a_failed_change_of_filters_needs_the_timer_until_it_is_done() {
        // Refused by `remove`, which reports no change of the config.
        let mut c = ctl();
        add(&mut c, exe_rule(r"C:\a.exe"), 0);
        c.enforcer.fail_unblock = true;
        let (_, changed) = c.handle(Request::Remove { id: 1 }, 0);
        assert!(!changed && c.needs_timer(0));
        c.enforcer.fail_unblock = false;
        c.tick(1);
        assert!(!c.needs_timer(1));
        // An installation that waits for its next try.
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        let set = |enabled| Request::GroupSet {
            name: "g".into(),
            enabled,
        };
        c.handle(set(false), 0);
        c.enforcer.fail_block = true;
        c.handle(set(true), 0);
        assert!(c.needs_timer(0));
        c.enforcer.fail_block = false;
        c.tick(100);
        assert!(c.enforcer.live.contains(&1));
        assert!(!c.needs_timer(100));
    }

    #[test]
    fn a_managed_rule_that_is_not_what_it_should_be_needs_the_timer() {
        // As after a start at which its installation failed: no failure is recorded.
        let mut c = stored(vec![grouped(r"C:\a.exe", "g")]);
        assert!(c.needs_timer(0), "wanted, not installed");
        c.tick(0);
        assert!(!c.needs_timer(0));
        c.cfg.disabled_groups.push("g".into());
        assert!(c.needs_timer(0), "installed, not wanted");
        c.tick(1);
        assert!(!c.needs_timer(1));
        // A rebuild that is due, whatever kind of rule it is.
        let mut c = stored(vec![exe_rule(r"C:\a.exe")]);
        assert!(!c.needs_timer(0));
        c.filters.state.insert(1, Installed::Unsure);
        assert!(c.needs_timer(0));
    }

    #[test]
    fn a_scheduled_block_rule_comes_and_goes() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Block), MONDAY);
        assert!(c.enforcer.live.is_empty());
        c.tick(MONDAY + 8 * 3600);
        assert!(c.enforcer.live.contains(&1));
        c.tick(MONDAY + 9 * 3600);
        assert!(c.enforcer.live.is_empty());
        c.tick(MONDAY + 86_400 + 8 * 3600 + 60);
        assert!(c.enforcer.live.contains(&1), "the next day again");
    }

    #[test]
    fn the_wall_clock_decides_the_window_when_set() {
        let mut c = ctl();
        c.set_wall_clock(MONDAY + 8 * 3600);
        add(&mut c, scheduled(RuleAction::Block), 5);
        assert!(c.enforcer.live.contains(&1));
        c.set_wall_clock(MONDAY + 10 * 3600);
        c.tick(6);
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn a_scheduled_allow_rule_grants_only_in_its_window_and_in_allow_list_mode() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Allow), MONDAY);
        c.tick(MONDAY + 8 * 3600);
        assert!(c.enforcer.live.is_empty(), "block-list mode");
        enter(&mut c, MONDAY + 8 * 3600);
        assert!(c.enforcer.live.contains(&1));
        c.tick(MONDAY + 9 * 3600);
        assert!(!c.enforcer.live.contains(&1));
        c.tick(MONDAY + 86_400 + 8 * 3600);
        assert!(c.enforcer.live.contains(&1));
        c.handle(
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
            MONDAY + 86_400 + 8 * 3600,
        );
        c.tick(MONDAY + 86_400 + 8 * 3600 + 1);
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn entering_allow_list_outside_the_window_grants_nothing() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Allow), MONDAY);
        enter(&mut c, MONDAY);
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn a_group_switches_its_rules_off_and_on() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "games"), 0);
        add(&mut c, grouped(r"C:\b.exe", "Games"), 0);
        add(&mut c, exe_rule(r"C:\c.exe"), 0);
        let (resp, changed) = c.handle(
            Request::GroupSet {
                name: "GAMES".into(),
                enabled: false,
            },
            1,
        );
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.enforcer.live.iter().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(c.switched_off(1), vec![1, 2]);
        // A rule added to a switched-off group is stored, not installed.
        add(&mut c, grouped(r"C:\d.exe", "games"), 2);
        assert!(!c.enforcer.live.contains(&4));
        c.handle(
            Request::GroupSet {
                name: "games".into(),
                enabled: true,
            },
            3,
        );
        assert_eq!(c.enforcer.live.len(), 4);
        assert!(c.cfg.disabled_groups.is_empty());
    }

    #[test]
    fn an_unknown_group_is_refused() {
        let mut c = ctl();
        let (resp, changed) = c.handle(
            Request::GroupSet {
                name: "x".into(),
                enabled: false,
            },
            0,
        );
        assert!(!changed && matches!(resp, Response::Error { .. }));
        let (resp, _) = c.handle(Request::GroupRemove { name: "x".into() }, 0);
        assert!(matches!(resp, Response::Error { .. }));
    }

    #[test]
    fn removing_a_group_removes_its_rules_and_forgets_the_switch() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        add(&mut c, exe_rule(r"C:\c.exe"), 0);
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        let (resp, changed) = c.handle(Request::GroupRemove { name: "g".into() }, 0);
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.cfg.rules.len(), 1);
        assert!(c.cfg.disabled_groups.is_empty());
    }

    #[test]
    fn removing_the_last_rule_of_a_group_forgets_the_switch() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        c.handle(Request::Remove { id: 1 }, 0);
        c.tick(1);
        assert!(c.cfg.disabled_groups.is_empty());
    }

    #[test]
    fn a_filter_that_cannot_be_removed_is_reported_and_retried() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        c.enforcer.fail_unblock = true;
        let (resp, changed) = c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        assert!(
            changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        assert!(c.enforcer.live.contains(&1));
        assert!(matches!(
            c.handle(Request::Status, 1).0,
            Response::Ok { ref message } if message.contains("could not be put in or out of force")
        ));
        c.enforcer.fail_unblock = false;
        c.tick(2);
        assert!(c.enforcer.live.is_empty());
        assert!(c.filters.summary().is_none());
    }

    #[test]
    fn a_block_rule_that_cannot_be_installed_when_its_window_opens_is_retried() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Block), MONDAY);
        c.enforcer.fail_block = true;
        c.tick(MONDAY + 8 * 3600);
        assert!(c.filters.summary().is_some());
        c.enforcer.fail_block = false;
        c.tick(MONDAY + 8 * 3600 + 1);
        assert!(c.enforcer.live.contains(&1));
        assert!(c.filters.summary().is_none());
    }

    #[test]
    fn a_remove_that_fails_part_way_rebuilds_the_filters() {
        for rule in [exe_rule(r"C:\a.exe"), grouped(r"C:\a.exe", "g")] {
            let mut c = ctl();
            add(&mut c, rule, 0);
            c.enforcer.partial_unblock = true;
            let (resp, _) = c.handle(Request::Remove { id: 1 }, 1);
            assert!(matches!(resp, Response::Error { .. }));
            assert!(c.enforcer.live.is_empty());
            c.enforcer.partial_unblock = false;
            c.tick(2);
            assert!(c.enforcer.live.contains(&1), "the rule is still listed");
            assert!(c.filters.summary().is_none());
        }
    }

    #[test]
    fn a_failing_installation_is_tried_less_and_less_often() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Block), MONDAY);
        c.enforcer.fail_block = true;
        let open = MONDAY + 8 * 3600;
        for s in 0..120 {
            c.tick(open + s);
        }
        assert!(c.enforcer.block_calls <= 9, "{}", c.enforcer.block_calls);
        c.enforcer.fail_block = false;
        c.tick(open + 200);
        assert!(c.enforcer.live.contains(&1));
    }

    #[test]
    fn panic_does_not_wait_for_installations() {
        let mut c = ctl();
        add(&mut c, scheduled(RuleAction::Block), MONDAY);
        c.handle(Request::Panic, MONDAY + 8 * 3600);
        assert_eq!(c.enforcer.block_calls, 0);
    }

    #[test]
    fn a_rule_added_while_switched_off_has_its_target_checked() {
        let mut c = ctl();
        c.enforcer.fail_check = true;
        let (resp, changed) = c.handle(
            Request::Add {
                rule: scheduled(RuleAction::Block),
            },
            MONDAY,
        );
        assert!(!changed && matches!(resp, Response::Error { .. }));
        assert!(c.cfg.rules.is_empty());
    }

    #[test]
    fn pinning_a_rule_that_waits_for_a_rebuild_does_not_call_it_installed() {
        let mut c = ctl();
        c.enforcer.files.insert(r"C:\a.exe".into(), "1".repeat(64));
        add(&mut c, exe_rule(r"C:\a.exe"), 0);
        c.enforcer.partial_unblock = true;
        c.handle(Request::Remove { id: 1 }, 1);
        c.enforcer.partial_unblock = false;
        c.enforcer.fail_block = true;
        let (resp, changed) = c.handle(
            Request::Pin {
                id: 1,
                expect: None,
            },
            2,
        );
        assert!(
            changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        assert!(c.filters.summary().is_some());
        c.enforcer.fail_block = false;
        c.tick(100);
        assert!(c.enforcer.live.contains(&1));
    }

    #[test]
    fn withdrawals_do_not_queue_behind_failing_installations() {
        let mut c = ctl();
        for i in 0..5 {
            let mut r = grouped(&format!(r"C:\f{i}.exe"), "later");
            r.schedule = Some(hours("08:00-09:00"));
            add(&mut c, r, MONDAY);
        }
        let mut closing = grouped(r"C:\z.exe", "z");
        closing.schedule = Some(hours("00:00-08:00"));
        add(&mut c, closing, MONDAY);
        assert!(c.enforcer.live.contains(&6));
        c.enforcer.fail_block = true;
        c.tick(MONDAY + 8 * 3600);
        assert!(!c.enforcer.live.contains(&6), "withdrawn in the same round");
        // Every failing rule gets its turn although only three fail per round.
        c.tick(MONDAY + 8 * 3600 + 1);
        assert_eq!(c.filters.failed.len(), 5);
    }

    fn list(addrs: &[&str]) -> Vec<Rule> {
        let entries: Vec<_> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        crate::blocklist::rules_for("bl.x", &entries)
    }

    fn replace(c: &mut Controller<Fake>, rules: Vec<Rule>) -> (Response, bool) {
        c.handle(
            Request::GroupReplace {
                name: "bl.x".into(),
                rules,
            },
            0,
        )
    }

    #[test]
    fn a_blocklist_is_created_and_replaced() {
        let mut c = ctl();
        let (resp, changed) = replace(&mut c, list(&["1.2.3.4"]));
        assert!(changed && matches!(resp, Response::Ok { .. }), "{resp:?}");
        let (resp, _) = replace(&mut c, list(&["5.6.7.8", "2001:db8::1"]));
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.cfg.rules.len(), 2);
        assert_eq!(
            c.enforcer.live.iter().copied().collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[test]
    fn a_failed_replacement_keeps_the_old_list() {
        let mut c = ctl();
        replace(&mut c, list(&["1.2.3.4"]));
        c.enforcer.fail_block = true;
        let (resp, changed) = replace(&mut c, list(&["5.6.7.8"]));
        assert!(
            !changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        assert_eq!(c.cfg.rules.len(), 1);
        assert_eq!(c.cfg.next_id, 2);
        assert!(c.enforcer.live.contains(&1));
    }

    #[test]
    fn a_replaced_list_stays_switched_off_if_it_was() {
        let mut c = ctl();
        replace(&mut c, list(&["1.2.3.4"]));
        c.handle(
            Request::GroupSet {
                name: "bl.x".into(),
                enabled: false,
            },
            0,
        );
        replace(&mut c, list(&["5.6.7.8"]));
        assert!(c.enforcer.live.is_empty());
        assert!(c.cfg.is_group_disabled("bl.x"));
    }

    #[test]
    fn all_rules_together_name_a_bounded_number_of_addresses() {
        let big = |from: u32, n: u32| {
            let entries: Vec<crate::addr::AddrSpec> = (from..from + n)
                .map(|i| crate::addr::AddrSpec::Single(std::net::Ipv4Addr::from(i).into()))
                .collect();
            crate::blocklist::rules_for("bl.x", &entries)
        };
        let mut c = ctl();
        let (resp, _) = replace(&mut c, big(0x0B00_0000, 10_000));
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        // Replacing a full list by another full one fits: the old one does not count.
        let (resp, _) = replace(&mut c, big(0x0C00_0000, 10_000));
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let (resp, changed) = replace(&mut c, big(0x0D00_0000, MAX_TOTAL_ADDRS as u32 + 1));
        assert!(!changed && matches!(resp, Response::Error { .. }));
        let mut extra = big(0x0E00_0000, 10_001);
        for r in &mut extra {
            r.group = None;
        }
        let (resp, changed) = c.handle(Request::Import { rules: extra }, 0);
        assert!(
            !changed && matches!(resp, Response::Error { .. }),
            "{resp:?}"
        );
        // Importing what is there already adds nothing, so it is not over the limit.
        let again = c.cfg.rules.clone();
        let (resp, _) = c.handle(Request::Import { rules: again }, 0);
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let reply = serde_json::to_string(&c.handle(Request::List, 0).0).unwrap();
        assert!(reply.len() < crate::proto::MAX_REPLY);
    }

    #[test]
    fn only_blocklist_rules_replace_only_a_blocklist() {
        let mut c = ctl();
        let (resp, _) = replace(&mut c, vec![grouped(r"C:\a.exe", "bl.x")]);
        assert!(matches!(resp, Response::Error { .. }));
        let (resp, _) = replace(&mut c, Vec::new());
        assert!(matches!(resp, Response::Error { .. }));
        add(&mut c, grouped(r"C:\a.exe", "bl.x"), 0);
        let (resp, changed) = replace(&mut c, list(&["1.2.3.4"]));
        assert!(!changed && matches!(resp, Response::Error { .. }));
        let (resp, _) = c.handle(
            Request::GroupReplace {
                name: "games".into(),
                rules: list(&["1.2.3.4"]),
            },
            0,
        );
        assert!(matches!(resp, Response::Error { .. }));
        assert_eq!(c.cfg.rules.len(), 1);
    }

    #[test]
    fn startup_installs_only_what_is_switched_on() {
        let mut c = ctl();
        c.cfg.add(scheduled(RuleAction::Block)).unwrap();
        c.cfg.add(grouped(r"C:\b.exe", "g")).unwrap();
        c.cfg.disabled_groups.push("g".into());
        c.cfg.add(grouped(r"C:\c.exe", "h")).unwrap();
        assert!(c.startup(MONDAY).is_empty());
        assert_eq!(c.enforcer.live.iter().copied().collect::<Vec<_>>(), vec![3]);
        c.tick(MONDAY + 8 * 3600);
        assert_eq!(c.enforcer.live.len(), 2);
    }

    #[test]
    fn nothing_is_installed_again_after_a_panic_that_did_not_finish() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        c.enforcer.fail_panic = true;
        c.handle(Request::Panic, 0);
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: true,
            },
            0,
        );
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn panic_forgets_groups() {
        let mut c = ctl();
        add(&mut c, grouped(r"C:\a.exe", "g"), 0);
        c.handle(
            Request::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            0,
        );
        c.handle(Request::Panic, 0);
        assert!(c.cfg.disabled_groups.is_empty() && c.cfg.rules.is_empty());
    }

    /// A controller whose config holds these rules, without any filter installed yet.
    fn stored(rules: Vec<Rule>) -> Controller<Fake> {
        let mut c = ctl();
        for r in rules {
            c.cfg.add(r).unwrap();
        }
        c
    }

    fn with_id(id: u64, mut r: Rule) -> Rule {
        r.id = id;
        r
    }

    fn allow(p: &str) -> Rule {
        let mut r = exe_rule(p);
        r.action = RuleAction::Allow;
        r
    }

    fn error_text(resp: &Response) -> &str {
        match resp {
            Response::Error { message } => message,
            other => panic!("not an error: {other:?}"),
        }
    }

    fn ok_text(resp: &Response) -> &str {
        match resp {
            Response::Ok { message } => message,
            other => panic!("not ok: {other:?}"),
        }
    }

    #[test]
    fn leaving_allow_list_forgets_only_the_allow_filters() {
        let mut f = Filters::default();
        f.set(1, Installed::Filters);
        f.set(2, Installed::Filters);
        f.damaged(4, "half deleted");
        let rules = [
            with_id(1, allow(r"C:\a.exe")),
            with_id(2, exe_rule(r"C:\b.exe")),
            with_id(3, allow(r"C:\c.exe")),
            with_id(4, allow(r"C:\d.exe")),
        ];
        f.permits_gone(&rules);
        assert_eq!(f.of(1), Installed::Nothing);
        assert_eq!(
            f.of(2),
            Installed::Filters,
            "a block rule keeps its filters"
        );
        assert!(
            !f.state.contains_key(&3),
            "nothing is recorded for an unknown rule"
        );
        assert_eq!(f.of(4), Installed::Nothing);
        assert!(f.summary().is_none(), "nothing is left to rebuild");
    }

    #[test]
    fn forgetting_and_retaining_drop_every_trace() {
        let mut f = Filters::default();
        f.install_failed(1, "x".into(), 0);
        f.install_failed(2, "y".into(), 0);
        f.install_failed(3, "z".into(), 0);
        f.forget(1);
        assert_eq!(f.of(1), Installed::Nothing);
        assert!(!f.failed.contains_key(&1) && !f.wait.contains_key(&1));
        assert_eq!(f.of(2), Installed::Unsure);
        f.retain(&[with_id(3, exe_rule(r"C:\c.exe"))]);
        assert_eq!(f.state.keys().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(f.failed.keys().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(f.wait.keys().copied().collect::<Vec<_>>(), vec![3]);
    }

    #[test]
    fn the_summary_counts_all_failures_and_names_the_first_eight() {
        let mut f = Filters::default();
        assert_eq!(f.summary(), None);
        f.damaged(1, "gone wrong");
        assert_eq!(
            f.summary().unwrap(),
            "1 rule(s) could not be put in or out of force (rule 1): rule 1: gone wrong; retrying, `netgate panic` also works"
        );
        for id in 2..=8 {
            f.damaged(id, "x");
        }
        let eight = f.summary().unwrap();
        assert!(eight.contains("(rule 1, 2, 3, 4, 5, 6, 7, 8):"), "{eight}");
        f.damaged(9, "x");
        let nine = f.summary().unwrap();
        assert!(nine.starts_with("9 rule(s) "), "{nine}");
        assert!(
            nine.contains("(rule 1, 2, 3, 4, 5, 6, 7, 8, ...):"),
            "{nine}"
        );
    }

    #[test]
    fn only_rules_whose_filters_come_and_go_are_managed() {
        let pinned = |mut r: Rule| {
            r.pin = Some("a".repeat(64));
            r
        };
        assert!(!managed(&exe_rule(r"C:\a.exe")));
        assert!(!managed(&allow(r"C:\a.exe")));
        assert!(managed(&scheduled(RuleAction::Block)));
        assert!(managed(&grouped(r"C:\a.exe", "g")));
        assert!(managed(&pinned(allow(r"C:\a.exe"))));
        assert!(
            !managed(&pinned(exe_rule(r"C:\a.exe"))),
            "a pinned block rule stays"
        );
    }

    #[test]
    fn a_round_stops_after_three_failed_installations() {
        let mut c = stored(
            (0..5)
                .map(|i| grouped(&format!(r"C:\f{i}.exe"), "g"))
                .collect(),
        );
        c.enforcer.fail_block = true;
        assert_eq!(c.reconcile_all(100).len(), 3);
        assert_eq!(c.enforcer.block_calls, 3);
        // The two that were not tried are due; the three that failed wait.
        assert_eq!(c.reconcile_all(100).len(), 2);
        assert_eq!(c.enforcer.block_calls, 5);
        assert!(c.reconcile_all(100).is_empty());
        assert_eq!(c.enforcer.block_calls, 5);
    }

    #[test]
    fn successful_installations_do_not_count_against_the_round() {
        let mut c = stored(
            (0..5)
                .map(|i| grouped(&format!(r"C:\f{i}.exe"), "g"))
                .collect(),
        );
        assert!(c.reconcile_all(0).is_empty());
        assert_eq!(c.enforcer.live.len(), 5);
        assert!(c.reconcile_all(1).is_empty());
        assert_eq!(c.enforcer.block_calls, 5, "installed rules are left alone");
    }

    #[test]
    fn an_unmanaged_rule_is_only_rebuilt_after_a_failed_change() {
        let mut c = stored(vec![exe_rule(r"C:\a.exe")]);
        assert!(c.reconcile_all(0).is_empty());
        assert!(c.reconcile(1, 0).is_none());
        assert_eq!(c.enforcer.block_calls, 0);
        c.filters.damaged(1, "half deleted");
        assert!(c.reconcile_all(0).is_empty());
        assert!(c.enforcer.live.contains(&1));
        assert!(c.filters.summary().is_none());
    }

    #[test]
    fn permits_are_refused_once_the_confirmation_deadline_has_passed() {
        let mut c = ctl();
        let (resp, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            100,
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let a = with_id(7, allow(r"C:\a.exe"));
        let b = with_id(8, exe_rule(r"C:\b.exe"));
        assert_eq!(c.refusal(&a, 100), None, "the deadline is still ahead");
        assert_eq!(
            c.refusal(&a, 1_000_000).as_deref(),
            Some("rule 7: not granted, allow-list mode is reverting")
        );
        assert_eq!(c.refusal(&b, 1_000_000), None, "blocking is never refused");
    }

    #[test]
    fn nothing_is_installed_while_a_panic_waits_to_be_run_again() {
        let mut c = ctl();
        c.enforcer.fail_panic = true;
        c.handle(Request::Panic, 0);
        c.cfg.add(grouped(r"C:\a.exe", "g")).unwrap();
        assert_eq!(
            c.refusal(&c.cfg.rules[0], 0).as_deref(),
            Some("rule 1: not installed, the last panic did not finish")
        );
        // The round does not even try, so it reports nothing either.
        assert!(c.reconcile_all(0).is_empty());
        assert_eq!(c.enforcer.block_calls, 0);
        // Asking for one rule says why.
        assert!(c.reconcile(1, 0).is_some());
        assert_eq!(c.enforcer.block_calls, 0);
    }

    #[test]
    fn entering_records_the_filters_of_managed_rules_only() {
        let mut c = ctl();
        let mut g = allow(r"C:\a.exe");
        g.group = Some("g".into());
        c.mark_entered(&[with_id(1, g), with_id(2, allow(r"C:\b.exe"))]);
        assert_eq!(c.filters.of(1), Installed::Filters);
        assert!(!c.filters.state.contains_key(&2));
    }

    #[test]
    fn a_replacement_reports_how_many_rules_came_and_went() {
        let mut c = ctl();
        replace(&mut c, list(&["1.2.3.4", "2001:db8::1"]));
        let (resp, changed) = replace(&mut c, list(&["5.6.7.8"]));
        assert!(changed);
        assert_eq!(
            ok_text(&resp),
            "group bl.x replaced: 1 rule(s), 2 old one(s) removed"
        );
    }

    #[test]
    fn old_rules_that_cannot_be_removed_are_reported() {
        let mut c = ctl();
        replace(&mut c, list(&["1.2.3.4", "2001:db8::1"]));
        c.enforcer.fail_unblock = true;
        let (resp, changed) = replace(&mut c, list(&["5.6.7.8"]));
        assert!(changed);
        assert_eq!(
            error_text(&resp),
            "group bl.x replaced: 1 rule(s), 0 old one(s) removed; 2 old rule(s) could NOT be removed (try again)"
        );
        assert_eq!(c.cfg.rules.len(), 3);
        assert!(c.filters.summary().is_some());
    }

    #[test]
    fn a_failed_replacement_says_that_nothing_changed() {
        let mut c = ctl();
        c.enforcer.block_limit = Some(1);
        let (resp, changed) = replace(&mut c, list(&["1.2.3.4", "2001:db8::1"]));
        assert!(!changed);
        assert_eq!(
            error_text(&resp),
            "group bl.x not replaced: could not apply: boom; nothing was changed"
        );
        assert!(c.cfg.rules.is_empty() && c.enforcer.live.is_empty());
        assert_eq!(c.cfg.next_id, 1, "the ids are given back");
    }

    #[test]
    fn new_rules_that_cannot_be_taken_back_stay_and_keep_their_ids() {
        let mut c = ctl();
        c.enforcer.block_limit = Some(1);
        c.enforcer.stuck.insert(1);
        let (resp, changed) = replace(&mut c, list(&["1.2.3.4", "2001:db8::1"]));
        assert!(changed);
        assert_eq!(
            error_text(&resp),
            "group bl.x not replaced: could not apply: boom; 1 new rule(s) could not be removed again and stay"
        );
        assert_eq!(c.cfg.rules.len(), 1);
        assert!(c.cfg.next_id > 1, "a rule still uses id 1");
    }

    fn rejected(c: &Controller<Fake>, name: &str, rules: &[Rule]) -> String {
        c.check_replacement(name, rules).unwrap_err()
    }

    #[test]
    fn a_replacement_needs_a_blocklist_name_and_rules_of_its_own() {
        let c = ctl();
        let good = list(&["1.2.3.4"]);
        assert_eq!(c.check_replacement("bl.x", &good), Ok(()));
        for name in ["games", "bl.a b"] {
            let why = rejected(&c, name, &good);
            assert!(why.starts_with("a blocklist group is called"), "{why}");
        }
        assert!(rejected(&c, "bl.x", &[]).starts_with("no rules given"));
        let own = "every rule of a blocklist";
        let mut app = good.clone();
        app[0].app = AppId::Exe(r"C:\a.exe".into());
        assert!(rejected(&c, "bl.x", &app).starts_with(own));
        let mut other = good.clone();
        other[0].group = Some("bl.y".into());
        assert!(rejected(&c, "bl.x", &other).starts_with(own));
        let mut ends = good.clone();
        ends[0].expires_at = Some(5);
        assert!(rejected(&c, "bl.x", &ends).starts_with(own));
    }

    #[test]
    fn a_group_that_holds_other_rules_is_not_replaced() {
        let c = stored(vec![grouped(r"C:\a.exe", "bl.x")]);
        assert_eq!(
            rejected(&c, "bl.x", &list(&["1.2.3.4"])),
            "group bl.x holds other rules too: it is not replaced"
        );
        // Another group's program rules are no obstacle.
        let c = stored(vec![grouped(r"C:\a.exe", "games")]);
        assert_eq!(c.check_replacement("bl.x", &list(&["1.2.3.4"])), Ok(()));
    }

    #[test]
    fn old_and_new_rules_together_stay_within_the_rule_limit() {
        let mut c = ctl();
        c.cfg.rules = (1..MAX_RULES as u64)
            .map(|id| with_id(id, exe_rule(r"C:\a.exe")))
            .collect();
        assert_eq!(c.check_replacement("bl.x", &list(&["1.2.3.4"])), Ok(()));
        let why = rejected(&c, "bl.x", &list(&["1.2.3.4", "2001:db8::1"]));
        assert!(why.starts_with("at most"), "{why}");
    }

    #[test]
    fn the_address_limit_ignores_the_list_being_replaced() {
        let one = list(&["1.2.3.4"]);
        let mut other = grouped(r"C:\a.exe", "games");
        other.scope.remote_addr = vec![one[0].scope.remote_addr[0]; MAX_TOTAL_ADDRS - 1];
        let mut old = one[0].clone();
        old.scope.remote_addr = vec![one[0].scope.remote_addr[0]; MAX_TOTAL_ADDRS];
        let mut c = ctl();
        c.cfg.rules = vec![with_id(1, other), with_id(2, old)];
        assert_eq!(c.check_replacement("bl.x", &one), Ok(()));
        let why = rejected(&c, "bl.x", &list(&["1.2.3.4", "5.6.7.8"]));
        assert!(why.contains("does not fit"), "{why}");
    }

    #[test]
    fn a_list_that_covers_too_much_is_refused() {
        let c = ctl();
        assert_eq!(
            rejected(&c, "bl.x", &list(&["0.0.0.0/0"])),
            ListError::CoversTooMuch.to_string()
        );
    }

    #[test]
    fn removing_a_group_reports_what_stayed() {
        let build = || {
            let mut c = ctl();
            for p in [r"C:\a.exe", r"C:\b.exe", r"C:\c.exe"] {
                add(&mut c, grouped(p, "g"), 0);
            }
            c
        };
        let remove =
            |c: &mut Controller<Fake>| c.handle(Request::GroupRemove { name: "g".into() }, 0);

        let mut c = build();
        let (resp, changed) = remove(&mut c);
        assert!(changed);
        assert_eq!(ok_text(&resp), "group g: 3 rule(s) removed");
        assert!(c.cfg.rules.is_empty() && c.filters.state.is_empty());

        let mut c = build();
        c.enforcer.stuck.insert(2);
        let (resp, changed) = remove(&mut c);
        assert!(changed);
        assert_eq!(
            error_text(&resp),
            "group g: 2 rule(s) removed, 1 NOT removed, their filters could not be deleted (try again): rule 2: unblock failed"
        );
        assert_eq!(c.cfg.rules.len(), 1);
        assert_eq!(c.filters.of(2), Installed::Unsure);

        let mut c = build();
        c.enforcer.fail_unblock = true;
        let (resp, changed) = remove(&mut c);
        assert!(!changed, "nothing was removed");
        assert!(error_text(&resp).starts_with("group g: 0 rule(s) removed, 3 NOT removed"));
        assert_eq!(c.cfg.rules.len(), 3);
    }
}
