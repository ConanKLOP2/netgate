//! IPC protocol (one JSON object per line over the local named pipe) and the pure controller that
//! applies requests to the config through an [`Enforcer`]. No Windows dependency.

use crate::config::{address_count, Config, Mode, MAX_PINNED, MAX_TOTAL_ADDRS};
use crate::discovery::{AppBook, SeenProgram};
use crate::events::{Cause, EventLog, LoggedEvent};
use crate::gate::{managed, Filters, Installed};
use crate::journal::{self, Journal};
use crate::pin::{PinProblem, Pins};
use crate::rule::{AppId, Rule, RuleAction, RuleError};
use crate::stats::{AppStat, Stats};
use crate::transfer::{rule_key, MAX_RULES as MAX_IMPORT_RULES};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::sync::{Arc, Mutex};

pub const PIPE_NAME: &str = r"\\.\pipe\netgate";
/// Largest request line the service accepts: an import of the maximum 5000 rules fits (a normal
/// request is a few hundred bytes). The pipe is restricted to SYSTEM and Administrators.
pub const MAX_REQUEST: usize = 4 * 1024 * 1024;
/// Largest reply line a client accepts (replies carry the whole rule list or up to 500 events);
/// the service never sends more and answers with an error instead.
pub const MAX_REPLY: usize = 4 * 1024 * 1024;
/// Seconds the user has to confirm allow-list mode before the service reverts to block-list.
pub const ALLOW_LIST_CONFIRM_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    List,
    Add {
        rule: Rule,
    },
    /// Add an exe rule pinned to the file's current content. A separate command on purpose: an
    /// older service refuses it instead of silently adding an unpinned rule.
    AddPinned {
        rule: Rule,
    },
    /// Pin an existing exe rule to what its file contains now (also accepts an updated program).
    /// With `expect`, only when the content still has that digest (what the user was shown).
    Pin {
        id: u64,
        #[serde(default)]
        expect: Option<String>,
    },
    Remove {
        id: u64,
    },
    /// Switch mode. Entering `AllowList` is refused unless `confirm` is true, and even then it
    /// reverts after [`ALLOW_LIST_CONFIRM_SECS`] unless `ConfirmMode` arrives first.
    SetMode {
        mode: Mode,
        #[serde(default)]
        confirm: bool,
    },
    /// Keep allow-list mode after `SetMode{allow_list, confirm:true}` (stops the revert timer).
    ConfirmMode,
    Panic,
    /// Add many rules at once (from an exported file), all or nothing. Duplicates are skipped.
    Import {
        rules: Vec<Rule>,
    },
    /// Connection events with `seq` greater than `after` (poll with the last seq you saw).
    Events {
        after: u64,
    },
    /// Counts of connections per program since the service started or they were cleared.
    Stats,
    StatsClear,
    /// Write connection events and changes to the service's log file, or stop. Off by default.
    LogFile {
        on: bool,
    },
    /// Programs without a rule that were noticed (see `discovery`).
    Apps,
    /// Turn collecting them on or off. Off by default; it never creates a rule.
    AppsTrack {
        on: bool,
    },
    /// Hide a listed program. It stays without a rule.
    AppsIgnore {
        path: String,
    },
    AppsUnignore {
        path: String,
    },
    /// Forget the listed programs.
    AppsClear,
    /// Switch every rule of a group on or off (the rules stay stored).
    GroupSet {
        name: String,
        enabled: bool,
    },
    /// Remove every rule of a group.
    GroupRemove {
        name: String,
    },
    /// Put a new set of address rules in the place of a blocklist group (or create it): the new
    /// rules are in force before the old ones go, and nothing changes if one of them fails.
    GroupReplace {
        name: String,
        rules: Vec<Rule>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok {
        message: String,
    },
    State {
        mode: Mode,
        rules: Vec<Rule>,
        /// Seconds left to confirm allow-list mode (0 = deadline passed, reverting); `None` = nothing pending.
        #[serde(default)]
        pending_secs: Option<u64>,
        /// Identifies this run of the service (its start time); changes on a restart, when the
        /// event sequence numbers start over. 0 from an older service.
        #[serde(default)]
        instance: u64,
        /// A condition the user must know about (stored rules that are not enforced, a failing
        /// revert of allow-list mode); `None` when all is well.
        #[serde(default)]
        warning: Option<String>,
        /// Pinned rules whose program file does not match.
        #[serde(default)]
        pin_problems: Vec<PinProblem>,
        /// Groups that are switched off.
        #[serde(default)]
        disabled_groups: Vec<String>,
        /// Rules without effect right now because of their schedule or group.
        #[serde(default)]
        switched_off: Vec<u64>,
        /// Whether the log file is being written (see `Request::LogFile`); `None` from a
        /// service that has no log file.
        #[serde(default)]
        log_file: Option<bool>,
    },
    Stats {
        /// When counting started (unix seconds).
        since: u64,
        apps: Vec<AppStat>,
        /// Events that came faster than the service could count them.
        missed: u64,
        /// Programs dropped from the counts because there were too many.
        evicted: u64,
    },
    Events {
        events: Vec<LoggedEvent>,
    },
    Apps {
        tracking: bool,
        apps: Vec<SeenProgram>,
        ignored: Vec<String>,
        /// Programs dropped from the list because it was full.
        evicted: u64,
        mode: Mode,
    },
    Error {
        message: String,
    },
}

impl Response {
    pub(crate) fn err(m: impl Into<String>) -> Self {
        Self::Error { message: m.into() }
    }
    pub(crate) fn ok(m: impl Into<String>) -> Self {
        Self::Ok { message: m.into() }
    }
}

/// Reads one line of at most `max` bytes (without the newline). `Ok(None)` on clean EOF.
/// For untrusted input: a longer line is an error and is not buffered.
pub fn read_line_max(r: &mut impl BufRead, max: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                String::from_utf8(buf)
                    .map(Some)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not utf-8"))
            };
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (chunk.len(), false),
        };
        if buf.len().saturating_add(take) > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(&chunk[..take]);
        r.consume(if done { take + 1 } else { take });
        if done {
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not utf-8"));
        }
    }
}

/// Applies rules to the real system. The service implements it with WFP; tests use a fake.
pub trait Enforcer {
    /// Apply a block rule (works in both modes).
    fn block(&mut self, rule: &Rule) -> Result<(), String>;
    /// Apply an allow rule. Only called while allow-list mode is active.
    fn allow(&mut self, rule: &Rule) -> Result<(), String>;
    /// Remove the filters of one rule, block or allow. Unknown ids are not an error.
    fn unblock(&mut self, rule_id: u64) -> Result<(), String>;
    /// Install block-all, the fixed permits and `allow_rules` in ONE all-or-nothing step.
    /// On error nothing may stay installed.
    fn enter_allow_list(&mut self, allow_rules: &[Rule]) -> Result<(), String>;
    /// Remove block-all, the fixed permits and every allow-rule filter. Must succeed when
    /// nothing is installed.
    fn leave_allow_list(&mut self) -> Result<(), String>;
    /// Remove everything we own; returns how many filters went away.
    fn panic(&mut self) -> Result<usize, String>;
    /// SHA-256 (lower-case hex) of the program file at an exe rule's path. Only called while
    /// handling the requests [`Controller::path_to_read`] names a file for.
    fn digest(&mut self, path: &str) -> Result<String, String>;
    /// Whether the rule's application can be resolved, without adding a filter: for a rule that
    /// is stored while it is switched off.
    fn check(&mut self, rule: &Rule) -> Result<(), String>;
    /// Why a new rule's application is certain never to be matched, as an error. Asked when a
    /// rule is added or imported: stored rules are not judged again.
    fn admit(&mut self, rule: &Rule) -> Result<(), String>;
    /// Which of our filters has this run-time id, if any.
    fn origin(&self, _filter_id: u64) -> Cause {
        Cause::Other
    }
}

pub struct Controller<E: Enforcer> {
    pub cfg: Config,
    pub enforcer: E,
    /// Shared with the thread that receives WFP events.
    pub events: Arc<Mutex<EventLog>>,
    /// Identifies this run of the service; reported in `List` (see `Response::State`).
    pub instance: u64,
    /// Deadline (unix seconds) of the pending allow-list confirmation, if any.
    pending_until: Option<u64>,
    /// Last failure to leave allow-list mode on expiry; shown by `Status` until it succeeds.
    revert_error: Option<String>,
    /// Rules that were stored but could not be enforced at the last start.
    not_enforced: usize,
    /// The last PANIC did not finish: some listed rules may have lost their filters already.
    panic_failed: bool,
    /// Why allow-list mode could not be entered at start although it was asked for.
    startup_issue: Option<String>,
    /// Verdict of every pinned rule.
    pub(crate) pins: Pins,
    /// What is installed for the rules whose filters come and go (see `gate`).
    pub(crate) filters: Filters,
    /// Wall clock for schedules; `None` = the time of the request.
    pub(crate) wall: Option<u64>,
    /// Programs without a rule. The service loads and saves it.
    pub apps: AppBook,
    /// Sequence number of the last event moved into `apps`.
    pub(crate) events_read: u64,
    /// Connections per program, in memory only.
    pub stats: Stats,
    /// Lines waiting for the log file. The service writes them.
    pub journal: Journal,
    /// Sequence number of the last event counted into `stats` and `journal`.
    pub(crate) observed: u64,
}

fn too_many_addresses() -> String {
    format!("the rules may name at most {MAX_TOTAL_ADDRS} addresses together: remove some (a blocklist?) first")
}

/// What this version can actually enforce. Everything else is refused, never silently stored.
/// Exe, service and package rules are all enforced since round 7; the hook stays for the next
/// kind of rule that is modelled before it is enforced.
fn unsupported(_rule: &Rule) -> Option<&'static str> {
    None
}

impl<E: Enforcer> Controller<E> {
    pub fn new(cfg: Config, enforcer: E) -> Self {
        Self {
            cfg,
            enforcer,
            events: Arc::default(),
            instance: 0,
            pending_until: None,
            revert_error: None,
            not_enforced: 0,
            panic_failed: false,
            startup_issue: None,
            pins: Pins::default(),
            filters: Filters::default(),
            wall: None,
            apps: AppBook::default(),
            events_read: 0,
            stats: Stats::default(),
            journal: Journal::default(),
            observed: 0,
        }
    }

    pub(crate) fn panic_unfinished(&self) -> bool {
        self.panic_failed
    }

    /// Seconds left of the pending allow-list confirmation (0 when the deadline has passed).
    pub fn pending_secs_left(&self, now: u64) -> Option<u64> {
        self.pending_until.map(|d| d.saturating_sub(now))
    }

    /// The config as it must be written to disk. While allow-list mode is unconfirmed the stored
    /// mode stays block-list: if the service dies or reboots before the user confirms, the next
    /// start can never come up with the network cut off, whatever `allow_list_at_start` says.
    pub fn config_to_save(&self) -> Config {
        let mut c = self.cfg.clone();
        if self.pending_until.is_some() {
            c.mode = Mode::BlockList;
        }
        c
    }

    /// Stored allow rules (they have no effect unless allow-list mode is active).
    /// Expired rules (kept only because their filter could not be deleted yet) are never granted.
    fn allow_rules(&self, now: u64) -> Vec<Rule> {
        self.cfg
            .rules
            .iter()
            .filter(|r| {
                r.action == RuleAction::Allow
                    && unsupported(r).is_none()
                    && !r.is_expired(now)
                    && self.switched_on(r, now)
                    && self.pins.may_grant(r)
            })
            .cloned()
            .collect()
    }

    /// Apply the stored rules after a start. Returns one warning per rule that failed.
    ///
    /// A stored allow-list mode only comes back when `allow_list_at_start` is set, and then only
    /// after the fixed permits were installed; every other case ends in block-list mode.
    pub fn startup(&mut self, now: u64) -> Vec<String> {
        self.cfg.purge_expired(now);
        self.pending_until = None;
        self.revert_error = None;
        let mut warnings = Vec::new();
        self.not_enforced = 0;
        self.startup_issue = None;
        // No verdicts yet: pinned allow rules are granted by the first periodic check, so the
        // service never waits for a file before it answers the pipe.
        self.pins = Pins::default();
        self.filters = Filters::default();
        self.cfg.prune_groups();
        let blocks: Vec<Rule> = self
            .cfg
            .rules
            .iter()
            .filter(|r| r.action == RuleAction::Block || unsupported(r).is_some())
            .cloned()
            .collect();
        for r in &blocks {
            if let Some(why) = unsupported(r) {
                warnings.push(format!("rule {} skipped: {why}", r.id));
            } else if !self.switched_on(r, now) {
                continue;
            } else if let Err(e) = self.enforcer.block(r) {
                warnings.push(format!("rule {} not applied: {e}", r.id));
            } else if managed(r) {
                self.filters.set(r.id, Installed::Filters);
            }
        }
        // A managed rule that failed is retried by the timer; the others stay missing.
        self.not_enforced = blocks
            .iter()
            .filter(|r| {
                !managed(r)
                    && warnings
                        .iter()
                        .any(|w| w.starts_with(&format!("rule {} ", r.id)))
            })
            .count();
        if self.cfg.mode == Mode::AllowList {
            if !self.cfg.allow_list_at_start {
                self.cfg.mode = Mode::BlockList;
                warnings.push(
                    "stored mode is allow_list but allow_list_at_start is off: starting in block_list"
                        .into(),
                );
            } else {
                let granted = self.allow_rules(now);
                match self.enforcer.enter_allow_list(&granted) {
                    Ok(()) => self.mark_entered(&granted),
                    Err(e) => {
                        self.cfg.mode = Mode::BlockList;
                        warnings.push(format!(
                            "could not enter allow-list mode at start, using block_list: {e}"
                        ));
                        self.startup_issue = Some(format!(
                            "allow-list mode was asked for at start but could not be entered, running in block-list mode ({e})"
                        ));
                    }
                }
            }
        }
        warnings
    }

    /// Leave allow-list mode (no-op in block-list mode). On failure nothing changes, so the
    /// caller (or the next tick) can retry; the mode never claims block-list while filters may remain.
    /// Returns whether the mode changed.
    fn leave_allow_mode(&mut self) -> Result<bool, String> {
        if self.cfg.mode != Mode::AllowList {
            self.pending_until = None;
            return Ok(false);
        }
        self.enforcer.leave_allow_list()?;
        self.filters.permits_gone(&self.cfg.rules);
        self.cfg.mode = Mode::BlockList;
        self.pending_until = None;
        self.revert_error = None;
        Ok(true)
    }

    /// Revert an unconfirmed allow-list mode, remove expired rules (and their filters).
    /// Returns true when the config changed.
    pub fn tick(&mut self, now: u64) -> bool {
        let changed = self.expire(now);
        // Schedules open and close here; failures are retried here.
        let _ = self.reconcile_all(now);
        changed
    }

    /// [`Self::tick`] without installing anything: what `panic` runs, so that it never waits
    /// for a rule whose path does not answer.
    fn expire(&mut self, now: u64) -> bool {
        // Before any filter changes: a drop is attributed to the filters that were in force.
        self.observe_events(now);
        self.collect_events(now);
        let mut mode_changed = false;
        if self.pending_until.is_some_and(|d| now >= d) {
            // A failed panic leaves the same retry behind.
            let why = if self.panic_failed {
                "leaving allow-list mode after a failed panic"
            } else {
                "allow-list mode not confirmed"
            };
            match self.leave_allow_mode() {
                Ok(c) => {
                    mode_changed = c;
                    self.log_own(now, why, Response::ok("reverted"));
                }
                // Stays pending and expired, so the next tick retries.
                Err(e) => {
                    // Once, not at every retry.
                    if self.revert_error.is_none() {
                        let failed = Response::err(format!("could not revert: {e}"));
                        self.log_own(now, why, failed);
                    }
                    self.revert_error = Some(e);
                }
            }
        }
        let expired: Vec<u64> = self
            .cfg
            .rules
            .iter()
            .filter(|r| r.is_expired(now))
            .map(|r| r.id)
            .collect();
        // A rule whose filter could not be deleted stays (expired but listed) so the next tick
        // retries; purging it now would orphan a live filter that nothing tracks any more.
        let stuck: Vec<u64> = expired
            .iter()
            .copied()
            .filter(|id| self.enforcer.unblock(*id).is_err())
            .collect();
        let before = self.cfg.rules.len();
        self.cfg
            .rules
            .retain(|r| !r.is_expired(now) || stuck.contains(&r.id));
        for id in expired.iter().filter(|id| !stuck.contains(id)) {
            self.log_own(now, &format!("rule {id} expired"), Response::ok("removed"));
        }
        self.pins.retain(&self.cfg.rules);
        self.filters.retain(&self.cfg.rules);
        let pruned = self.cfg.prune_groups();
        self.cfg.rules.len() != before || mode_changed || pruned
    }

    /// A line for the log, while it is on, about something the service did by itself.
    fn log_own(&mut self, now: u64, what: &str, outcome: Response) {
        if self.cfg.log_to_file {
            let time = self.wall.unwrap_or(now);
            self.journal.change(time, what.to_string(), &outcome);
        }
    }

    /// Why `rule` could never match anything, as an error. `Add` refuses such a rule; an import
    /// keeps it and says so, or one stale rule would make a whole backup impossible to restore.
    fn can_ever_match(&mut self, rule: &Rule) -> Result<(), String> {
        let mut r = rule.clone();
        r.pin = None;
        // An invalid rule is reported by whoever adds it.
        if r.validate().is_err() {
            return Ok(());
        }
        if !r.scope.can_match() {
            return Err(RuleError::AddrFamilies.to_string());
        }
        self.enforcer.admit(&r)
    }

    /// The one path for adding a rule: refuse unsupported, validate and store, enforce, roll back on failure.
    /// An allow rule is only applied while allow-list mode is active; otherwise it is just stored.
    ///
    /// `verified`: the pin was taken from the file in this very request. Any other pin (sent by
    /// a client, imported) grants nothing until the periodic check has read the file.
    pub(crate) fn add_rule(&mut self, rule: Rule, verified: bool, now: u64) -> Result<u64, String> {
        if let Some(why) = unsupported(&rule) {
            return Err(why.to_string());
        }
        let id = self.cfg.add(rule).map_err(|e| e.to_string())?;
        if verified {
            if let Some(pin) = self.cfg.rules.last().and_then(|r| r.pin.clone()) {
                self.pins.looked(id);
                self.pins.set_verdict(id, Ok(pin.clone()), &pin);
            }
        }
        let Some(r) = self.cfg.rules.last().cloned() else {
            return Err("rule vanished".to_string());
        };
        let applied = if !self.wanted(&r, now) {
            if self.switched_on(&r, now) {
                Ok(())
            } else {
                self.enforcer.check(&r)
            }
        } else {
            let done = match r.action {
                RuleAction::Block => self.enforcer.block(&r),
                RuleAction::Allow => self.enforcer.allow(&r),
            };
            if done.is_ok() && managed(&r) {
                self.filters.set(id, Installed::Filters);
            }
            done
        };
        match applied {
            Ok(()) => Ok(id),
            Err(e) => {
                self.pins.forget(id);
                self.filters.forget(id);
                let _ = self.cfg.remove(id);
                Err(format!("could not apply: {e}"))
            }
        }
    }

    /// `AddPinned`: take the pin from the file as it is now, then add the rule.
    fn add_pinned(&mut self, mut rule: Rule, now: u64) -> Result<u64, String> {
        rule.pin = None;
        rule.validate().map_err(|e| e.to_string())?;
        let AppId::Exe(path) = &rule.app else {
            return Err(crate::rule::RuleError::PinNotExe.to_string());
        };
        let digest = self
            .enforcer
            .digest(path)
            .map_err(|e| format!("cannot pin: {e}"))?;
        rule.pin = Some(digest);
        self.add_rule(rule, true, now)
    }

    /// `Pin`: trust what the file of an existing rule contains now.
    fn pin_rule(&mut self, id: u64, expect: Option<&str>, now: u64) -> (Response, bool) {
        let Some(i) = self.cfg.rules.iter().position(|r| r.id == id) else {
            return (Response::err(format!("no rule with id {id}")), false);
        };
        let rule = self.cfg.rules[i].clone();
        if rule.is_expired(now) {
            return (Response::err(format!("rule {id} has expired")), false);
        }
        let AppId::Exe(path) = &rule.app else {
            return (
                Response::err(crate::rule::RuleError::PinNotExe.to_string()),
                false,
            );
        };
        if rule.pin.is_none() && self.cfg.pinned_count() >= MAX_PINNED {
            return (
                Response::err(crate::config::ConfigError::TooManyPins.to_string()),
                false,
            );
        }
        let read = self.enforcer.digest(path);
        // Whatever happens next, this reading is newer than any the periodic check holds.
        if let Some(pin) = &rule.pin {
            self.pins.looked(id);
            self.pins.set_verdict(id, read.clone(), pin);
            // A failure is retried by the periodic check.
            self.filters.try_now(id);
            let _ = self.reconcile(id, now);
        }
        let digest = match read {
            Ok(d) => d,
            Err(e) => return (Response::err(format!("cannot pin: {e}")), false),
        };
        if expect.is_some_and(|x| !x.eq_ignore_ascii_case(&digest)) {
            return (
                Response::err(format!(
                    "cannot pin: the file changed again (now {digest}), nothing was pinned"
                )),
                false,
            );
        }
        // A rule that becomes managed with this pin already has the filters it should have.
        // (One that waits for a rebuild stays marked.)
        if !managed(&rule) && self.wanted(&rule, now) && self.filters.of(id) != Installed::Unsure {
            self.filters.set(id, Installed::Filters);
        }
        let old = self.cfg.rules[i].pin.replace(digest.clone());
        // Read for this request: older results of the periodic check are stale.
        self.pins.looked(id);
        self.pins.set_verdict(id, Ok(digest.clone()), &digest);
        let message = match old {
            Some(o) if o == digest => format!("rule {id}: the file is unchanged, pin {digest}"),
            Some(o) => format!("rule {id} pinned to the new file: {digest} (was {o})"),
            None => format!("rule {id} pinned: {digest}"),
        };
        self.filters.try_now(id);
        match self.reconcile(id, now) {
            Some(why) if self.filters.of(id) != Installed::Filters => {
                (Response::err(format!("{message}; {why}")), true)
            }
            _ => (Response::ok(message), true),
        }
    }

    /// All-or-nothing import. Returns the summary and whether anything was added.
    fn import(&mut self, rules: Vec<Rule>, now: u64) -> Result<(String, bool), (String, bool)> {
        if rules.len() > MAX_IMPORT_RULES {
            return Err((
                format!("{} rules, at most {MAX_IMPORT_RULES} allowed", rules.len()),
                false,
            ));
        }
        let saved_next_id = self.cfg.next_id;
        // Expired rules still listed (their filter delete failed) do not count: they are about to go.
        // Key -> how long that rule lasts (`u64::MAX` = permanent). A rule is a duplicate only if an
        // existing one lasts at least as long: importing a permanent rule next to a temporary one
        // of the same app must not be skipped, or the protection would end with the temporary one.
        let mut known: HashMap<String, u64> = HashMap::new();
        for r in self.cfg.rules.iter().filter(|r| !r.is_expired(now)) {
            let e = known.entry(rule_key(r)).or_insert(0);
            *e = (*e).max(r.expires_at.unwrap_or(u64::MAX));
        }
        let mut added: Vec<u64> = Vec::new();
        let mut skipped = 0usize;
        let mut inert = 0usize;
        let mut first_inert = None;
        for (i, mut rule) in rules.into_iter().enumerate() {
            // Add refuses a rule that is already over; an import must not slip one in (it would
            // hold a live filter, even a permit, until the next tick).
            if rule.is_expired(now) {
                skipped = skipped.saturating_add(1);
                continue;
            }
            // Normalise first so the duplicate check sees the same path Add would store.
            // An invalid rule falls through to add_rule, which reports the reason.
            let lasts = rule.expires_at.unwrap_or(u64::MAX);
            let duplicate = rule.validate().is_ok()
                && match known.entry(rule_key(&rule)) {
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        let covered = *o.get() >= lasts;
                        *o.get_mut() = (*o.get()).max(lasts);
                        covered
                    }
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(lasts);
                        false
                    }
                };
            if duplicate {
                skipped = skipped.saturating_add(1);
                continue;
            }
            // Checked after duplicates and expired rules were skipped: they add nothing.
            let useless = self.can_ever_match(&rule).err();
            let done = if self.addresses_over(std::slice::from_ref(&rule)) {
                Err(too_many_addresses())
            } else {
                self.add_rule(rule, false, now)
            };
            match done {
                Ok(id) => {
                    added.push(id);
                    if let Some(why) = useless {
                        inert += 1;
                        first_inert.get_or_insert_with(|| format!("rule {id}: {why}"));
                    }
                }
                Err(e) => {
                    let mut stuck = 0usize;
                    for id in added.iter().rev() {
                        // A rule whose filter cannot be deleted stays listed: it still owns a
                        // live filter, and the user can remove it (or panic) later.
                        if self.enforcer.unblock(*id).is_ok() {
                            self.pins.forget(*id);
                            self.filters.forget(*id);
                            let _ = self.cfg.remove(*id);
                        } else {
                            self.filters
                                .damaged(*id, "its filters could not be deleted");
                            stuck += 1;
                        }
                    }
                    // Reuse the ids only when every filter is really gone: an id whose filter
                    // could not be deleted must not be handed to a different rule.
                    if stuck == 0 {
                        self.cfg.next_id = saved_next_id;
                        return Err((
                            format!("import refused at rule #{i}: {e}; nothing was imported"),
                            false,
                        ));
                    }
                    return Err((
                        format!(
                            "import refused at rule #{i}: {e}; rollback incomplete: {stuck} imported rule(s) could not be removed and are still active, remove them with `remove` or run panic"
                        ),
                        true,
                    ));
                }
            }
        }
        let mut summary = format!(
            "imported {}, skipped {skipped} (duplicates), refused 0",
            added.len()
        );
        if let Some(first) = first_inert {
            summary.push_str(&format!(
                "; WARNING: {inert} of them match nothing at the moment ({first})"
            ));
        }
        Ok((summary, !added.is_empty()))
    }

    /// `SetMode{allow_list}`: refuse without `confirm`, install, then wait for `ConfirmMode`.
    fn enable_allow_list(&mut self, confirm: bool, now: u64) -> (Response, bool) {
        if self.cfg.mode == Mode::AllowList {
            return (
                Response::err(match self.pending_secs_left(now) {
                    Some(0) => "allow-list mode is reverting to block_list (retrying every second); `netgate panic` also works"
                        .to_string(),
                    Some(s) => format!(
                        "allow-list mode is already on and waiting for confirmation ({s} s left): run `netgate confirm`"
                    ),
                    None => "allow-list mode is already on".to_string(),
                }),
                false,
            );
        }
        if !confirm {
            return (
                Response::err(format!(
                    "refused: allow-list mode blocks ALL network traffic except loopback, DHCP, DNS, ICMPv6 and apps with an allow rule. \
                     It can cut this machine off the network. It starts a {ALLOW_LIST_CONFIRM_SECS} second timer: unless you confirm \
                     (`netgate confirm`) in time, the service returns to block_list by itself. Closing the service or `netgate panic` \
                     also restores the network. To go ahead, send the request with confirm=true (`netgate mode allow_list --yes`)."
                )),
                false,
            );
        }
        // Pinned rules are left out here and granted by the check that follows at once.
        self.pins.forget_verdicts(&self.cfg.rules);
        let granted = self.allow_rules(now);
        if let Err(e) = self.enforcer.enter_allow_list(&granted) {
            return (
                Response::err(format!(
                    "could not enter allow-list mode, staying in block_list: {e}"
                )),
                false,
            );
        }
        self.mark_entered(&granted);
        self.cfg.mode = Mode::AllowList;
        self.pending_until = Some(now.saturating_add(ALLOW_LIST_CONFIRM_SECS));
        self.revert_error = None;
        // The start-up problem is over: allow-list mode is on now.
        self.startup_issue = None;
        let mut message = format!(
            "allow-list mode ON. Run `netgate confirm` within {ALLOW_LIST_CONFIRM_SECS} seconds to keep it, otherwise it reverts to block_list"
        );
        let withheld = self
            .cfg
            .rules
            .iter()
            .filter(|r| {
                r.action == RuleAction::Allow && !r.is_expired(now) && !self.pins.may_grant(r)
            })
            .count();
        if withheld > 0 {
            message.push_str(&format!(
                ". {withheld} pinned allow rule(s) NOT granted yet: each is granted once its program has been read and matches (see `netgate list`)"
            ));
        }
        (Response::ok(message), true)
    }

    fn confirm_mode(&mut self, now: u64) -> (Response, bool) {
        match self.pending_until {
            Some(d) if now < d => {
                self.pending_until = None;
                (Response::ok("allow-list mode confirmed and kept"), true)
            }
            Some(_) => (
                Response::err("the confirmation window has expired, reverting to block_list"),
                false,
            ),
            None => (Response::err("nothing to confirm"), false),
        }
    }

    /// Panic: remove every filter, leave allow-list mode, forget all rules.
    fn panic_all(&mut self) -> (Response, bool) {
        let was_allow = self.cfg.mode == Mode::AllowList;
        // Best effort first; `panic` below removes everything of ours regardless.
        let left = if was_allow {
            self.enforcer.leave_allow_list()
        } else {
            Ok(())
        };
        match self.enforcer.panic() {
            Ok(n) => {
                self.cfg.rules.clear();
                self.cfg.disabled_groups.clear();
                self.pins = Pins::default();
                self.filters = Filters::default();
                self.cfg.mode = Mode::BlockList;
                self.pending_until = None;
                self.revert_error = None;
                self.panic_failed = false;
                (
                    Response::ok(format!("panic: {n} filter(s) removed, all rules cleared")),
                    true,
                )
            }
            Err(e) if was_allow && left.is_ok() => {
                self.filters.permits_gone(&self.cfg.rules);
                self.panic_failed = true;
                self.cfg.mode = Mode::BlockList;
                self.pending_until = None;
                self.revert_error = None;
                (
                    Response::err(format!(
                        "panic failed: {e} (allow-list mode was left, rules kept)"
                    )),
                    true,
                )
            }
            Err(e) => {
                self.panic_failed = true;
                if was_allow {
                    // Still on and possibly confirmed: make the tick retry leaving every second
                    // (an already expired deadline), so a failed panic can never strand the mode.
                    self.pending_until = Some(0);
                }
                // `pending_until` changed what `config_to_save` writes (block-list instead of
                // allow-list), so the file must be saved: a restart before the revert succeeds must
                // not bring allow-list mode back as if it were confirmed.
                (Response::err(format!("panic failed: {e}")), was_allow)
            }
        }
    }

    /// What the UI must show prominently: the same conditions `status` appends, without the how-to.
    fn warning(&self, now: u64) -> Option<String> {
        let mut parts = Vec::new();
        if self.not_enforced > 0 {
            parts.push(format!(
                "{} stored rule(s) were not enforced at start",
                self.not_enforced
            ));
        }
        if self.panic_failed {
            parts.push(
                "the last PANIC did not finish: some listed rules may no longer be enforced, run panic again"
                    .to_string(),
            );
        }
        if let Some(why) = &self.startup_issue {
            parts.push(why.clone());
        }
        if self.pending_secs_left(now) == Some(0) {
            parts.push("allow-list mode is reverting to block-list".to_string());
        }
        if let Some(e) = &self.revert_error {
            parts.push(format!("could not leave allow-list mode ({e}), retrying"));
        }
        if let Some(p) = self.pins.summary(&self.cfg.rules, &self.filters) {
            parts.push(p);
        }
        if let Some(f) = self.filters.summary() {
            parts.push(f);
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    fn status(&self, now: u64) -> String {
        let mut s = format!("mode {:?}, {} rule(s)", self.cfg.mode, self.cfg.rules.len());
        match self.pending_secs_left(now) {
            // Deadline passed (or a failed panic): it can no longer be confirmed, it is reverting.
            Some(0) => s.push_str(
                ", allow-list is reverting to block_list (retrying every second; `netgate panic` also works)",
            ),
            Some(left) => s.push_str(&format!(
                ", allow-list confirmation pending: {left} s left (run `netgate confirm`)"
            )),
            None => {}
        }
        if self.not_enforced > 0 {
            s.push_str(&format!(
                ", WARNING: {} stored rule(s) were NOT enforced at start (see the service console); remove and add them again",
                self.not_enforced
            ));
        }
        if self.panic_failed {
            s.push_str(
                ", WARNING: the last PANIC did not finish: some listed rules may no longer be enforced, run panic again",
            );
        }
        if let Some(e) = &self.revert_error {
            s.push_str(&format!(
                ", WARNING: could not leave allow-list mode ({e}); retrying every second, `netgate panic` also works"
            ));
        }
        let off = self.switched_off(now).len();
        if off > 0 {
            s.push_str(&format!(
                ", {off} rule(s) switched off now by their schedule or group"
            ));
        }
        if let Some(p) = self.pins.summary(&self.cfg.rules, &self.filters) {
            s.push_str(&format!(", WARNING: {p}"));
        }
        if let Some(f) = self.filters.summary() {
            s.push_str(&format!(", WARNING: {f}"));
        }
        s
    }

    /// Whether adding `new` would name more addresses than all rules may.
    fn addresses_over(&self, new: &[Rule]) -> bool {
        let added = address_count(new);
        added > 0 && address_count(&self.cfg.rules).saturating_add(added) > MAX_TOTAL_ADDRS
    }

    /// The program file `req` needs the digest of. The service reads it before it hands the
    /// request to [`Self::handle`], without holding the controller.
    pub fn path_to_read(&self, req: &Request) -> Option<String> {
        let rule = match req {
            Request::AddPinned { rule } => {
                let mut r = rule.clone();
                r.pin = None;
                r.validate().ok()?;
                r
            }
            Request::Pin { id, .. } => self.cfg.rules.iter().find(|r| r.id == *id)?.clone(),
            _ => return None,
        };
        match rule.app {
            AppId::Exe(p) => Some(p),
            _ => None,
        }
    }

    /// Returns the response and whether the config must be saved (use [`Self::config_to_save`]).
    pub fn handle(&mut self, req: Request, now: u64) -> (Response, bool) {
        // Described before the request is consumed; written after it, with its outcome.
        let described = journal::describe(&req);
        let logged_before = self.cfg.log_to_file;
        let mut changed = if req == Request::Panic {
            self.expire(now)
        } else {
            self.tick(now)
        };
        let resp = match req {
            Request::Status => Response::ok(self.status(now)),
            Request::List => Response::State {
                mode: self.cfg.mode,
                rules: self.cfg.rules.clone(),
                pending_secs: self.pending_secs_left(now),
                instance: self.instance,
                warning: self.warning(now),
                pin_problems: self.pins.problems(&self.cfg.rules, &self.filters),
                disabled_groups: self.cfg.disabled_groups.clone(),
                switched_off: self.switched_off(now),
                log_file: Some(self.cfg.log_to_file),
            },
            // A rule that is already over would be reported as added and vanish at the next tick.
            Request::Add { rule } | Request::AddPinned { rule } if rule.is_expired(now) => {
                Response::err("rule has already expired (its end time is in the past)")
            }
            Request::Add { rule } | Request::AddPinned { rule }
                if self.addresses_over(std::slice::from_ref(&rule)) =>
            {
                Response::err(too_many_addresses())
            }
            Request::Add { rule } => match self
                .can_ever_match(&rule)
                .and_then(|()| self.add_rule(rule, false, now))
            {
                Ok(id) => {
                    changed = true;
                    self.apps.forget_ruled(&self.cfg.rules, now);
                    Response::ok(self.added_message(id))
                }
                Err(e) => Response::err(e),
            },
            Request::AddPinned { rule } => match self
                .can_ever_match(&rule)
                .and_then(|()| self.add_pinned(rule, now))
            {
                Ok(id) => {
                    changed = true;
                    self.apps.forget_ruled(&self.cfg.rules, now);
                    Response::ok(self.added_message(id))
                }
                Err(e) => Response::err(e),
            },
            Request::Pin { id, expect } => {
                let (r, c) = self.pin_rule(id, expect.as_deref(), now);
                changed |= c;
                r
            }
            Request::Import { rules } => match self.import(rules, now) {
                Ok((summary, any)) => {
                    changed |= any;
                    self.apps.forget_ruled(&self.cfg.rules, now);
                    Response::ok(summary)
                }
                Err((e, save)) => {
                    changed |= save;
                    Response::err(e)
                }
            },
            Request::Remove { id } => {
                if !self.cfg.rules.iter().any(|r| r.id == id) {
                    Response::err(format!("no rule with id {id}"))
                } else {
                    // Delete the filter FIRST: if that fails the rule stays listed, so the user
                    // can retry and the filter is never left live without a rule that owns it.
                    match self.enforcer.unblock(id) {
                        Ok(()) => match self.cfg.remove(id) {
                            Ok(_) => {
                                self.pins.forget(id);
                                self.filters.forget(id);
                                changed = true;
                                Response::ok(format!("rule {id} removed"))
                            }
                            Err(e) => Response::err(e.to_string()),
                        },
                        Err(e) => {
                            // Some filters may be gone already: rebuilt by the next round.
                            self.filters
                                .damaged(id, &format!("could not delete its filters: {e}"));
                            Response::err(format!(
                                "rule {id} NOT removed, its filter could not be deleted (try again): {e}"
                            ))
                        }
                    }
                }
            }
            Request::SetMode {
                mode: Mode::BlockList,
                ..
            } => match self.leave_allow_mode() {
                Ok(c) => {
                    changed |= c;
                    Response::ok("mode block_list")
                }
                Err(e) => Response::err(format!(
                    "could not leave allow-list mode, still on: {e}; try again or run panic"
                )),
            },
            Request::SetMode {
                mode: Mode::AllowList,
                confirm,
            } => {
                let (r, c) = self.enable_allow_list(confirm, now);
                changed |= c;
                r
            }
            Request::ConfirmMode => {
                let (r, c) = self.confirm_mode(now);
                changed |= c;
                r
            }
            Request::Events { after } => Response::Events {
                events: self
                    .events
                    .lock()
                    .map(|l| l.since(after, 500))
                    .unwrap_or_default()
                    .into_iter()
                    // One that arrived this instant has not been looked at yet: next time.
                    .filter(|e| e.seq <= self.observed)
                    .collect(),
            },
            Request::Stats => self.stats.reply(),
            Request::StatsClear => {
                self.stats.clear(now);
                Response::ok("statistics cleared")
            }
            Request::LogFile { on } => {
                changed |= self.cfg.log_to_file != on;
                self.cfg.log_to_file = on;
                Response::ok(if on { "log file on" } else { "log file off" })
            }
            Request::GroupSet { name, enabled } => {
                let (r, c) = self.group_set(&name, enabled, now);
                changed |= c;
                r
            }
            Request::GroupRemove { name } => {
                let (r, c) = self.group_remove(&name);
                changed |= c;
                r
            }
            Request::GroupReplace { name, rules } => {
                let (r, c) = self.group_replace(&name, rules, now);
                changed |= c;
                r
            }
            Request::Apps => self.apps_reply(now),
            Request::AppsTrack { on } => self.set_tracking(on, now),
            Request::AppsIgnore { path } => match self.apps.ignore(&path) {
                Ok(()) => Response::ok("ignored"),
                Err(e) => Response::err(e),
            },
            Request::AppsUnignore { path } => match self.apps.unignore(&path) {
                Ok(()) => Response::ok("no longer ignored"),
                Err(e) => Response::err(e),
            },
            Request::AppsClear => {
                self.apps.clear();
                Response::ok("list of programs cleared")
            }
            Request::Panic => {
                let (r, c) = self.panic_all();
                changed |= c;
                r
            }
        };
        // Switching the log off is its last line.
        if let Some(what) = described {
            if logged_before || self.cfg.log_to_file {
                // The clock of the connection lines around it.
                let time = self.wall.unwrap_or(now);
                self.journal.change(time, what, &resp);
            }
        }
        (resp, changed)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rule::{AppId, Direction, Protocol, Scope};
    use std::collections::BTreeSet;
    use std::io::Cursor;

    #[test]
    fn a_rule_that_could_never_match_is_refused_when_added() {
        let mut c = ctl();
        let mut inert = exe_rule(r"C:\a.exe");
        inert.scope.remote_addr = vec!["1.2.3.4".parse().unwrap()];
        inert.scope.local_addr = vec!["::1".parse().unwrap()];
        let mut service = exe_rule(r"C:\a.exe");
        service.app = AppId::Service("unmatchable".into());
        for (rule, why) in [
            (inert.clone(), "different IP versions"),
            (service.clone(), "it would match nothing"),
        ] {
            // Allow rules too, although nothing is installed for them in block-list mode.
            for action in [RuleAction::Block, RuleAction::Allow] {
                let mut r = rule.clone();
                r.action = action;
                let (resp, changed) = c.handle(Request::Add { rule: r }, 0);
                assert!(
                    matches!(&resp, Response::Error { message } if message.contains(why)),
                    "{resp:?}"
                );
                assert!(!changed);
            }
        }
        assert!(c.cfg.rules.is_empty());
        assert!(c.enforcer.live.is_empty());
    }

    #[test]
    fn an_import_keeps_a_rule_that_matches_nothing_and_says_so() {
        let mut c = ctl();
        let mut service = exe_rule(r"C:\a.exe");
        service.app = AppId::Service("unmatchable".into());
        let (resp, changed) = c.handle(
            Request::Import {
                rules: vec![exe_rule(r"C:\b.exe"), service],
            },
            0,
        );
        assert_eq!(
            resp,
            Response::Ok {
                message: "imported 2, skipped 0 (duplicates), refused 0; WARNING: 1 of them match nothing at the moment (rule 2: it would match nothing)".into()
            }
        );
        assert!(changed);
        assert_eq!(c.cfg.rules.len(), 2);
    }

    #[test]
    fn a_stored_rule_that_could_never_match_is_left_alone() {
        let mut inert = exe_rule(r"C:\a.exe");
        inert.id = 1;
        inert.scope.remote_addr = vec!["1.2.3.4".parse().unwrap()];
        inert.scope.local_addr = vec!["::1".parse().unwrap()];
        let mut service = exe_rule(r"C:\a.exe");
        service.id = 2;
        service.app = AppId::Service("unmatchable".into());
        let mut cfg = Config {
            next_id: 3,
            rules: vec![inert, service],
            ..Config::default()
        };
        cfg.validate().unwrap();
        let mut c = Controller::new(cfg, Fake::default());
        assert!(c.startup(0).is_empty());
        assert_eq!(c.cfg.rules.len(), 2);
        assert_eq!(c.enforcer.live, BTreeSet::from([1, 2]));
    }

    #[derive(Default)]
    pub(crate) struct Fake {
        /// File contents' digest per path; a missing path cannot be read.
        pub(crate) files: HashMap<String, String>,
        /// Rule ids with a filter (block or allow).
        pub(crate) live: BTreeSet<u64>,
        pub(crate) fail_block: bool,
        fail_enter: bool,
        fail_leave: bool,
        pub(crate) fail_panic: bool,
        pub(crate) fail_unblock: bool,
        /// `unblock` deletes the filters and still reports a failure.
        pub(crate) partial_unblock: bool,
        pub(crate) fail_check: bool,
        pub(crate) block_calls: u32,
        /// `unblock` fails for these rule ids only.
        pub(crate) stuck: BTreeSet<u64>,
        /// `block` fails once it has been called this many times.
        pub(crate) block_limit: Option<u32>,
        /// What `origin` answers per run-time filter id.
        pub(crate) origins: HashMap<u64, Cause>,
        /// `unblock` makes `origin` forget every filter, as deleting them does.
        pub(crate) forget_origins_on_unblock: bool,
        pub(crate) origin_calls: std::cell::Cell<u32>,
        /// True while block-all and the fixed permits are installed.
        in_allow: bool,
        enter_calls: u32,
        leave_calls: u32,
        /// Allow rule ids passed to the last `enter_allow_list` or `allow`.
        allowed: BTreeSet<u64>,
    }
    impl Enforcer for Fake {
        fn block(&mut self, r: &Rule) -> Result<(), String> {
            self.block_calls += 1;
            if self.fail_block || self.block_limit.is_some_and(|n| self.block_calls > n) {
                return Err("boom".into());
            }
            self.live.insert(r.id);
            Ok(())
        }
        fn allow(&mut self, r: &Rule) -> Result<(), String> {
            assert!(self.in_allow, "allow filters only exist in allow-list mode");
            if self.fail_block {
                return Err("boom".into());
            }
            self.live.insert(r.id);
            self.allowed.insert(r.id);
            Ok(())
        }
        fn unblock(&mut self, id: u64) -> Result<(), String> {
            if self.partial_unblock {
                self.live.remove(&id);
                return Err("unblock failed part way".into());
            }
            if self.fail_unblock || self.stuck.contains(&id) {
                return Err("unblock failed".into());
            }
            self.live.remove(&id);
            self.allowed.remove(&id);
            if self.forget_origins_on_unblock {
                self.origins.clear();
            }
            Ok(())
        }
        fn enter_allow_list(&mut self, rules: &[Rule]) -> Result<(), String> {
            self.enter_calls += 1;
            if self.fail_enter {
                return Err("enter failed".into());
            }
            self.in_allow = true;
            for r in rules {
                assert_eq!(r.action, RuleAction::Allow);
                self.live.insert(r.id);
                self.allowed.insert(r.id);
            }
            Ok(())
        }
        fn leave_allow_list(&mut self) -> Result<(), String> {
            self.leave_calls += 1;
            if self.fail_leave {
                return Err("leave failed".into());
            }
            self.in_allow = false;
            for id in std::mem::take(&mut self.allowed) {
                self.live.remove(&id);
            }
            Ok(())
        }
        fn origin(&self, id: u64) -> Cause {
            self.origin_calls.set(self.origin_calls.get() + 1);
            self.origins.get(&id).copied().unwrap_or(Cause::Other)
        }
        fn admit(&mut self, rule: &Rule) -> Result<(), String> {
            match &rule.app {
                AppId::Service(n) if n == "unmatchable" => Err("it would match nothing".into()),
                _ => Ok(()),
            }
        }
        fn check(&mut self, _: &Rule) -> Result<(), String> {
            if self.fail_check {
                Err("no such file".into())
            } else {
                Ok(())
            }
        }
        fn digest(&mut self, path: &str) -> Result<String, String> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| "no file".into())
        }
        fn panic(&mut self) -> Result<usize, String> {
            if self.fail_panic {
                return Err("panic boom".into());
            }
            let n = self.live.len();
            self.live.clear();
            self.allowed.clear();
            self.in_allow = false;
            Ok(n)
        }
    }

    pub(crate) fn exe_rule(p: &str) -> Rule {
        Rule {
            id: 0,
            app: AppId::Exe(p.into()),
            direction: Direction::Outbound,
            action: RuleAction::Block,
            scope: Scope::default(),
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
        }
    }

    pub(crate) fn ctl() -> Controller<Fake> {
        Controller::new(Config::default(), Fake::default())
    }

    #[test]
    fn add_list_remove() {
        let mut c = ctl();
        let (r, ch) = c.handle(
            Request::Add {
                rule: exe_rule("C:\\a.exe"),
            },
            0,
        );
        assert!(ch && matches!(r, Response::Ok { .. }));
        assert_eq!(c.enforcer.live.len(), 1);
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(r, Response::State { ref rules, .. } if rules.len() == 1));
        let (r, ch) = c.handle(Request::Remove { id: 1 }, 0);
        assert!(ch && matches!(r, Response::Ok { .. }));
        assert!(c.enforcer.live.is_empty());
        let (r, _) = c.handle(Request::Remove { id: 1 }, 0);
        assert!(matches!(r, Response::Error { .. }));
    }

    #[test]
    fn accepts_scoped_exe_block_rules() {
        let mut c = ctl();
        let mut r = exe_rule(r"C:\a.exe");
        r.scope = Scope {
            protocol: Protocol::Tcp,
            remote_port: Some((80, 90)),
            remote_addr: vec!["10.0.0.1".parse().unwrap()],
            ..Scope::default()
        };
        let (resp, ch) = c.handle(Request::Add { rule: r.clone() }, 0);
        assert!(ch && matches!(resp, Response::Ok { .. }), "{resp:?}");
        assert_eq!(c.cfg.rules[0].scope, r.scope);
        assert_eq!(c.enforcer.live.len(), 1);
        // a port without protocol is still refused by validation
        let mut bad = exe_rule(r"C:\b.exe");
        bad.scope.remote_port = Some((80, 80));
        let (resp, ch) = c.handle(Request::Add { rule: bad }, 0);
        assert!(!ch && matches!(resp, Response::Error { .. }));
        assert_eq!(c.cfg.rules.len(), 1);
    }

    #[test]
    fn service_and_package_rules_are_stored_and_enforced() {
        let mut c = ctl();
        for app in [
            AppId::Service("Dnscache".into()),
            AppId::Package("Microsoft.WindowsStore_8wekyb3d8bbwe".into()),
        ] {
            let rule = Rule {
                app,
                ..exe_rule(r"C:\a.exe")
            };
            let (r, ch) = c.handle(Request::Add { rule }, 0);
            assert!(ch && matches!(r, Response::Ok { .. }), "{r:?}");
        }
        assert_eq!(c.cfg.rules.len(), 2);
        assert_eq!(c.enforcer.live.len(), 2);
        // A name Windows would never accept is still refused, with nothing stored.
        let bad = Rule {
            app: AppId::Service("a b".into()),
            ..exe_rule(r"C:\a.exe")
        };
        let (r, ch) = c.handle(Request::Add { rule: bad }, 0);
        assert!(!ch && matches!(r, Response::Error { .. }));
        assert_eq!(c.cfg.rules.len(), 2);
    }

    // ---- allow-list mode ----

    fn allow_rule(p: &str) -> Rule {
        Rule {
            action: RuleAction::Allow,
            ..exe_rule(p)
        }
    }

    fn enable(c: &mut Controller<Fake>, now: u64) -> (Response, bool) {
        c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            now,
        )
    }

    fn set_block(c: &mut Controller<Fake>, now: u64) -> (Response, bool) {
        c.handle(
            Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            },
            now,
        )
    }

    fn is_err(r: &Response) -> bool {
        matches!(r, Response::Error { .. })
    }

    fn status_text(c: &mut Controller<Fake>, now: u64) -> String {
        match c.handle(Request::Status, now).0 {
            Response::Ok { message } => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn enable_without_confirm_is_refused_and_explains() {
        let mut c = ctl();
        let (r, ch) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: false,
            },
            0,
        );
        assert!(!ch);
        assert!(
            matches!(r, Response::Error { ref message } if message.contains("confirm") && message.contains("60"))
        );
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert_eq!(c.enforcer.enter_calls, 0);
    }

    #[test]
    fn confirm_field_defaults_to_false_in_json() {
        let r: Request = serde_json::from_str(r#"{"cmd":"set_mode","mode":"allow_list"}"#).unwrap();
        assert_eq!(
            r,
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: false
            }
        );
        assert_eq!(
            serde_json::to_string(&Request::ConfirmMode).unwrap(),
            r#"{"cmd":"confirm_mode"}"#
        );
    }

    #[test]
    fn enable_then_confirm_keeps_mode() {
        let mut c = ctl();
        let (r, ch) = enable(&mut c, 1000);
        assert!(ch && matches!(r, Response::Ok { .. }));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.enforcer.in_allow);
        assert_eq!(c.pending_secs_left(1010), Some(50));
        let (r, ch) = c.handle(Request::ConfirmMode, 1059);
        assert!(ch && matches!(r, Response::Ok { .. }));
        assert_eq!(c.pending_secs_left(1059), None);
        // No revert any more, however late the tick.
        assert!(!c.tick(5000));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.enforcer.in_allow && c.enforcer.leave_calls == 0);
    }

    #[test]
    fn unconfirmed_enable_reverts_on_tick() {
        let mut c = ctl();
        enable(&mut c, 1000);
        assert!(!c.tick(1059));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.tick(1060), "deadline reached: revert reports a change");
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
        assert_eq!(c.pending_secs_left(1060), None);
    }

    #[test]
    fn expiry_is_handled_by_handle_without_a_separate_tick() {
        let mut c = ctl();
        enable(&mut c, 0);
        let (r, ch) = c.handle(Request::Status, 61);
        assert!(ch, "handle reports the reverted mode as a change");
        assert!(matches!(r, Response::Ok { ref message } if message.contains("BlockList")));
        assert!(!c.enforcer.in_allow);
        // And confirming afterwards finds nothing.
        let (r, _) = c.handle(Request::ConfirmMode, 61);
        assert!(matches!(r, Response::Error { ref message } if message == "nothing to confirm"));
    }

    #[test]
    fn confirm_after_expiry_is_refused_even_if_revert_failed() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_leave = true;
        let (r, ch) = c.handle(Request::ConfirmMode, 60);
        assert!(!ch && is_err(&r));
        assert_eq!(c.cfg.mode, Mode::AllowList, "revert failed, still on");
    }

    #[test]
    fn confirm_without_pending_is_an_error() {
        let mut c = ctl();
        let (r, ch) = c.handle(Request::ConfirmMode, 0);
        assert!(
            !ch && matches!(r, Response::Error { ref message } if message == "nothing to confirm")
        );
        // Also after a confirmation was already used.
        enable(&mut c, 0);
        assert!(!is_err(&c.handle(Request::ConfirmMode, 1).0));
        assert!(
            is_err(&c.handle(Request::ConfirmMode, 2).0),
            "confirm twice"
        );
    }

    #[test]
    fn enabling_twice_is_refused_and_keeps_the_deadline() {
        let mut c = ctl();
        enable(&mut c, 0);
        let (r, ch) = enable(&mut c, 30);
        assert!(!ch && is_err(&r));
        assert_eq!(c.enforcer.enter_calls, 1);
        assert_eq!(c.pending_secs_left(30), Some(30), "deadline not extended");
        c.handle(Request::ConfirmMode, 31);
        let (r, ch) = enable(&mut c, 40);
        assert!(!ch && is_err(&r));
        assert_eq!(c.enforcer.enter_calls, 1);
    }

    #[test]
    fn enter_failure_stays_in_block_list() {
        let mut c = ctl();
        c.enforcer.fail_enter = true;
        let (r, ch) = enable(&mut c, 0);
        assert!(
            !ch && matches!(r, Response::Error { ref message } if message.contains("enter failed"))
        );
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert_eq!(c.pending_secs_left(0), None);
        assert!(!c.enforcer.in_allow);
    }

    #[test]
    fn leave_failure_on_expiry_is_retried_and_reported() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_leave = true;
        assert!(!c.tick(60));
        assert_eq!(
            c.cfg.mode,
            Mode::AllowList,
            "never claims block_list half-way"
        );
        assert!(status_text(&mut c, 61).contains("WARNING"));
        assert!(c.enforcer.leave_calls >= 2, "retried on the next call");
        c.enforcer.fail_leave = false;
        assert!(c.tick(62));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
        assert!(!status_text(&mut c, 63).contains("WARNING"));
    }

    #[test]
    fn set_block_list_leaves_allow_list_and_clears_pending() {
        let mut c = ctl();
        enable(&mut c, 0);
        let (r, ch) = set_block(&mut c, 5);
        assert!(ch && !is_err(&r));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
        assert_eq!(c.pending_secs_left(5), None);
        // Block-list to block-list changes nothing.
        let (_, ch) = set_block(&mut c, 6);
        assert!(!ch);
    }

    #[test]
    fn set_block_list_failure_keeps_allow_list() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_leave = true;
        let (r, ch) = set_block(&mut c, 5);
        assert!(!ch && is_err(&r));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.pending_secs_left(5).is_some(), "timer keeps protecting");
    }

    #[test]
    fn panic_while_pending_leaves_allow_list() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule("C:\\a.exe"),
            },
            0,
        );
        enable(&mut c, 0);
        let (r, ch) = c.handle(Request::Panic, 10);
        assert!(ch && !is_err(&r));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert_eq!(c.pending_secs_left(10), None);
        assert!(!c.enforcer.in_allow && c.enforcer.live.is_empty());
        assert!(c.cfg.rules.is_empty());
        assert!(!c.tick(1000), "nothing left to revert");
    }

    #[test]
    fn panic_still_leaves_allow_list_when_panic_call_fails() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_panic = true;
        let (r, ch) = c.handle(Request::Panic, 1);
        assert!(ch && is_err(&r));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
        // Both fail: stays on, timer keeps running.
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_panic = true;
        c.enforcer.fail_leave = true;
        let (r, ch) = c.handle(Request::Panic, 1);
        // `ch`: the file must be saved as block_list while the revert is retried.
        assert!(ch && is_err(&r));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.pending_secs_left(1).is_some());
    }

    #[test]
    fn failed_panic_on_confirmed_allow_list_keeps_retrying_leave() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.handle(Request::ConfirmMode, 1);
        c.enforcer.fail_panic = true;
        c.enforcer.fail_leave = true;
        let (r, _) = c.handle(Request::Panic, 2);
        assert!(is_err(&r));
        assert_eq!(c.cfg.mode, Mode::AllowList);
        // Nothing pending from the user's side, yet the tick must retry the leave now.
        c.tick(3);
        assert!(c.enforcer.leave_calls >= 2);
        // Once leaving works again the next tick gets the machine out of allow-list.
        c.enforcer.fail_leave = false;
        c.tick(4);
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
    }

    #[test]
    fn panic_partial_failure_clears_stale_revert_warning() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_leave = true;
        c.tick(61); // expiry revert fails, warning recorded
        assert!(status_text(&mut c, 62).contains("WARNING"));
        c.enforcer.fail_leave = false;
        c.enforcer.fail_panic = true;
        let (r, _) = c.handle(Request::Panic, 63);
        assert!(is_err(&r));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        // The stale "could not leave allow-list" warning is gone; the failed panic is reported.
        assert!(!status_text(&mut c, 64).contains("could not leave"));
    }

    #[test]
    fn expired_rule_whose_filter_cannot_be_removed_is_kept_and_retried() {
        let mut c = ctl();
        let mut r = exe_rule("C:\\a.exe");
        r.expires_at = Some(100);
        c.handle(Request::Add { rule: r }, 0);
        c.enforcer.fail_unblock = true;
        c.tick(100);
        assert_eq!(
            c.cfg.rules.len(),
            1,
            "must not forget a rule with a live filter"
        );
        c.enforcer.fail_unblock = false;
        assert!(c.tick(101));
        assert!(c.cfg.rules.is_empty() && c.enforcer.live.is_empty());
    }

    #[test]
    fn the_log_says_when_the_service_reverts_or_a_rule_runs_out() {
        let mut c = ctl();
        c.handle(Request::LogFile { on: true }, 1);
        let mut rule = exe_rule(r"C:\a.exe");
        rule.expires_at = Some(50);
        c.handle(Request::Add { rule }, 2);
        enable(&mut c, 100);
        c.tick(100 + ALLOW_LIST_CONFIRM_SECS);
        let text = c.journal.take(200).unwrap();
        assert!(text.contains("rule 1 expired"), "{text}");
        assert!(text.contains("allow-list mode not confirmed"), "{text}");
    }

    #[test]
    fn status_reports_pending_confirmation() {
        let mut c = ctl();
        enable(&mut c, 100);
        let s = status_text(&mut c, 130);
        assert!(s.contains("AllowList") && s.contains("30 s left"), "{s}");
        c.handle(Request::ConfirmMode, 131);
        assert!(!status_text(&mut c, 132).contains("pending"));
    }

    #[test]
    fn unconfirmed_allow_list_is_never_persisted() {
        let mut c = ctl();
        enable(&mut c, 0);
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert_eq!(c.config_to_save().mode, Mode::BlockList);
        c.handle(Request::ConfirmMode, 1);
        assert_eq!(c.config_to_save().mode, Mode::AllowList);
    }

    #[test]
    fn allow_rule_in_block_list_is_stored_but_not_applied() {
        let mut c = ctl();
        let (r, ch) = c.handle(
            Request::Add {
                rule: allow_rule("C:\\a.exe"),
            },
            0,
        );
        assert!(ch && !is_err(&r));
        assert_eq!(c.cfg.rules.len(), 1);
        assert!(c.enforcer.live.is_empty(), "no effect in block_list");
        // Entering applies it together with block-all.
        enable(&mut c, 0);
        assert_eq!(c.enforcer.allowed, BTreeSet::from([1]));
        // Leaving removes it again but keeps the stored rule.
        set_block(&mut c, 1);
        assert!(c.enforcer.live.is_empty());
        assert_eq!(c.cfg.rules.len(), 1);
    }

    #[test]
    fn allow_rules_apply_and_unapply_immediately_in_allow_list() {
        let mut c = ctl();
        enable(&mut c, 0);
        let (r, _) = c.handle(
            Request::Add {
                rule: allow_rule("C:\\a.exe"),
            },
            1,
        );
        assert!(!is_err(&r));
        assert_eq!(c.enforcer.allowed, BTreeSet::from([1]));
        let (r, _) = c.handle(
            Request::Add {
                rule: exe_rule("C:\\b.exe"),
            },
            1,
        );
        assert!(!is_err(&r));
        assert_eq!(c.enforcer.live, BTreeSet::from([1, 2]));
        assert_eq!(c.enforcer.allowed, BTreeSet::from([1]));
        let (r, _) = c.handle(Request::Remove { id: 1 }, 2);
        assert!(!is_err(&r));
        assert_eq!(c.enforcer.live, BTreeSet::from([2]));
        assert!(c.enforcer.allowed.is_empty());
    }

    #[test]
    fn allow_rule_enforcer_failure_rolls_back_in_allow_list() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_block = true;
        let (r, ch) = c.handle(
            Request::Add {
                rule: allow_rule("C:\\a.exe"),
            },
            1,
        );
        assert!(!ch && is_err(&r));
        assert!(c.cfg.rules.is_empty());
    }

    #[test]
    fn allow_rules_survive_import_and_expire() {
        let mut c = ctl();
        let mut timed = allow_rule("C:\\t.exe");
        timed.expires_at = Some(100);
        let r = import_with(&mut c, vec![allow_rule("C:\\a.exe"), timed]);
        assert!(matches!(r, Response::Ok { ref message } if message.starts_with("imported 2")));
        enable(&mut c, 0);
        assert_eq!(c.enforcer.allowed.len(), 2);
        c.handle(Request::ConfirmMode, 1);
        c.handle(Request::Status, 100);
        assert_eq!(c.enforcer.allowed, BTreeSet::from([1]));
    }

    fn cfg_with_allow_mode(at_start: bool) -> Config {
        let mut cfg = Config::default();
        cfg.add(exe_rule("C:\\b.exe")).unwrap();
        cfg.add(allow_rule("C:\\a.exe")).unwrap();
        cfg.mode = Mode::AllowList;
        cfg.allow_list_at_start = at_start;
        cfg
    }

    #[test]
    fn startup_ignores_stored_allow_list_by_default() {
        let mut c = Controller::new(cfg_with_allow_mode(false), Fake::default());
        let w = c.startup(0);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert_eq!(c.enforcer.enter_calls, 0);
        // The block rule is applied, the allow rule is not.
        assert_eq!(c.enforcer.live, BTreeSet::from([1]));
    }

    #[test]
    fn startup_enters_allow_list_without_timer_when_enabled() {
        let mut c = Controller::new(cfg_with_allow_mode(true), Fake::default());
        assert!(c.startup(0).is_empty());
        assert_eq!(c.cfg.mode, Mode::AllowList);
        assert!(c.enforcer.in_allow);
        assert_eq!(c.enforcer.allowed, BTreeSet::from([2]));
        assert_eq!(c.pending_secs_left(0), None, "no confirmation timer");
        assert!(!c.tick(10_000));
        assert_eq!(c.cfg.mode, Mode::AllowList);
    }

    #[test]
    fn startup_falls_back_to_block_list_when_enter_fails() {
        let fake = Fake {
            fail_enter: true,
            ..Fake::default()
        };
        let mut c = Controller::new(cfg_with_allow_mode(true), fake);
        let w = c.startup(0);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("block_list"));
        assert_eq!(c.cfg.mode, Mode::BlockList);
        assert!(!c.enforcer.in_allow);
    }

    #[test]
    fn enforcer_failure_rolls_back() {
        let mut c = ctl();
        c.enforcer.fail_block = true;
        let (r, ch) = c.handle(
            Request::Add {
                rule: exe_rule("C:\\a.exe"),
            },
            0,
        );
        assert!(!ch && matches!(r, Response::Error { .. }));
        assert!(c.cfg.rules.is_empty());
    }

    #[test]
    fn invalid_path_is_rejected() {
        let mut c = ctl();
        let (r, _) = c.handle(
            Request::Add {
                rule: exe_rule("..\\a.exe"),
            },
            0,
        );
        assert!(matches!(r, Response::Error { .. }));
    }

    #[test]
    fn expired_rules_are_removed() {
        let mut c = ctl();
        let mut r = exe_rule("C:\\a.exe");
        r.expires_at = Some(100);
        c.handle(Request::Add { rule: r }, 0);
        assert_eq!(c.enforcer.live.len(), 1);
        let (_, ch) = c.handle(Request::Status, 100);
        assert!(ch);
        assert!(c.enforcer.live.is_empty() && c.cfg.rules.is_empty());
    }

    #[test]
    fn panic_clears_everything() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule("C:\\a.exe"),
            },
            0,
        );
        c.handle(
            Request::Add {
                rule: exe_rule("C:\\b.exe"),
            },
            0,
        );
        let (r, ch) = c.handle(Request::Panic, 0);
        assert!(ch && matches!(r, Response::Ok { .. }));
        assert!(c.enforcer.live.is_empty() && c.cfg.rules.is_empty());
    }

    #[test]
    fn startup_applies_and_warns() {
        let mut cfg = Config::default();
        cfg.add(exe_rule("C:\\a.exe")).unwrap();
        let mut c = Controller::new(cfg, Fake::default());
        assert!(c.startup(0).is_empty());
        assert_eq!(c.enforcer.live.len(), 1);
        let mut c = Controller::new(
            c.cfg,
            Fake {
                fail_block: true,
                ..Fake::default()
            },
        );
        assert_eq!(c.startup(0).len(), 1);
    }

    fn import_with(c: &mut Controller<Fake>, rules: Vec<Rule>) -> Response {
        c.handle(Request::Import { rules }, 0).0
    }

    #[test]
    fn import_adds_skips_duplicates_and_reports() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule("C:\\a.exe"),
            },
            0,
        );
        let r = import_with(
            &mut c,
            vec![
                exe_rule("c:/A.exe"),
                exe_rule("C:\\b.exe"),
                exe_rule("C:\\c.exe"),
            ],
        );
        assert_eq!(
            r,
            Response::Ok {
                message: "imported 2, skipped 1 (duplicates), refused 0".into()
            }
        );
        assert_eq!(c.cfg.rules.len(), 3);
        assert_eq!(c.enforcer.live.len(), 3);
        let ids: Vec<u64> = c.cfg.rules.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![1, 2, 3], "fresh ids assigned");
        let (r, ch) = c.handle(
            Request::Import {
                rules: vec![exe_rule("C:\\b.exe")],
            },
            0,
        );
        assert!(!ch);
        assert!(
            matches!(r, Response::Ok { ref message } if message.starts_with("imported 0, skipped 1"))
        );
    }

    #[test]
    fn import_repeat_inside_request_is_skipped() {
        let mut c = ctl();
        let r = import_with(&mut c, vec![exe_rule("C:\\a.exe"), exe_rule("C:\\a.exe")]);
        assert!(
            matches!(r, Response::Ok { ref message } if message.starts_with("imported 1, skipped 1"))
        );
        assert_eq!(c.cfg.rules.len(), 1);
    }

    #[test]
    fn import_is_all_or_nothing_on_refusal() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule("C:\\keep.exe"),
            },
            0,
        );
        // A rule with an invalid name is refused (the whole import rolls back).
        let allow = Rule {
            app: AppId::Service("z z".into()),
            ..exe_rule("C:\\z.exe")
        };
        let (r, ch) = c.handle(
            Request::Import {
                rules: vec![
                    exe_rule("C:\\a.exe"),
                    exe_rule("C:\\b.exe"),
                    allow,
                    exe_rule("C:\\d.exe"),
                ],
            },
            0,
        );
        assert!(!ch);
        assert!(matches!(r, Response::Error { ref message } if message.contains("#2")));
        assert_eq!(c.cfg.rules.len(), 1);
        assert_eq!(c.enforcer.live, BTreeSet::from([1]));
        assert_eq!(
            c.cfg.next_id, 2,
            "ids are not burned by a rolled back import"
        );
    }

    #[test]
    fn import_rolls_back_on_invalid_rule_and_enforcer_failure() {
        let mut c = ctl();
        let r = import_with(&mut c, vec![exe_rule("C:\\a.exe"), exe_rule("..\\bad.exe")]);
        assert!(matches!(r, Response::Error { ref message } if message.contains("#1")));
        assert!(c.cfg.rules.is_empty() && c.enforcer.live.is_empty());

        // The enforcer fails on the second rule: the first must be unblocked again.
        struct Flaky(BTreeSet<u64>, u32);
        impl Enforcer for Flaky {
            fn block(&mut self, r: &Rule) -> Result<(), String> {
                self.1 += 1;
                if self.1 == 2 {
                    return Err("boom".into());
                }
                self.0.insert(r.id);
                Ok(())
            }
            fn allow(&mut self, _: &Rule) -> Result<(), String> {
                Ok(())
            }
            fn unblock(&mut self, id: u64) -> Result<(), String> {
                self.0.remove(&id);
                Ok(())
            }
            fn enter_allow_list(&mut self, _: &[Rule]) -> Result<(), String> {
                Ok(())
            }
            fn leave_allow_list(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn panic(&mut self) -> Result<usize, String> {
                Ok(0)
            }
            fn digest(&mut self, _: &str) -> Result<String, String> {
                Err("unused".into())
            }
            fn check(&mut self, _: &Rule) -> Result<(), String> {
                Ok(())
            }
            fn admit(&mut self, _: &Rule) -> Result<(), String> {
                Ok(())
            }
        }
        let mut c = Controller::new(Config::default(), Flaky(BTreeSet::new(), 0));
        let (r, ch) = c.handle(
            Request::Import {
                rules: vec![exe_rule("C:\\a.exe"), exe_rule("C:\\b.exe")],
            },
            0,
        );
        assert!(!ch);
        assert!(
            matches!(r, Response::Error { ref message } if message.contains("#1") && message.contains("boom"))
        );
        assert!(c.cfg.rules.is_empty() && c.enforcer.0.is_empty());
    }

    #[test]
    fn import_empty_and_oversized() {
        let mut c = ctl();
        let (r, ch) = c.handle(Request::Import { rules: vec![] }, 0);
        assert!(!ch);
        assert!(
            matches!(r, Response::Ok { ref message } if message.starts_with("imported 0, skipped 0"))
        );
        let many = vec![exe_rule("C:\\a.exe"); MAX_IMPORT_RULES + 1];
        assert!(matches!(import_with(&mut c, many), Response::Error { .. }));
        assert!(c.cfg.rules.is_empty());
    }

    #[test]
    fn import_json_shape() {
        let j = serde_json::to_string(&Request::Import { rules: vec![] }).unwrap();
        assert_eq!(j, r#"{"cmd":"import","rules":[]}"#);
    }

    #[test]
    fn line_reader_limits() {
        const SMALL: usize = 64 * 1024;
        let mut ok = Cursor::new(b"abc\ndef".to_vec());
        assert_eq!(
            read_line_max(&mut ok, SMALL).unwrap().as_deref(),
            Some("abc")
        );
        assert_eq!(
            read_line_max(&mut ok, SMALL).unwrap().as_deref(),
            Some("def")
        );
        assert_eq!(read_line_max(&mut ok, SMALL).unwrap(), None);
        let mut big = Cursor::new(vec![b'x'; SMALL + 1]);
        assert!(read_line_max(&mut big, SMALL).is_err());
        // A longer reply line is fine for the client limit, but not beyond it.
        let mut long = Cursor::new(vec![b'y'; SMALL + 10]);
        assert!(read_line_max(&mut long, MAX_REPLY).is_ok());
        let mut huge = Cursor::new(vec![b'y'; MAX_REPLY + 1]);
        assert!(read_line_max(&mut huge, MAX_REPLY).is_err());
        let mut bad = Cursor::new(vec![0xff, b'\n']);
        assert!(read_line_max(&mut bad, SMALL).is_err());
    }

    #[test]
    fn request_json_shape() {
        let j = serde_json::to_string(&Request::Remove { id: 3 }).unwrap();
        assert_eq!(j, r#"{"cmd":"remove","id":3}"#);
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"nope"}"#).is_err());
    }

    #[test]
    fn expired_stuck_allow_rule_is_not_regranted_and_not_a_duplicate() {
        let mut c = ctl();
        let mut r = allow_rule("C:\\a.exe");
        r.expires_at = Some(100);
        c.cfg.add(r).unwrap();
        c.enforcer.fail_unblock = true;
        c.tick(150); // expired, delete fails: kept
        assert_eq!(c.cfg.rules.len(), 1);
        // Entering allow-list must not install a permit for the expired rule.
        let (r, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            150,
        );
        assert!(matches!(r, Response::Ok { .. }));
        assert!(c.enforcer.allowed.is_empty(), "expired rule was re-granted");
        // Importing the same rule without expiry is not a duplicate of the dying one.
        let fresh = Rule {
            expires_at: None,
            ..allow_rule("C:\\a.exe")
        };
        let (r, _) = c.handle(Request::Import { rules: vec![fresh] }, 150);
        assert!(
            matches!(r, Response::Ok { ref message } if message.contains("imported 1")),
            "{r:?}"
        );
    }

    #[test]
    fn status_says_reverting_when_deadline_passed() {
        let mut c = ctl();
        enable(&mut c, 0);
        c.enforcer.fail_leave = true;
        c.tick(61);
        let s = status_text(&mut c, 62);
        assert!(
            s.contains("reverting") && !s.contains("run `netgate confirm`"),
            "{s}"
        );
    }

    #[test]
    fn remove_keeps_the_rule_when_its_filter_cannot_be_deleted() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule(r"C:\a.exe"),
            },
            0,
        );
        c.enforcer.fail_unblock = true;
        let (r, changed) = c.handle(Request::Remove { id: 1 }, 0);
        assert!(matches!(r, Response::Error { ref message } if message.contains("NOT removed")));
        assert!(!changed);
        assert_eq!(
            c.cfg.rules.len(),
            1,
            "rule stays listed so it can be retried"
        );
        c.enforcer.fail_unblock = false;
        let (r, changed) = c.handle(Request::Remove { id: 1 }, 0);
        assert!(changed && matches!(r, Response::Ok { .. }));
        assert!(c.cfg.rules.is_empty() && c.enforcer.live.is_empty());
    }

    #[test]
    fn import_rollback_that_cannot_unblock_keeps_the_rule_and_saves() {
        let mut c = ctl();
        c.enforcer.fail_unblock = true;
        let (r, changed) = c.handle(
            Request::Import {
                rules: vec![exe_rule(r"C:\a.exe"), exe_rule(r"..\bad.exe")],
            },
            0,
        );
        assert!(
            matches!(r, Response::Error { ref message } if message.contains("rollback incomplete"))
        );
        assert!(changed, "the kept rule must be saved");
        assert_eq!(c.cfg.rules.len(), 1);
        assert_eq!(c.enforcer.live.len(), 1);
    }

    #[test]
    fn list_reports_a_warning_while_rules_are_not_enforced() {
        let mut c = ctl();
        c.not_enforced = 2;
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(
            r,
            Response::State { warning: Some(ref w), .. } if w.contains("2 stored rule(s)")
        ));
        c.not_enforced = 0;
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(r, Response::State { warning: None, .. }));
        // An older service's JSON without the field still parses.
        let old = r#"{"status":"state","mode":"block_list","rules":[]}"#;
        assert!(serde_json::from_str::<Response>(old).is_ok());
    }

    #[test]
    fn import_keeps_a_permanent_rule_next_to_a_temporary_one() {
        let mut c = ctl();
        let mut temp = exe_rule(r"C:\a.exe");
        temp.expires_at = Some(5000);
        c.handle(Request::Add { rule: temp }, 0);
        // A permanent rule for the same app is NOT a duplicate of the temporary one...
        let r = import_with(&mut c, vec![exe_rule(r"C:\a.exe")]);
        assert!(!is_err(&r), "{r:?}");
        assert_eq!(c.cfg.rules.len(), 2);
        // ...but the same permanent rule again, or a shorter temporary one, is.
        let mut shorter = exe_rule(r"C:\a.exe");
        shorter.expires_at = Some(100);
        let r = import_with(&mut c, vec![exe_rule(r"C:\a.exe"), shorter]);
        assert!(!is_err(&r), "{r:?}");
        assert_eq!(c.cfg.rules.len(), 2);
    }

    #[test]
    fn add_of_an_already_expired_rule_is_refused() {
        let mut c = ctl();
        let mut r = exe_rule(r"C:\a.exe");
        r.expires_at = Some(100);
        let (resp, changed) = c.handle(Request::Add { rule: r.clone() }, 200);
        assert!(is_err(&resp) && !changed);
        assert!(c.cfg.rules.is_empty());
        let (resp, changed) = c.handle(Request::Add { rule: r }, 50);
        assert!(!is_err(&resp) && changed);
    }

    #[test]
    fn a_failed_panic_is_a_warning_until_a_panic_succeeds() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule(r"C:\a.exe"),
            },
            0,
        );
        c.enforcer.fail_panic = true;
        let (resp, _) = c.handle(Request::Panic, 0);
        assert!(is_err(&resp));
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(
            r,
            Response::State { warning: Some(ref w), .. } if w.contains("PANIC")
        ));
        c.enforcer.fail_panic = false;
        let (resp, _) = c.handle(Request::Panic, 0);
        assert!(!is_err(&resp));
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(r, Response::State { warning: None, .. }));
    }

    #[test]
    fn allow_list_that_could_not_start_is_a_warning_for_the_ui() {
        let fake = Fake {
            fail_enter: true,
            ..Fake::default()
        };
        let mut c = Controller::new(cfg_with_allow_mode(true), fake);
        c.startup(0);
        let (r, _) = c.handle(Request::List, 0);
        assert!(matches!(
            r,
            Response::State { warning: Some(ref w), .. } if w.contains("allow-list mode was asked for at start")
        ));
    }

    #[test]
    fn the_start_up_warning_goes_away_when_allow_list_is_entered_later() {
        let fake = Fake {
            fail_enter: true,
            ..Fake::default()
        };
        let mut c = Controller::new(cfg_with_allow_mode(true), fake);
        c.startup(0);
        c.enforcer.fail_enter = false;
        let (resp, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            1,
        );
        assert!(!is_err(&resp));
        let (r, _) = c.handle(Request::List, 1);
        assert!(!matches!(
            r,
            Response::State { warning: Some(ref w), .. } if w.contains("asked for at start")
        ));
    }

    #[test]
    fn import_skips_a_rule_that_is_already_over() {
        let mut c = ctl();
        let mut gone = exe_rule(r"C:\gone.exe");
        gone.expires_at = Some(100);
        let live = exe_rule(r"C:\live.exe");
        let (resp, _) = c.handle(
            Request::Import {
                rules: vec![gone, live],
            },
            200,
        );
        assert!(!is_err(&resp), "{resp:?}");
        let apps: Vec<_> = c.cfg.rules.iter().map(|r| r.app.clone()).collect();
        assert_eq!(apps.len(), 1);
    }

    #[test]
    fn a_failed_panic_in_allow_list_asks_for_a_save_and_status_warns() {
        let mut c = ctl();
        c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            0,
        );
        c.handle(Request::ConfirmMode, 1);
        c.enforcer.fail_leave = true;
        c.enforcer.fail_panic = true;
        let (resp, changed) = c.handle(Request::Panic, 2);
        assert!(is_err(&resp));
        assert!(
            changed,
            "the file must be saved with block_list while it reverts"
        );
        assert_eq!(c.config_to_save().mode, Mode::BlockList);
        assert!(status_text(&mut c, 2).contains("PANIC did not finish"));
    }
}
