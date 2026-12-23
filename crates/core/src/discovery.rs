//! Programs without a rule: what the service has noticed, so the user can decide about them.
//! Pure; the only I/O is loading and saving its own small file.
//!
//! Safety properties:
//! * off by default; nothing is collected, and nothing kept from before, until it is turned on;
//! * it only records. No path here ever becomes a rule by itself: allowing or blocking is an
//!   ordinary `add` sent by the user;
//! * bounded: programs are started by anyone, so the list, the share of one folder, the ignore
//!   list and the file are all capped.

use crate::config::write_atomic;
#[cfg(test)]
use crate::config::Mode;
use crate::events::{EventKind, NetEvent};
use crate::path::validate_exe_path;
use crate::proto::{Controller, Enforcer, Response};
use crate::rule::{AppId, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;

/// Most programs listed; the one noticed longest ago makes room.
pub const MAX_APPS: usize = 500;
/// Most programs listed from one folder, so one folder full of copies cannot push out the rest.
pub const MAX_PER_FOLDER: usize = 32;
/// Most ignored programs; further `ignore` requests are refused.
pub const MAX_IGNORED: usize = 256;
/// Largest file read back.
const MAX_FILE: u64 = 1024 * 1024;
/// A listed program is only pushed out once it has not been seen for this long: far longer than
/// the pause between two samples or between the retries of a blocked program, so programs that
/// are all active do not push each other out in turn.
const KEPT_FOR_SECS: u64 = 60;
/// Shortest time between two saves of what was observed, when a program came or went.
pub const SAVE_EVERY_SECS: u64 = 60;
/// The same when only counts and times changed: a crash costs at most these, unless a save failed
/// just before (it is tried again after [`SAVE_EVERY_SECS`]).
pub const COUNTS_EVERY_SECS: u64 = 600;
const FILE_VERSION: u32 = 1;

/// One program that was noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenProgram {
    pub path: String,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Connections that were dropped (by netgate or by another filter).
    #[serde(default)]
    pub blocked: u32,
    /// Times it was found connected (or allowed, where the system reports that).
    #[serde(default)]
    pub connected: u32,
    /// It was found waiting for incoming connections.
    #[serde(default)]
    pub listens: bool,
}

/// How a program was noticed outside the network events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sighting {
    Connected,
    Listening,
}

#[derive(Serialize, Deserialize)]
struct BookFile {
    version: u32,
    tracking: bool,
    apps: Vec<SeenProgram>,
    ignored: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct AppBook {
    tracking: bool,
    /// Keyed by the ASCII-lower-cased path (Windows file names; no Unicode folding, D32).
    apps: BTreeMap<String, SeenProgram>,
    ignored: BTreeMap<String, String>,
    /// Programs pushed out, or at least once left out, because the list or a folder was full.
    evicted: u64,
    dirty: bool,
    /// The change that is not on disk is one of the programs listed, not only of their counts.
    /// Also set after a failed save, whatever it carried.
    set_changed: bool,
    /// Something the user asked for is not on disk yet: save without waiting.
    urgent: bool,
    /// The text taken last carried such a change.
    taken_urgent: bool,
    /// An urgent save that failed is not tried again before this.
    retry_at: u64,
    saved_at: u64,
}

/// Pause before a failed save of the user's change is tried again.
const RETRY_AFTER_SECS: u64 = 5;

/// Lower-cased (ASCII) paths that an unexpired exe rule names.
fn ruled_paths(rules: &[Rule], now: u64) -> HashSet<String> {
    rules
        .iter()
        .filter(|r| !r.is_expired(now))
        .filter_map(|r| match &r.app {
            AppId::Exe(p) => Some(p.to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn folder(key: &str) -> &str {
    key.rsplit_once('\\').map_or(key, |(f, _)| f)
}

impl AppBook {
    pub fn tracking(&self) -> bool {
        self.tracking
    }

    /// Whether something is not on disk yet (see [`Self::take_save`]).
    pub(crate) fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn set_tracking(&mut self, on: bool) {
        if self.tracking != on {
            self.tracking = on;
            self.dirty = true;
            self.urgent = true;
        }
    }

    /// The listed program for `path`, creating it (and making room) if needed. `None` when the
    /// path cannot become a rule or is ignored, or collection is off.
    fn entry(&mut self, path: &str, time: u64) -> Option<&mut SeenProgram> {
        if !self.tracking {
            return None;
        }
        let clean = validate_exe_path(path).ok()?;
        let key = clean.to_ascii_lowercase();
        if self.ignored.contains_key(&key) {
            return None;
        }
        if !self.apps.contains_key(&key) {
            let here = folder(&key);
            let full_folder =
                self.apps.keys().filter(|k| folder(k) == here).count() >= MAX_PER_FOLDER;
            if full_folder || self.apps.len() >= MAX_APPS {
                let oldest = self
                    .apps
                    .iter()
                    .filter(|(k, _)| !full_folder || folder(k) == here)
                    .min_by_key(|(_, a)| a.last_seen)
                    .map(|(k, a)| (k.clone(), a.last_seen))?;
                // Only something not seen for a while makes room; otherwise the newcomer is left
                // out. A time far ahead of now (the clock was set back) does not protect.
                let recent = oldest.1.saturating_add(KEPT_FOR_SECS) > time
                    && oldest.1 <= time.saturating_add(KEPT_FOR_SECS);
                if recent {
                    self.evicted = self.evicted.max(1);
                    return None;
                }
                self.apps.remove(&oldest.0);
                self.evicted = self.evicted.saturating_add(1);
            }
            // The program is added below.
            self.set_changed = true;
        }
        self.dirty = true;
        let a = self.apps.entry(key).or_insert_with(|| SeenProgram {
            path: clean,
            first_seen: time,
            last_seen: time,
            blocked: 0,
            connected: 0,
            listens: false,
        });
        a.last_seen = a.last_seen.max(time);
        Some(a)
    }

    pub fn record_event(&mut self, e: &NetEvent) {
        // A replacement character means the name could not be converted: a rule made from it
        // would name another file.
        let Some(path) = e.app.as_deref().filter(|p| !p.contains('\u{fffd}')) else {
            return;
        };
        let kind = e.kind;
        if let Some(a) = self.entry(path, e.time) {
            match kind {
                EventKind::Drop => a.blocked = a.blocked.saturating_add(1),
                EventKind::Allow => a.connected = a.connected.saturating_add(1),
            }
        }
    }

    pub fn record_sighting(&mut self, path: &str, how: Sighting, time: u64) {
        if let Some(a) = self.entry(path, time) {
            match how {
                Sighting::Connected => a.connected = a.connected.saturating_add(1),
                Sighting::Listening => a.listens = true,
            }
        }
    }

    /// One reading of the connections. Programs already listed are refreshed first, so that a
    /// newcomer can only take the place of one that was not seen this time.
    pub fn record_sample(&mut self, found: &[(String, Sighting)], time: u64) {
        let listed = |b: &Self, p: &str| b.apps.contains_key(&p.to_ascii_lowercase());
        let (known, new): (Vec<_>, Vec<_>) = found.iter().partition(|(p, _)| listed(self, p));
        for (path, how) in known.into_iter().chain(new) {
            self.record_sighting(path, *how, time);
        }
    }

    /// Drops programs that got a rule: they need no decision and must not hold a place.
    pub(crate) fn forget_ruled(&mut self, rules: &[Rule], now: u64) {
        if self.apps.is_empty() {
            return;
        }
        let ruled = ruled_paths(rules, now);
        let before = self.apps.len();
        self.apps.retain(|k, _| !ruled.contains(k));
        if self.apps.len() != before {
            self.dirty = true;
            self.set_changed = true;
        }
    }

    /// Hide a listed program from now on. It stays without a rule.
    pub fn ignore(&mut self, path: &str) -> Result<(), String> {
        let key = path.to_ascii_lowercase();
        let Some(app) = self.apps.get(&key) else {
            return Err("this program is not in the list".into());
        };
        if self.ignored.len() >= MAX_IGNORED {
            return Err(format!("at most {MAX_IGNORED} programs can be ignored"));
        }
        self.ignored.insert(key.clone(), app.path.clone());
        self.apps.remove(&key);
        self.dirty = true;
        self.urgent = true;
        Ok(())
    }

    pub fn unignore(&mut self, path: &str) -> Result<(), String> {
        if self.ignored.remove(&path.to_ascii_lowercase()).is_none() {
            return Err("this program is not ignored".into());
        }
        self.dirty = true;
        self.urgent = true;
        Ok(())
    }

    /// Forget what was noticed (ignored programs and the setting stay).
    pub fn clear(&mut self) {
        self.apps.clear();
        self.evicted = 0;
        self.dirty = true;
        self.urgent = true;
    }

    /// Listed programs that no unexpired exe rule names, in the order they first appeared (so
    /// that rows do not move under the pointer).
    pub fn without_rule(&self, rules: &[Rule], now: u64) -> Vec<SeenProgram> {
        // Also while tracking is off, which keeps the list.
        if self.apps.is_empty() {
            return Vec::new();
        }
        let ruled = ruled_paths(rules, now);
        let mut v: Vec<SeenProgram> = self
            .apps
            .iter()
            .filter(|(k, _)| !ruled.contains(*k))
            .map(|(_, a)| a.clone())
            .collect();
        v.sort_by(|a, b| a.first_seen.cmp(&b.first_seen).then(a.path.cmp(&b.path)));
        v
    }

    pub fn ignored(&self) -> Vec<String> {
        self.ignored.values().cloned().collect()
    }

    /// The text to write now, if anything is due: changes the user asked for at once,
    /// observations at most every [`SAVE_EVERY_SECS`], or every [`COUNTS_EVERY_SECS`] while the
    /// programs listed stay the same.
    pub fn take_save(&mut self, now: u64) -> Option<String> {
        let pause = if self.set_changed {
            SAVE_EVERY_SECS
        } else {
            COUNTS_EVERY_SECS
        };
        let due =
            (self.urgent && now >= self.retry_at) || now.saturating_sub(self.saved_at) >= pause;
        if !self.dirty || !due {
            return None;
        }
        let file = BookFile {
            version: FILE_VERSION,
            tracking: self.tracking,
            apps: self.apps.values().cloned().collect(),
            ignored: self.ignored(),
        };
        let text = serde_json::to_string(&file).ok()?;
        self.dirty = false;
        self.set_changed = false;
        self.taken_urgent = self.urgent;
        self.urgent = false;
        self.saved_at = now;
        Some(text)
    }

    /// A save failed. A change the user asked for is tried again after a few seconds, anything
    /// else within [`SAVE_EVERY_SECS`]: counts have waited long enough already.
    pub fn save_failed(&mut self) {
        self.dirty = true;
        self.set_changed = true;
        self.urgent |= self.taken_urgent;
        self.retry_at = self.saved_at.saturating_add(RETRY_AFTER_SECS);
    }

    /// Reads a saved book, applying every limit again. A missing file is an empty book that is
    /// switched off.
    pub fn load(path: &Path) -> Result<Self, String> {
        let f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.to_string()),
        };
        let mut text = String::new();
        f.take(MAX_FILE + 1)
            .read_to_string(&mut text)
            .map_err(|e| e.to_string())?;
        if text.len() as u64 > MAX_FILE {
            return Err("the file is too large".into());
        }
        let file: BookFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if file.version != FILE_VERSION {
            return Err(format!("unknown version {}", file.version));
        }
        let mut book = Self {
            tracking: true,
            ..Self::default()
        };
        for path in file.ignored.into_iter().take(MAX_IGNORED) {
            if let Ok(clean) = validate_exe_path(&path) {
                book.ignored.insert(clean.to_ascii_lowercase(), clean);
            }
        }
        for a in file.apps.into_iter().take(MAX_APPS) {
            if let Some(e) = book.entry(&a.path, a.last_seen) {
                e.first_seen = a.first_seen;
                e.blocked = a.blocked;
                e.connected = a.connected;
                e.listens = a.listens;
            }
        }
        book.tracking = file.tracking;
        book.evicted = 0;
        book.dirty = false;
        book.set_changed = false;
        Ok(book)
    }

    /// Writes the text of [`Self::take_save`] (temp file, flush, rename).
    pub fn write(path: &Path, text: &str) -> std::io::Result<()> {
        write_atomic(path, text.as_bytes())
    }
}

impl<E: Enforcer> Controller<E> {
    /// Moves new network events into the program list (nothing while collection is off).
    pub(crate) fn collect_events(&mut self, now: u64) {
        let new = {
            let Ok(log) = self.events.lock() else {
                return;
            };
            if !self.apps.tracking() {
                self.events_read = log.last_seq();
                return;
            }
            log.since(self.events_read, usize::MAX)
        };
        if new.is_empty() {
            return;
        }
        let ruled = ruled_paths(&self.cfg.rules, now);
        for mut e in new {
            self.events_read = e.seq;
            // One clock for the whole list: the service's, not the time stamp of the event.
            e.event.time = now;
            let has_rule = e
                .event
                .app
                .as_ref()
                .is_some_and(|p| ruled.contains(&p.to_ascii_lowercase()));
            if !has_rule {
                self.apps.record_event(&e.event);
            }
        }
    }

    /// A reading of the connections made by the service. Programs with a rule are left out.
    pub fn record_sample(&mut self, found: &[(String, Sighting)], now: u64) {
        if !self.apps.tracking() || found.is_empty() {
            return;
        }
        let ruled = ruled_paths(&self.cfg.rules, now);
        let unruled: Vec<(String, Sighting)> = found
            .iter()
            .filter(|(p, _)| !ruled.contains(&p.to_ascii_lowercase()))
            .cloned()
            .collect();
        self.apps.record_sample(&unruled, now);
    }

    pub(crate) fn apps_reply(&self, now: u64) -> Response {
        Response::Apps {
            tracking: self.apps.tracking(),
            apps: self.apps.without_rule(&self.cfg.rules, now),
            ignored: self.apps.ignored(),
            evicted: self.apps.evicted(),
            mode: self.cfg.mode,
        }
    }

    pub(crate) fn set_tracking(&mut self, on: bool, now: u64) -> Response {
        // What happened before the switch was turned on is not collected.
        self.collect_events(now);
        self.apps.set_tracking(on);
        Response::Ok {
            message: if on {
                "tracking of programs without a rule is on".into()
            } else {
                "tracking of programs without a rule is off".into()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::tests::{ctl, exe_rule, Fake};
    use crate::proto::Request;

    fn on() -> AppBook {
        let mut b = AppBook::default();
        b.set_tracking(true);
        b
    }

    fn event(path: &str, kind: EventKind, time: u64) -> NetEvent {
        NetEvent {
            time,
            kind,
            app: Some(path.into()),
            protocol: 6,
            remote: None,
            remote_port: 443,
            local_port: 0,
            filter_id: None,
        }
    }

    fn listed(c: &mut Controller<Fake>, now: u64) -> Vec<SeenProgram> {
        match c.handle(Request::Apps, now).0 {
            Response::Apps { apps, .. } => apps,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn off_by_default_and_records_nothing() {
        let mut b = AppBook::default();
        assert!(!b.tracking());
        b.record_event(&event(r"C:\a.exe", EventKind::Drop, 1));
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1);
        assert!(b.without_rule(&[], 1).is_empty());
        assert_eq!(b.take_save(100), None);
    }

    #[test]
    fn counts_by_path_ignoring_ascii_case_and_refuses_unusable_paths() {
        let mut b = on();
        b.record_event(&event(r"C:\x\A.exe", EventKind::Drop, 5));
        b.record_event(&event(r"c:\X\a.EXE", EventKind::Allow, 9));
        b.record_sighting(r"C:\x\a.exe", Sighting::Listening, 7);
        for bad in [
            "?",
            "System",
            r"\Device\HarddiskVolume9\a.exe",
            r"C:\x\notes.txt",
            "C:\\x\\cut\u{2026}",
        ] {
            b.record_event(&event(bad, EventKind::Drop, 1));
        }
        let v = b.without_rule(&[], 10);
        assert_eq!(v.len(), 1);
        assert_eq!(
            (v[0].blocked, v[0].connected, v[0].listens),
            (1, 1, true),
            "{v:?}"
        );
        assert_eq!((v[0].first_seen, v[0].last_seen), (5, 9));
        // The Kelvin sign is another file than `k` (D32).
        b.record_sighting("C:\\x\\\u{212a}.exe", Sighting::Connected, 1);
        b.record_sighting(r"C:\x\k.exe", Sighting::Connected, 1);
        assert_eq!(b.without_rule(&[], 10).len(), 3);
    }

    #[test]
    fn one_folder_cannot_push_out_the_others_and_the_list_is_capped() {
        let mut b = on();
        b.record_sighting(r"C:\keep\me.exe", Sighting::Connected, 0);
        for i in 0..2000u64 {
            b.record_sighting(&format!(r"C:\flood\{i}.exe"), Sighting::Connected, i + 1);
        }
        let v = b.without_rule(&[], 5000);
        assert_eq!(v.len(), MAX_PER_FOLDER + 1);
        assert!(v.iter().any(|a| a.path == r"C:\keep\me.exe"));
        for i in 0..2000u64 {
            b.record_sighting(
                &format!(r"C:\many{i}\a.exe"),
                Sighting::Connected,
                10_000 + i,
            );
        }
        assert_eq!(b.without_rule(&[], 20_000).len(), MAX_APPS);
        assert!(b.evicted() > 0);
    }

    #[test]
    fn one_program_too_many_does_not_push_the_others_out_in_turn() {
        let mut b = on();
        let found: Vec<(String, Sighting)> = (0..=MAX_PER_FOLDER)
            .map(|i| (format!(r"C:\one\a{i:02}.exe"), Sighting::Connected))
            .collect();
        for t in 1..=5u64 {
            b.record_sample(&found, t * 3);
        }
        let v = b.without_rule(&[], 100);
        assert_eq!(v.len(), MAX_PER_FOLDER);
        assert!(
            v.iter().all(|a| a.first_seen == 3 && a.connected == 5),
            "{v:?}"
        );
        // One that stops being seen makes room.
        b.record_sample(&found[1..], 100);
        assert!(b
            .without_rule(&[], 100)
            .iter()
            .any(|a| a.path == found[MAX_PER_FOLDER].0));
    }

    #[test]
    fn a_blocked_newcomer_between_two_samples_costs_no_one_their_history() {
        let mut b = on();
        let found: Vec<(String, Sighting)> = (0..MAX_PER_FOLDER)
            .map(|i| (format!(r"C:\one\a{i:02}.exe"), Sighting::Connected))
            .collect();
        b.record_sample(&found, 3);
        b.record_event(&event(r"C:\one\new.exe", EventKind::Drop, 4));
        b.record_sample(&found, 6);
        let v = b.without_rule(&[], 10);
        assert_eq!(v.len(), MAX_PER_FOLDER);
        assert!(
            v.iter().all(|a| a.first_seen == 3 && a.connected == 2),
            "{v:?}"
        );
        // Entries stamped far in the future (the clock was set back) can be replaced.
        let mut b = on();
        b.record_sample(&found, 100_000);
        b.record_event(&event(r"C:\one\new.exe", EventKind::Drop, 10));
        assert!(b
            .without_rule(&[], 11)
            .iter()
            .any(|a| a.path == r"C:\one\new.exe"));
    }

    #[test]
    fn an_import_that_is_rolled_back_keeps_the_list() {
        let mut c = ctl();
        c.handle(Request::AppsTrack { on: true }, 0);
        c.record_sample(&[(r"C:\a.exe".into(), Sighting::Connected)], 1);
        let (resp, _) = c.handle(
            Request::Import {
                rules: vec![exe_rule(r"C:\a.exe"), exe_rule(r"..\bad.exe")],
            },
            2,
        );
        assert!(matches!(resp, Response::Error { .. }), "{resp:?}");
        assert_eq!(listed(&mut c, 3).len(), 1);
        c.handle(
            Request::Import {
                rules: vec![exe_rule(r"C:\a.exe")],
            },
            4,
        );
        assert!(listed(&mut c, 5).is_empty());
    }

    #[test]
    fn programs_with_a_rule_hold_no_place() {
        let mut c = ctl();
        c.handle(Request::AppsTrack { on: true }, 0);
        let path = |i: usize| format!(r"C:\one\r{i}.exe");
        for i in 0..MAX_PER_FOLDER {
            c.record_sample(&[(path(i), Sighting::Connected)], 1);
            c.handle(
                Request::Add {
                    rule: exe_rule(&path(i)),
                },
                1,
            );
        }
        let mut found: Vec<(String, Sighting)> = (0..MAX_PER_FOLDER)
            .map(|i| (path(i), Sighting::Connected))
            .collect();
        found.push((r"C:\one\new.exe".into(), Sighting::Connected));
        c.record_sample(&found, 2);
        c.record_sample(&found, 5);
        assert_eq!(listed(&mut c, 6).len(), 1);
        assert_eq!(c.apps.evicted(), 0);
        c.apps.clear();
        assert!(c.apps.without_rule(&[], 9).is_empty());
    }

    #[test]
    fn a_failed_save_of_a_user_change_is_retried_soon() {
        let mut b = on();
        assert!(b.take_save(1000).is_some());
        b.save_failed();
        assert_eq!(b.take_save(1001), None);
        assert!(b.take_save(1000 + RETRY_AFTER_SECS).is_some());
    }

    #[test]
    fn programs_that_come_or_go_are_saved_within_a_minute() {
        let saved_after = |change: &dyn Fn(&mut AppBook)| {
            let mut b = on();
            // A full folder of programs, all on disk.
            for i in 0..MAX_PER_FOLDER {
                let p = format!(r"C:\one\a{i}.exe");
                b.record_sighting(&p, Sighting::Connected, 1000 + i as u64);
            }
            assert!(b.take_save(2000).is_some());
            change(&mut b);
            [SAVE_EVERY_SECS, COUNTS_EVERY_SECS]
                .into_iter()
                .find(|s| b.take_save(2000 + s).is_some())
        };
        let seen = |p: &'static str| {
            move |b: &mut AppBook| b.record_sighting(p, Sighting::Connected, 2001)
        };
        assert_eq!(saved_after(&|_| ()), None);
        let counts = seen(r"C:\one\a0.exe");
        assert_eq!(saved_after(&counts), Some(COUNTS_EVERY_SECS));
        assert_eq!(saved_after(&seen(r"C:\two\b.exe")), Some(SAVE_EVERY_SECS));
        // Takes the place of another one.
        let pushes_out = seen(r"C:\one\b.exe");
        assert_eq!(saved_after(&pushes_out), Some(SAVE_EVERY_SECS));
        let ruled = |b: &mut AppBook| b.forget_ruled(&[exe_rule(r"C:\one\a1.exe")], 2001);
        assert_eq!(saved_after(&ruled), Some(SAVE_EVERY_SECS));
        let other_rule = |b: &mut AppBook| b.forget_ruled(&[exe_rule(r"C:\x.exe")], 2001);
        assert_eq!(saved_after(&other_rule), None);
        // The write of a new program fails: it is still due a minute later.
        let mut b = on();
        assert!(b.take_save(2000).is_some());
        b.record_sighting(r"C:\two\b.exe", Sighting::Connected, 2001);
        assert!(b.take_save(2000 + SAVE_EVERY_SECS).is_some());
        b.save_failed();
        let retry = 2000 + 2 * SAVE_EVERY_SECS;
        assert_eq!(b.take_save(retry - 1), None);
        assert!(b.take_save(retry).is_some());
    }

    #[test]
    fn a_failed_save_of_counts_is_retried_within_a_minute() {
        let mut b = on();
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1000);
        assert!(b.take_save(1000).is_some());
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1001);
        let failed = 1000 + COUNTS_EVERY_SECS;
        assert_eq!(b.take_save(failed - 1), None);
        assert!(b.take_save(failed).is_some());
        b.save_failed();
        assert_eq!(b.take_save(failed + SAVE_EVERY_SECS - 1), None);
        let saved = failed + SAVE_EVERY_SECS;
        assert!(b.take_save(saved).is_some());
        // Once a save went through, counts wait for their own pace again.
        b.record_sighting(r"C:\a.exe", Sighting::Connected, saved + 1);
        assert_eq!(b.take_save(saved + COUNTS_EVERY_SECS - 1), None);
        assert!(b.take_save(saved + COUNTS_EVERY_SECS).is_some());
    }

    #[test]
    fn the_list_is_kept_and_cleaned_while_tracking_is_off() {
        let mut b = on();
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1);
        b.record_sighting(r"C:\b.exe", Sighting::Connected, 1);
        b.set_tracking(false);
        let paths = |b: &AppBook, rules: &[Rule]| -> Vec<String> {
            let v = b.without_rule(rules, 2);
            v.into_iter().map(|a| a.path).collect()
        };
        let ruled = [exe_rule(r"C:\a.exe")];
        assert_eq!(paths(&b, &[]), [r"C:\a.exe", r"C:\b.exe"]);
        assert_eq!(paths(&b, &ruled), [r"C:\b.exe"]);
        b.forget_ruled(&ruled, 2);
        assert_eq!(paths(&b, &[]), [r"C:\b.exe"]);
    }

    #[test]
    fn a_loaded_list_waits_for_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("apps.json");
        let mut b = on();
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1);
        AppBook::write(&file, &b.take_save(1).unwrap()).unwrap();
        let mut back = AppBook::load(&file).unwrap();
        assert!(!back.is_dirty() && !back.set_changed);
        assert_eq!(back.take_save(100_000), None);
    }

    #[test]
    fn a_name_that_could_not_be_converted_is_not_listed() {
        let mut b = on();
        b.record_event(&event("C:\\x\\a\u{fffd}.exe", EventKind::Drop, 1));
        assert!(b.without_rule(&[], 2).is_empty());
    }

    #[test]
    fn ignored_programs_stay_away_until_unignored() {
        let mut b = on();
        assert!(b.ignore(r"C:\a.exe").is_err(), "not listed");
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 1);
        b.ignore(r"c:\A.exe").unwrap();
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 2);
        assert!(b.without_rule(&[], 3).is_empty());
        assert_eq!(b.ignored(), vec![r"C:\a.exe".to_string()]);
        b.unignore(r"C:\A.EXE").unwrap();
        assert!(b.unignore(r"C:\a.exe").is_err());
        b.record_sighting(r"C:\a.exe", Sighting::Connected, 4);
        assert_eq!(b.without_rule(&[], 5).len(), 1);
    }

    #[test]
    fn saves_user_changes_at_once_and_observations_rarely_and_loads_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("apps.json");
        assert!(!AppBook::load(&file).unwrap().tracking());
        let mut b = on();
        let text = b.take_save(1000).expect("turning on is saved at once");
        AppBook::write(&file, &text).unwrap();
        b.record_sighting(r"C:\a.exe", Sighting::Listening, 1001);
        assert_eq!(b.take_save(1001), None, "observations wait");
        let saved = 1000 + SAVE_EVERY_SECS;
        assert_eq!(b.take_save(saved - 1), None);
        assert!(b.take_save(saved).is_some(), "a new program");
        // Seen again: only its counts change.
        b.record_sighting(r"C:\a.exe", Sighting::Connected, saved + 1);
        assert_eq!(b.take_save(saved + SAVE_EVERY_SECS), None);
        assert_eq!(b.take_save(saved + COUNTS_EVERY_SECS - 1), None);
        let text = b.take_save(saved + COUNTS_EVERY_SECS).unwrap();
        AppBook::write(&file, &text).unwrap();
        let back = AppBook::load(&file).unwrap();
        assert!(back.tracking());
        assert_eq!(back.without_rule(&[], 0), b.without_rule(&[], 0));
        std::fs::write(&file, "{").unwrap();
        assert!(AppBook::load(&file).is_err());
        std::fs::write(&file, vec![b' '; MAX_FILE as usize + 1]).unwrap();
        assert!(AppBook::load(&file).is_err());
    }

    #[test]
    fn a_full_book_fits_in_a_reply_and_in_its_file() {
        let mut b = on();
        let long = "d".repeat(200);
        for i in 0..MAX_APPS {
            b.record_sighting(
                &format!(r"C:\{long}{i}\program-name.exe"),
                Sighting::Connected,
                1,
            );
        }
        for i in 0..MAX_IGNORED {
            let p = format!(r"C:\ignored{i}\{long}.exe");
            b.record_sighting(&p, Sighting::Connected, 1000);
            b.ignore(&p).unwrap();
        }
        let text = b.take_save(10).unwrap();
        assert!((text.len() as u64) < MAX_FILE, "{}", text.len());
        let reply = Response::Apps {
            tracking: true,
            apps: b.without_rule(&[], 3),
            ignored: b.ignored(),
            evicted: 0,
            mode: Mode::BlockList,
        };
        assert!(serde_json::to_string(&reply).unwrap().len() < crate::proto::MAX_REPLY);
    }

    #[test]
    fn requests_collect_only_what_happens_after_tracking_is_on() {
        let mut c = ctl();
        let push = |c: &Controller<Fake>, p: &str| {
            c.events.lock().unwrap().push(event(p, EventKind::Drop, 1));
        };
        push(&c, r"C:\before.exe");
        c.handle(Request::AppsTrack { on: true }, 0);
        push(&c, r"C:\after.exe");
        push(&c, r"C:\ruled.exe");
        c.handle(
            Request::Add {
                rule: exe_rule(r"C:\RULED.exe"),
            },
            0,
        );
        let v = listed(&mut c, 1);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, r"C:\after.exe");
        assert_eq!(v[0].blocked, 1, "an event is counted once");
        assert_eq!(listed(&mut c, 2)[0].blocked, 1);
        // Nothing here ever makes a rule or a filter.
        assert_eq!(c.cfg.rules.len(), 1);
        assert_eq!(c.enforcer.live.len(), 1);
    }

    #[test]
    fn app_requests_do_not_ask_for_a_config_save() {
        let mut c = ctl();
        for r in [
            Request::AppsTrack { on: true },
            Request::Apps,
            Request::AppsIgnore {
                path: r"C:\a.exe".into(),
            },
            Request::AppsUnignore {
                path: r"C:\a.exe".into(),
            },
            Request::AppsClear,
        ] {
            assert!(!c.handle(r.clone(), 0).1, "{r:?}");
        }
    }

    #[test]
    fn panic_keeps_the_book() {
        let mut c = ctl();
        c.handle(Request::AppsTrack { on: true }, 0);
        c.apps.record_sighting(r"C:\a.exe", Sighting::Connected, 0);
        c.handle(Request::Panic, 0);
        assert!(c.apps.tracking());
        assert_eq!(listed(&mut c, 1).len(), 1);
    }
}
