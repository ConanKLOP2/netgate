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
use std::collections::BTreeMap;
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
/// Shortest time between two saves that only count observations.
pub const SAVE_EVERY_SECS: u64 = 60;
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
    /// Programs pushed out because the list or a folder was full.
    evicted: u64,
    dirty: bool,
    /// Something the user asked for is not on disk yet: save without waiting.
    urgent: bool,
    saved_at: u64,
}

fn folder(key: &str) -> &str {
    key.rsplit_once('\\').map_or(key, |(f, _)| f)
}

impl AppBook {
    pub fn tracking(&self) -> bool {
        self.tracking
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
                    .map(|(k, _)| k.clone())?;
                self.apps.remove(&oldest);
                self.evicted = self.evicted.saturating_add(1);
            }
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
        let Some(path) = e.app.as_deref() else {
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
        let ruled: std::collections::HashSet<String> = rules
            .iter()
            .filter(|r| !r.is_expired(now))
            .filter_map(|r| match &r.app {
                AppId::Exe(p) => Some(p.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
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
    /// observations at most every [`SAVE_EVERY_SECS`].
    pub fn take_save(&mut self, now: u64) -> Option<String> {
        let due = self.urgent || now.saturating_sub(self.saved_at) >= SAVE_EVERY_SECS;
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
        self.urgent = false;
        self.saved_at = now;
        Some(text)
    }

    /// A save failed: try again at the next occasion.
    pub fn save_failed(&mut self) {
        self.dirty = true;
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
        Ok(book)
    }

    /// Writes the text of [`Self::take_save`] (temp file, flush, rename).
    pub fn write(path: &Path, text: &str) -> std::io::Result<()> {
        write_atomic(path, text.as_bytes())
    }
}

impl<E: Enforcer> Controller<E> {
    /// Moves new network events into the program list (nothing while collection is off).
    pub(crate) fn collect_events(&mut self) {
        let Ok(log) = self.events.lock() else {
            return;
        };
        if !self.apps.tracking() {
            self.events_read = log.last_seq();
            return;
        }
        for e in log.since(self.events_read, usize::MAX) {
            self.events_read = e.seq;
            self.apps.record_event(&e.event);
        }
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

    pub(crate) fn set_tracking(&mut self, on: bool) -> Response {
        // What happened before the switch was turned on is not collected.
        self.collect_events();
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
        let text = b.take_save(1000 + SAVE_EVERY_SECS).unwrap();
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
            b.record_sighting(&p, Sighting::Connected, 2);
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
