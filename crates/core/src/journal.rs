//! The service's log file: one JSON object per line, rotated by size. Off by default.
//!
//! Bounded on every side: lines wait in a capped queue, repeats within one write are counted
//! instead of repeated, and the files together never pass `(ROTATED + 1) * MAX_FILE_BYTES`.
//! Programs of any user cause drops, so they can push older lines out; the file is a help for
//! finding out what happened, not an audit record.

use crate::events::{Cause, EventKind, NetEvent};
use crate::path::safe_path;
use crate::proto::{Request, Response};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;

/// File name of the current log.
pub const FILE_NAME: &str = "netgate.log";
/// A file grows to this size, then it is rotated.
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Older files kept: `netgate.1.log` (newest) to `netgate.4.log`.
pub const ROTATED: u32 = 4;
/// Most lines waiting to be written; further ones are only counted.
const MAX_PENDING: usize = 4000;
/// Room kept for changes on top of that: a flood of drops must not push out what an
/// administrator did.
const MAX_PENDING_CHANGES: usize = 200;
/// The file being moved out of the way, for the instant a rotation takes.
const STAGING_NAME: &str = "netgate.rotating.log";
/// Longest message kept of a change.
const MAX_MESSAGE: usize = 400;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
struct Connection {
    #[serde(rename = "type")]
    kind: &'static str,
    app: Option<String>,
    protocol: u8,
    remote: Option<IpAddr>,
    remote_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<u64>,
}

#[derive(Debug)]
enum Line {
    Connection {
        time: u64,
        what: Connection,
        count: u64,
    },
    Other(String),
}

#[derive(Debug, Default)]
pub struct Journal {
    pending: Vec<Line>,
    /// Where in `pending` each connection already waits.
    index: HashMap<Connection, usize>,
    lost: u64,
}

#[derive(Serialize)]
struct Timed<'a, T: Serialize> {
    time: u64,
    #[serde(flatten)]
    what: &'a T,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
}

#[derive(Serialize)]
struct Change<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    what: &'a str,
    ok: bool,
    message: &'a str,
}

#[derive(Serialize)]
struct Lost {
    #[serde(rename = "type")]
    kind: &'static str,
    lines: u64,
}

/// A short name for a request that goes into the log; `None` for reads and for changes to the
/// statistics and the program list.
pub(crate) fn describe(req: &Request) -> Option<String> {
    let rule = |r: &crate::rule::Rule| {
        let action = match r.action {
            crate::rule::RuleAction::Block => "block",
            crate::rule::RuleAction::Allow => "allow",
        };
        match &r.app {
            crate::rule::AppId::Exe(p) => format!("{action} {}", safe_path(p)),
            crate::rule::AppId::Service(n) => format!("{action} service {}", safe_path(n)),
            crate::rule::AppId::Package(n) => format!("{action} package {}", safe_path(n)),
            crate::rule::AppId::Any => format!("{action} addresses"),
        }
    };
    Some(match req {
        Request::Add { rule: r } => format!("add: {}", rule(r)),
        Request::AddPinned { rule: r } => format!("add pinned: {}", rule(r)),
        Request::Pin { id, .. } => format!("pin rule {id}"),
        Request::Remove { id } => format!("remove rule {id}"),
        Request::SetMode { mode, .. } => format!("set mode {mode:?}"),
        Request::ConfirmMode => "confirm mode".to_string(),
        Request::Panic => "panic".to_string(),
        Request::Import { rules } => format!("import {} rules", rules.len()),
        Request::GroupSet { name, enabled } => {
            let state = if *enabled { "on" } else { "off" };
            format!("group {} {state}", safe_path(name))
        }
        Request::GroupRemove { name } => format!("remove group {}", safe_path(name)),
        Request::GroupReplace { name, rules } => {
            format!("replace group {} ({} rules)", safe_path(name), rules.len())
        }
        Request::AppsTrack { on } => {
            format!("tracking of programs {}", if *on { "on" } else { "off" })
        }
        Request::LogFile { on } => format!("log file {}", if *on { "on" } else { "off" }),
        Request::Status
        | Request::List
        | Request::Events { .. }
        | Request::Stats
        | Request::StatsClear
        | Request::Apps
        | Request::AppsIgnore { .. }
        | Request::AppsUnignore { .. }
        | Request::AppsClear => return None,
    })
}

impl Journal {
    fn push(&mut self, line: Line) -> bool {
        let limit = match line {
            Line::Connection { .. } => MAX_PENDING,
            Line::Other(_) => MAX_PENDING + MAX_PENDING_CHANGES,
        };
        if self.pending.len() >= limit {
            self.lost = self.lost.saturating_add(1);
            return false;
        }
        self.pending.push(line);
        true
    }

    /// The first line of a run of the service, while the log is on.
    pub fn started(&mut self, now: u64) {
        self.change(now, "service started".to_string(), &Response::ok(""));
    }

    /// Whether [`Self::take`] has something to give.
    pub(crate) fn is_waiting(&self) -> bool {
        !self.pending.is_empty() || self.lost > 0
    }

    pub(crate) fn lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
    }

    pub(crate) fn event(&mut self, e: &NetEvent, cause: Option<Cause>) {
        let what = Connection {
            kind: match e.kind {
                EventKind::Drop => "drop",
                EventKind::Allow => "allow",
            },
            app: e.app.as_deref().map(safe_path),
            protocol: e.protocol,
            remote: e.remote,
            remote_port: e.remote_port,
            by: cause.map(|c| match c {
                Cause::NoRule => "no_rule",
                Cause::Rule { .. } => "rule",
                Cause::Other => "other",
            }),
            rule: match cause {
                Some(Cause::Rule { id }) => Some(id),
                _ => None,
            },
        };
        if let Some(Line::Connection { count, .. }) =
            self.index.get(&what).and_then(|&i| self.pending.get_mut(i))
        {
            *count = count.saturating_add(1);
            return;
        }
        let at = self.pending.len();
        if self.push(Line::Connection {
            time: e.time,
            what: what.clone(),
            count: 1,
        }) {
            self.index.insert(what, at);
        }
    }

    /// The part of a [`Self::take`] text that could not be written: its lines are counted as
    /// lost, and a line that already counted lost ones keeps its number.
    pub fn unwritten(&mut self, text: &str) {
        let lines = text.lines().fold(0u64, |n, line| {
            let counted = serde_json::from_str::<serde_json::Value>(line)
                .ok()
                .filter(|v| v["type"] == "lost")
                .and_then(|v| v["lines"].as_u64());
            n.saturating_add(counted.unwrap_or(1))
        });
        self.lost(lines);
    }

    pub(crate) fn change(&mut self, now: u64, what: String, resp: &Response) {
        let (ok, message) = match resp {
            Response::Ok { message } => (true, message.as_str()),
            Response::Error { message } => (false, message.as_str()),
            _ => (true, ""),
        };
        let message: String = message.chars().take(MAX_MESSAGE).collect();
        let change = Change {
            kind: "change",
            what: &what,
            ok,
            message: &message,
        };
        if let Ok(text) = serde_json::to_string(&Timed {
            time: now,
            what: &change,
            count: None,
        }) {
            self.push(Line::Other(text));
        }
    }

    /// The text of the waiting lines, which are forgotten; `None` when there are none.
    pub fn take(&mut self, now: u64) -> Option<String> {
        if !self.is_waiting() {
            return None;
        }
        let mut out = String::new();
        self.index.clear();
        for line in std::mem::take(&mut self.pending) {
            let text = match line {
                Line::Other(t) => Ok(t),
                Line::Connection { time, what, count } => serde_json::to_string(&Timed {
                    time,
                    what: &what,
                    count: (count > 1).then_some(count),
                }),
            };
            if let Ok(t) = text {
                out.push_str(&t);
                out.push('\n');
            }
        }
        let lines = std::mem::take(&mut self.lost);
        if lines > 0 {
            let lost = Lost {
                kind: "lost",
                lines,
            };
            if let Ok(t) = serde_json::to_string(&Timed {
                time: now,
                what: &lost,
                count: None,
            }) {
                out.push_str(&t);
                out.push('\n');
            }
        }
        Some(out)
    }
}

/// A write that did not finish: `written` bytes of the text, whole lines, are in the log.
#[derive(Debug)]
pub struct Unfinished {
    pub written: usize,
    pub error: io::Error,
}

/// Appends `text`, whole lines, to the log in `dir`, rotating so that no file passes the size
/// limit (a single line longer than that gets a file of its own).
pub fn append(dir: &Path, text: &str) -> Result<(), Unfinished> {
    append_within(dir, text, MAX_FILE_BYTES, ROTATED)
}

fn append_within(dir: &Path, text: &str, max: u64, keep: u32) -> Result<(), Unfinished> {
    let mut written = 0;
    while written < text.len() {
        match append_some(dir, &text[written..], max, keep) {
            Ok(n) => written += n,
            Err(error) => return Err(Unfinished { written, error }),
        }
    }
    Ok(())
}

/// Writes the lines of `text` that fit into the current file, rotating first when none does.
/// Returns how many bytes went in (0 right after a rotation).
fn append_some(dir: &Path, text: &str, max: u64, keep: u32) -> io::Result<usize> {
    let current = dir.join(FILE_NAME);
    let size = match fs::metadata(&current) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let mut fits = 0;
    for line in text.split_inclusive('\n') {
        if size.saturating_add((fits + line.len()) as u64) > max {
            break;
        }
        fits += line.len();
    }
    if fits == 0 {
        if size > 0 {
            rotate(dir, keep)?;
            return Ok(0);
        }
        fits = text.find('\n').map_or(text.len(), |i| i + 1);
    }
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&current)?
        .write_all(&text.as_bytes()[..fits])?;
    Ok(fits)
}

/// Moves the current file to `netgate.1.log` and the older ones up. A step that fails (a file
/// held open by another program) must not cost history, however often it is tried again: the
/// current file is moved aside first, so nothing is touched while it is held.
fn rotate(dir: &Path, keep: u32) -> io::Result<()> {
    let current = dir.join(FILE_NAME);
    let staging = dir.join(STAGING_NAME);
    // Left by a rotation that was cut short: it takes its place first, never written over.
    if staging.try_exists()? {
        shift_in(dir, &staging, keep)?;
    }
    fs::rename(&current, &staging)?;
    let shifted = shift_in(dir, &staging, keep);
    if shifted.is_err() {
        // Should this fail too, the next rotation picks the file up.
        let _ = fs::rename(&staging, &current);
    }
    shifted
}

/// Makes `file` the newest of the older logs. Older files move only into a free place; the
/// oldest is deleted only when there is none.
fn shift_in(dir: &Path, file: &Path, keep: u32) -> io::Result<()> {
    let old = |i: u32| dir.join(format!("netgate.{i}.log"));
    let mut free = None;
    for i in 1..=keep {
        if !old(i).try_exists()? {
            free = Some(i);
            break;
        }
    }
    let free = match free {
        Some(i) => i,
        None => {
            fs::remove_file(old(keep))?;
            keep
        }
    };
    for i in (1..free).rev() {
        fs::rename(old(i), old(i + 1))?;
    }
    fs::rename(file, old(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::tests::{ctl, exe_rule};

    fn drop_of(app: &str, port: u16) -> NetEvent {
        NetEvent {
            time: 7,
            kind: EventKind::Drop,
            app: Some(app.into()),
            protocol: 6,
            remote: None,
            remote_port: port,
            local_port: 1,
            filter_id: None,
        }
    }

    fn lines(text: &str) -> Vec<serde_json::Value> {
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn nothing_is_queued_while_the_log_is_off() {
        let mut c = ctl();
        c.events.lock().unwrap().push(drop_of(r"C:\a.exe", 1));
        c.handle(
            Request::Add {
                rule: exe_rule(r"C:\a.exe"),
            },
            3,
        );
        assert!(!c.cfg.log_to_file);
        assert_eq!(c.journal.take(4), None);
    }

    #[test]
    fn records_drops_and_changes_and_counts_repeats() {
        let mut c = ctl();
        let (_, changed) = c.handle(Request::LogFile { on: true }, 1);
        assert!(changed && c.cfg.log_to_file);
        {
            let mut log = c.events.lock().unwrap();
            for _ in 0..3 {
                log.push(drop_of("C:\\a\u{202e}.exe", 443));
            }
            log.push(drop_of(r"C:\b.exe", 80));
        }
        c.handle(Request::Remove { id: 9 }, 2);
        c.handle(Request::LogFile { on: false }, 3);
        let text = c.journal.take(4).unwrap();
        assert!(!text.contains('\u{202e}'), "{text}");
        let got = lines(&text);
        assert_eq!(got.len(), 5, "{text}");
        assert_eq!(got[0]["what"], "log file on");
        assert_eq!(got[1]["type"], "drop");
        assert_eq!(got[1]["count"], 3);
        assert_eq!(got[1]["by"], "other");
        assert!(got[2].get("count").is_none());
        assert_eq!(got[3]["ok"], false);
        assert_eq!(got[4]["what"], "log file off");
        // Reading requests leave no trace, and what was taken is gone.
        c.handle(Request::List, 5);
        assert_eq!(c.journal.take(6), None);
    }

    #[test]
    fn the_queue_is_capped_and_says_how_much_it_lost() {
        let mut j = Journal::default();
        for i in 0..MAX_PENDING + 3 {
            j.event(&drop_of(&format!(r"C:\{i}.exe"), 1), None);
        }
        let got = lines(&j.take(9).unwrap());
        assert_eq!(got.len(), MAX_PENDING + 1);
        assert_eq!(got[MAX_PENDING]["lines"], 3);
    }

    #[test]
    fn a_large_write_is_split_so_no_file_passes_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        append_within(dir.path(), "aaaa\nbbbb\ncccc\ndddd\neeee\n", 10, 4).unwrap();
        let read = |n: &str| fs::read_to_string(dir.path().join(n)).unwrap();
        assert_eq!(read("netgate.2.log"), "aaaa\nbbbb\n");
        assert_eq!(read("netgate.1.log"), "cccc\ndddd\n");
        assert_eq!(read(FILE_NAME), "eeee\n");
        // A line longer than a file still gets written, alone.
        append_within(dir.path(), "a very long line\n", 10, 4).unwrap();
        assert_eq!(read(FILE_NAME), "a very long line\n");
    }

    #[cfg(windows)]
    #[test]
    fn a_held_file_costs_no_history_however_often_rotation_is_tried() {
        use std::os::windows::fs::OpenOptionsExt;
        for held in [FILE_NAME, "netgate.1.log"] {
            let dir = tempfile::tempdir().unwrap();
            for i in 0..3 {
                append_within(dir.path(), &format!("line {i}\n"), 10, 2).unwrap();
            }
            // Open without sharing delete: it cannot be renamed.
            let hold = fs::OpenOptions::new()
                .read(true)
                .share_mode(1 | 2)
                .open(dir.path().join(held))
                .unwrap();
            for _ in 0..6 {
                assert!(append_within(dir.path(), "line x\n", 10, 2).is_err());
            }
            drop(hold);
            let mut all: Vec<String> = fs::read_dir(dir.path())
                .unwrap()
                .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
                .collect();
            all.sort();
            // Holding netgate.1.log lets nothing move; at most the oldest made room once.
            assert!(all.contains(&"line 1\n".to_string()), "{held}: {all:?}");
            assert!(all.contains(&"line 2\n".to_string()), "{held}: {all:?}");
        }
    }

    #[test]
    fn changes_keep_their_room_in_a_flood() {
        let mut j = Journal::default();
        for i in 0..MAX_PENDING + 3 {
            j.event(&drop_of(&format!(r"C:\{i}.exe"), 1), None);
        }
        j.started(5);
        let text = j.take(9).unwrap();
        assert!(text.contains("service started"));
        // 4000 connections, the change and the 3 already lost; failing again keeps the number.
        j.unwritten(&text);
        let again = j.take(10).unwrap();
        j.unwritten(&again);
        let again = lines(&j.take(11).unwrap());
        assert_eq!(again[0]["lines"], MAX_PENDING as u64 + 4);
    }

    #[test]
    fn a_file_left_by_a_cut_short_rotation_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(STAGING_NAME), "left\n").unwrap();
        append_within(dir.path(), "line 0\n", 10, 4).unwrap();
        append_within(dir.path(), "line 1\n", 10, 4).unwrap();
        let read = |n: &str| fs::read_to_string(dir.path().join(n)).unwrap();
        assert_eq!(read("netgate.2.log"), "left\n");
        assert_eq!(read("netgate.1.log"), "line 0\n");
        assert!(!dir.path().join(STAGING_NAME).exists());
    }

    #[test]
    fn rotation_keeps_a_fixed_number_of_files() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..8 {
            append_within(dir.path(), &format!("line {i}\n"), 10, 2).unwrap();
        }
        let read = |n: &str| fs::read_to_string(dir.path().join(n)).unwrap();
        assert_eq!(read(FILE_NAME), "line 7\n");
        assert_eq!(read("netgate.1.log"), "line 6\n");
        assert_eq!(read("netgate.2.log"), "line 5\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }
}
