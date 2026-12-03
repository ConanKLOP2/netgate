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

/// A short name for a request that changes something; `None` for one that only reads.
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
        if self.pending.len() >= MAX_PENDING {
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
        if self.pending.is_empty() && self.lost == 0 {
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

/// Appends `text` to the log in `dir`, rotating first when it would pass the size limit.
pub fn append(dir: &Path, text: &str) -> io::Result<()> {
    append_within(dir, text, MAX_FILE_BYTES, ROTATED)
}

fn append_within(dir: &Path, text: &str, max: u64, keep: u32) -> io::Result<()> {
    let current = dir.join(FILE_NAME);
    let size = match fs::metadata(&current) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    if size > 0 && size.saturating_add(text.len() as u64) > max {
        let old = |i: u32| dir.join(format!("netgate.{i}.log"));
        let gone = |r: io::Result<()>| match r {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        gone(fs::remove_file(old(keep)))?;
        for i in (1..keep).rev() {
            gone(fs::rename(old(i), old(i + 1)))?;
        }
        fs::rename(&current, old(1))?;
    }
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&current)?;
    f.write_all(text.as_bytes())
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
