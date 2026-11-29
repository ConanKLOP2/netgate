//! IPC protocol (one JSON object per line over the local named pipe) and the pure controller that
//! applies requests to the config through an [`Enforcer`]. No Windows dependency.

use crate::config::{Config, ConfigError, Mode};
use crate::events::{EventLog, LoggedEvent};
use crate::rule::{AppId, Rule, RuleAction};
use crate::transfer::{rule_key, MAX_RULES as MAX_IMPORT_RULES};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{self, BufRead};
use std::sync::{Arc, Mutex};

pub const PIPE_NAME: &str = r"\\.\pipe\netgate";
/// Longest accepted message line. Untrusted input: reading never allocates more than this.
pub const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    List,
    Add {
        rule: Rule,
    },
    Remove {
        id: u64,
    },
    SetMode {
        mode: Mode,
    },
    Panic,
    /// Add many rules at once (from an exported file), all or nothing. Duplicates are skipped.
    Import {
        rules: Vec<Rule>,
    },
    /// Connection events with `seq` greater than `after` (poll with the last seq you saw).
    Events {
        after: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok { message: String },
    State { mode: Mode, rules: Vec<Rule> },
    Events { events: Vec<LoggedEvent> },
    Error { message: String },
}

impl Response {
    fn err(m: impl Into<String>) -> Self {
        Self::Error { message: m.into() }
    }
    fn ok(m: impl Into<String>) -> Self {
        Self::Ok { message: m.into() }
    }
}

/// Reads one line of at most [`MAX_LINE`] bytes (without the newline). `Ok(None)` on clean EOF.
pub fn read_line_limited(r: &mut impl BufRead) -> io::Result<Option<String>> {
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
        if buf.len().saturating_add(take) > MAX_LINE {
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
    fn block(&mut self, rule: &Rule) -> Result<(), String>;
    fn unblock(&mut self, rule_id: u64) -> Result<(), String>;
    /// Remove everything we own; returns how many filters went away.
    fn panic(&mut self) -> Result<usize, String>;
}

pub struct Controller<E: Enforcer> {
    pub cfg: Config,
    pub enforcer: E,
    /// Shared with the thread that receives WFP events.
    pub events: Arc<Mutex<EventLog>>,
}

/// What this version can actually enforce. Everything else is refused, never silently stored.
fn unsupported(rule: &Rule) -> Option<&'static str> {
    if rule.action != RuleAction::Block {
        return Some("allow rules need allow-list mode, not supported yet");
    }
    if !matches!(rule.app, AppId::Exe(_)) {
        return Some("only exe rules are enforced for now");
    }
    None
}

impl<E: Enforcer> Controller<E> {
    pub fn new(cfg: Config, enforcer: E) -> Self {
        Self {
            cfg,
            enforcer,
            events: Arc::default(),
        }
    }

    /// Apply the stored rules after a start. Returns one warning per rule that failed.
    pub fn startup(&mut self, now: u64) -> Vec<String> {
        self.cfg.purge_expired(now);
        let mut warnings = Vec::new();
        for r in &self.cfg.rules {
            if let Some(why) = unsupported(r) {
                warnings.push(format!("rule {} skipped: {why}", r.id));
            } else if let Err(e) = self.enforcer.block(r) {
                warnings.push(format!("rule {} not applied: {e}", r.id));
            }
        }
        warnings
    }

    /// Remove expired rules (and their filters). Returns true when the config changed.
    pub fn tick(&mut self, now: u64) -> bool {
        let expired: Vec<u64> = self
            .cfg
            .rules
            .iter()
            .filter(|r| r.is_expired(now))
            .map(|r| r.id)
            .collect();
        for id in &expired {
            let _ = self.enforcer.unblock(*id);
        }
        self.cfg.purge_expired(now) > 0
    }

    /// The one path for adding a rule: refuse unsupported, validate and store, enforce, roll back on failure.
    fn add_rule(&mut self, rule: Rule) -> Result<u64, String> {
        if let Some(why) = unsupported(&rule) {
            return Err(why.to_string());
        }
        let id = self.cfg.add(rule).map_err(|e| e.to_string())?;
        let applied = self
            .cfg
            .rules
            .last()
            .map_or(Err("rule vanished".to_string()), |r| self.enforcer.block(r));
        match applied {
            Ok(()) => Ok(id),
            Err(e) => {
                let _ = self.cfg.remove(id);
                Err(format!("could not apply: {e}"))
            }
        }
    }

    /// All-or-nothing import. Returns the summary and whether anything was added.
    fn import(&mut self, rules: Vec<Rule>) -> Result<(String, bool), String> {
        if rules.len() > MAX_IMPORT_RULES {
            return Err(format!(
                "{} rules, at most {MAX_IMPORT_RULES} allowed",
                rules.len()
            ));
        }
        let saved_next_id = self.cfg.next_id;
        let mut known: HashSet<String> = self.cfg.rules.iter().map(rule_key).collect();
        let mut added: Vec<u64> = Vec::new();
        let mut skipped = 0usize;
        for (i, mut rule) in rules.into_iter().enumerate() {
            // Normalise first so the duplicate check sees the same path Add would store.
            // An invalid rule falls through to add_rule, which reports the reason.
            if rule.validate().is_ok() && !known.insert(rule_key(&rule)) {
                skipped = skipped.saturating_add(1);
                continue;
            }
            match self.add_rule(rule) {
                Ok(id) => added.push(id),
                Err(e) => {
                    for id in added.iter().rev() {
                        let _ = self.enforcer.unblock(*id);
                        let _ = self.cfg.remove(*id);
                    }
                    self.cfg.next_id = saved_next_id;
                    return Err(format!(
                        "import refused at rule #{i}: {e}; nothing was imported"
                    ));
                }
            }
        }
        Ok((
            format!(
                "imported {}, skipped {skipped} (duplicates), refused 0",
                added.len()
            ),
            !added.is_empty(),
        ))
    }

    /// Returns the response and whether the config must be saved.
    pub fn handle(&mut self, req: Request, now: u64) -> (Response, bool) {
        let mut changed = self.tick(now);
        let resp = match req {
            Request::Status => Response::ok(format!(
                "mode {:?}, {} rule(s)",
                self.cfg.mode,
                self.cfg.rules.len()
            )),
            Request::List => Response::State {
                mode: self.cfg.mode,
                rules: self.cfg.rules.clone(),
            },
            Request::Add { rule } => match self.add_rule(rule) {
                Ok(id) => {
                    changed = true;
                    Response::ok(format!("rule {id} added"))
                }
                Err(e) => Response::err(e),
            },
            Request::Import { rules } => match self.import(rules) {
                Ok((summary, any)) => {
                    changed |= any;
                    Response::ok(summary)
                }
                Err(e) => Response::err(e),
            },
            Request::Remove { id } => match self.cfg.remove(id) {
                Err(ConfigError::NotFound(_)) => Response::err(format!("no rule with id {id}")),
                Err(e) => Response::err(e.to_string()),
                Ok(_) => {
                    changed = true;
                    match self.enforcer.unblock(id) {
                        Ok(()) => Response::ok(format!("rule {id} removed")),
                        Err(e) => Response::err(format!("rule {id} removed from config, filter: {e}")),
                    }
                }
            },
            Request::SetMode { mode: Mode::BlockList } => {
                if self.cfg.mode != Mode::BlockList {
                    self.cfg.mode = Mode::BlockList;
                    changed = true;
                }
                Response::ok("mode block_list")
            }
            Request::SetMode { mode: Mode::AllowList } => Response::err(
                "allow-list mode is not supported yet (needs fixed DHCP/DNS/loopback permits first)",
            ),
            Request::Events { after } => Response::Events {
                events: self
                    .events
                    .lock()
                    .map(|l| l.since(after, 500))
                    .unwrap_or_default(),
            },
            Request::Panic => match self.enforcer.panic() {
                Ok(n) => {
                    self.cfg.rules.clear();
                    changed = true;
                    Response::ok(format!("panic: {n} filter(s) removed, all rules cleared"))
                }
                Err(e) => Response::err(format!("panic failed: {e}")),
            },
        };
        (resp, changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::{Direction, Protocol, Scope};
    use std::collections::BTreeSet;
    use std::io::Cursor;

    #[derive(Default)]
    struct Fake {
        live: BTreeSet<u64>,
        fail_block: bool,
    }
    impl Enforcer for Fake {
        fn block(&mut self, r: &Rule) -> Result<(), String> {
            if self.fail_block {
                return Err("boom".into());
            }
            self.live.insert(r.id);
            Ok(())
        }
        fn unblock(&mut self, id: u64) -> Result<(), String> {
            self.live.remove(&id);
            Ok(())
        }
        fn panic(&mut self) -> Result<usize, String> {
            let n = self.live.len();
            self.live.clear();
            Ok(n)
        }
    }

    fn exe_rule(p: &str) -> Rule {
        Rule {
            id: 0,
            app: AppId::Exe(p.into()),
            direction: Direction::Outbound,
            action: RuleAction::Block,
            scope: Scope::default(),
            expires_at: None,
        }
    }

    fn ctl() -> Controller<Fake> {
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
            remote_addr: Some("10.0.0.1".parse().unwrap()),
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
    fn refuses_what_it_cannot_enforce() {
        let mut c = ctl();
        let mut allow = exe_rule("C:\\a.exe");
        allow.action = RuleAction::Allow;
        let mut scoped = exe_rule("C:\\a.exe");
        scoped.scope.protocol = Protocol::Tcp;
        let svc = Rule {
            app: AppId::Service("x".into()),
            ..exe_rule("C:\\a.exe")
        };
        for rule in [allow, svc] {
            let (r, ch) = c.handle(Request::Add { rule }, 0);
            assert!(!ch && matches!(r, Response::Error { .. }));
        }
        assert!(c.cfg.rules.is_empty());
        let (r, _) = c.handle(
            Request::SetMode {
                mode: Mode::AllowList,
            },
            0,
        );
        assert!(matches!(r, Response::Error { .. }));
        assert_eq!(c.cfg.mode, Mode::BlockList);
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
        let mut allow = exe_rule("C:\\z.exe");
        allow.action = RuleAction::Allow;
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
            fn unblock(&mut self, id: u64) -> Result<(), String> {
                self.0.remove(&id);
                Ok(())
            }
            fn panic(&mut self) -> Result<usize, String> {
                Ok(0)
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
        let mut ok = Cursor::new(b"abc\ndef".to_vec());
        assert_eq!(read_line_limited(&mut ok).unwrap().as_deref(), Some("abc"));
        assert_eq!(read_line_limited(&mut ok).unwrap().as_deref(), Some("def"));
        assert_eq!(read_line_limited(&mut ok).unwrap(), None);
        let mut big = Cursor::new(vec![b'x'; MAX_LINE + 1]);
        assert!(read_line_limited(&mut big).is_err());
        let mut bad = Cursor::new(vec![0xff, b'\n']);
        assert!(read_line_limited(&mut bad).is_err());
    }

    #[test]
    fn request_json_shape() {
        let j = serde_json::to_string(&Request::Remove { id: 3 }).unwrap();
        assert_eq!(j, r#"{"cmd":"remove","id":3}"#);
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"nope"}"#).is_err());
    }
}
