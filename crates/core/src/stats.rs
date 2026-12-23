//! Connections counted per program, and the step that looks at new network events. Pure.
//!
//! What can be counted is what WFP reports: dropped connections, and allowed ones only where the
//! system audits them. No bytes are measured. The counts live in memory and are bounded: anyone
//! can start a program that gets blocked.

use crate::events::{Cause, EventKind, NetEvent};
use crate::proto::{Controller, Enforcer, Response};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Most programs counted; the one seen longest ago makes room.
pub const MAX_STAT_APPS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStat {
    /// Path of the program; `None` for connections WFP names no program for.
    pub app: Option<String>,
    /// Dropped connections, whoever dropped them.
    pub blocked: u64,
    /// Those dropped by a netgate filter.
    pub by_netgate: u64,
    /// Allowed connections the system reported.
    pub allowed: u64,
    /// Service time (unix seconds).
    pub first_seen: u64,
    pub last_seen: u64,
    /// Where the last dropped connection went to or came from.
    pub last_remote: Option<IpAddr>,
    pub last_remote_port: u16,
    pub last_protocol: u8,
}

#[derive(Debug, Default)]
pub struct Stats {
    since: u64,
    apps: HashMap<String, AppStat>,
    missed: u64,
    evicted: u64,
}

impl Stats {
    /// The service sets this when it starts.
    pub fn start(&mut self, now: u64) {
        self.since = now;
    }

    pub fn clear(&mut self, now: u64) {
        *self = Self {
            since: now,
            ..Self::default()
        };
    }

    fn record(&mut self, e: &NetEvent, cause: Option<Cause>, now: u64) {
        let key = e
            .app
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !self.apps.contains_key(&key) && self.apps.len() >= MAX_STAT_APPS {
            let oldest = self
                .apps
                .iter()
                .min_by(|(ka, a), (kb, b)| {
                    (a.last_seen, a.blocked, ka.as_str()).cmp(&(
                        b.last_seen,
                        b.blocked,
                        kb.as_str(),
                    ))
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.apps.remove(&k);
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        let s = self.apps.entry(key).or_insert_with(|| AppStat {
            app: e.app.clone(),
            blocked: 0,
            by_netgate: 0,
            allowed: 0,
            first_seen: now,
            last_seen: now,
            last_remote: None,
            last_remote_port: 0,
            last_protocol: 0,
        });
        s.last_seen = now;
        match e.kind {
            EventKind::Allow => s.allowed = s.allowed.saturating_add(1),
            EventKind::Drop => {
                s.blocked = s.blocked.saturating_add(1);
                if matches!(cause, Some(Cause::NoRule | Cause::Rule { .. })) {
                    s.by_netgate = s.by_netgate.saturating_add(1);
                }
                s.last_remote = e.remote;
                s.last_remote_port = e.remote_port;
                s.last_protocol = e.protocol;
            }
        }
    }

    /// Most blocked first.
    fn sorted(&self) -> Vec<AppStat> {
        let mut all: Vec<AppStat> = self.apps.values().cloned().collect();
        all.sort_by(|a, b| {
            (b.blocked, b.allowed, b.last_seen)
                .cmp(&(a.blocked, a.allowed, a.last_seen))
                .then_with(|| a.app.cmp(&b.app))
        });
        all
    }

    pub(crate) fn reply(&self) -> Response {
        Response::Stats {
            since: self.since,
            apps: self.sorted(),
            missed: self.missed,
            evicted: self.evicted,
        }
    }
}

impl<E: Enforcer> Controller<E> {
    /// Looks at the events that arrived since the last call: finds out which filter dropped each,
    /// counts it and, while the log file is on, queues a line for it.
    pub(crate) fn observe_events(&mut self, now: u64) {
        let new = {
            let Ok(mut log) = self.events.lock() else {
                return;
            };
            let mut new = log.since(self.observed, usize::MAX);
            // Many drops come from few filters. Only for this call: ids change with the filters.
            let mut causes: HashMap<u64, Cause> = HashMap::new();
            for e in &mut new {
                if e.event.kind == EventKind::Drop {
                    let cause = e.event.filter_id.map_or(Cause::Other, |id| {
                        *causes.entry(id).or_insert_with(|| self.enforcer.origin(id))
                    });
                    e.cause = Some(cause);
                    log.set_cause(e.seq, cause);
                }
            }
            new
        };
        let Some(first) = new.first().map(|e| e.seq) else {
            return;
        };
        // The log is bounded: what fell out of it before this call was never seen.
        let gap = first.saturating_sub(self.observed).saturating_sub(1);
        self.stats.missed = self.stats.missed.saturating_add(gap);
        if self.cfg.log_to_file {
            self.journal.lost(gap);
        }
        for e in new {
            self.observed = e.seq;
            self.stats.record(&e.event, e.cause, now);
            if self.cfg.log_to_file {
                self.journal.event(&e.event, e.cause);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::LOG_CAPACITY;
    use crate::proto::tests::{ctl, exe_rule};
    use crate::proto::Request;

    fn drop_of(app: &str, filter_id: Option<u64>) -> NetEvent {
        NetEvent {
            time: 7,
            kind: EventKind::Drop,
            app: Some(app.into()),
            protocol: 6,
            remote: Some("1.2.3.4".parse().unwrap()),
            remote_port: 443,
            local_port: 50000,
            filter_id,
        }
    }

    fn stats(c: &mut Controller<crate::proto::tests::Fake>, now: u64) -> (Vec<AppStat>, u64, u64) {
        match c.handle(Request::Stats, now).0 {
            Response::Stats {
                apps,
                missed,
                evicted,
                ..
            } => (apps, missed, evicted),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn counts_by_program_and_tells_our_drops_from_others() {
        let mut c = ctl();
        c.handle(
            Request::Add {
                rule: exe_rule(r"C:\a.exe"),
            },
            0,
        );
        c.enforcer.origins.insert(10, Cause::Rule { id: 1 });
        c.enforcer.origins.insert(11, Cause::NoRule);
        {
            let mut log = c.events.lock().unwrap();
            log.push(drop_of(r"C:\a.exe", Some(10)));
            log.push(drop_of(r"c:\A.EXE", Some(99)));
            log.push(drop_of(r"C:\b.exe", Some(11)));
            log.push(drop_of(r"C:\a.exe", None));
        }
        let (apps, missed, evicted) = stats(&mut c, 5);
        assert_eq!((apps.len(), missed, evicted), (2, 0, 0));
        assert_eq!((apps[0].blocked, apps[0].by_netgate), (3, 1));
        assert_eq!((apps[1].blocked, apps[1].by_netgate), (1, 1));
        // Counted once, and the cause travels with the event.
        assert_eq!(stats(&mut c, 6).0, apps);
        let Response::Events { events } = c.handle(Request::Events { after: 0 }, 6).0 else {
            panic!()
        };
        let causes: Vec<_> = events.iter().map(|e| e.cause).collect();
        assert_eq!(
            causes,
            vec![
                Some(Cause::Rule { id: 1 }),
                Some(Cause::Other),
                Some(Cause::NoRule),
                Some(Cause::Other)
            ]
        );
        c.handle(Request::StatsClear, 8);
        assert!(stats(&mut c, 9).0.is_empty());
    }

    #[test]
    fn asks_once_per_filter_and_again_in_the_next_batch() {
        let mut c = ctl();
        let push = |c: &Controller<crate::proto::tests::Fake>, id| {
            let mut log = c.events.lock().unwrap();
            log.push(drop_of(r"C:\a.exe", Some(id)));
        };
        c.enforcer.origins.insert(10, Cause::Rule { id: 1 });
        for id in [10, 10, 11, 10] {
            push(&c, id);
        }
        c.observe_events(1);
        assert_eq!(c.enforcer.origin_calls.get(), 2);
        // The id belongs to another filter now.
        c.enforcer.origins.insert(10, Cause::NoRule);
        push(&c, 10);
        c.observe_events(2);
        assert_eq!(c.enforcer.origin_calls.get(), 3);
        let causes: Vec<_> = c.events.lock().unwrap().since(0, 9);
        let causes: Vec<_> = causes.iter().filter_map(|e| e.cause).collect();
        let rule = Cause::Rule { id: 1 };
        assert_eq!(causes, vec![rule, rule, Cause::Other, rule, Cause::NoRule]);
    }

    #[test]
    fn the_program_that_makes_room_is_the_oldest_then_least_blocked_then_first_by_name() {
        let mut s = Stats::default();
        let add = |s: &mut Stats, app: &str, now| s.record(&drop_of(app, None), None, now);
        for i in 0..MAX_STAT_APPS - 3 {
            add(&mut s, &format!(r"C:\new{i}.exe"), 9);
        }
        // Seen last at the same time; `b` and `c` were blocked once, `a` twice.
        for app in [r"C:\c.exe", r"C:\a.exe", r"C:\a.exe", r"C:\b.exe"] {
            add(&mut s, app, 5);
        }
        assert_eq!(s.apps.len(), MAX_STAT_APPS);
        for (n, gone) in [r"c:\b.exe", r"c:\c.exe", r"c:\a.exe"].iter().enumerate() {
            assert!(s.apps.contains_key(*gone));
            add(&mut s, &format!(r"C:\newcomer{n}.exe"), 9);
            assert!(!s.apps.contains_key(*gone), "{gone}");
            assert_eq!(s.apps.len(), MAX_STAT_APPS);
        }
    }

    #[test]
    fn bounded_and_says_what_it_missed() {
        let mut c = ctl();
        {
            let mut log = c.events.lock().unwrap();
            for i in 0..LOG_CAPACITY + 5 {
                log.push(drop_of(&format!(r"C:\p{i}.exe"), None));
            }
        }
        let (apps, missed, evicted) = stats(&mut c, 1);
        assert_eq!(apps.len(), MAX_STAT_APPS);
        assert_eq!(missed, 5);
        assert_eq!(evicted, (LOG_CAPACITY - MAX_STAT_APPS) as u64);
    }
}
