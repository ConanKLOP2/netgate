//! Connection events and a bounded in-memory log of them. Pure, no Windows dependency.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;

/// Most events the log keeps; older ones are dropped.
pub const LOG_CAPACITY: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Drop,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEvent {
    /// Unix seconds.
    pub time: u64,
    pub kind: EventKind,
    /// Drive path of the executable when known.
    pub app: Option<String>,
    pub protocol: u8,
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
    pub local_port: u16,
    pub filter_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggedEvent {
    /// Increasing sequence number, never reused.
    pub seq: u64,
    pub event: NetEvent,
}

#[derive(Debug, Default)]
pub struct EventLog {
    next: u64,
    items: VecDeque<LoggedEvent>,
}

impl EventLog {
    pub fn push(&mut self, event: NetEvent) {
        self.next = self.next.saturating_add(1);
        if self.items.len() >= LOG_CAPACITY {
            self.items.pop_front();
        }
        self.items.push_back(LoggedEvent {
            seq: self.next,
            event,
        });
    }

    /// Events with `seq > after`, oldest first, at most `limit`. With `after == 0` (no cursor yet)
    /// the NEWEST `limit` events are returned: a first look must show what just happened, not the
    /// oldest entries of a long log. Later calls page forward from the last seq seen.
    pub fn since(&self, after: u64, limit: usize) -> Vec<LoggedEvent> {
        let newer = self.items.iter().filter(|e| e.seq > after);
        if after == 0 {
            let all: Vec<&LoggedEvent> = newer.collect();
            let skip = all.len().saturating_sub(limit);
            return all.into_iter().skip(skip).cloned().collect();
        }
        newer.take(limit).cloned().collect()
    }

    /// Sequence number of the newest event so far (0 before the first).
    pub fn last_seq(&self) -> u64 {
        self.next
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(port: u16) -> NetEvent {
        NetEvent {
            time: 0,
            kind: EventKind::Drop,
            app: None,
            protocol: 6,
            remote: None,
            remote_port: port,
            local_port: 0,
            filter_id: None,
        }
    }

    #[test]
    fn since_and_limit() {
        let mut l = EventLog::default();
        for p in 1..=5 {
            l.push(ev(p));
        }
        let all = l.since(0, 100);
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].seq, 1);
        let tail = l.since(3, 100);
        assert_eq!(tail.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
        assert_eq!(l.since(0, 2).len(), 2);
        assert!(l.since(5, 10).is_empty());
    }

    #[test]
    fn no_cursor_returns_the_newest_events() {
        let mut l = EventLog::default();
        for p in 1..=5 {
            l.push(ev(p));
        }
        let first = l.since(0, 2);
        assert_eq!(first.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
        // With a cursor it pages forward from there, oldest first.
        let next = l.since(1, 2);
        assert_eq!(next.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 3]);
    }

    #[test]
    fn bounded_and_seq_monotonic() {
        let mut l = EventLog::default();
        for _ in 0..LOG_CAPACITY + 10 {
            l.push(ev(1));
        }
        let all = l.since(0, usize::MAX);
        assert_eq!(all.len(), LOG_CAPACITY);
        assert_eq!(all[0].seq, 11);
        assert_eq!(all.last().map(|e| e.seq), Some(LOG_CAPACITY as u64 + 10));
    }
}
