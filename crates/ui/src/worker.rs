//! Background thread that owns all pipe calls so the UI thread never blocks on them.

use crate::model::{ServiceApps, ServiceStats};
use netgate_core::client::call;
use netgate_core::proto::{Request, Response};
use netgate_core::{LoggedEvent, Mode, PinProblem, Rule};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The service returns at most this many events per request (`Request::Events`).
const EVENTS_PAGE: usize = 500;
/// A page of exactly this size means more events are probably waiting.
fn page_is_full(len: usize) -> bool {
    len >= EVENTS_PAGE
}

/// Pages fetched back to back when the first one is full.
const MAX_PAGES_PER_POLL: usize = 4;

/// How often the worker asks the service for the rule list and for new events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Polls {
    pub list: Duration,
    pub events: Duration,
}

/// Poll intervals: every request costs the single-instance service a connection, so while the window
/// is minimised (nobody sees the data) the worker asks rarely. The service keeps only the last 2000
/// events, so more than that between two polls would be lost; full pages are therefore fetched back
/// to back (D30). The table is refreshed at once when the window returns.
/// A connection kept open between requests is NOT an option: the service has one pipe instance and
/// would lock out `netgate panic` (and drops idle clients after 2 s).
pub fn polls(idle: bool) -> Polls {
    if idle {
        Polls {
            list: Duration::from_secs(15),
            events: Duration::from_secs(5),
        }
    } else {
        Polls {
            list: Duration::from_secs(3),
            events: Duration::from_secs(1),
        }
    }
}

/// The next poll time after the pace changed: a deadline set under the slow pace is pulled in when the
/// pace became fast (the window came back), a nearer one is kept.
pub fn clamp_next(next: Instant, now: Instant, every: Duration) -> Instant {
    next.min(now + every)
}

/// What the UI asks for (besides the automatic polling).
pub enum Cmd {
    Panic,
    Add(Rule),
    /// Add a rule pinned to the file's current content.
    AddPinned(Rule),
    /// Trust the file of a pinned rule, if it still has the digest that was shown.
    Pin {
        id: u64,
        expect: String,
    },
    Remove(u64),
    /// Switch every rule of a group on or off.
    GroupSet {
        name: String,
        enabled: bool,
    },
    /// Remove every rule of a group.
    GroupRemove(String),
    SetMode {
        mode: Mode,
        confirm: bool,
    },
    /// Keep allow-list mode (stops the service's revert timer).
    Confirm,
    /// Turn the service's tracking of programs without a rule on or off.
    AppsTrack(bool),
    AppsIgnore(String),
    AppsUnignore(String),
    AppsClear,
    /// Start counting connections per program again.
    StatsClear,
    /// Turn the service's log file on or off.
    LogFile(bool),
}

/// What the worker reports back.
pub enum Msg {
    /// Pipe reachable or not (`Err` carries the friendly reason).
    Link(Result<(), String>),
    State {
        mode: Mode,
        rules: Vec<Rule>,
        /// Seconds left to confirm allow-list mode (see `Response::State`).
        pending_secs: Option<u64>,
        /// See `Response::State`.
        warning: Option<String>,
        pin_problems: Vec<PinProblem>,
        /// See `Response::State`.
        disabled_groups: Vec<String>,
        /// See `Response::State`.
        switched_off: Vec<u64>,
        /// See `Response::State`.
        log_file: Option<bool>,
    },
    Events(Vec<LoggedEvent>),
    /// The service's list of programs without a rule; never sent for a service that has none.
    Apps(ServiceApps),
    /// Connections per program; asked for only while shown, never sent for a service without them.
    Stats(ServiceStats),
    /// The service restarted or we reconnected: sequence numbers start over, drop the old log.
    LogReset,
    /// Result of a user command; `Err` is the service (or pipe) message to show.
    Done(Result<String, String>),
}

pub struct Worker {
    pub tx: Sender<Cmd>,
    pub rx: Receiver<Msg>,
}

/// A worker that does nothing: tests keep the other channel ends, so no pipe is ever touched.
#[cfg(test)]
pub fn detached() -> (Worker, Sender<Msg>, Receiver<Cmd>) {
    let (tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, rx) = channel::<Msg>();
    (Worker { tx, rx }, msg_tx, cmd_rx)
}

/// Starts the worker. `wake` is called after each message so the UI repaints.
/// `idle` is set by the UI while its window is minimised, `stats` while its statistics are open.
pub fn spawn(
    wake: impl Fn() + Send + 'static,
    idle: Arc<AtomicBool>,
    stats: Arc<AtomicBool>,
) -> Worker {
    let (tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, rx) = channel::<Msg>();
    std::thread::spawn(move || run(cmd_rx, msg_tx, wake, &idle, &stats));
    Worker { tx, rx }
}

/// Statistics are only asked for while somebody can see them.
fn stats_wanted(shown: bool, idle: bool) -> bool {
    shown && !idle
}

fn run(
    cmds: Receiver<Cmd>,
    out: Sender<Msg>,
    wake: impl Fn(),
    idle: &AtomicBool,
    stats: &AtomicBool,
) {
    let send = |m: Msg| {
        let ok = out.send(m).is_ok();
        wake();
        ok
    };
    let mut last_seq = 0u64;
    let mut last_instance = 0u64;
    let mut connected = false;
    let mut next_events = Instant::now();
    let mut next_list = Instant::now();
    let mut had_stats = false;
    loop {
        let minimised = idle.load(Ordering::Relaxed);
        let pace = polls(minimised);
        let now = Instant::now();
        next_list = clamp_next(next_list, now, pace.list);
        next_events = clamp_next(next_events, now, pace.events);
        let want_stats = stats_wanted(stats.load(Ordering::Relaxed), minimised);
        // Just opened: do not leave the page empty until the next poll is due.
        if want_stats && !had_stats {
            next_list = now;
        }
        had_stats = want_stats;
        // Wake at least once a second to notice that the window came back.
        let wait = next_events
            .min(next_list)
            .saturating_duration_since(now)
            .min(Duration::from_secs(1));
        match cmds.recv_timeout(wait) {
            Ok(cmd) => {
                let res = match call(&request(cmd)) {
                    Ok(Response::Ok { message }) => Ok(message),
                    Ok(Response::Error { message }) => Err(message),
                    Ok(_) => Err(crate::i18n::UNEXPECTED_REPLY.to_string()),
                    Err(e) => Err(e),
                };
                if !send(Msg::Done(res)) {
                    return;
                }
                // Refresh the rule table right away after a change.
                next_list = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        if now >= next_list {
            next_list = now + pace.list;
            match call(&Request::List) {
                Ok(Response::State {
                    mode,
                    rules,
                    pending_secs,
                    instance,
                    warning,
                    pin_problems,
                    disabled_groups,
                    switched_off,
                    log_file,
                }) => {
                    // A new connection or a restarted service (new instance id): sequence
                    // numbers start over, so the old log and cursor are dropped.
                    if !connected || instance != last_instance {
                        connected = true;
                        last_instance = instance;
                        last_seq = 0;
                        if !send(Msg::LogReset) {
                            return;
                        }
                    }
                    if !send(Msg::Link(Ok(()))) {
                        return;
                    }
                    // Before the state: when the state re-enables the buttons after a command,
                    // the program list is already the new one.
                    if let Some(m) = apps_message(call(&Request::Apps)) {
                        if !send(m) {
                            return;
                        }
                    }
                    if want_stats {
                        if let Some(m) = stats_message(call(&Request::Stats)) {
                            if !send(m) {
                                return;
                            }
                        }
                    }
                    if !send(Msg::State {
                        mode,
                        rules,
                        pending_secs,
                        warning,
                        pin_problems,
                        disabled_groups,
                        switched_off,
                        log_file,
                    }) {
                        return;
                    }
                }
                Ok(Response::Error { message }) => {
                    if !send(Msg::Link(Err(message))) {
                        return;
                    }
                }
                Ok(_) => {}
                // A busy service is not a lost one: no "disconnected" flash, no log wipe.
                Err(e) if is_transient(&e) => {}
                Err(e) => {
                    connected = false;
                    if !send(Msg::Link(Err(e))) {
                        return;
                    }
                }
            }
        }
        if connected && now >= next_events {
            next_events = now + pace.events;
            // A full page means more are waiting: fetch up to a few more pages right away, so a
            // slow pace (minimised window) or a burst does not push events out of the service's log.
            for _ in 0..MAX_PAGES_PER_POLL {
                match call(&Request::Events { after: last_seq }) {
                    Ok(Response::Events { events }) => {
                        let full = page_is_full(events.len());
                        if let Some(m) = events.iter().map(|e| e.seq).max() {
                            last_seq = last_seq.max(m);
                        }
                        if !events.is_empty() && !send(Msg::Events(events)) {
                            return;
                        }
                        if !full {
                            break;
                        }
                    }
                    Ok(_) => break,
                    Err(e) if is_transient(&e) => break,
                    Err(e) => {
                        connected = false;
                        if !send(Msg::Link(Err(e))) {
                            return;
                        }
                        break;
                    }
                }
            }
        } else if !connected {
            next_events = now + pace.events;
        }
    }
}

/// The pipe request for a command of the UI.
fn request(cmd: Cmd) -> Request {
    match cmd {
        Cmd::Panic => Request::Panic,
        Cmd::Add(rule) => Request::Add { rule },
        Cmd::AddPinned(rule) => Request::AddPinned { rule },
        Cmd::Pin { id, expect } => Request::Pin {
            id,
            expect: Some(expect),
        },
        Cmd::Remove(id) => Request::Remove { id },
        Cmd::GroupSet { name, enabled } => Request::GroupSet { name, enabled },
        Cmd::GroupRemove(name) => Request::GroupRemove { name },
        Cmd::SetMode { mode, confirm } => Request::SetMode { mode, confirm },
        Cmd::Confirm => Request::ConfirmMode,
        Cmd::AppsTrack(on) => Request::AppsTrack { on },
        Cmd::AppsIgnore(path) => Request::AppsIgnore { path },
        Cmd::AppsUnignore(path) => Request::AppsUnignore { path },
        Cmd::AppsClear => Request::AppsClear,
        Cmd::StatsClear => Request::StatsClear,
        Cmd::LogFile(on) => Request::LogFile { on },
    }
}

/// What to tell the UI about a reply to `Request::Apps`. An error answer comes from an older
/// service that does not know the request, and a failed call is already reported by the other
/// polls: both are ignored, and neither says anything about the link.
fn apps_message(reply: Result<Response, String>) -> Option<Msg> {
    match reply {
        Ok(Response::Apps {
            tracking,
            apps,
            ignored,
            evicted,
            ..
        }) => Some(Msg::Apps(ServiceApps {
            tracking,
            apps,
            ignored,
            evicted,
        })),
        _ => None,
    }
}

/// What to tell the UI about a reply to `Request::Stats`; everything else is ignored for the
/// same reasons as in [`apps_message`].
fn stats_message(reply: Result<Response, String>) -> Option<Msg> {
    match reply {
        Ok(Response::Stats {
            since,
            apps,
            missed,
            evicted,
        }) => Some(Msg::Stats(ServiceStats {
            since,
            apps,
            missed,
            evicted,
        })),
        _ => None,
    }
}

/// Errors that only mean "try again in a moment" (the single pipe instance is serving someone
/// else, or the service closed that one connection).
fn is_transient(e: &str) -> bool {
    e.starts_with("service is busy") || e.starts_with("service closed the connection")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_page_means_ask_again_and_a_short_one_does_not() {
        assert!(page_is_full(EVENTS_PAGE));
        assert!(page_is_full(EVENTS_PAGE + 1));
        assert!(!page_is_full(EVENTS_PAGE - 1));
        assert!(!page_is_full(0));
    }

    #[test]
    fn a_minimised_window_polls_slower_and_never_faster() {
        let (active, idle) = (polls(false), polls(true));
        assert_eq!(active.list, Duration::from_secs(3));
        assert_eq!(active.events, Duration::from_secs(1));
        assert!(idle.list >= active.list * 4 && idle.events >= active.events * 4);
    }

    #[test]
    fn the_next_poll_is_pulled_in_when_the_pace_gets_faster() {
        let now = Instant::now();
        let far = now + Duration::from_secs(15);
        let near = now + Duration::from_millis(400);
        // Window restored: the 15 s deadline becomes at most `every` away.
        assert_eq!(
            clamp_next(far, now, Duration::from_secs(3)),
            now + Duration::from_secs(3)
        );
        // A nearer deadline is kept (a poll is never delayed by the clamp).
        assert_eq!(clamp_next(near, now, Duration::from_secs(3)), near);
    }

    #[test]
    fn group_commands_become_their_requests() {
        assert!(matches!(
            request(Cmd::GroupSet {
                name: "g".into(),
                enabled: false
            }),
            Request::GroupSet { name, enabled: false } if name == "g"
        ));
        assert!(matches!(
            request(Cmd::GroupRemove("g".into())),
            Request::GroupRemove { name } if name == "g"
        ));
    }

    #[test]
    fn an_older_service_without_the_program_list_is_ignored() {
        assert!(apps_message(Ok(Response::Error {
            message: "bad request: unknown variant `apps`".into()
        }))
        .is_none());
        assert!(apps_message(Err("service closed the connection".into())).is_none());
        let m = apps_message(Ok(Response::Apps {
            tracking: true,
            apps: Vec::new(),
            ignored: vec![r"C:\a.exe".into()],
            evicted: 3,
            mode: Mode::BlockList,
        }));
        assert!(
            matches!(m, Some(Msg::Apps(a)) if a.tracking && a.evicted == 3 && a.ignored.len() == 1)
        );
    }

    #[test]
    fn statistics_are_asked_for_only_while_seen_and_an_older_service_is_ignored() {
        assert!(stats_wanted(true, false));
        assert!(!stats_wanted(true, true) && !stats_wanted(false, false));
        assert!(stats_message(Ok(Response::Error {
            message: "bad request: unknown variant `stats`".into()
        }))
        .is_none());
        assert!(stats_message(Err("service closed the connection".into())).is_none());
        let m = stats_message(Ok(Response::Stats {
            since: 5,
            apps: Vec::new(),
            missed: 1,
            evicted: 2,
        }));
        assert!(matches!(m, Some(Msg::Stats(s)) if (s.since, s.missed, s.evicted) == (5, 1, 2)));
        assert!(matches!(request(Cmd::StatsClear), Request::StatsClear));
        assert!(matches!(
            request(Cmd::LogFile(true)),
            Request::LogFile { on: true }
        ));
    }

    #[test]
    fn busy_is_transient_but_a_missing_service_is_not() {
        assert!(is_transient("service is busy, try again"));
        assert!(is_transient("service closed the connection"));
        assert!(!is_transient(
            "service is not running (start netgate-service run, elevated)"
        ));
        assert!(!is_transient(
            "access denied: run this from an elevated shell"
        ));
    }
}
