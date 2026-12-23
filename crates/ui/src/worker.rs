//! Background thread that owns all pipe calls so the UI thread never blocks on them.

use crate::model::{ServiceApps, ServiceStats};
use netgate_core::client::{call_line, parse_reply};
use netgate_core::proto::{Request, Response};
use netgate_core::{LoggedEvent, Mode, PinProblem, Rule};
use std::hash::{BuildHasher, RandomState};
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
/// With the window open, `quiet` event polls in a row without an event make the next ones rarer: a
/// block then shows up to 3 s late, and the first event brings back the pace of 1 s. The cost: of a
/// burst right after a quiet time, what exceeds those 2000 events within 3 s is lost (oldest first),
/// not only what exceeds them within 1 s. Before the first event the pace stays 1 s, see
/// [`Poller::poll_events`].
/// A connection kept open between requests is NOT an option: the service has one pipe instance and
/// would lock out `netgate panic` (and drops idle clients after 2 s).
pub fn polls(idle: bool, quiet: u32) -> Polls {
    if idle {
        return Polls {
            list: Duration::from_secs(15),
            events: Duration::from_secs(5),
        };
    }
    Polls {
        list: Duration::from_secs(3),
        events: Duration::from_secs(match quiet {
            0..=4 => 1,
            5..=14 => 2,
            _ => 3,
        }),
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
    /// Look at the shared flags (`idle`, `stats`) now: no request, and no [`Msg::Done`]. Never goes
    /// through `App::send`, which would wait for an answer.
    Nudge,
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

/// What a test's window sent to its worker.
#[cfg(test)]
pub struct Commands(Receiver<Cmd>);

#[cfg(test)]
impl Commands {
    /// The next command for the service; a [`Cmd::Nudge`] is not one and is skipped.
    pub fn try_recv(&self) -> Result<Cmd, std::sync::mpsc::TryRecvError> {
        loop {
            match self.0.try_recv() {
                Ok(Cmd::Nudge) => {}
                other => return other,
            }
        }
    }

    /// How many nudges came since the last look; nothing else may be waiting.
    pub fn nudges(&self) -> usize {
        self.0
            .try_iter()
            .map(|c| assert!(matches!(c, Cmd::Nudge), "a command is waiting"))
            .count()
    }
}

/// A worker that does nothing: tests keep the other channel ends, so no pipe is ever touched.
#[cfg(test)]
pub fn detached() -> (Worker, Sender<Msg>, Commands) {
    let (tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, rx) = channel::<Msg>();
    (Worker { tx, rx }, msg_tx, Commands(cmd_rx))
}

/// Starts the worker. `wake` is called after each message so the UI repaints.
/// `idle` is set by the UI while its window is minimised or hidden, `stats` while its statistics
/// are open; the worker looks at them when it wakes, so a change is followed by a [`Cmd::Nudge`].
pub fn spawn(
    wake: impl Fn() + Send + 'static,
    idle: Arc<AtomicBool>,
    stats: Arc<AtomicBool>,
) -> Worker {
    let (tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, rx) = channel::<Msg>();
    std::thread::spawn(move || {
        // The window is gone: so is the reason to go on.
        let _ = run(&cmd_rx, Poller::new(msg_tx, wake, call_line), &idle, &stats);
    });
    Worker { tx, rx }
}

/// Statistics are only asked for while somebody can see them.
fn stats_wanted(shown: bool, idle: bool) -> bool {
    shown && !idle
}

/// The UI takes no messages any more.
#[derive(Debug)]
struct Gone;

/// What the UI was last told, so that a poll that brings nothing new stays silent. `None` means it
/// has to be told. Of the replies only a hash of the raw line is kept: a rule list can be megabytes.
#[derive(Default)]
struct Told {
    link: Option<Result<(), String>>,
    /// `State` and `Apps` are a pair: see [`Poller::poll_list`].
    state: Option<u64>,
    apps: Option<u64>,
    stats: Option<u64>,
}

impl Told {
    /// The UI dropped its lists: they have to be sent again even when they are the same.
    fn forget_data(&mut self) {
        self.state = None;
        self.apps = None;
        self.stats = None;
    }
}

/// The polling itself; `ask` sends one request and returns the raw reply line.
struct Poller<W, A> {
    out: Sender<Msg>,
    wake: W,
    ask: A,
    /// Keyed at random: nobody can choose a rule list that looks like the previous one.
    hasher: RandomState,
    told: Told,
    connected: bool,
    last_instance: u64,
    last_seq: u64,
    /// Event polls without an event in a row.
    quiet: u32,
}

impl<W: Fn(), A: FnMut(&Request) -> Result<String, String>> Poller<W, A> {
    fn new(out: Sender<Msg>, wake: W, ask: A) -> Self {
        Self {
            out,
            wake,
            ask,
            hasher: RandomState::new(),
            told: Told::default(),
            connected: false,
            last_instance: 0,
            last_seq: 0,
            quiet: 0,
        }
    }

    fn send(&self, m: Msg) -> Result<(), Gone> {
        self.out.send(m).map_err(|_| Gone)?;
        (self.wake)();
        Ok(())
    }

    fn call(&mut self, req: &Request) -> Result<Response, String> {
        parse_reply(&(self.ask)(req)?)
    }

    /// Reports a link that does not work; the UI drops its lists then.
    fn link_failed(&mut self, why: String) -> Result<(), Gone> {
        self.told.forget_data();
        self.tell_link(Err(why))
    }

    /// The connection itself failed: a later one starts with a new log.
    fn lost(&mut self, why: String) -> Result<(), Gone> {
        self.connected = false;
        self.link_failed(why)
    }

    fn tell_link(&mut self, link: Result<(), String>) -> Result<(), Gone> {
        if self.told.link.as_ref() != Some(&link) {
            self.send(Msg::Link(link.clone()))?;
            self.told.link = Some(link);
        }
        Ok(())
    }

    /// Runs a command of the UI.
    fn command(&mut self, req: &Request) -> Result<(), Gone> {
        let res = match self.call(req) {
            Ok(Response::Ok { message }) => Ok(message),
            Ok(Response::Error { message }) => Err(message),
            Ok(_) => Err(crate::i18n::UNEXPECTED_REPLY.to_string()),
            Err(e) => Err(e),
        };
        // The UI keeps its buttons off until the next state (or a dead link), so that one is sent
        // even when it is the same, however many busy answers come before it.
        self.told = Told::default();
        self.quiet = 0;
        self.send(Msg::Done(res))
    }

    /// Asks for the rules, for the program list (`apps`) and for the statistics (`stats`), and
    /// sends what changed.
    ///
    /// The UI drops programs with a rule from its copy of the program list when a state arrives.
    /// So when either of the two changed both are sent, the list first: a program whose rule is
    /// gone comes back, and when the state re-enables the buttons after a command the list is
    /// already the new one.
    fn poll_list(&mut self, apps: bool, stats: bool) -> Result<(), Gone> {
        let line = match (self.ask)(&Request::List) {
            Ok(line) => line,
            // A busy service is not a lost one: no "disconnected" flash, no log wipe.
            Err(e) if is_transient(&e) => return Ok(()),
            Err(e) => return self.lost(e),
        };
        let state_hash = self.hasher.hash_one(&line);
        let state_changed = !self.connected || self.told.state != Some(state_hash);
        let mut state = None;
        if state_changed {
            let (instance, m) = match parse_reply(&line) {
                Ok(Response::Error { message }) => return self.link_failed(message),
                Ok(reply) => match state_message(reply) {
                    Some(got) => got,
                    None => return Ok(()),
                },
                Err(e) => return self.lost(e),
            };
            state = Some(m);
            // A new connection or a restarted service (new instance id): sequence numbers start
            // over, so the old log and cursor are dropped.
            if !self.connected || instance != self.last_instance {
                self.connected = true;
                self.last_instance = instance;
                self.last_seq = 0;
                self.quiet = 0;
                self.told.forget_data();
                self.send(Msg::LogReset)?;
            }
        }
        self.tell_link(Ok(()))?;

        let apps_line = if apps {
            (self.ask)(&Request::Apps).ok()
        } else {
            None
        };
        let apps_hash = apps_line.as_ref().map(|l| self.hasher.hash_one(l));
        let apps_changed = apps_hash.is_some() && apps_hash != self.told.apps;
        if state_changed || apps_changed {
            match apps_line.and_then(|l| apps_message(parse_reply(&l))) {
                Some(m) => {
                    self.send(m)?;
                    self.told.apps = apps_hash;
                    if state.is_none() {
                        state = parse_reply(&line)
                            .ok()
                            .and_then(state_message)
                            .map(|(_, m)| m);
                    }
                }
                // The new state goes out alone: the list has to follow when it can be had.
                None if state_changed => self.told.apps = None,
                None => {}
            }
        }

        if stats {
            if let Ok(line) = (self.ask)(&Request::Stats) {
                let hash = self.hasher.hash_one(&line);
                if self.told.stats != Some(hash) {
                    if let Some(m) = stats_message(parse_reply(&line)) {
                        self.send(m)?;
                        self.told.stats = Some(hash);
                    }
                }
            }
        }

        if let Some(m) = state {
            self.send(m)?;
            self.told.state = Some(state_hash);
        }
        Ok(())
    }

    /// Asks for the events since the last ones. A full page means more are waiting: a few more
    /// pages are fetched right away, so a slow pace (minimised window) or a burst does not push
    /// events out of the service's log.
    fn poll_events(&mut self) -> Result<(), Gone> {
        for page in 0..MAX_PAGES_PER_POLL {
            let after = self.last_seq;
            match self.call(&Request::Events { after }) {
                Ok(Response::Events { events }) => {
                    let full = page_is_full(events.len());
                    if let Some(m) = events.iter().map(|e| e.seq).max() {
                        self.last_seq = self.last_seq.max(m);
                    }
                    if !events.is_empty() {
                        self.quiet = 0;
                        self.send(Msg::Events(events))?;
                    } else if page == 0 && after != 0 {
                        // Without a cursor the service returns only its newest page and skips
                        // the rest for good, so that poll must not become rare.
                        self.quiet = self.quiet.saturating_add(1);
                    }
                    if !full {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) if is_transient(&e) => break,
                Err(e) => return self.lost(e),
            }
        }
        Ok(())
    }
}

/// Runs commands and polls until the UI is gone.
fn run<W: Fn(), A: FnMut(&Request) -> Result<String, String>>(
    cmds: &Receiver<Cmd>,
    mut poller: Poller<W, A>,
    idle: &AtomicBool,
    stats: &AtomicBool,
) -> Result<(), Gone> {
    let mut next_events = Instant::now();
    let mut next_list = Instant::now();
    let mut was_minimised = false;
    let mut had_stats = false;
    loop {
        let minimised = idle.load(Ordering::Relaxed);
        let now = Instant::now();
        // The window is back: what it shows is old, and the program list was not asked for.
        if was_minimised && !minimised {
            poller.quiet = 0;
            next_list = now;
            next_events = now;
        }
        was_minimised = minimised;
        let pace = polls(minimised, poller.quiet);
        next_list = clamp_next(next_list, now, pace.list);
        next_events = clamp_next(next_events, now, pace.events);
        let want_stats = stats_wanted(stats.load(Ordering::Relaxed), minimised);
        // Just opened: do not leave the page empty until the next poll is due.
        if want_stats && !had_stats {
            next_list = now;
        }
        had_stats = want_stats;
        // Without a connection there are no events to ask for.
        let due = if poller.connected {
            next_events.min(next_list)
        } else {
            next_list
        };
        match cmds.recv_timeout(due.saturating_duration_since(now)) {
            Ok(cmd) => {
                let Some(req) = request(cmd) else {
                    // Only a flag changed: look at them again.
                    continue;
                };
                poller.command(&req)?;
                // Refresh the rule table right away after a change.
                next_list = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => return Err(Gone),
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        if now >= next_list {
            next_list = now + pace.list;
            poller.poll_list(!minimised, want_stats)?;
        }
        if !poller.connected {
            // The first poll after a connection comes at once.
            next_events = now;
        } else if now >= next_events {
            poller.poll_events()?;
            next_events = now + polls(minimised, poller.quiet).events;
        }
    }
}

/// The pipe request for a command of the UI; none for a [`Cmd::Nudge`].
fn request(cmd: Cmd) -> Option<Request> {
    Some(match cmd {
        Cmd::Nudge => return None,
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
    })
}

/// The message and the service's instance id of a reply to `Request::List`.
fn state_message(reply: Response) -> Option<(u64, Msg)> {
    match reply {
        Response::State {
            mode,
            rules,
            pending_secs,
            instance,
            warning,
            pin_problems,
            disabled_groups,
            switched_off,
            log_file,
        } => Some((
            instance,
            Msg::State {
                mode,
                rules,
                pending_secs,
                warning,
                pin_problems,
                disabled_groups,
                switched_off,
                log_file,
            },
        )),
        _ => None,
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
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    #[test]
    fn a_full_page_means_ask_again_and_a_short_one_does_not() {
        assert!(page_is_full(EVENTS_PAGE));
        assert!(page_is_full(EVENTS_PAGE + 1));
        assert!(!page_is_full(EVENTS_PAGE - 1));
        assert!(!page_is_full(0));
    }

    #[test]
    fn a_minimised_window_polls_slower_and_never_faster() {
        let (active, idle) = (polls(false, 0), polls(true, 0));
        assert_eq!(active.list, Duration::from_secs(3));
        assert_eq!(active.events, Duration::from_secs(1));
        assert!(idle.list >= active.list * 4 && idle.events >= active.events * 4);
        assert_eq!(polls(true, 100), idle);
    }

    #[test]
    fn quiet_polls_slow_the_events_down_and_never_the_list() {
        let events = |quiet| polls(false, quiet).events.as_secs();
        assert_eq!([0, 4, 5, 14, 15, u32::MAX].map(events), [1, 1, 2, 2, 3, 3]);
        assert_eq!(polls(false, u32::MAX).list, polls(false, 0).list);
    }

    /// A service made of canned replies, which writes down what it was asked.
    #[derive(Default)]
    struct Fake {
        /// Replies to `List`, `Apps`, `Stats`, `Events` and commands, until changed.
        list: Option<Result<String, String>>,
        apps: Option<Result<String, String>>,
        stats: Option<Result<String, String>>,
        events: Option<Result<String, String>>,
        command: Option<Result<String, String>>,
        asked: Vec<&'static str>,
    }

    impl Fake {
        fn answer(&mut self, req: &Request) -> Result<String, String> {
            let (name, reply) = match req {
                Request::List => ("list", &self.list),
                Request::Apps => ("apps", &self.apps),
                Request::Stats => ("stats", &self.stats),
                Request::Events { .. } => ("events", &self.events),
                _ => ("command", &self.command),
            };
            self.asked.push(name);
            reply.clone().expect("a reply for this request")
        }
    }

    const BUSY: &str = "service is busy, try again";
    const STOPPED: &str = "service is not running (start netgate-service run, elevated)";

    fn line(r: &Response) -> Result<String, String> {
        Ok(serde_json::to_string(r).unwrap())
    }

    fn state(instance: u64, warning: &str) -> Result<String, String> {
        line(&Response::State {
            mode: Mode::BlockList,
            rules: Vec::new(),
            pending_secs: None,
            instance,
            warning: Some(warning.into()),
            pin_problems: Vec::new(),
            disabled_groups: Vec::new(),
            switched_off: Vec::new(),
            log_file: None,
        })
    }

    fn apps(evicted: u64) -> Result<String, String> {
        line(&Response::Apps {
            tracking: true,
            apps: Vec::new(),
            ignored: Vec::new(),
            evicted,
            mode: Mode::BlockList,
        })
    }

    fn error(message: &str) -> Result<String, String> {
        line(&Response::Error {
            message: message.into(),
        })
    }

    fn events(seqs: std::ops::Range<u64>) -> Result<String, String> {
        let event = |seq| LoggedEvent {
            seq,
            event: netgate_core::NetEvent {
                time: 1,
                kind: netgate_core::EventKind::Drop,
                app: None,
                protocol: 6,
                remote: None,
                remote_port: 443,
                local_port: 0,
                filter_id: None,
            },
            cause: None,
        };
        line(&Response::Events {
            events: seqs.map(event).collect(),
        })
    }

    type Service = Rc<RefCell<Fake>>;

    /// A service that is up, with a fixed state, program list and no events.
    fn service() -> Service {
        Rc::new(RefCell::new(Fake {
            list: Some(state(1, "a")),
            apps: Some(apps(0)),
            stats: Some(error("bad request: unknown variant `stats`")),
            events: Some(events(0..0)),
            command: Some(line(&Response::Ok {
                message: "done".into(),
            })),
            asked: Vec::new(),
        }))
    }

    type TestPoller = Poller<Box<dyn Fn()>, Box<dyn FnMut(&Request) -> Result<String, String>>>;

    fn poller(s: &Service) -> (TestPoller, Receiver<Msg>, Rc<Cell<usize>>) {
        let (out, rx) = channel();
        let wakes = Rc::new(Cell::new(0));
        let (count, s) = (Rc::clone(&wakes), Rc::clone(s));
        let p = Poller::new(
            out,
            Box::new(move || count.set(count.get() + 1)) as Box<dyn Fn()>,
            Box::new(move |req: &Request| s.borrow_mut().answer(req)) as Box<_>,
        );
        (p, rx, wakes)
    }

    /// The kinds of the messages that are waiting, in order.
    fn got(rx: &Receiver<Msg>) -> Vec<&'static str> {
        rx.try_iter()
            .map(|m| match m {
                Msg::Link(Ok(())) => "up",
                Msg::Link(Err(_)) => "down",
                Msg::State { .. } => "state",
                Msg::Events(_) => "events",
                Msg::Apps(_) => "apps",
                Msg::Stats(_) => "stats",
                Msg::LogReset => "reset",
                Msg::Done(_) => "done",
            })
            .collect()
    }

    /// A poller that has already told the UI everything about `s`.
    fn settled(s: &Service) -> (TestPoller, Receiver<Msg>, Rc<Cell<usize>>) {
        let (mut p, rx, wakes) = poller(s);
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["reset", "up", "apps", "state"]);
        wakes.set(0);
        (p, rx, wakes)
    }

    #[test]
    fn a_poll_that_brings_nothing_new_is_silent() {
        let s = service();
        let (mut p, rx, wakes) = settled(&s);
        for _ in 0..3 {
            p.poll_list(true, false).unwrap();
            p.poll_events().unwrap();
        }
        assert_eq!((got(&rx), wakes.get()), (vec![], 0));
        // Each message wakes the UI, and each change is one.
        s.borrow_mut().list = Some(state(1, "b"));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["apps", "state"]);
        assert_eq!(wakes.get(), 2);
    }

    #[test]
    fn a_change_of_the_program_list_brings_the_state_too() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().apps = Some(apps(1));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["apps", "state"]);
        p.poll_list(true, false).unwrap();
        assert!(got(&rx).is_empty());
    }

    #[test]
    fn a_state_sent_without_the_program_list_is_followed_by_both() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().list = Some(state(1, "b"));
        s.borrow_mut().apps = Some(Err(BUSY.into()));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["state"]);
        p.poll_list(true, false).unwrap();
        assert!(got(&rx).is_empty());
        s.borrow_mut().apps = Some(apps(0));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["apps", "state"]);
    }

    #[test]
    fn a_window_out_of_sight_does_not_ask_for_the_program_list() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().asked.clear();
        s.borrow_mut().list = Some(state(1, "b"));
        p.poll_list(false, false).unwrap();
        assert_eq!(got(&rx), ["state"]);
        assert_eq!(s.borrow().asked, ["list"]);
        // Back in sight: the same list again, because the UI's copy may have lost programs.
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["apps", "state"]);
    }

    #[test]
    fn an_older_service_without_the_program_list_still_sends_its_state_once() {
        let s = service();
        s.borrow_mut().apps = Some(error("bad request: unknown variant `apps`"));
        let (mut p, rx, _) = poller(&s);
        p.poll_list(true, true).unwrap();
        assert_eq!(got(&rx), ["reset", "up", "state"]);
        p.poll_list(true, true).unwrap();
        assert!(got(&rx).is_empty());
    }

    #[test]
    fn statistics_are_sent_when_they_change() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        let stats = |since| {
            line(&Response::Stats {
                since,
                apps: Vec::new(),
                missed: 0,
                evicted: 0,
            })
        };
        for (since, sent) in [(1, vec!["stats"]), (1, vec![]), (2, vec!["stats"])] {
            s.borrow_mut().stats = Some(stats(since));
            p.poll_list(true, true).unwrap();
            assert_eq!(got(&rx), sent);
        }
    }

    #[test]
    fn a_command_brings_the_state_even_when_it_is_the_same() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        p.quiet = 20;
        p.command(&Request::AppsClear).unwrap();
        assert_eq!(p.quiet, 0);
        // A busy service in between: the buttons still wait for the state.
        s.borrow_mut().list = Some(Err(BUSY.into()));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["done"]);
        s.borrow_mut().list = Some(state(1, "a"));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["up", "apps", "state"]);
        p.poll_list(true, false).unwrap();
        assert!(got(&rx).is_empty());
    }

    #[test]
    fn a_dead_link_is_reported_once_and_a_new_one_brings_everything() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().list = Some(Err(STOPPED.into()));
        p.poll_list(true, false).unwrap();
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["down"]);
        // Another reason is news, and so is the same one after a command.
        s.borrow_mut().list = Some(Err("access denied".into()));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["down"]);
        s.borrow_mut().command = Some(Err("access denied".into()));
        p.command(&Request::AppsClear).unwrap();
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["done", "down"]);
        s.borrow_mut().list = Some(state(1, "a"));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["reset", "up", "apps", "state"]);
    }

    #[test]
    fn a_link_lost_while_asking_for_events_brings_everything_again() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().events = Some(Err(STOPPED.into()));
        p.poll_events().unwrap();
        assert_eq!(got(&rx), ["down"]);
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["reset", "up", "apps", "state"]);
    }

    #[test]
    fn a_restarted_service_resets_the_log_and_the_cursor() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().events = Some(events(5..8));
        p.poll_events().unwrap();
        assert_eq!((got(&rx), p.last_seq), (vec!["events"], 7));
        s.borrow_mut().list = Some(state(2, "a"));
        p.poll_list(true, false).unwrap();
        // The program list is the same, but the UI dropped its copy with the log.
        assert_eq!(got(&rx), ["reset", "apps", "state"]);
        assert_eq!(p.last_seq, 0);
    }

    #[test]
    fn an_error_answer_drops_the_lists_and_the_next_state_brings_them_back() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        s.borrow_mut().list = Some(error("no"));
        p.poll_list(true, false).unwrap();
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["down"]);
        s.borrow_mut().list = Some(state(1, "a"));
        p.poll_list(true, false).unwrap();
        assert_eq!(got(&rx), ["up", "apps", "state"], "the log is kept");
    }

    #[test]
    fn event_polls_count_the_quiet_ones_and_go_on_after_a_full_page() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        p.last_seq = 1;
        p.poll_events().unwrap();
        p.poll_events().unwrap();
        assert_eq!(p.quiet, 2);
        s.borrow_mut().events = Some(Err(BUSY.into()));
        p.poll_events().unwrap();
        assert_eq!(p.quiet, 2, "a busy service says nothing about the events");
        s.borrow_mut().events = Some(events(0..EVENTS_PAGE as u64));
        s.borrow_mut().asked.clear();
        p.poll_events().unwrap();
        assert_eq!(p.quiet, 0);
        assert_eq!(s.borrow().asked.len(), MAX_PAGES_PER_POLL);
        assert_eq!(got(&rx).len(), MAX_PAGES_PER_POLL);
    }

    #[test]
    fn the_pace_stays_fast_until_the_first_event() {
        let s = service();
        let (mut p, rx, _) = settled(&s);
        for _ in 0..20 {
            p.poll_events().unwrap();
        }
        assert_eq!((p.last_seq, p.quiet), (0, 0));
        s.borrow_mut().events = Some(events(1..3));
        p.poll_events().unwrap();
        s.borrow_mut().events = Some(events(0..0));
        for _ in 0..20 {
            p.poll_events().unwrap();
        }
        assert_eq!((p.last_seq, p.quiet), (2, 20));
        assert_eq!(got(&rx), ["events"]);
    }

    #[test]
    fn a_nudge_is_no_command() {
        let s = service();
        let (p, rx, _) = poller(&s);
        let (tx, cmds) = channel();
        tx.send(Cmd::Nudge).unwrap();
        tx.send(Cmd::AppsClear).unwrap();
        tx.send(Cmd::Nudge).unwrap();
        drop(tx);
        let off = AtomicBool::new(false);
        run(&cmds, p, &off, &off).unwrap_err();
        // One command, one answer; the state after it is already the new one.
        assert_eq!(s.borrow().asked, ["command", "list", "apps", "events"]);
        assert_eq!(got(&rx), ["done", "reset", "up", "apps", "state"]);
    }

    #[test]
    fn a_window_that_comes_back_is_served_at_once() {
        let s = service();
        let idle = Rc::new(AtomicBool::new(true));
        let (tx, cmds) = channel();
        let mut tx = Some(tx);
        let (flag, fake) = (Rc::clone(&idle), Rc::clone(&s));
        let mut lists = 0;
        let (out, rx) = channel();
        let p = Poller::new(
            out,
            || {},
            move |req: &Request| {
                if matches!(req, Request::List) {
                    lists += 1;
                    if lists == 1 {
                        // What the UI does when the window returns.
                        flag.store(false, Ordering::Relaxed);
                        tx.as_ref().unwrap().send(Cmd::Nudge).unwrap();
                    } else {
                        tx = None;
                    }
                }
                fake.borrow_mut().answer(req)
            },
        );
        run(&cmds, p, &idle, &AtomicBool::new(false)).unwrap_err();
        // Waiting for a deadline instead would ask for events in between, a second later.
        let asked = ["list", "events", "list", "apps", "events"];
        assert_eq!(s.borrow().asked, asked);
        assert_eq!(got(&rx), ["reset", "up", "state", "apps", "state"]);
    }

    #[test]
    fn the_worker_ends_with_the_window() {
        let s = service();
        let (p, rx, _) = poller(&s);
        drop(rx);
        let (_tx, cmds) = channel();
        let off = AtomicBool::new(false);
        run(&cmds, p, &off, &off).unwrap_err();
        assert_eq!(s.borrow().asked, ["list"]);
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
            Some(Request::GroupSet { name, enabled: false }) if name == "g"
        ));
        assert!(matches!(
            request(Cmd::GroupRemove("g".into())),
            Some(Request::GroupRemove { name }) if name == "g"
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
        assert!(matches!(
            request(Cmd::StatsClear),
            Some(Request::StatsClear)
        ));
        assert!(matches!(
            request(Cmd::LogFile(true)),
            Some(Request::LogFile { on: true })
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
