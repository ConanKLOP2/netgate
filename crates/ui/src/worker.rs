//! Background thread that owns all pipe calls so the UI thread never blocks on them.

use netgate_core::client::call;
use netgate_core::proto::{Request, Response};
use netgate_core::{LoggedEvent, Mode, Rule};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

const EVENTS_EVERY: Duration = Duration::from_secs(1);
const LIST_EVERY: Duration = Duration::from_secs(3);

/// What the UI asks for (besides the automatic polling).
pub enum Cmd {
    Panic,
    Add(Rule),
    Remove(u64),
    SetMode {
        mode: Mode,
        confirm: bool,
    },
    /// Keep allow-list mode (stops the service's revert timer).
    Confirm,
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
    },
    Events(Vec<LoggedEvent>),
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
pub fn spawn(wake: impl Fn() + Send + 'static) -> Worker {
    let (tx, cmd_rx) = channel::<Cmd>();
    let (msg_tx, rx) = channel::<Msg>();
    std::thread::spawn(move || run(cmd_rx, msg_tx, wake));
    Worker { tx, rx }
}

fn run(cmds: Receiver<Cmd>, out: Sender<Msg>, wake: impl Fn()) {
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
    loop {
        let wait = next_events
            .min(next_list)
            .saturating_duration_since(Instant::now());
        match cmds.recv_timeout(wait) {
            Ok(cmd) => {
                let req = match cmd {
                    Cmd::Panic => Request::Panic,
                    Cmd::Add(rule) => Request::Add { rule },
                    Cmd::Remove(id) => Request::Remove { id },
                    Cmd::SetMode { mode, confirm } => Request::SetMode { mode, confirm },
                    Cmd::Confirm => Request::ConfirmMode,
                };
                let res = match call(&req) {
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
            next_list = now + LIST_EVERY;
            match call(&Request::List) {
                Ok(Response::State {
                    mode,
                    rules,
                    pending_secs,
                    instance,
                    warning,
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
                    if !send(Msg::Link(Ok(())))
                        || !send(Msg::State {
                            mode,
                            rules,
                            pending_secs,
                            warning,
                        })
                    {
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
            next_events = now + EVENTS_EVERY;
            match call(&Request::Events { after: last_seq }) {
                Ok(Response::Events { events }) => {
                    if let Some(m) = events.iter().map(|e| e.seq).max() {
                        last_seq = last_seq.max(m);
                    }
                    if !events.is_empty() && !send(Msg::Events(events)) {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) if is_transient(&e) => {}
                Err(e) => {
                    connected = false;
                    if !send(Msg::Link(Err(e))) {
                        return;
                    }
                }
            }
        } else if !connected {
            next_events = now + EVENTS_EVERY;
        }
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
