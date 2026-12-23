use crate::secure_dir::OwnedSd;
use netgate_core::pin::may_leave_pins_unread;
use netgate_core::proto::{
    read_line_max, Controller, Enforcer, Request, Response, MAX_REPLY, MAX_REQUEST, PIPE_NAME,
};
use netgate_core::{journal, AppBook, Cause, Config, ConfigError, Direction, EventLog, Rule};
use netgate_wfp::events::Subscription;
use netgate_wfp::{conns, pinfile};
use netgate_wfp::{Dir, Engine, Target};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::IO::CancelIoEx;

/// A client has this long to send its request line, and this long to take the reply; after that
/// its pending I/O is cancelled and the pipe is released for the next client (a stuck client
/// must never block `panic` for everyone else). Handling the request is never cancelled, so a
/// slow `import` still gets its reply.
const READ_DEADLINE: Duration = Duration::from_secs(2);
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Reading,
    Handling,
    Writing,
}

/// State of the connection being served, shared with its watchdog thread. One mutex guards the
/// phase AND the cancel call, so a cancel can never land after `finished` (on the next client).
struct Conn {
    phase: Phase,
    since: Instant,
    finished: bool,
}

type SharedConn = Arc<Mutex<Conn>>;

fn set_phase(conn: &SharedConn, phase: Phase) {
    let mut c = conn.lock().unwrap_or_else(|e| e.into_inner());
    c.phase = phase;
    c.since = Instant::now();
}

/// SYSTEM and Administrators only.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

struct WfpEnforcer {
    // Declared before `engine`: fields drop in order, the subscription must go first.
    _subscription: Option<Subscription>,
    engine: Engine,
    /// Filter ids per rule id (block rules and allow rules).
    ids: HashMap<u64, Vec<u64>>,
    /// Filter ids of the block-all filters while allow-list mode is installed.
    block_all_ids: Vec<u64>,
    /// Filter ids of the fixed permits (and any leftovers a failed leave must still retry).
    set_ids: Vec<u64>,
    /// Rule ids in `ids` that are allow-rule filters; they go away together with `set_ids`.
    allow_rule_ids: Vec<u64>,
    /// The file read for the request being handled (see `Controller::path_to_read`).
    prepared: Option<(String, Result<String, String>)>,
}

fn app_args(rule: &Rule) -> (Target, Dir) {
    let target = match &rule.app {
        netgate_core::AppId::Exe(p) => Target::Exe(p.clone()),
        netgate_core::AppId::Service(n) => Target::Service(n.clone()),
        netgate_core::AppId::Package(n) => Target::Package(n.clone()),
        // The wfp layer only ever blocks given remote addresses with this one.
        netgate_core::AppId::Any => Target::Any,
    };
    let dir = match rule.direction {
        Direction::Outbound => Dir::Outbound,
        Direction::Inbound => Dir::Inbound,
        Direction::Both => Dir::Both,
    };
    (target, dir)
}

impl WfpEnforcer {
    /// Record the filters of an allow rule. Ids left over from an earlier failed delete are kept
    /// (appended to), never overwritten: an untracked live permit could not be removed any more.
    fn record_allow(&mut self, rule_id: u64, ids: Vec<u64>) {
        self.ids.entry(rule_id).or_default().extend(ids);
        if !self.allow_rule_ids.contains(&rule_id) {
            self.allow_rule_ids.push(rule_id);
        }
    }

    /// Delete filters; ids that fail to delete are kept in the returned list so a later call retries.
    fn remove_ids(&self, ids: Vec<u64>) -> (Vec<u64>, Option<String>) {
        let mut failed = Vec::new();
        let mut err = None;
        for id in ids {
            if let Err(e) = self.engine.remove_filter_if_exists(id) {
                failed.push(id);
                err = Some(e.to_string());
            }
        }
        (failed, err)
    }

    /// Delete the fixed permits and the allow-rule filters, best effort: whatever fails to delete
    /// stays recorded for a retry. Never call this while block-all filters are installed.
    fn remove_permits(&mut self) {
        let set = std::mem::take(&mut self.set_ids);
        let (failed, _) = self.remove_ids(set);
        self.set_ids = failed;
        for rule in std::mem::take(&mut self.allow_rule_ids) {
            let ids = self.ids.remove(&rule).unwrap_or_default();
            let (failed, _) = self.remove_ids(ids);
            if !failed.is_empty() {
                self.ids.insert(rule, failed);
                self.allow_rule_ids.push(rule);
            }
        }
    }
}

impl Enforcer for WfpEnforcer {
    fn block(&mut self, rule: &Rule) -> Result<(), String> {
        let (target, dir) = app_args(rule);
        let ids = self
            .engine
            .block(&target, dir, &rule.scope)
            .map_err(|e| e.to_string())?;
        self.ids.insert(rule.id, ids);
        Ok(())
    }

    fn allow(&mut self, rule: &Rule) -> Result<(), String> {
        let (target, dir) = app_args(rule);
        let ids = self
            .engine
            .allow(&target, dir, &rule.scope)
            .map_err(|e| e.to_string())?;
        self.record_allow(rule.id, ids);
        Ok(())
    }

    fn unblock(&mut self, rule_id: u64) -> Result<(), String> {
        let ids = self.ids.remove(&rule_id).unwrap_or_default();
        let (failed, err) = self.remove_ids(ids);
        if failed.is_empty() {
            self.allow_rule_ids.retain(|r| *r != rule_id);
        } else {
            // Keep the failed ids (and the allow marker) so a later unblock or leave retries them.
            self.ids.insert(rule_id, failed);
        }
        err.map_or(Ok(()), Err)
    }

    fn enter_allow_list(&mut self, allow_rules: &[Rule]) -> Result<(), String> {
        if !self.block_all_ids.is_empty() {
            return Err("allow-list filters are already installed".into());
        }
        // Leftovers of an earlier leave (permits that failed to delete) are retried first.
        self.remove_permits();
        // Never install block-all underneath a permit that should be gone: a leftover permit
        // (weight above block-all) would keep deciding traffic, e.g. for an expired allow rule.
        // Refuse; the ids stay recorded and the next attempt retries the delete.
        if !self.set_ids.is_empty() || !self.allow_rule_ids.is_empty() {
            return Err(
                "filters of the previous allow-list session could not be deleted yet; not entering allow-list mode (try again, or run panic)"
                    .into(),
            );
        }
        let mut specs = Vec::new();
        let mut rules = Vec::new();
        for r in allow_rules {
            let (target, dir) = app_args(r);
            specs.push((target, dir, r.scope.clone()));
            rules.push(r.id);
        }
        // One transaction inside: on error nothing was installed and nothing is recorded.
        let got = self
            .engine
            .enter_allow_list(&specs)
            .map_err(|e| e.to_string())?;
        self.block_all_ids = got.block_all;
        self.set_ids.extend(got.set);
        for (id, ids) in rules.into_iter().zip(got.rules) {
            self.record_allow(id, ids);
        }
        Ok(())
    }

    fn leave_allow_list(&mut self) -> Result<(), String> {
        // Id based on purpose: only filters this process recorded are deleted. The dynamic
        // session and `panic` (provider-wide) are the fallbacks.
        //
        // Order matters: the block-all filters go FIRST and alone. If any of them cannot be
        // deleted we stop and report the error with everything else still installed (a stricter
        // but consistent state that the next call retries); we never delete the permits while
        // block-all remains. Once block-all is gone the machine is open, so the leftovers
        // (permits, allow-rule filters) are removed best effort and stay recorded for a retry
        // without making the call fail.
        let block_all = std::mem::take(&mut self.block_all_ids);
        let (failed, err) = self.remove_ids(block_all);
        if !failed.is_empty() {
            self.block_all_ids = failed;
            return Err(err.unwrap_or_else(|| "could not remove block-all".into()));
        }
        self.remove_permits();
        Ok(())
    }

    fn origin(&self, filter_id: u64) -> Cause {
        if self.block_all_ids.contains(&filter_id) {
            return Cause::NoRule;
        }
        self.ids
            .iter()
            .find(|(_, ids)| ids.contains(&filter_id))
            .map_or(Cause::Other, |(&id, _)| Cause::Rule { id })
    }

    fn check(&mut self, rule: &Rule) -> Result<(), String> {
        let (target, _) = app_args(rule);
        netgate_wfp::check_target(&target).map_err(|e| e.to_string())
    }

    fn admit(&mut self, rule: &Rule) -> Result<(), String> {
        match &rule.app {
            netgate_core::AppId::Service(n) => crate::winservice::check_rule_target(n),
            _ => Ok(()),
        }
    }

    fn digest(&mut self, path: &str) -> Result<String, String> {
        match self.prepared.take() {
            Some((p, read)) if p == path => read,
            _ => Err("the file was not read, try again".into()),
        }
    }

    fn panic(&mut self) -> Result<usize, String> {
        // Forget the recorded ids only after the provider-wide removal succeeded: on a partial
        // failure they are all still needed by a retry (`leave_allow_list`, `unblock`).
        let n = self.engine.remove_all().map_err(|e| e.to_string())?;
        self.ids.clear();
        self.block_all_ids.clear();
        self.set_ids.clear();
        self.allow_rule_ids.clear();
        Ok(n)
    }
}

/// Seconds used for rule expiry and the allow-list confirmation deadline. Wall clock at start plus
/// the monotonic time since, so a clock step (VM time sync, manual change, resume) can never stretch
/// the 60 second confirmation window; a clock set before 1970 reads as 0 at start only.
fn now() -> u64 {
    static BASE: std::sync::OnceLock<(u64, std::time::Instant)> = std::sync::OnceLock::new();
    let (wall, start) = BASE.get_or_init(|| {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        (wall, std::time::Instant::now())
    });
    wall.saturating_add(start.elapsed().as_secs())
}

/// The system's wall clock, for schedules: unlike [`now`] it follows corrections of the clock.
/// Changing the system time needs privileges (unlike the time zone, which schedules ignore).
fn wall_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn config_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("config.json"))
}

/// `%ProgramData%\netgate`, made private (SYSTEM and Administrators).
pub fn data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
    let dir = PathBuf::from(base).join("netgate");
    // Parent folders may be missing in odd setups; the data folder itself is created private.
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    crate::secure_dir::ensure_private_dir(&dir)?;
    Ok(dir)
}

/// Moves a file we will not use aside as `<name>.json.bad.<time>`; returns the end of the warning,
/// which says where it went.
fn move_aside(path: &std::path::Path) -> String {
    let bad = path.with_extension(format!("json.bad.{}", wall_clock()));
    if std::fs::rename(path, &bad).is_ok() {
        format!(", the old file was kept as {}", bad.display())
    } else {
        " (the old file could not be moved aside)".to_string()
    }
}

/// Moves a config file we will not use aside under a name that never overwrites an older one.
fn quarantine(path: &std::path::Path, why: &str) {
    let outcome = move_aside(path);
    say!("WARNING: config not used ({why}); starting with the default config{outcome}");
}

/// Loads the config, never keeping the service down: running unprotected is worse than losing the
/// rules. A file that cannot be trusted or parsed (foreign owner, corrupt, newer version) is kept
/// aside as `config.json.bad.<time>`; a read error that may be temporary (an antivirus scan or a
/// backup holding the file at boot) is retried and, if it persists, the file is left untouched
/// (a copy is saved) and the service starts with the safe default (block-list, no rules).
fn load_config(path: &std::path::Path) -> Config {
    let mut last_io: Option<String> = None;
    for attempt in 0..4 {
        // The owner check and the read belong together: a check that could not be made is not a
        // pass, so the content is not used until the check has succeeded.
        if path.exists() {
            // Owner and link check first, then the file's own ACL is reset to SYSTEM and
            // Administrators (a leftover explicit entry could let a standard user edit it).
            let trust = crate::secure_dir::file_trusted(path).and_then(|t| {
                if t {
                    crate::secure_dir::lock_file(path)?;
                }
                Ok(t)
            });
            match trust {
                Ok(true) => {}
                Ok(false) => {
                    quarantine(
                        path,
                        "it is a link or not owned by SYSTEM or Administrators",
                    );
                    return Config::default();
                }
                Err(e) => {
                    last_io = Some(format!("could not check who owns the config: {e}"));
                    if attempt < 3 {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    continue;
                }
            }
        }
        match Config::load(path) {
            Ok(c) => return c,
            Err(ConfigError::Io(e)) => {
                last_io = Some(e.to_string());
                if attempt < 3 {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            Err(e) => {
                quarantine(path, &e.to_string());
                return Config::default();
            }
        }
    }
    let copy = path.with_extension(format!("json.unreadable.{}", wall_clock()));
    let _ = std::fs::copy(path, &copy);
    say!(
        "WARNING: config could not be read ({}); starting with the default config, the file was left in place (copy: {})",
        last_io.unwrap_or_default(),
        copy.display()
    );
    Config::default()
}

/// Loads the list of programs without a rule, trusted and locked like the config. It is only a
/// record of what was noticed, so a file that cannot be trusted or read is moved aside and an
/// empty book that is switched off takes its place: it never keeps the service from starting.
fn load_apps(path: &std::path::Path) -> AppBook {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return AppBook::default();
    }
    // The content is not used unless the owner and link check has succeeded.
    let loaded = match crate::secure_dir::file_trusted(path) {
        Ok(true) => crate::secure_dir::lock_file(path).and_then(|()| AppBook::load(path)),
        Ok(false) => Err("it is a link or not owned by SYSTEM or Administrators".to_string()),
        Err(e) => Err(format!("could not check who owns it: {e}")),
    };
    loaded.unwrap_or_else(|why| {
        let outcome = move_aside(path);
        say!(
            "WARNING: {} not used ({why}); tracking of programs without a rule is off and its list empty{outcome}",
            path.display()
        );
        AppBook::default()
    })
}

/// Pause between two readings of the connection tables.
const APPS_SAMPLE_EVERY: Duration = Duration::from_secs(3);

/// While tracking is on, notes which programs are connected or listening. The tables and the
/// program paths are read without the controller lock. It only records: nothing here makes a
/// rule or a filter. While tracking is off it waits for the request that turns it on.
fn spawn_app_sampler(ctl: Arc<Mutex<Controller<WfpEnforcer>>>, woken: Receiver<()>) {
    std::thread::spawn(move || {
        let tracking = || {
            ctl.lock()
                .unwrap_or_else(|e| e.into_inner())
                .apps
                .tracking()
        };
        // A failure that repeats is reported once.
        let mut failing = false;
        loop {
            if !tracking() {
                // An older wake costs one more look. No sender is left: look now and then.
                if woken.recv().is_err() {
                    std::thread::sleep(APPS_SAMPLE_EVERY);
                }
                continue;
            }
            std::thread::sleep(APPS_SAMPLE_EVERY);
            if !tracking() {
                continue;
            }
            match conns::current() {
                Ok(found) => {
                    failing = false;
                    let mut c = ctl.lock().unwrap_or_else(|e| e.into_inner());
                    c.record_sample(&found, now());
                }
                Err(e) => {
                    if !failing {
                        say!("warning: cannot read the connections: {e}");
                    }
                    failing = true;
                }
            }
        }
    });
}

/// Pause between two rounds of the timer while something depends on it
/// (`Controller::needs_timer`), and the shortest pause at any time.
const TIMER_EVERY: Duration = Duration::from_secs(1);
/// The same while nothing does and nobody wakes it. Never a time worked out from a deadline: a
/// suspend would stretch it.
const TIMER_RESTING: Duration = Duration::from_secs(30);
/// Network events that wake a resting timer: well before the event log (`LOG_CAPACITY`) is full.
const EVENTS_WAKE: usize = 500;

/// Wakes a thread that waits on a channel of one place. A full place means that a wake is
/// already on its way; the thread empties it before it looks at the state.
fn nudge(wake: &SyncSender<()>) {
    let _ = wake.try_send(());
}

/// Counts an event the timer has not looked at. Runs on the thread of WFP: it never waits.
fn count_event(unseen: &AtomicUsize, wake: &SyncSender<()>) {
    // The timer sets the count back in every round, so this is reached once per round.
    if unseen.fetch_add(1, Ordering::Relaxed).wrapping_add(1) == EVENTS_WAKE {
        nudge(wake);
    }
}

/// Waits for a wake, at most `long`. Without a sender no wake can come any more (and the channel
/// answers at once): then this sleeps for `alone`. Returns whether it was woken.
fn rest(woken: &Receiver<()>, long: Duration, alone: Duration) -> bool {
    match woken.recv_timeout(long) {
        Ok(()) => true,
        Err(RecvTimeoutError::Timeout) => false,
        Err(RecvTimeoutError::Disconnected) => {
            std::thread::sleep(alone);
            false
        }
    }
}

/// The pause of the timer after the round that began at `last`: `every` while it is `needed`,
/// whoever calls; otherwise until a wake or `resting`, but never less than `every` after `last`.
fn await_round(
    woken: &Receiver<()>,
    needed: bool,
    last: Instant,
    every: Duration,
    resting: Duration,
) {
    if needed {
        std::thread::sleep(every);
    } else {
        rest(woken, resting, every);
        std::thread::sleep(every.saturating_sub(last.elapsed()));
    }
}

/// The timer: expiry and revert, then whatever has to go to disk. Only this thread writes the
/// program list and the log file; their text is taken under the lock and written without it.
///
/// It rests while nothing depends on it. Whoever changes that wakes it, after the change.
fn spawn_timer(
    ctl: Arc<Mutex<Controller<WfpEnforcer>>>,
    cfg_path: PathBuf,
    apps_path: PathBuf,
    woken: Receiver<()>,
    unseen: Arc<AtomicUsize>,
) {
    let log_dir = cfg_path.with_file_name("logs");
    std::thread::spawn(move || {
        let mut apps_failing = false;
        let mut log = LogFile::new(log_dir);
        let mut needed = true;
        let mut last = Instant::now();
        loop {
            await_round(&woken, needed, last, TIMER_EVERY, TIMER_RESTING);
            last = Instant::now();
            // In this order, and before the state is looked at: a wake or an event that comes
            // later is kept for the next round.
            while woken.try_recv().is_ok() {}
            unseen.store(0, Ordering::Relaxed);
            let (apps, lines) = {
                // A poisoned lock still holds a usable controller: keep reverting and expiring.
                let mut c = ctl.lock().unwrap_or_else(|e| e.into_inner());
                c.set_wall_clock(wall_clock());
                if c.tick(now()) {
                    let _ = c.config_to_save().save(&cfg_path);
                }
                (c.apps.take_save(now()), c.journal.take(wall_clock()))
            };
            if let Some(text) = lines {
                let written = log.write(&text);
                if written < text.len() {
                    let mut c = ctl.lock().unwrap_or_else(|e| e.into_inner());
                    // Not once the log is off: that would retry for good.
                    if c.cfg.log_to_file {
                        c.journal.unwritten(&text[written..]);
                    }
                }
            }
            if let Some(text) = apps {
                match AppBook::write(&apps_path, &text) {
                    Ok(()) => apps_failing = false,
                    Err(e) => {
                        ctl.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .apps
                            .save_failed();
                        if !apps_failing {
                            say!("warning: could not save {}: {e}", apps_path.display());
                        }
                        apps_failing = true;
                    }
                }
            }
            // Last: a write that failed is retried.
            needed = ctl
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .needs_timer(now());
        }
    });
}

/// The log folder, made private (SYSTEM and Administrators) before the first line goes in.
struct LogFile {
    dir: PathBuf,
    ready: bool,
    failing: bool,
}

impl LogFile {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            ready: false,
            failing: false,
        }
    }

    /// Returns how many bytes of `text` went in. The rest is dropped: the log never holds the
    /// service up.
    fn write(&mut self, text: &str) -> usize {
        let done = if self.ready {
            Ok(())
        } else {
            crate::secure_dir::ensure_private_dir(&self.dir)
        }
        .map_err(|e| (0, e))
        .and_then(|()| {
            self.ready = true;
            journal::append(&self.dir, text).map_err(|u| (u.written, u.error.to_string()))
        });
        match done {
            Ok(()) => {
                self.failing = false;
                text.len()
            }
            Err((written, e)) => {
                // The folder is checked and, if need be, made again next time.
                self.ready = false;
                if !self.failing {
                    say!(
                        "warning: could not write the log in {}: {e}",
                        self.dir.display()
                    );
                }
                self.failing = true;
                written
            }
        }
    }
}

/// Makes the controller hold still for good: whoever calls it is about to end the process.
pub type Quiesce = Box<dyn FnOnce() + Send>;

/// Serves until something fails. `listening` is called once the pipe accepts clients.
pub fn run(listening: impl FnOnce(Quiesce)) -> Result<(), String> {
    let path = config_path()?;
    let apps_path = path.with_file_name("apps.json");
    let cfg = load_config(&path);
    let apps = load_apps(&apps_path);
    let engine = Engine::open_dynamic().map_err(|e| e.to_string())?;
    engine.ensure_provider().map_err(|e| e.to_string())?;
    let log = Arc::new(Mutex::new(EventLog::default()));
    let sink_log = Arc::clone(&log);
    let (wake_timer, timer_woken) = sync_channel(1);
    let unseen = Arc::new(AtomicUsize::new(0));
    let (sink_unseen, sink_wake) = (Arc::clone(&unseen), wake_timer.clone());
    let subscription = match engine.subscribe_events(move |e| {
        if let Ok(mut l) = sink_log.lock() {
            l.push(e);
        }
        count_event(&sink_unseen, &sink_wake);
    }) {
        Ok(s) => Some(s),
        Err(e) => {
            say!("warning: no network events: {e}");
            None
        }
    };
    let mut ctl = Controller::new(
        cfg,
        WfpEnforcer {
            _subscription: subscription,
            engine,
            ids: HashMap::new(),
            block_all_ids: Vec::new(),
            set_ids: Vec::new(),
            allow_rule_ids: Vec::new(),
            prepared: None,
        },
    );
    ctl.events = log;
    ctl.apps = apps;
    ctl.instance = now();
    ctl.set_wall_clock(wall_clock());
    ctl.stats.start(now());
    if ctl.cfg.log_to_file {
        ctl.journal.started(wall_clock());
    }
    for w in ctl.startup(now()) {
        say!("warning: {w}");
    }
    let ctl = Arc::new(Mutex::new(ctl));

    // Expiry and allow-list revert timer. Every second while something depends on it, so an
    // unconfirmed allow-list mode is reverted promptly.
    spawn_timer(
        Arc::clone(&ctl),
        path.clone(),
        apps_path,
        timer_woken,
        unseen,
    );
    let (wake_sampler, sampler_woken) = sync_channel(1);
    spawn_app_sampler(Arc::clone(&ctl), sampler_woken);
    let (wake_pins, pins_woken) = sync_channel(1);
    spawn_pin_watch(Arc::clone(&ctl), pins_woken, wake_timer.clone());
    let wake = Wakes {
        timer: wake_timer,
        sampler: wake_sampler,
        pins: wake_pins,
    };

    let held = Arc::clone(&ctl);
    let quiesce: Quiesce = Box::new(move || {
        // Never unlocked: no request or timer round starts after this one.
        std::mem::forget(held.lock().unwrap_or_else(|e| e.into_inner()));
    });
    serve(&ctl, &path, &wake, move || listening(quiesce))
}

/// How a request wakes the threads that rest.
struct Wakes {
    timer: SyncSender<()>,
    sampler: SyncSender<()>,
    pins: SyncSender<()>,
}

/// Pause between two rounds over the pinned programs in allow-list mode, at least; four times as
/// long as the reading of the round took when that is more, so hashing never takes more than
/// about a fifth of one processor. A request that adds or pins rules or changes the mode ends
/// the pause. A replaced program keeps its permit for at most about a round and a pause.
const PIN_CHECK_EVERY: Duration = Duration::from_secs(5);
/// The same in block-list mode, where no permit exists and a reading only serves the warning:
/// at least this, or twenty times the reading (about a twentieth of one processor).
const PIN_WARN_EVERY: Duration = Duration::from_secs(20);
/// The pause while no rule is pinned. A request that pins one ends it; it has an end of its own
/// so that no missed wake could leave a pin unwatched for good.
const PIN_IDLE: Duration = Duration::from_secs(5 * 60);
/// Longest wait of the periodic check for one file: one that is being held back (an oplock, a
/// dying disk) counts as unreadable.
const PIN_READ_LIMIT: Duration = Duration::from_secs(15);
/// The same while a request waits: shorter than a client retries a busy pipe (about 10 s), so a
/// held file cannot keep `panic` out.
const PIN_REQUEST_LIMIT: Duration = Duration::from_secs(8);

/// The pause after a round that spent `reading` on files; `gates`: a permit can depend on them
/// (`Controller::pins_gate_permits`).
fn pin_pause(gates: bool, reading: Duration) -> Duration {
    if gates {
        PIN_CHECK_EVERY.max(reading.saturating_mul(4))
    } else {
        PIN_WARN_EVERY.max(reading.saturating_mul(20))
    }
}

fn read_pinned(path: &str, limit: Duration) -> Result<String, String> {
    pinfile::digest_within(path, limit).map_err(|e| e.to_string())
}

/// Watches pinned programs. Every file is read anew each round: nothing a standard user can set
/// on a file (all its timestamps included) proves that the content is still the same. Files are
/// read without the controller lock.
fn spawn_pin_watch(
    ctl: Arc<Mutex<Controller<WfpEnforcer>>>,
    woken: Receiver<()>,
    wake_timer: SyncSender<()>,
) {
    std::thread::spawn(move || {
        // Lines printed in the last round: a failure that repeats is reported once.
        let mut said: HashSet<String> = HashSet::new();
        loop {
            // Time spent on files that were read; waiting for a held one costs no processor.
            let mut reading = Duration::ZERO;
            // Together: a change of the mode after this wakes the thread.
            let (targets, gates) = {
                let c = ctl.lock().unwrap_or_else(|e| e.into_inner());
                (c.pin_targets(now()), c.pins_gate_permits())
            };
            let mut lines = HashSet::new();
            // Several rules of one program: read once per round.
            let mut round: HashMap<&str, Result<String, String>> = HashMap::new();
            for t in &targets {
                let read = round
                    .entry(t.path.as_str())
                    .or_insert_with(|| {
                        let started = Instant::now();
                        let read = read_pinned(&t.path, PIN_READ_LIMIT);
                        if read.is_ok() {
                            reading = reading.saturating_add(started.elapsed());
                        }
                        read
                    })
                    .clone();
                let log = {
                    let mut c = ctl.lock().unwrap_or_else(|e| e.into_inner());
                    let log = c.apply_pin_result(t, read, now());
                    // A permit that could not be withdrawn is retried by the timer.
                    if c.needs_timer(now()) {
                        nudge(&wake_timer);
                    }
                    log
                };
                for line in log {
                    if !said.contains(&line) {
                        say!("warning: {line}");
                    }
                    lines.insert(line);
                }
            }
            said = lines;
            let pause = pin_pause(gates, reading);
            if targets.is_empty() {
                rest(&woken, PIN_IDLE, pause);
            } else {
                rest(&woken, pause, pause);
            }
            // Before the rules are looked at again: a wake that comes later is kept.
            while woken.try_recv().is_ok() {}
        }
    });
}

fn serve(
    ctl: &Mutex<Controller<WfpEnforcer>>,
    cfg_path: &std::path::Path,
    wake: &Wakes,
    listening: impl FnOnce(),
) -> Result<(), String> {
    let sd = OwnedSd::from_sddl(PIPE_SDDL)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.get().0,
        bInheritHandle: false.into(),
    };
    let name: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // One instance only, and FIRST_PIPE_INSTANCE: fails if someone already owns the name.
    // SAFETY: `name` is NUL terminated; `sa` and the descriptor outlive the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        )
    };
    // Freed now, not when serving ends: the pipe keeps its own copy.
    drop(sd);
    if pipe.is_invalid() {
        return Err(format!(
            "cannot create the pipe (already running?): {}",
            std::io::Error::last_os_error()
        ));
    }
    say!("netgate-service listening on {PIPE_NAME} (filters vanish when it stops)");
    listening();

    loop {
        // SAFETY: valid pipe handle; a client that connected early gives ERROR_PIPE_CONNECTED.
        if let Err(e) = unsafe { ConnectNamedPipe(pipe, None) } {
            if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                say!("connect: {e}");
                // A client that connected and left between two clients (ERROR_NO_DATA) leaves
                // the pipe in the closing state: without a disconnect every retry fails the same
                // way and the service would spin without ever serving `panic` again.
                // SAFETY: valid pipe handle.
                let _ = unsafe { DisconnectNamedPipe(pipe) };
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        }
        // SAFETY: the handle is a valid pipe; ManuallyDrop keeps File from closing it.
        let mut file = ManuallyDrop::new(unsafe { File::from_raw_handle(pipe.0) });
        let conn: SharedConn = Arc::new(Mutex::new(Conn {
            phase: Phase::Reading,
            since: Instant::now(),
            finished: false,
        }));
        spawn_watchdog(pipe.0 as usize, Arc::clone(&conn));
        let read = read_line_max(&mut BufReader::new(&mut *file), MAX_REQUEST);
        set_phase(&conn, Phase::Handling);
        let reply = match read {
            Ok(Some(line)) => match serde_json::from_str::<Request>(&line) {
                Ok(req) => {
                    let unread = may_leave_pins_unread(&req);
                    let reply = dispatch(ctl, cfg_path, wake, req);
                    if unread {
                        nudge(&wake.pins);
                    }
                    reply
                }
                Err(e) => Response::Error {
                    message: format!("bad request: {e}"),
                },
            },
            Ok(None) => Response::Error {
                message: "empty request".into(),
            },
            Err(e) => Response::Error {
                message: format!("bad request: {e}"),
            },
        };
        set_phase(&conn, Phase::Writing);
        if let Some(mut json) = encode_reply(&reply) {
            json.push('\n');
            if file.write_all(json.as_bytes()).is_ok() {
                // DisconnectNamedPipe discards data the client has not read yet (the client saw
                // "No process is on the other end of the pipe", found by the E2E run), and
                // `File::flush` is a no-op. Wait until the client closes its end instead, which it
                // does right after reading its reply. Unlike FlushFileBuffers this wait can be
                // cancelled by the watchdog when the client never reads or never closes.
                // Bounded in time as well: a client that keeps sending would otherwise keep every
                // read completing at once, and the watchdog's cancel would never catch one.
                let mut sink = [0u8; 256];
                let start = Instant::now();
                while start.elapsed() < WRITE_DEADLINE
                    && matches!(file.read(&mut sink), Ok(n) if n > 0)
                {}
            }
        }
        conn.lock().unwrap_or_else(|e| e.into_inner()).finished = true;
        // SAFETY: valid pipe handle; disconnect lets the next client connect.
        let _ = unsafe { DisconnectNamedPipe(pipe) };
    }
}

/// Serializes a reply; one that no client would accept becomes a short error instead.
fn encode_reply(reply: &Response) -> Option<String> {
    let json = serde_json::to_string(reply).ok()?;
    if json.len() < MAX_REPLY {
        return Some(json);
    }
    serde_json::to_string(&Response::Error {
        message: format!("reply too large ({} bytes)", json.len()),
    })
    .ok()
}

/// Cancels every pending I/O on the pipe (repeatedly, so a call started after the first cancel is
/// cancelled too) once the current phase is past its deadline, until the connection is finished.
fn spawn_watchdog(pipe: usize, conn: SharedConn) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(100));
        let c = conn.lock().unwrap_or_else(|e| e.into_inner());
        if c.finished {
            return;
        }
        let limit = match c.phase {
            Phase::Reading => Some(READ_DEADLINE),
            Phase::Handling => None,
            Phase::Writing => Some(WRITE_DEADLINE),
        };
        if limit.is_some_and(|l| c.since.elapsed() >= l) {
            // SAFETY: `pipe` is the server pipe handle, which stays open for the life of the
            // service; CancelIoEx with no overlapped pointer cancels all pending I/O on it and is
            // harmless when nothing is pending. The lock is held, so `finished` is still false
            // and the connection (not a later client) is the one being cancelled.
            let _ = unsafe { CancelIoEx(HANDLE(pipe as *mut _), None) };
        }
    });
}

fn dispatch(
    ctl: &Mutex<Controller<WfpEnforcer>>,
    cfg_path: &std::path::Path,
    wake: &Wakes,
    req: Request,
) -> Response {
    // A file the request needs is read first, without the lock: the timer keeps running.
    let path = ctl
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .path_to_read(&req);
    let prepared = path.map(|p| {
        let read = read_pinned(&p, PIN_REQUEST_LIMIT);
        (p, read)
    });
    // After a panic elsewhere the state is still the best we have, and `panic` must keep working.
    let mut c = ctl.lock().unwrap_or_else(|e| e.into_inner());
    c.enforcer.prepared = prepared;
    c.set_wall_clock(wall_clock());
    let (resp, changed) = c.handle(req, now());
    c.enforcer.prepared = None;
    // Whatever the reply: a `remove` or `panic` that failed changes nothing and is retried.
    if c.needs_timer(now()) {
        nudge(&wake.timer);
    }
    if c.apps.tracking() {
        nudge(&wake.sampler);
    }
    if changed {
        if let Err(e) = c.config_to_save().save(cfg_path) {
            return Response::Error {
                message: format!("applied but could not save config: {e}"),
            };
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Far longer than a test may take: a wait that should end at once must not reach it.
    const LONG: Duration = Duration::from_secs(600);

    #[test]
    fn a_wake_sent_before_the_wait_is_not_lost() {
        let (wake, woken) = sync_channel(1);
        nudge(&wake);
        nudge(&wake); // The place is taken: does not wait.
        assert!(rest(&woken, LONG, LONG));
        assert!(woken.try_recv().is_err(), "one wake");
        assert!(!rest(&woken, Duration::from_millis(1), LONG));
        nudge(&wake);
        await_round(&woken, false, Instant::now(), Duration::ZERO, LONG);
        assert!(woken.try_recv().is_err());
    }

    #[test]
    fn a_wait_without_a_sender_does_not_spin() {
        let (wake, woken) = sync_channel(1);
        drop(wake);
        let pause = Duration::from_millis(30);
        let start = Instant::now();
        assert!(!rest(&woken, LONG, pause));
        assert!(start.elapsed() >= pause);
    }

    #[test]
    fn two_rounds_are_never_closer_than_the_shortest_pause() {
        let every = Duration::from_millis(30);
        for needed in [true, false] {
            let (wake, woken) = sync_channel(1);
            nudge(&wake);
            let last = Instant::now();
            await_round(&woken, needed, last, every, LONG);
            assert!(last.elapsed() >= every, "needed: {needed}");
        }
    }

    #[test]
    fn pinned_files_are_read_less_often_while_no_permit_depends_on_them() {
        let s = Duration::from_secs;
        for (reading, gating, warning) in [
            (Duration::ZERO, s(5), s(20)),
            (s(1), s(5), s(20)),
            (s(2), s(8), s(40)),
            (s(60), s(240), s(1200)),
            (Duration::MAX, Duration::MAX, Duration::MAX),
        ] {
            assert_eq!(pin_pause(true, reading), gating, "{reading:?}");
            assert_eq!(pin_pause(false, reading), warning, "{reading:?}");
        }
    }

    #[test]
    fn many_events_wake_the_timer_once_per_round() {
        let (wake, woken) = sync_channel(1);
        let unseen = AtomicUsize::new(0);
        for _ in 0..2 {
            for _ in 1..EVENTS_WAKE {
                count_event(&unseen, &wake);
            }
            assert!(woken.try_recv().is_err());
            count_event(&unseen, &wake);
            assert!(woken.try_recv().is_ok());
            for _ in 0..2 * EVENTS_WAKE {
                count_event(&unseen, &wake);
            }
            assert!(woken.try_recv().is_err());
            // The next round.
            unseen.store(0, Ordering::Relaxed);
        }
        const { assert!(EVENTS_WAKE * 2 <= netgate_core::events::LOG_CAPACITY) };
    }

    #[test]
    fn a_blocklist_rule_targets_every_application() {
        let entries = ["1.2.3.4".parse().unwrap()];
        let rule = netgate_core::blocklist::rules_for("bl.x", &entries).remove(0);
        assert_eq!(app_args(&rule), (Target::Any, Dir::Both));
    }

    #[test]
    fn a_missing_or_unusable_program_list_gives_an_empty_one_that_is_off() {
        let dir = std::env::temp_dir().join(format!("netgate-apps-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("apps.json");
        assert!(!load_apps(&file).tracking());
        // Not a book: refused whether or not the owner of the file is trusted (tests may or may
        // not run elevated).
        std::fs::write(&file, "{").unwrap();
        let book = load_apps(&file);
        assert!(!book.tracking());
        assert!(book.without_rule(&[], 0).is_empty());
        assert!(!file.exists(), "moved aside");
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(kept[0].starts_with("apps.json.bad."), "{kept:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
