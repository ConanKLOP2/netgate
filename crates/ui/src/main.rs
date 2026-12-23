//! `netgate-ui`: desktop front end for the netgate service (egui). Drawing code only; the logic is in `model`.
//! All pipe calls run on the worker thread, the UI thread never blocks on them.
// Release builds are a GUI program: without this Windows opens a console window next to the UI.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod elevate;
mod gpu;
mod i18n;
mod lock;
mod model;
mod notify;
mod settings;
mod tray;
mod worker;

use eframe::egui;
use i18n::{tr, tr_fmt, Key, Lang, LangSetting};
use lock::{Lock, LockError};
use model::{LogBuffer, Notice, ScheduleForm, SeenApps, ServiceApps, ServiceStats};
use netgate_core::{
    is_deceptive, safe_path, Direction, EventKind, Mode, PinKind, PinProblem, Rule, RuleAction,
};
use notify::{Blocked, Notifier, Refusal, ALLOW_MINUTES};
use settings::Settings;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tray::{Tray, TrayEvent};
use worker::{Cmd, Msg, Worker};

/// Background of filled buttons; the text on them is always white (readable on both themes).
const RED_FILL: egui::Color32 = egui::Color32::from_rgb(176, 32, 32);
const GREEN_FILL: egui::Color32 = egui::Color32::from_rgb(30, 120, 50);
const GREY: egui::Color32 = egui::Color32::from_rgb(140, 140, 140);
/// Height of the first row of the top bar (the PANIC button).
const TOP_ROW_HEIGHT: f32 = 40.0;
/// Ids of the password fields, so that what egui keeps about them (undo history) can be dropped.
const UNLOCK_FIELD: &str = "lock_unlock";
const FORM_FIELDS: [&str; 3] = ["lock_current", "lock_new", "lock_repeat"];

/// Text colours that keep their contrast on the dark and on the light theme.
fn red(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::from_rgb(255, 120, 100)
    } else {
        egui::Color32::from_rgb(170, 30, 20)
    }
}

fn green(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::from_rgb(110, 220, 130)
    } else {
        egui::Color32::from_rgb(20, 110, 40)
    }
}

/// A widget in a fixed-size cell, left aligned (`add_sized` would centre it). A truncating label
/// inside gets exactly the cell width.
fn sized(ui: &mut egui::Ui, size: [f32; 2], widget: impl egui::Widget) -> egui::Response {
    ui.allocate_ui_with_layout(
        egui::vec2(size[0], size[1]),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            // Reserve the whole cell, or a short header label would let the next cell slide left
            // and the columns would no longer line up with the rows.
            ui.set_min_size(egui::vec2(size[0], size[1]));
            ui.set_max_width(size[0]);
            ui.add(widget)
        },
    )
    .inner
}

/// White label text for a filled button.
fn on_fill(text: &str) -> egui::RichText {
    egui::RichText::new(text).color(egui::Color32::WHITE)
}

/// A button that needs two presses: once `armed` it asks for confirmation on a red fill.
fn arm_button(lang: Lang, armed: bool, idle_key: Key) -> egui::Button<'static> {
    if armed {
        egui::Button::new(on_fill(tr(lang, Key::RemoveConfirm))).fill(RED_FILL)
    } else {
        egui::Button::new(egui::RichText::new(tr(lang, idle_key)))
    }
}

/// How long a result message stays under the top bar.
const NOTICE_SECS: u64 = 10;
/// How long a first click on Remove stays armed.
const REMOVE_ARM_SECS: u64 = 4;
/// Narrowest application column that still shows a path behind the "off" mark.
const MARK_MIN_APP_WIDTH: f32 = 160.0;
/// With less height than this above the rule table, the "Groups" part starts closed.
const GROUPS_OPEN_HEIGHT: f32 = 300.0;
/// How long the buttons wait for the refreshed state after a command before they come back anyway.
const SETTLE_SECS: u64 = 3;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Current local UTC offset in seconds (daylight saving included); 0 (UTC) if unknown.
#[cfg(windows)]
fn local_utc_offset_secs() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz = TIME_ZONE_INFORMATION::default();
    // SAFETY: `tz` is a valid, writable TIME_ZONE_INFORMATION that outlives the call.
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    // Return codes of GetTimeZoneInformation (not exported as constants by the windows crate here).
    let extra = match id {
        // TIME_ZONE_ID_DAYLIGHT
        2 => tz.DaylightBias,
        // TIME_ZONE_ID_STANDARD
        1 => tz.StandardBias,
        // TIME_ZONE_ID_UNKNOWN: zone without daylight saving, only the base bias applies.
        0 => 0,
        // TIME_ZONE_ID_INVALID (0xFFFFFFFF): do not trust the buffer.
        _ => return 0,
    };
    model::offset_from_bias(tz.Bias, extra)
}

#[cfg(not(windows))]
fn local_utc_offset_secs() -> i64 {
    0
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Rules,
    Log,
    Stats,
}

/// How many characters the number has when written out.
fn digits(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

/// State of the pipe connection as last reported by the worker.
enum Link {
    /// No reply from the worker yet.
    Connecting,
    Up,
    /// Not reachable; carries the raw (English) reason.
    Down(String),
}

struct App {
    worker: Worker,
    link: Link,
    mode: Option<Mode>,
    rules: Vec<Rule>,
    /// Groups that are switched off, as last reported.
    disabled_groups: Vec<String>,
    /// Rules without effect right now (schedule or group), as last reported.
    switched_off: Vec<u64>,
    /// A group's Remove button armed by a first click: (name, when).
    pending_group_remove: Option<(String, std::time::Instant)>,
    log: LogBuffer,
    seen: SeenApps,
    /// The service's list of programs without a rule; `None` while disconnected and with a
    /// service that has none.
    noticed: Option<ServiceApps>,
    /// Pin the rule made by an Allow button of that list.
    allow_pinned: bool,
    /// An Allow button of that list armed by a first click: (path, when).
    pending_allow: Option<(String, std::time::Instant)>,
    /// The service's counts per program; `None` until received (never by an older service).
    stats: Option<ServiceStats>,
    /// Whether the service writes its log file, as last reported; `None` before the first report
    /// and from a service without one.
    log_file: Option<bool>,
    /// Shared with the worker: true while the statistics tab is open.
    stats_shown: Arc<AtomicBool>,
    tab: Tab,
    /// The user wants the notification area icon, and notifications through it.
    tray_wanted: bool,
    notify_wanted: bool,
    /// The icon itself; `None` while off, when Windows refused it, and in tests.
    tray: Option<Tray>,
    /// How to wake the app from another thread; `None` in tests, which get no icon.
    wake: Option<egui::Context>,
    /// Windows shows the icon right now.
    icon_up: bool,
    /// Windows refused it at the last try.
    icon_missing: bool,
    /// The window is hidden behind the icon.
    hidden: bool,
    /// Just shown again: not to be hidden until it has been seen not minimised.
    restoring: bool,
    notifier: Notifier,
    /// The program last reported as blocked.
    last_blocked: Option<Blocked>,
    /// The program the "blocked" dialog is about; fixed while it is open.
    blocked_dialog: Option<Option<Blocked>>,
    filter: String,
    exe: String,
    /// The program field takes the focus on the next frame (set after a successful add).
    focus_exe: bool,
    direction: Direction,
    minutes: String,
    /// Action of the rule being added.
    action: RuleAction,
    /// Pin the rule being added to the file's content.
    pin: bool,
    /// Group of the rule being added (empty = none).
    group: String,
    /// Weekly window of the rule being added.
    schedule: ScheduleForm,
    /// Pinned rules whose file does not match, as last reported.
    pin_problems: Vec<PinProblem>,
    /// A "trust the new file" button armed by a first click: (rule id, digest shown, when).
    pending_trust: Option<(u64, String, std::time::Instant)>,
    /// Seconds left to confirm allow-list mode as last reported by the service, and when that
    /// was received; counted down with the monotonic clock (a wall clock step cannot move it).
    pending: Option<(std::time::Instant, u64)>,
    /// The "enable allow-list" warning dialog is open.
    confirm_open: bool,
    /// The user ticked "I understand" in that dialog.
    confirm_understood: bool,
    /// Last result of a user command, and when it was set (it fades after `NOTICE_SECS`).
    notice: Option<Notice>,
    notice_at: u64,
    /// Commands sent to the worker and not answered yet; buttons wait while this is not 0.
    in_flight: std::cell::Cell<u32>,
    /// A command finished (`Done`) but the refreshed state has not arrived yet: the buttons stay
    /// off until it does (or `SETTLE_SECS` pass), so a second click cannot repeat the action.
    awaiting_state: Option<std::time::Instant>,
    /// An allow-list enable command was sent and the state that shows its countdown may not have
    /// arrived yet (the close question must not be skipped in that gap).
    enabling: std::cell::Cell<bool>,
    /// Condition reported by the service that stays visible while it lasts.
    warning: Option<String>,
    /// The last command was an Add (the form is cleared only if the service accepted it).
    adding: bool,
    /// The "close during the allow-list countdown" question is open; `close_confirmed` lets the
    /// next close request through.
    close_open: bool,
    close_confirmed: bool,
    /// The PANIC confirmation dialog is open (and just opened: focus its button once).
    panic_open: bool,
    panic_just_opened: bool,
    /// A Remove button armed by a first click: (rule id, when). A second click within a few
    /// seconds confirms.
    pending_remove: Option<(u64, std::time::Instant)>,
    setting: LangSetting,
    /// Language of the Windows user locale, read once at start.
    system_lang: Lang,
    lang: Lang,
    settings_path: Option<PathBuf>,
    /// Shared with the worker: true while the window is minimised or hidden (it then polls slowly).
    idle: Arc<AtomicBool>,
    /// The optional password lock; disabled unless `new` (or a test) opens a record.
    lock: Lock,
    /// What is typed into the unlock field.
    unlock_input: String,
    /// Why the last try to unlock failed.
    unlock_error: Option<LockError>,
    /// The password dialog, while open.
    lock_form: Option<lock::Form>,
    /// The window was hidden or minimised when the lock was last looked at.
    was_away: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        apply_style(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let settings_path = settings::settings_path();
        let stored = settings_path
            .as_deref()
            .map_or_else(Settings::default, Settings::load);
        let setting = stored.language;
        let system_lang = i18n::system_lang();
        let idle = Arc::new(AtomicBool::new(false));
        let stats_shown = Arc::new(AtomicBool::new(false));
        // A short delay: the messages of one poll make one pass, where a repaint "now" makes two
        // for each of them.
        let worker = worker::spawn(
            move || ctx.request_repaint_after(std::time::Duration::from_millis(30)),
            Arc::clone(&idle),
            Arc::clone(&stats_shown),
        );
        let mut app = Self::with_worker(worker, setting, system_lang, settings_path, idle);
        app.stats_shown = stats_shown;
        app.wake = Some(cc.egui_ctx.clone());
        app.tray_wanted = stored.tray;
        app.notify_wanted = stored.notify;
        app.apply_tray();
        app.lock = Lock::open(lock::default_path());
        app
    }

    /// The initial state around an already running worker (tests pass a detached one).
    fn with_worker(
        worker: Worker,
        setting: LangSetting,
        system_lang: Lang,
        settings_path: Option<PathBuf>,
        idle: Arc<AtomicBool>,
    ) -> Self {
        Self {
            worker,
            link: Link::Connecting,
            mode: None,
            rules: Vec::new(),
            disabled_groups: Vec::new(),
            switched_off: Vec::new(),
            pending_group_remove: None,
            log: LogBuffer::default(),
            seen: SeenApps::default(),
            noticed: None,
            allow_pinned: false,
            pending_allow: None,
            stats: None,
            log_file: None,
            stats_shown: Arc::new(AtomicBool::new(false)),
            tab: Tab::Rules,
            tray_wanted: false,
            notify_wanted: false,
            tray: None,
            wake: None,
            icon_up: false,
            icon_missing: false,
            hidden: false,
            restoring: false,
            notifier: Notifier::default(),
            last_blocked: None,
            blocked_dialog: None,
            filter: String::new(),
            exe: String::new(),
            focus_exe: false,
            direction: Direction::Outbound,
            minutes: String::new(),
            action: RuleAction::Block,
            pin: false,
            group: String::new(),
            schedule: ScheduleForm::default(),
            pin_problems: Vec::new(),
            pending_trust: None,
            pending: None,
            warning: None,
            confirm_open: false,
            confirm_understood: false,
            notice: None,
            notice_at: 0,
            in_flight: std::cell::Cell::new(0),
            awaiting_state: None,
            enabling: std::cell::Cell::new(false),
            adding: false,
            close_open: false,
            close_confirmed: false,
            panic_open: false,
            panic_just_opened: false,
            pending_remove: None,
            setting,
            system_lang,
            lang: setting.resolve(system_lang),
            settings_path,
            idle,
            lock: Lock::disabled(),
            unlock_input: String::new(),
            unlock_error: None,
            lock_form: None,
            was_away: false,
        }
    }

    /// Tells the worker whether the statistics tab is open (it asks for them only then).
    fn tell_stats_shown(&self) {
        self.tell_worker(&self.stats_shown, self.tab == Tab::Stats);
    }

    /// Tells the worker whether the window is out of sight (it then polls slowly). `logic` and
    /// `draw` must agree on the answer: each change wakes the worker.
    fn watch_idle(&self, ctx: &egui::Context) {
        let minimised = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        self.set_idle(minimised || self.hidden);
    }

    fn set_idle(&self, idle: bool) {
        self.tell_worker(&self.idle, idle);
    }

    /// Sets a flag that the worker reads when it wakes, and wakes it if that is news. Not through
    /// [`App::send`]: a nudge gets no answer to wait for.
    fn tell_worker(&self, flag: &AtomicBool, value: bool) {
        if flag.swap(value, Ordering::Relaxed) != value {
            let _ = self.worker.tx.send(Cmd::Nudge);
        }
    }

    fn t(&self, key: Key) -> &'static str {
        tr(self.lang, key)
    }

    /// The only way a command reaches the service. While the window is locked everything but
    /// PANIC, the way back to a working network, is dropped here. The password file is
    /// read first: another window may just have set or changed it.
    fn send(&mut self, cmd: Cmd) {
        if !matches!(cmd, Cmd::Panic) {
            self.lock.refresh();
            if self.lock.is_locked() {
                return;
            }
        }
        if matches!(
            cmd,
            Cmd::SetMode {
                mode: Mode::AllowList,
                ..
            }
        ) {
            self.enabling.set(true);
        }
        self.in_flight.set(self.in_flight.get().saturating_add(1));
        // The worker only goes away when the app closes.
        let _ = self.worker.tx.send(cmd);
    }

    fn set_notice(&mut self, n: Notice) {
        self.notice = Some(n);
        self.notice_at = now_secs();
    }

    fn link_up(&self) -> bool {
        matches!(self.link, Link::Up)
    }

    fn idle(&self) -> bool {
        self.in_flight.get() == 0
            && self
                .awaiting_state
                .is_none_or(|t| t.elapsed().as_secs() >= SETTLE_SECS)
    }

    /// Row and list buttons: nothing in flight, a live link (their data is stale otherwise) and
    /// the window not locked.
    fn can_act(&self) -> bool {
        self.idle() && self.link_up() && !self.lock.is_locked()
    }

    /// Locks when the window is out of sight or has seen no input for too long. `fresh_input` is
    /// set in a pass with its own input events (without one egui still shows the previous ones).
    fn watch_lock(&mut self, ctx: &egui::Context, fresh_input: bool) {
        let now = Instant::now();
        let away = self.hidden || ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        // A window that leaves or comes back reads the password file at once: on return, before
        // its first input acts.
        if std::mem::replace(&mut self.was_away, away) != away {
            self.lock.refresh();
        } else {
            self.lock.refresh_if_due(now);
        }
        // Judged before this pass's input is counted: the click that ends a long absence must
        // find the window locked.
        let leaving = away || self.lock.idle_expired(now);
        if leaving && self.lock.has_password() && !self.lock.is_locked() {
            self.lock_now(ctx);
        } else if self.lock.is_locked() {
            // Locked already, or by what the file says now. The file is not read again here:
            // this runs on every pass for as long as the window stays away or idle.
            self.drop_changes(ctx);
            if leaving {
                lock::wipe(&mut self.unlock_input);
                forget_fields(ctx, &[UNLOCK_FIELD]);
            }
        } else {
            self.unlock_error = None;
            lock::wipe(&mut self.unlock_input);
        }
        if fresh_input && ctx.input(|i| i.events.iter().any(lock::is_user_input)) {
            self.lock.note_input(now);
        }
    }

    /// Locks (if there is a password) and drops everything that was half done: typed passwords,
    /// armed second clicks and the dialogs that would change something.
    fn lock_now(&mut self, ctx: &egui::Context) {
        self.lock.lock_now();
        if !self.lock.is_locked() {
            return;
        }
        self.drop_changes(ctx);
        lock::wipe(&mut self.unlock_input);
        forget_fields(ctx, &[UNLOCK_FIELD]);
    }

    /// What a locked window must not keep: armed second clicks and dialogs that change things.
    fn drop_changes(&mut self, ctx: &egui::Context) {
        self.pending_remove = None;
        self.pending_group_remove = None;
        self.pending_trust = None;
        self.pending_allow = None;
        self.confirm_open = false;
        self.confirm_understood = false;
        self.lock_form = None;
        forget_fields(ctx, &FORM_FIELDS);
    }

    fn try_unlock(&mut self, ctx: &egui::Context) {
        match self.lock.unlock(&self.unlock_input, Instant::now()) {
            Ok(()) => self.unlock_error = None,
            // Not tried yet: what was typed is kept for when the wait is over.
            Err(e @ LockError::Wait(_)) => {
                self.unlock_error = Some(e);
                return;
            }
            Err(e) => self.unlock_error = Some(e),
        }
        lock::wipe(&mut self.unlock_input);
        forget_fields(ctx, &[UNLOCK_FIELD]);
    }

    /// The notice of a locked window, with the way to unlock it.
    fn lock_banner(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let wait = self.lock.wait_left(Instant::now()).map(lock::whole_secs);
        if wait.is_some() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(250));
        }
        let mut go = false;
        let mut recheck = false;
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let title = egui::RichText::new(tr(lang, Key::LockedBanner)).strong();
                ui.add(egui::Label::new(title.color(red(ui))).wrap());
                if let Some(why) = self.lock.broken() {
                    let path = self
                        .lock
                        .path()
                        .map_or_else(String::new, |p| safe_path(&p.display().to_string()));
                    let text = tr_fmt(lang, Key::LockBroken, &[&path, why]);
                    ui.add(egui::Label::new(text).wrap());
                    recheck = ui.button(tr(lang, Key::LockCheckAgain)).clicked();
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    let label = ui.label(tr(lang, Key::LockPassword));
                    let field = ui
                        .add(password_field(&mut self.unlock_input, UNLOCK_FIELD))
                        .labelled_by(label.id);
                    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let button = egui::Button::new(tr(lang, Key::LockUnlock));
                    go = ui.add_enabled(wait.is_none(), button).clicked() || enter;
                    if enter {
                        // Ready for the next try.
                        field.request_focus();
                    }
                    let text = match (wait, &self.unlock_error) {
                        (Some(s), _) => Some(lock_error_text(lang, &LockError::Wait(s))),
                        (None, Some(LockError::Wait(_)) | None) => None,
                        (None, Some(e)) => Some(lock_error_text(lang, e)),
                    };
                    if let Some(text) = text {
                        ui.colored_label(red(ui), text);
                    }
                });
            });
        if recheck {
            self.lock.recheck();
            self.unlock_error = None;
        }
        if go {
            self.try_unlock(ui.ctx());
        }
    }

    /// Setting, changing and removing the password.
    fn lock_dialog(&mut self, ctx: &egui::Context) {
        if self.lock.is_locked() {
            self.lock_form = None;
        }
        let Some(mut form) = self.lock_form.take() else {
            return;
        };
        let lang = self.lang;
        let has = self.lock.has_password();
        let path = self
            .lock
            .path()
            .map_or_else(|| "ui-lock.json".into(), |p| p.display().to_string());
        let wait = self.lock.wait_left(Instant::now()).map(lock::whole_secs);
        if wait.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
        let mut open = true;
        let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let (mut set, mut remove) = (false, false);
        egui::Window::new(tr(lang, Key::LockTitle))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                let help = tr_fmt(lang, Key::LockHelp, &[&safe_path(&path)]);
                ui.add(egui::Label::new(egui::RichText::new(help).small()).wrap());
                ui.add_space(6.0);
                egui::Grid::new("lock_grid").num_columns(2).show(ui, |ui| {
                    let fields = [
                        (Key::LockCurrent, &mut form.current, FORM_FIELDS[0], has),
                        (Key::LockNew, &mut form.new, FORM_FIELDS[1], true),
                        (Key::LockRepeat, &mut form.repeat, FORM_FIELDS[2], true),
                    ];
                    for (key, text, id, shown) in fields {
                        if !shown {
                            continue;
                        }
                        let label = ui.label(tr(lang, key));
                        ui.add(password_field(text, id)).labelled_by(label.id);
                        ui.end_row();
                    }
                });
                let error = match (&form.error, wait) {
                    (Some(LockError::Wait(_) | LockError::Wrong), Some(s)) => {
                        Some(lock_error_text(lang, &LockError::Wait(s)))
                    }
                    (Some(LockError::Wait(_)), None) | (None, _) => None,
                    (Some(e), _) => Some(lock_error_text(lang, e)),
                };
                if let Some(text) = error {
                    ui.add(egui::Label::new(egui::RichText::new(text).color(red(ui))).wrap());
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let key = if has { Key::LockChange } else { Key::LockSet };
                    set = ui.button(tr(lang, key)).clicked();
                    if has {
                        remove = ui.button(tr(lang, Key::LockRemove)).clicked();
                    }
                    cancel |= ui.button(tr(lang, Key::Close)).clicked();
                });
            });
        if cancel || !open {
            // Dropping the form wipes it.
            forget_fields(ctx, &FORM_FIELDS);
            return;
        }
        if !set && !remove {
            self.lock_form = Some(form);
            return;
        }
        let now = Instant::now();
        let up = self.link_up();
        let done = if set {
            self.lock
                .set(&form.current, &form.new, &form.repeat, up, now)
                .map(|()| Key::LockSaved)
        } else {
            self.lock
                .remove(&form.current, now)
                .map(|()| Key::LockRemoved)
        };
        if !matches!(done, Err(LockError::Wait(_))) {
            form.wipe();
            forget_fields(ctx, &FORM_FIELDS);
        }
        match done {
            Ok(k) => self.set_notice(Notice::Info(tr(lang, k).into())),
            Err(e) => {
                form.error = Some(e);
                self.lock_form = Some(form);
            }
        }
    }

    fn set_language(&mut self, setting: LangSetting) {
        self.setting = setting;
        self.lang = setting.resolve(self.system_lang);
        if let Some(tray) = &self.tray {
            tray.set_labels(self.tray_labels());
        }
        self.save_settings();
    }

    fn save_settings(&self) {
        if let Some(path) = &self.settings_path {
            // A failed save only means the choice is not remembered; nothing to tell the user.
            let _ = Settings {
                language: self.setting,
                tray: self.tray_wanted,
                notify: self.notify_wanted,
            }
            .save(path);
        }
    }

    fn tray_labels(&self) -> tray::Labels {
        tray::Labels {
            open: self.t(Key::TrayMenuOpen).to_string(),
            blocked: self.t(Key::TrayMenuBlocked).to_string(),
            exit: self.t(Key::TrayMenuExit).to_string(),
        }
    }

    /// Creates or removes the icon to match the setting.
    fn apply_tray(&mut self) {
        if !self.tray_wanted {
            self.tray = None;
            self.icon_up = false;
            self.icon_missing = false;
            return;
        }
        let Some(ctx) = self.wake.clone() else {
            return;
        };
        if self.tray.is_none() {
            match Tray::start(self.tray_labels(), move || ctx.request_repaint()) {
                Ok(t) => self.tray = Some(t),
                Err(e) => self.set_notice(Notice::ServiceError(tr_fmt(
                    self.lang,
                    Key::TrayFailed,
                    &[&e],
                ))),
            }
        }
    }

    /// Rules without effect right now: switched off, or their pin does not hold.
    fn held_rules(&self) -> Vec<u64> {
        let pins = self.pin_problems.iter().map(|p| p.id);
        self.switched_off.iter().copied().chain(pins).collect()
    }

    /// A program was blocked for want of a rule: remember it and, if asked to, say so.
    fn report_blocked(&mut self, blocked: Blocked) {
        if let Some(tray) = self.tray.as_ref().filter(|_| self.notify_wanted) {
            let shown = safe_path(&blocked.path);
            tray.balloon(
                self.t(Key::BalloonTitle).to_string(),
                tr_fmt(
                    self.lang,
                    Key::BalloonText,
                    &[model::file_name_of_shown(&shown)],
                ),
            );
        }
        self.last_blocked = Some(blocked);
    }

    /// What was done with the icon since the last time.
    fn tray_events(&mut self, ctx: &egui::Context) {
        if let Some(there) = self.tray.as_ref().and_then(Tray::icon) {
            self.icon_state(ctx, there);
        }
        let got: Vec<TrayEvent> = self
            .tray
            .as_ref()
            .map(|t| t.events.try_iter().collect())
            .unwrap_or_default();
        for event in got {
            self.tray_event(ctx, event);
        }
    }

    fn icon_state(&mut self, ctx: &egui::Context, there: bool) {
        self.icon_up = there;
        self.icon_missing = !there;
        // Never leave a window that nothing can bring back.
        if !there && self.hidden {
            self.show_window(ctx);
        }
    }

    fn tray_event(&mut self, ctx: &egui::Context, event: TrayEvent) {
        match event {
            TrayEvent::Open => self.show_window(ctx),
            TrayEvent::ShowBlocked => {
                self.show_window(ctx);
                if self.blocked_dialog.is_none() {
                    self.blocked_dialog = Some(self.last_blocked.clone());
                }
            }
            TrayEvent::Exit => {
                // Shown first: closing may have a question to ask.
                self.show_window(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        self.restoring = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    /// Hides a window that was minimised while there is an icon to bring it back.
    fn hide_when_minimised(&mut self, ctx: &egui::Context, minimised: bool) {
        if !minimised {
            self.restoring = false;
        } else if self.icon_up && !self.hidden && !self.restoring {
            self.hidden = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
    }

    fn tray_checks(&mut self, ui: &mut egui::Ui) {
        // A locked window lets these be switched off, not on.
        let locked = self.lock.is_locked();
        let mut tray = self.tray_wanted;
        let help = self.t(Key::TrayHelp);
        if ui
            .add_enabled(
                !locked || self.tray_wanted,
                egui::Checkbox::new(&mut tray, self.t(Key::TrayCheck)),
            )
            .on_hover_text(help)
            .on_disabled_hover_text(help)
            .changed()
        {
            self.tray_wanted = tray;
            self.apply_tray();
            self.save_settings();
        }
        if self.icon_missing {
            let text = tr_fmt(self.lang, Key::TrayFailed, &["Shell_NotifyIcon"]);
            ui.colored_label(red(ui), text);
        }
        let mut notify = self.notify_wanted;
        let help = self.t(Key::NotifyHelp);
        if ui
            .add_enabled(
                self.tray_wanted && (!locked || self.notify_wanted),
                egui::Checkbox::new(&mut notify, self.t(Key::NotifyCheck)),
            )
            .on_hover_text(help)
            .on_disabled_hover_text(help)
            .changed()
        {
            self.notify_wanted = notify;
            self.save_settings();
        }
    }

    /// About the program a notification named; allowing it takes a click here.
    fn blocked_window(&mut self, ctx: &egui::Context) {
        let Some(target) = self.blocked_dialog.clone() else {
            return;
        };
        let lang = self.lang;
        let mut open = true;
        let mut allow = false;
        let mut newer = false;
        let held = self.held_rules();
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        egui::Window::new(tr(lang, Key::BlockedTitle))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                let Some(b) = &target else {
                    ui.label(tr(lang, Key::BlockedNone));
                    close |= ui.button(tr(lang, Key::Close)).clicked();
                    return;
                };
                ui.add(egui::Label::new(egui::RichText::new(safe_path(&b.path)).strong()).wrap());
                if let Some(ip) = b.remote {
                    let peer = std::net::SocketAddr::new(ip, b.remote_port).to_string();
                    ui.label(tr_fmt(lang, Key::BlockedPeer, &[&peer]));
                }
                ui.add_space(8.0);
                let ruled = notify::allowed_out(&self.rules, &held, &b.path, now_secs())
                    || notify::blocked_out(&self.rules, &held, &b.path, now_secs());
                let no = match notify::refusal(&self.rules, &b.path) {
                    Some(Refusal::Deceptive) => Some(Key::BlockedDeceptive),
                    Some(Refusal::ServiceHost) => Some(Key::BlockedHost),
                    Some(Refusal::Pinned) => Some(Key::BlockedPinned),
                    None if ruled => Some(Key::BlockedRuled),
                    None if self.mode == Some(Mode::BlockList) => Some(Key::BlockedNotAllowList),
                    None => None,
                };
                if let Some(k) = no {
                    ui.colored_label(red(ui), tr(lang, k));
                } else if self.lock.is_locked() {
                    ui.colored_label(red(ui), tr(lang, Key::LockedBanner));
                }
                // The dialog stays about its program; a later one is only offered.
                if let Some(l) = self.last_blocked.as_ref().filter(|l| l.path != b.path) {
                    let shown = safe_path(&l.path);
                    let text = tr_fmt(lang, Key::BlockedNewer, &[&shown]);
                    ui.add(egui::Label::new(text).wrap());
                    newer = ui.button(tr(lang, Key::ShowIt)).clicked();
                }
                ui.horizontal(|ui| {
                    if no.is_none() {
                        let text = tr_fmt(lang, Key::AllowFor, &[&ALLOW_MINUTES.to_string()]);
                        let ok = self.can_act() && self.mode == Some(Mode::AllowList);
                        allow = ui.add_enabled(ok, egui::Button::new(text)).clicked();
                    }
                    close |= ui.button(tr(lang, Key::Close)).clicked();
                });
            });
        if allow {
            if let Some(Some(b)) = &self.blocked_dialog {
                match model::build_rule(
                    &b.path,
                    Direction::Outbound,
                    RuleAction::Allow,
                    Some(ALLOW_MINUTES),
                    now_secs(),
                ) {
                    Ok(rule) => self.send(Cmd::Add(rule)),
                    Err(k) => self.set_notice(Notice::Invalid(k)),
                }
            }
        }
        if newer {
            self.blocked_dialog = Some(self.last_blocked.clone());
        } else if allow || close || !open {
            self.blocked_dialog = None;
        }
    }

    fn drain(&mut self) {
        while let Ok(m) = self.worker.rx.try_recv() {
            match m {
                Msg::Link(Ok(())) => self.link = Link::Up,
                Msg::Link(Err(e)) => {
                    self.awaiting_state = None;
                    self.enabling.set(false);
                    self.link = Link::Down(e);
                    // Never show stale state as if it were live.
                    self.mode = None;
                    self.rules.clear();
                    self.disabled_groups.clear();
                    self.switched_off.clear();
                    self.pending_group_remove = None;
                    self.pending = None;
                    self.warning = None;
                    self.pin_problems.clear();
                    self.pending_trust = None;
                    self.noticed = None;
                    self.pending_allow = None;
                    self.stats = None;
                    self.log_file = None;
                }
                Msg::Apps(a) => self.noticed = Some(a),
                Msg::Stats(s) => self.stats = Some(s),
                Msg::State {
                    mode,
                    rules,
                    pending_secs,
                    warning,
                    pin_problems,
                    disabled_groups,
                    switched_off,
                    log_file,
                } => {
                    self.log_file = log_file;
                    self.mode = Some(mode);
                    self.rules = rules;
                    self.disabled_groups = disabled_groups;
                    self.switched_off = switched_off;
                    if let Some(n) = &mut self.noticed {
                        n.drop_ruled(&self.rules, now_secs());
                    }
                    self.warning = warning;
                    self.pin_problems = pin_problems;
                    self.awaiting_state = None;
                    // Count down locally between polls; the service stays the authority.
                    self.pending = pending_secs.map(|s| (std::time::Instant::now(), s));
                }
                Msg::Events(events) => {
                    let offset = local_utc_offset_secs();
                    let held = self.held_rules();
                    for e in &events {
                        self.seen.record(e);
                        self.log.push(model::event_to_row(e, offset));
                        if let Some(b) = self.notifier.consider(e, &self.rules, &held, now_secs()) {
                            self.report_blocked(b);
                        }
                    }
                }
                Msg::LogReset => {
                    self.log.clear();
                    self.seen.clear();
                    // Another run of the service, possibly one without the list.
                    self.noticed = None;
                    self.pending_allow = None;
                    self.stats = None;
                }
                Msg::Done(r) => {
                    self.in_flight.set(self.in_flight.get().saturating_sub(1));
                    if r.is_ok() {
                        self.awaiting_state = Some(std::time::Instant::now());
                    } else {
                        self.enabling.set(false);
                    }
                    if std::mem::take(&mut self.adding) && r.is_ok() {
                        self.exe.clear();
                        self.focus_exe = true;
                        self.minutes.clear();
                        self.pin = false;
                        self.group.clear();
                        self.schedule = ScheduleForm::default();
                    }
                    self.set_notice(match r {
                        Ok(m) => Notice::Info(m),
                        Err(m) => Notice::ServiceError(m),
                    });
                }
            }
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        // The PANIC/language block is laid out first, right to left, so it always keeps its width;
        // the status text then fills (and truncates within) whatever is left on the left. The row
        // has a fixed height: a centred layout would take all of the panel's last height, and the
        // lines below it would then make the panel grow with every frame.
        let row = egui::vec2(ui.available_width(), TOP_ROW_HEIGHT);
        let layout = egui::Layout::right_to_left(egui::Align::Center);
        ui.allocate_ui_with_layout(row, layout, |ui| {
            let panic = egui::Button::new(
                egui::RichText::new(self.t(Key::Panic))
                    .size(22.0)
                    .strong()
                    .color(egui::Color32::WHITE),
            )
            .fill(egui::Color32::from_rgb(200, 30, 30))
            .min_size(egui::vec2(140.0, TOP_ROW_HEIGHT));
            let up = self.link_up();
            if ui
                .add_enabled(up, panic)
                .on_hover_text(self.t(Key::PanicHover))
                .clicked()
            {
                self.panic_open = true;
                self.panic_just_opened = true;
            }
            ui.add_space(8.0);
            self.language_menu(ui);
            if self.lock.has_password()
                && !self.lock.is_locked()
                && ui.button(self.t(Key::LockNow)).clicked()
            {
                self.lock_now(ui.ctx());
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let (color, status) = match &self.link {
                    Link::Connecting => (GREY, self.t(Key::StatusConnecting).to_string()),
                    Link::Up => (green(ui), self.t(Key::StatusConnected).to_string()),
                    Link::Down(_) => (red(ui), self.t(Key::StatusDisconnected).to_string()),
                };
                ui.label(egui::RichText::new("●").color(color).size(20.0));
                ui.label(egui::RichText::new(status).strong());
                match &self.link {
                    Link::Up => {
                        if let Some(m) = self.mode {
                            let key = match m {
                                Mode::BlockList => Key::ModeBlockList,
                                Mode::AllowList => Key::ModeAllowList,
                            };
                            ui.weak(self.t(key));
                        }
                    }
                    Link::Down(e) => {
                        // For a stopped service this text is the hint how to start it.
                        let detail = i18n::describe_error(self.lang, e);
                        ui.add(egui::Label::new(egui::RichText::new(&detail).weak()).truncate())
                            .on_hover_text(detail);
                    }
                    Link::Connecting => {}
                }
            });
        });
        if self.lock.is_locked() {
            ui.add_space(4.0);
            self.lock_banner(ui);
        }
        // A result that went wrong (a failed PANIC, a refused change) stays until the next result
        // replaces it: it must not disappear before the user has read it.
        if self.notice.as_ref().is_some_and(|n| !n.is_error())
            && now_secs().saturating_sub(self.notice_at) >= NOTICE_SECS
        {
            self.notice = None;
        }
        if !self.idle() {
            ui.add_space(4.0);
            ui.weak(self.t(Key::Working));
        }
        if let Some(w) = &self.warning {
            ui.add_space(4.0);
            ui.colored_label(red(ui), format!("{} {}", self.t(Key::WarnPrefix), w));
        }
        if let Some(n) = &self.notice {
            ui.add_space(4.0);
            let color = if n.is_error() { red(ui) } else { green(ui) };
            ui.colored_label(color, n.text(self.lang));
        }
    }

    fn language_menu(&mut self, ui: &mut egui::Ui) {
        let mut choice = None;
        // Segoe UI, which we load, has this arrow; a smaller one would search the system fonts.
        ui.menu_button(format!("{} ▼", self.t(Key::LangMenu)), |ui| {
            for s in LangSetting::ALL {
                let name = match s {
                    LangSetting::Auto => self.t(Key::LangAuto),
                    LangSetting::En => Lang::En.native_name(),
                    LangSetting::Vi => Lang::Vi.native_name(),
                };
                if ui.selectable_label(self.setting == s, name).clicked() {
                    choice = Some(s);
                    ui.close();
                }
            }
        });
        if let Some(s) = choice {
            self.set_language(s);
        }
    }

    fn add_rule_form(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let exe_label = ui.label(egui::RichText::new(self.t(Key::ExeLabel)).strong());
        let exe_resp = ui
            .add(
                egui::TextEdit::singleline(&mut self.exe)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr(lang, Key::ExeHint)),
            )
            .labelled_by(exe_label.id);
        if std::mem::take(&mut self.focus_exe) {
            exe_resp.request_focus();
        }
        ui.add_space(6.0);
        ui.label(egui::RichText::new(self.t(Key::DirectionLabel)).strong());
        ui.horizontal(|ui| {
            for d in [Direction::Outbound, Direction::Inbound, Direction::Both] {
                ui.selectable_value(&mut self.direction, d, model::direction_label(d, self.lang));
            }
        });
        ui.add_space(6.0);
        ui.label(egui::RichText::new(self.t(Key::ActionLabel)).strong());
        ui.horizontal(|ui| {
            for a in [RuleAction::Block, RuleAction::Allow] {
                ui.selectable_value(&mut self.action, a, model::action_label(a, self.lang));
            }
        });
        ui.add_space(6.0);
        let min_label = ui.label(egui::RichText::new(self.t(Key::MinutesLabel)).strong());
        let min_resp = ui
            .add(
                egui::TextEdit::singleline(&mut self.minutes)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr(lang, Key::MinutesHint)),
            )
            .labelled_by(min_label.id);
        ui.add_space(6.0);
        let group_label = ui.label(egui::RichText::new(self.t(Key::GroupLabel)).strong());
        let group_resp = ui
            .add(
                egui::TextEdit::singleline(&mut self.group)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr(lang, Key::GroupHint)),
            )
            .labelled_by(group_label.id);
        ui.add_space(6.0);
        let hours_left = self.schedule_part(ui);
        ui.add_space(6.0);
        ui.checkbox(&mut self.pin, tr(lang, Key::PinCheck))
            .on_hover_text(tr(lang, Key::PinHelp));
        // Enter in any field submits (a text edit loses focus when Enter is pressed).
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter))
            && (exe_resp.lost_focus()
                || min_resp.lost_focus()
                || group_resp.lost_focus()
                || hours_left);
        ui.add_space(10.0);
        let label = match self.action {
            RuleAction::Block => Key::BlockButton,
            RuleAction::Allow => Key::AllowButton,
        };
        let button =
            egui::Button::new(self.t(label)).min_size(egui::vec2(ui.available_width(), 34.0));
        let idle = self.can_act();
        if ui.add_enabled(idle, button).clicked() || (enter && idle) {
            self.submit_rule();
        }
        ui.add_space(4.0);
        if self.action == RuleAction::Allow && self.mode == Some(Mode::BlockList) {
            ui.colored_label(
                red(ui),
                egui::RichText::new(self.t(Key::AllowInactive)).small(),
            );
        }
        ui.label(egui::RichText::new(self.t(Key::AddNote)).small().weak());
    }

    /// The collapsed "Schedule" part of the add-rule form. True when one of its text fields was
    /// just left.
    fn schedule_part(&mut self, ui: &mut egui::Ui) -> bool {
        let lang = self.lang;
        // The header says when a schedule will be used, also while the part is closed.
        let title = tr(
            lang,
            if self.schedule.on {
                Key::ScheduleHeadingOn
            } else {
                Key::ScheduleHeading
            },
        );
        let form = &mut self.schedule;
        egui::CollapsingHeader::new(title)
            .id_salt("schedule_part")
            .show(ui, |ui| {
                ui.checkbox(&mut form.on, tr(lang, Key::ScheduleCheck));
                ui.add_enabled_ui(form.on, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        for (i, key) in model::DAY_KEYS.into_iter().enumerate() {
                            let bit = 1u8 << i;
                            let on = form.days & bit != 0;
                            let name = tr(lang, key);
                            let resp = ui.add(egui::Button::new(name).selected(on));
                            let enabled = resp.enabled();
                            resp.widget_info(|| {
                                egui::WidgetInfo::selected(egui::Role::Button, enabled, on, name)
                            });
                            if resp.clicked() {
                                form.days ^= bit;
                            }
                        }
                    });
                    let mut left = false;
                    for (key, text, hint) in [
                        (Key::ScheduleStart, &mut form.start, "08:00"),
                        (Key::ScheduleEnd, &mut form.end, "17:30"),
                    ] {
                        let label = ui.label(tr(lang, key));
                        left |= ui
                            .add(
                                egui::TextEdit::singleline(text)
                                    .desired_width(f32::INFINITY)
                                    .hint_text(hint),
                            )
                            .labelled_by(label.id)
                            .lost_focus();
                    }
                    let offset =
                        model::offset_label(model::offset_minutes(local_utc_offset_secs()));
                    let note = tr_fmt(lang, Key::ScheduleNote, &[&offset]);
                    ui.label(egui::RichText::new(note).small().weak());
                    left
                })
                .inner
            })
            .body_returned
            .unwrap_or(false)
    }

    /// Validates the form and sends the rule; the form is cleared when the service accepts it.
    fn submit_rule(&mut self) {
        let rule = model::parse_minutes(&self.minutes)
            .and_then(|m| model::build_rule(&self.exe, self.direction, self.action, m, now_secs()))
            .and_then(|mut r| {
                r.group = model::parse_group(&self.group)?;
                r.schedule = self.schedule.build(local_utc_offset_secs())?;
                Ok(r)
            });
        match rule {
            Ok(rule) => {
                let cmd = if self.pin {
                    Cmd::AddPinned(rule)
                } else {
                    Cmd::Add(rule)
                };
                self.send(cmd);
                // Nothing to clear later if the window turned out to be locked.
                self.adding = !self.lock.is_locked();
            }
            Err(k) => self.set_notice(Notice::Invalid(k)),
        }
    }

    fn mode_panel(&mut self, ui: &mut egui::Ui) {
        let Some(mode) = self.mode else {
            let key = if matches!(self.link, Link::Down(_)) {
                Key::NotConnectedEmpty
            } else {
                Key::StatusConnecting
            };
            ui.weak(self.t(key));
            return;
        };
        let idle = self.can_act();
        let pending = self.pending_left();
        match mode {
            Mode::BlockList => {
                ui.label(self.t(Key::ModeBlockHelp));
                ui.add_space(6.0);
                let enter = egui::Button::new(self.t(Key::EnterAllowList));
                if ui.add_enabled(idle, enter).clicked() {
                    self.confirm_open = true;
                    self.confirm_understood = false;
                }
            }
            Mode::AllowList => {
                ui.label(self.t(Key::ModeAllowHelp));
                ui.add_space(6.0);
                match pending {
                    Some(0) => {
                        ui.colored_label(red(ui), self.t(Key::RevertingBanner));
                    }
                    Some(left) => {
                        ui.colored_label(
                            red(ui),
                            tr_fmt(self.lang, Key::PendingBanner, &[&left.to_string()]),
                        );
                        let keep = egui::Button::new(on_fill(self.t(Key::KeepButton)))
                            .fill(GREEN_FILL)
                            .min_size(egui::vec2(ui.available_width(), 34.0));
                        if ui.add_enabled(idle, keep).clicked() {
                            self.send(Cmd::Confirm);
                        }
                    }
                    None => {}
                }
                ui.add_space(6.0);
                let leave = egui::Button::new(self.t(Key::LeaveAllowList));
                if ui.add_enabled(idle, leave).clicked() {
                    self.send(Cmd::SetMode {
                        mode: Mode::BlockList,
                        confirm: false,
                    });
                }
            }
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        self.confirm_open &= !self.lock.is_locked();
        if !self.confirm_open {
            return;
        }
        let mut open = true;
        let mut enable = false;
        let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        egui::Window::new(self.t(Key::ConfirmTitle))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.colored_label(red(ui), self.t(Key::ConfirmWarning));
                ui.add_space(8.0);
                if let Some(n) = self.noticed_without_rule() {
                    let text = tr_fmt(self.lang, Key::ConfirmNoticed, &[&n.to_string()]);
                    ui.label(egui::RichText::new(text).strong());
                    ui.add_space(8.0);
                }
                let understand = tr(self.lang, Key::ConfirmUnderstand);
                ui.checkbox(&mut self.confirm_understood, understand);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = egui::Button::new(on_fill(self.t(Key::ConfirmEnable))).fill(RED_FILL);
                    if ui.add_enabled(self.confirm_understood, ok).clicked() {
                        enable = true;
                    }
                    if ui.button(self.t(Key::Cancel)).clicked() {
                        cancel = true;
                    }
                });
            });
        if enable {
            self.send(Cmd::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            });
        }
        if enable || cancel || !open {
            self.confirm_open = false;
            self.confirm_understood = false;
        }
    }

    /// Seconds left of the allow-list confirmation, if it is pending.
    fn pending_left(&self) -> Option<u64> {
        self.pending
            .map(|(at, s)| s.saturating_sub(at.elapsed().as_secs()))
    }

    /// Closing the window while allow-list mode waits for confirmation asks first: the service
    /// would revert by itself, and the user could no longer press Keep here.
    fn intercept_close(&mut self, ctx: &egui::Context) -> bool {
        let requested = ctx.input(|i| i.viewport().close_requested());
        if requested && !self.close_confirmed && self.allow_list_may_be_counting() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_open = true;
            return true;
        }
        false
    }

    /// The allow-list countdown runs, or an enable command was sent and its state is not back yet.
    fn allow_list_may_be_counting(&self) -> bool {
        self.pending_left().is_some_and(|s| s > 0)
            || (self.enabling.get() && !self.idle() && self.link_up())
    }

    fn close_guard(&mut self, ctx: &egui::Context) {
        self.intercept_close(ctx);
        if !self.close_open {
            return;
        }
        let mut open = true;
        let mut close = false;
        let mut stay = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let warn = tr_fmt(
            self.lang,
            Key::CloseWarn,
            &[&self
                .pending_left()
                .unwrap_or(netgate_core::proto::ALLOW_LIST_CONFIRM_SECS)
                .to_string()],
        );
        egui::Window::new(self.t(Key::CloseTitle))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.colored_label(red(ui), warn);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(self.t(Key::KeepOpen)).clicked() {
                        stay = true;
                    }
                    if ui.button(self.t(Key::CloseAnyway)).clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.close_confirmed = true;
            self.close_open = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if stay || !open {
            self.close_open = false;
        }
    }

    fn panic_dialog(&mut self, ctx: &egui::Context) {
        if !self.panic_open {
            return;
        }
        let mut open = true;
        let mut go = false;
        let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let warn = tr_fmt(self.lang, Key::PanicWarn, &[&self.rules.len().to_string()]);
        let focus = std::mem::take(&mut self.panic_just_opened);
        egui::Window::new(self.t(Key::PanicTitle))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.colored_label(red(ui), warn);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok =
                        ui.add(egui::Button::new(on_fill(self.t(Key::PanicNow))).fill(RED_FILL));
                    if focus {
                        // Enter confirms right away: PANIC is an emergency button.
                        ok.request_focus();
                    }
                    if ok.clicked() {
                        go = true;
                    }
                    if ui.button(self.t(Key::Cancel)).clicked() {
                        cancel = true;
                    }
                });
            });
        if go {
            self.send(Cmd::Panic);
        }
        if go || cancel || !open {
            self.panic_open = false;
        }
    }

    /// Pinned programs that do not match, above the rule table. "Trust" takes two clicks and
    /// names the digest that was shown, so a file that changes in between is not accepted.
    fn pin_panel(&mut self, ui: &mut egui::Ui) {
        if self.pin_problems.is_empty() {
            return;
        }
        let lang = self.lang;
        let idle = self.can_act();
        let mut arm = None;
        let mut trust = None;
        section(ui, self.t(Key::PinHeading), |ui| {
            egui::ScrollArea::vertical()
                .id_salt("pin_scroll")
                .max_height(120.0)
                .show(ui, |ui| {
                    for p in &self.pin_problems {
                        let path = self
                            .rules
                            .iter()
                            .find(|r| r.id == p.id)
                            .map_or_else(String::new, |r| model::app_label(&r.app, lang));
                        let key = match p.kind {
                            PinKind::Changed => Key::PinChanged,
                            PinKind::Unreadable => Key::PinUnreadable,
                            PinKind::Unchecked => Key::PinUnchecked,
                        };
                        let mut text = tr_fmt(lang, key, &[&p.id.to_string()]);
                        if p.still_allowed {
                            text.push(' ');
                            text.push_str(tr(lang, Key::PinStillAllowed));
                        }
                        ui.horizontal(|ui| {
                            if p.kind == PinKind::Changed {
                                let armed =
                                    self.pending_trust.as_ref().is_some_and(|(id, d, at)| {
                                        *id == p.id
                                            && *d == p.detail
                                            && at.elapsed().as_secs() < REMOVE_ARM_SECS
                                    });
                                let b = arm_button(lang, armed, Key::PinTrust);
                                if ui.add_enabled(idle, b).clicked() {
                                    if armed {
                                        trust = Some((p.id, p.detail.clone()));
                                    } else {
                                        arm = Some((p.id, p.detail.clone()));
                                    }
                                }
                            }
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!("{text}  {path}")).color(red(ui)),
                                )
                                .truncate(),
                            )
                            .on_hover_text(format!("{text}\n{path}\n{}", p.detail));
                        });
                    }
                });
        });
        ui.add_space(8.0);
        if let Some((id, d)) = arm {
            self.pending_trust = Some((id, d, std::time::Instant::now()));
        }
        if let Some((id, expect)) = trust {
            self.pending_trust = None;
            self.send(Cmd::Pin { id, expect });
        }
    }

    /// The groups the rules name, above the rule table: a switch and a two-click Remove each.
    fn groups_panel(&mut self, ui: &mut egui::Ui) {
        let groups = model::groups(&self.rules, &self.disabled_groups);
        if groups.is_empty() {
            return;
        }
        let lang = self.lang;
        let idle = self.can_act();
        let mut switch = None;
        let mut arm = None;
        let mut remove = None;
        // Leaves most of the height to the rule table, also in the smallest window.
        let max_height = (ui.available_height() * 0.22).clamp(32.0, 120.0);
        let open = ui.available_height() >= GROUPS_OPEN_HEIGHT;
        let title = tr_fmt(lang, Key::GroupsHeading, &[&groups.len().to_string()]);
        compact_section(ui, &title, open, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("groups_scroll")
                .max_height(max_height)
                .min_scrolled_height(max_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for g in &groups {
                        ui.push_id(&g.name, |ui| {
                            ui.horizontal(|ui| {
                                // The box follows the service: it moves when the new state
                                // arrives.
                                let mut on = g.enabled;
                                let resp = ui.add_enabled(
                                    idle,
                                    egui::Checkbox::new(&mut on, tr(lang, Key::GroupOn)),
                                );
                                let enabled = resp.enabled();
                                resp.widget_info(|| {
                                    egui::WidgetInfo::selected(
                                        egui::Role::CheckBox,
                                        enabled,
                                        g.enabled,
                                        tr_fmt(lang, Key::GroupOnName, &[&g.name]),
                                    )
                                });
                                if resp.changed() {
                                    switch = Some((g.name.clone(), on));
                                }
                                let armed =
                                    self.pending_group_remove.as_ref().is_some_and(|(n, at)| {
                                        *n == g.name && at.elapsed().as_secs() < REMOVE_ARM_SECS
                                    });
                                let b = arm_button(lang, armed, Key::Remove);
                                let resp = ui.add_enabled(idle, b);
                                let enabled = resp.enabled();
                                resp.widget_info(|| {
                                    let key = if armed {
                                        Key::GroupSureName
                                    } else {
                                        Key::GroupRemoveName
                                    };
                                    egui::WidgetInfo::labeled(
                                        egui::Role::Button,
                                        enabled,
                                        tr_fmt(lang, key, &[&g.name]),
                                    )
                                });
                                if resp.clicked() {
                                    if armed {
                                        remove = Some(g.name.clone());
                                    } else {
                                        arm = Some(g.name.clone());
                                    }
                                }
                                if model::is_blocklist_name(&g.name) {
                                    blocklist_label(ui, g, &self.rules, lang);
                                } else {
                                    let text = tr_fmt(
                                        lang,
                                        Key::GroupCount,
                                        &[&g.name, &g.rules.to_string()],
                                    );
                                    ui.add(egui::Label::new(&text).truncate())
                                        .on_hover_text(text);
                                }
                            });
                        });
                    }
                });
        });
        ui.add_space(8.0);
        if let Some((name, enabled)) = switch {
            // Any other choice takes back a first click on Remove.
            self.pending_group_remove = None;
            self.send(Cmd::GroupSet { name, enabled });
        }
        if let Some(name) = arm {
            self.pending_group_remove = Some((name, std::time::Instant::now()));
        }
        if let Some(name) = remove {
            self.pending_group_remove = None;
            self.send(Cmd::GroupRemove(name));
        }
    }

    fn rules_tab(&mut self, ui: &mut egui::Ui) {
        self.pin_panel(ui);
        self.groups_panel(ui);
        let now = now_secs();
        section(ui, self.t(Key::RulesHeading), |ui| {
            if self.rules.is_empty() {
                let key = if self.link_up() {
                    Key::NoRules
                } else {
                    Key::NotConnectedEmpty
                };
                ui.label(self.t(key));
                return;
            }
            let lang = self.lang;
            let idle = self.can_act();
            let mut remove = None;
            let mut arm = None;
            let row_h = ui.spacing().interact_size.y;
            // A blocklist's many rules would drown the others: the "Groups" part stands for them.
            let listed: Vec<&Rule> = self
                .rules
                .iter()
                .filter(|r| !model::only_in_groups(r))
                .collect();
            let hidden = self.rules.len() - listed.len();
            if hidden > 0 {
                let text = tr_fmt(lang, Key::BlocklistHidden, &[&hidden.to_string()]);
                ui.label(egui::RichText::new(text).small().weak());
            }
            if listed.is_empty() {
                return;
            }
            // Fixed columns; the app column takes the rest and truncates long paths (full path
            // on hover), so Expires and Remove never leave the screen.
            let [w_dir, w_act, w_exp, w_btn] = [56.0, 82.0, 94.0, 76.0];
            // The id column grows with the longest id: ids are never reused, and a wider label
            // than its cell would push Remove under the scroll bar.
            let digits = digits(listed.iter().map(|r| r.id).max().unwrap_or(0));
            let font = egui::TextStyle::Body.resolve(ui.style());
            let w_id = ui
                .painter()
                .layout_no_wrap("0".repeat(digits), font, egui::Color32::WHITE)
                .size()
                .x
                .ceil()
                .max(28.0);
            let gaps = ui.spacing().item_spacing.x * 6.0;
            let w_app =
                (ui.available_width() - (w_id + w_dir + w_act + w_exp + w_btn) - gaps - 20.0)
                    .max(60.0);
            ui.horizontal(|ui| {
                for (w, k) in [
                    (w_id, Key::ColId),
                    (w_app, Key::ColApp),
                    (w_dir, Key::ColDirection),
                    (w_act, Key::ColAction),
                    (w_exp, Key::ColExpires),
                ] {
                    sized(
                        ui,
                        [w, row_h],
                        egui::Label::new(egui::RichText::new(tr(lang, k)).strong()),
                    );
                }
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("rules_scroll")
                .auto_shrink([false, false])
                .show_rows(ui, row_h, listed.len(), |ui, range| {
                    for r in &listed[range] {
                        ui.horizontal(|ui| {
                            sized(ui, [w_id, row_h], egui::Label::new(r.id.to_string()));
                            let app = model::rule_label(r, lang);
                            let mut hover = match &r.pin {
                                Some(p) => format!("{app}\nSHA-256: {p}"),
                                None => app.clone(),
                            };
                            if r.app == netgate_core::AppId::Any {
                                hover.push('\n');
                                hover.push_str(&model::address_preview(
                                    r.scope.remote_addr.iter(),
                                    lang,
                                ));
                            }
                            let off = self.switched_off.contains(&r.id);
                            for note in model::rule_notes(r, &self.disabled_groups, off, now, lang)
                            {
                                hover.push('\n');
                                hover.push_str(&note);
                            }
                            // A rule without effect is struck through and greyed out, and marked
                            // in words where the app column has room for both mark and path; the
                            // table gets no wider.
                            let shown = if off && w_app >= MARK_MIN_APP_WIDTH {
                                format!("{} {app}", tr(lang, Key::OffMark))
                            } else {
                                app.clone()
                            };
                            let weak = ui.visuals().weak_text_color();
                            let cell = |text: String| {
                                let text = egui::RichText::new(text);
                                if off {
                                    text.color(weak).strikethrough()
                                } else {
                                    text
                                }
                            };
                            let mut name = cell(shown);
                            if self.pin_problems.iter().any(|p| p.id == r.id) {
                                name = name.color(red(ui));
                            }
                            sized(ui, [w_app, row_h], egui::Label::new(name).truncate())
                                .on_hover_text(hover);
                            sized(
                                ui,
                                [w_dir, row_h],
                                egui::Label::new(cell(
                                    model::direction_label(r.direction, lang).into(),
                                ))
                                .truncate(),
                            );
                            sized(
                                ui,
                                [w_act, row_h],
                                egui::Label::new(cell(model::action_label(r.action, lang).into()))
                                    .truncate(),
                            );
                            sized(
                                ui,
                                [w_exp, row_h],
                                egui::Label::new(cell(model::format_remaining(
                                    r.expires_at,
                                    now,
                                    lang,
                                )))
                                .truncate(),
                            );
                            let armed = self.pending_remove.is_some_and(|(id, at)| {
                                id == r.id && at.elapsed().as_secs() < REMOVE_ARM_SECS
                            });
                            let b = arm_button(lang, armed, Key::Remove);
                            let resp = ui.add_enabled(idle, b);
                            let enabled = resp.enabled();
                            resp.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::Role::Button,
                                    enabled,
                                    format!(
                                        "{} {} {}",
                                        tr(
                                            lang,
                                            if armed {
                                                Key::RemoveConfirm
                                            } else {
                                                Key::Remove
                                            }
                                        ),
                                        r.id,
                                        app
                                    ),
                                )
                            });
                            if resp.clicked() {
                                if armed {
                                    remove = Some(r.id);
                                } else {
                                    arm = Some(r.id);
                                }
                            }
                        });
                    }
                });
            if let Some(id) = arm {
                self.pending_remove = Some((id, std::time::Instant::now()));
            }
            if let Some(id) = remove {
                self.pending_remove = None;
                self.send(Cmd::Remove(id));
            }
        });
    }

    /// The service's log file switch.
    fn log_file_check(&mut self, ui: &mut egui::Ui) {
        // The box follows the service: it moves when the new state arrives.
        let mut on = self.log_file == Some(true);
        let check = egui::Checkbox::new(&mut on, self.t(Key::LogFileCheck));
        // A service that reports a mode but no log switch has none.
        let old = self.mode.is_some() && self.log_file.is_none() && self.link_up();
        let help = self.t(if old {
            Key::LogFileOld
        } else {
            Key::LogFileHelp
        });
        if ui
            .add_enabled(self.can_act() && self.log_file.is_some(), check)
            .on_hover_text(help)
            .on_disabled_hover_text(help)
            .changed()
        {
            self.send(Cmd::LogFile(on));
        }
    }

    fn log_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        section(ui, self.t(Key::LogHeading), |ui| {
            ui.horizontal_wrapped(|ui| {
                self.log_file_check(ui);
                let locked = self.lock.is_locked();
                let button = egui::Button::new(tr(lang, Key::LockSettings));
                if ui.add_enabled(!locked, button).clicked() {
                    self.lock_form = Some(lock::Form::default());
                }
            });
            self.tray_checks(ui);
            ui.horizontal(|ui| {
                let filter_label = ui.label(tr(lang, Key::FilterLabel));
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .desired_width(260.0)
                        .hint_text(tr(lang, Key::FilterHint)),
                )
                .labelled_by(filter_label.id);
                let mut paused = self.log.paused;
                if ui.checkbox(&mut paused, tr(lang, Key::Pause)).changed() {
                    self.log.set_paused(paused);
                }
                ui.weak(tr_fmt(lang, Key::RowsCount, &[&self.log.len().to_string()]));
            });
            ui.add_space(6.0);
            if self.log.len() == 0 {
                let key = if self.link_up() {
                    Key::LogEmpty
                } else {
                    Key::NotConnectedEmpty
                };
                ui.label(tr(lang, key));
                return;
            }
            ui.weak(tr(lang, Key::LogRowHint));
            ui.add_space(4.0);
            let idle = self.can_act();
            let ruled = model::ruled_exes(&self.rules);
            let mut action: Option<LogAction> = None;
            {
                let rows: Vec<&model::LogRow> = self.log.filtered(&self.filter, lang).collect();
                let row_h = ui.spacing().interact_size.y;
                let [w_time, w_kind, w_proto, w_act] = [58.0, 62.0, 52.0, 70.0];
                let gaps = ui.spacing().item_spacing.x * 6.0;
                // The app and remote columns share what is left; they truncate (full text on
                // hover), so the table fits even in the smallest window.
                let rest = ui.available_width() - (w_time + w_kind + w_proto + w_act) - gaps - 20.0;
                let w_app = (rest * 0.5).max(60.0);
                let w_remote = (rest * 0.5).max(60.0);
                ui.horizontal(|ui| {
                    for (w, k) in [
                        (w_time, Key::ColTime),
                        (w_kind, Key::ColKind),
                        (w_app, Key::ColApp),
                        (w_proto, Key::ColProto),
                        (w_remote, Key::ColRemote),
                        (w_act, Key::ColAction),
                    ] {
                        sized(
                            ui,
                            [w, row_h],
                            egui::Label::new(egui::RichText::new(tr(lang, k)).strong()),
                        );
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("log_scroll")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_h, rows.len(), |ui, range| {
                        for r in &rows[range] {
                            ui.horizontal(|ui| {
                                sized(ui, [w_time, row_h], egui::Label::new(&r.time));
                                let color = match r.kind {
                                    EventKind::Drop => red(ui),
                                    EventKind::Allow => green(ui),
                                };
                                let kind = sized(
                                    ui,
                                    [w_kind, row_h],
                                    egui::Label::new(
                                        egui::RichText::new(tr(lang, model::kind_key(r.kind)))
                                            .color(color),
                                    ),
                                );
                                if let Some(c) = r.cause {
                                    kind.on_hover_text(model::cause_label(c, lang));
                                }
                                let known = r.app != "?";
                                // Sense::click so the right-click menu works on the label.
                                sized(
                                    ui,
                                    [w_app, row_h],
                                    egui::Label::new(safe_path(&r.app))
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                )
                                .on_hover_text(safe_path(&r.app))
                                .context_menu(|ui| {
                                    if !known {
                                        return;
                                    }
                                    if ui.button(tr(lang, Key::LogFillForm)).clicked() {
                                        action = Some(LogAction::Fill(r.app.clone()));
                                        ui.close();
                                    }
                                    if ui.button(tr(lang, Key::LogCopyPath)).clicked() {
                                        action = Some(LogAction::Copy(r.app.clone()));
                                        ui.close();
                                    }
                                    let allow = egui::Button::new(tr(lang, Key::LogAllowMenu));
                                    if ui.add_enabled(idle, allow).clicked() {
                                        action = Some(LogAction::Allow(r.app.clone()));
                                        ui.close();
                                    }
                                });
                                sized(ui, [w_proto, row_h], egui::Label::new(&r.proto));
                                sized(
                                    ui,
                                    [w_remote, row_h],
                                    egui::Label::new(&r.remote).truncate(),
                                )
                                .on_hover_text(&r.remote);
                                if !known {
                                    ui.add_space(w_act);
                                } else if ruled.contains(&r.app.to_lowercase()) {
                                    sized(
                                        ui,
                                        [w_act, row_h],
                                        egui::Label::new(
                                            egui::RichText::new(tr(lang, Key::LogHasRule)).weak(),
                                        ),
                                    );
                                } else {
                                    let b = egui::Button::new(tr(lang, Key::BlockShort));
                                    let resp = ui.add_enabled(idle, b);
                                    resp.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::Role::Button,
                                            idle,
                                            format!("{} {}", tr(lang, Key::BlockShort), r.app),
                                        )
                                    });
                                    if resp.clicked() {
                                        action = Some(LogAction::Block(r.app.clone()));
                                    }
                                }
                            });
                        }
                    });
            }
            if let Some(a) = action {
                self.apply_log_action(ui.ctx(), a);
            }
        });
    }

    /// The counts per program, in the order the service sends them.
    fn stats_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        section(ui, self.t(Key::StatsHeading), |ui| {
            let idle = self.can_act();
            let up = self.link_up();
            let Some(stats) = &self.stats else {
                let key = if up {
                    Key::StatsNone
                } else {
                    Key::NotConnectedEmpty
                };
                ui.label(tr(lang, key));
                return;
            };
            let now = now_secs();
            let offset = local_utc_offset_secs();
            let mut clear = false;
            ui.horizontal(|ui| {
                let b = egui::Button::new(tr(lang, Key::StatsClear));
                clear = ui
                    .add_enabled(idle, b)
                    .on_hover_text(tr(lang, Key::StatsClearHelp))
                    .clicked();
                let since = model::format_seen(stats.since, now, offset, lang);
                let text = tr_fmt(lang, Key::StatsSince, &[&since]);
                ui.add(egui::Label::new(text).truncate());
            });
            ui.label(egui::RichText::new(tr(lang, Key::StatsNote)).small().weak());
            for (n, key) in [
                (stats.missed, Key::StatsMissed),
                (stats.evicted, Key::StatsEvicted),
            ] {
                if n > 0 {
                    let text = tr_fmt(lang, key, &[&n.to_string()]);
                    ui.label(egui::RichText::new(text).small().color(red(ui)));
                }
            }
            ui.add_space(6.0);
            if stats.apps.is_empty() {
                ui.label(tr(lang, Key::StatsEmpty));
            } else {
                stats_table(ui, &stats.apps, now, offset, lang);
            }
            if clear {
                self.send(Cmd::StatsClear);
            }
        });
    }

    /// Turns a log row action into a command or a form fill.
    fn apply_log_action(&mut self, ctx: &egui::Context, a: LogAction) {
        let (path, action) = match a {
            LogAction::Fill(p) => {
                self.exe = p;
                return;
            }
            LogAction::Copy(p) => {
                ctx.copy_text(p);
                return;
            }
            LogAction::Block(p) => (p, RuleAction::Block),
            LogAction::Allow(p) => (p, RuleAction::Allow),
        };
        match model::build_rule(&path, Direction::Outbound, action, None, now_secs()) {
            Ok(rule) => self.send(Cmd::Add(rule)),
            Err(k) => self.set_notice(Notice::Invalid(k)),
        }
    }

    /// How many noticed programs have no rule, when the service is tracking and there are some.
    fn noticed_without_rule(&self) -> Option<usize> {
        self.noticed
            .as_ref()
            .filter(|n| n.tracking && !n.apps.is_empty())
            .map(|n| n.apps.len())
    }

    /// The "new apps" section: the tracking switch, then the service's list while it tracks and
    /// the programs of today's events otherwise.
    fn new_apps_section(&mut self, ui: &mut egui::Ui) {
        // No switch without a service that reported its setting.
        if let Some(mut on) = self.noticed.as_ref().map(|n| n.tracking) {
            let label = self.t(Key::TrackCheck);
            let idle = self.can_act();
            if ui
                .add_enabled(idle, egui::Checkbox::new(&mut on, label))
                .changed()
            {
                // The box itself follows the service: it moves when the new state arrives.
                self.send(Cmd::AppsTrack(on));
            }
            ui.add_space(6.0);
        }
        if self.noticed.as_ref().is_some_and(|n| n.tracking) {
            self.tracked_list(ui);
        } else {
            self.new_apps_list(ui);
        }
    }

    fn tracked_list(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let idle = self.can_act();
        let mut action = None;
        let Some(noticed) = &self.noticed else {
            return;
        };
        ui.label(egui::RichText::new(tr(lang, Key::TrackHint)).small().weak());
        if self.mode == Some(Mode::BlockList) {
            ui.label(egui::RichText::new(tr(lang, Key::AddNote)).small().weak());
        }
        ui.add_space(6.0);
        if ui
            .add_enabled(
                idle,
                egui::Checkbox::new(&mut self.allow_pinned, tr(lang, Key::TrackPin)),
            )
            .on_hover_text(tr(lang, Key::PinHelp))
            .changed()
        {
            self.pending_allow = None;
        }
        if ui
            .add_enabled(idle, egui::Button::new(tr(lang, Key::ClearList)))
            .on_hover_text(tr(lang, Key::ClearListHelp))
            .clicked()
        {
            action = Some(AppAction::Clear);
        }
        if noticed.evicted > 0 {
            ui.weak(tr_fmt(
                lang,
                Key::TrackEvicted,
                &[&noticed.evicted.to_string()],
            ));
        }
        ui.add_space(6.0);
        if noticed.apps.is_empty() {
            ui.label(tr(lang, Key::TrackEmpty));
        }
        egui::ScrollArea::vertical()
            .id_salt("tracked_scroll")
            .max_height(320.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, a) in noticed.apps.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    // Ids follow the program, not the row number.
                    ui.push_id(&a.path, |ui| {
                        path_lines(ui, &a.path);
                        let mut counts = tr_fmt(
                            lang,
                            Key::TrackCounts,
                            &[&a.blocked.to_string(), &a.connected.to_string()],
                        );
                        if a.listens {
                            counts.push_str(", ");
                            counts.push_str(tr(lang, Key::TrackListens));
                        }
                        ui.weak(counts);
                        ui.horizontal_wrapped(|ui| {
                            if a.path.chars().any(is_deceptive) {
                                ui.colored_label(red(ui), tr(lang, Key::TrackDeceptive))
                                    .on_hover_text(tr(lang, Key::TrackDeceptiveHelp));
                            } else if model::is_service_host(&a.path) {
                                ui.weak(tr(lang, Key::TrackSharedHost))
                                    .on_hover_text(tr(lang, Key::TrackSharedHostHelp));
                            } else {
                                let armed = self.pending_allow.as_ref().is_some_and(|(p, at)| {
                                    *p == a.path && at.elapsed().as_secs() < REMOVE_ARM_SECS
                                });
                                let key = if armed {
                                    Key::RemoveConfirm
                                } else {
                                    Key::ActionAllow
                                };
                                let b = arm_button(lang, armed, Key::ActionAllow);
                                if path_button(ui, idle, b, tr(lang, key), &a.path).clicked() {
                                    action = Some(if armed {
                                        AppAction::Allow(a.path.clone())
                                    } else {
                                        AppAction::Arm(a.path.clone())
                                    });
                                }
                            }
                            let block = tr(lang, Key::BlockShort);
                            let b = egui::Button::new(block);
                            if path_button(ui, idle, b, block, &a.path).clicked() {
                                action = Some(AppAction::Block(a.path.clone()));
                            }
                            let ignore = tr(lang, Key::Ignore);
                            let b = egui::Button::new(ignore);
                            if path_button(ui, idle, b, ignore, &a.path)
                                .on_hover_text(tr(lang, Key::IgnoreHelp))
                                .clicked()
                            {
                                action = Some(AppAction::Ignore(a.path.clone()));
                            }
                        });
                    });
                }
            });
        if !noticed.ignored.is_empty() {
            ui.add_space(6.0);
            let title = tr_fmt(
                lang,
                Key::IgnoredHeading,
                &[&noticed.ignored.len().to_string()],
            );
            egui::CollapsingHeader::new(title)
                // The count is in the title: without a fixed id it would close when it changes.
                .id_salt("ignored_apps")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("ignored_scroll")
                        .max_height(200.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for path in &noticed.ignored {
                                ui.push_id(path, |ui| {
                                    path_lines(ui, path);
                                    let un = tr(lang, Key::Unignore);
                                    let b = egui::Button::new(un);
                                    if path_button(ui, idle, b, un, path).clicked() {
                                        action = Some(AppAction::Unignore(path.clone()));
                                    }
                                });
                            }
                        });
                });
        }
        if let Some(a) = action {
            self.apply_app_action(a);
        }
    }

    /// Turns a button of the service's program list into a command.
    fn apply_app_action(&mut self, a: AppAction) {
        // Any other choice takes back a first click on Allow.
        self.pending_allow = None;
        let (path, action) = match a {
            AppAction::Arm(p) => {
                self.pending_allow = Some((p, std::time::Instant::now()));
                return;
            }
            AppAction::Ignore(p) => return self.send(Cmd::AppsIgnore(p)),
            AppAction::Unignore(p) => return self.send(Cmd::AppsUnignore(p)),
            AppAction::Clear => return self.send(Cmd::AppsClear),
            AppAction::Allow(p) => (p, RuleAction::Allow),
            AppAction::Block(p) => (p, RuleAction::Block),
        };
        match model::build_rule(&path, Direction::Outbound, action, None, now_secs()) {
            Ok(rule) => self.send(if action == RuleAction::Allow && self.allow_pinned {
                Cmd::AddPinned(rule)
            } else {
                Cmd::Add(rule)
            }),
            Err(k) => self.set_notice(Notice::Invalid(k)),
        }
    }

    fn new_apps_list(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.label(
            egui::RichText::new(tr(lang, Key::NewAppsHint))
                .small()
                .weak(),
        );
        ui.add_space(6.0);
        if !self.link_up() {
            ui.label(tr(lang, Key::NotConnectedEmpty));
            return;
        }
        let apps = self.seen.without_rule(&self.rules);
        if apps.is_empty() {
            ui.label(tr(lang, Key::NewAppsEmpty));
            return;
        }
        let idle = self.can_act();
        let mut block = None;
        for (i, a) in apps.iter().enumerate() {
            if i > 0 {
                ui.separator();
            }
            ui.horizontal(|ui| {
                let b = egui::Button::new(tr(lang, Key::BlockShort));
                let resp = ui.add_enabled(idle, b);
                resp.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::Role::Button,
                        idle,
                        format!("{} {}", tr(lang, Key::BlockShort), a.path),
                    )
                });
                if resp.clicked() {
                    block = Some(a.path.clone());
                }
                ui.vertical(|ui| {
                    ui.label(safe_path(&a.path));
                    ui.weak(tr_fmt(
                        lang,
                        Key::NewAppCounts,
                        &[&a.drops.to_string(), &a.allows.to_string()],
                    ));
                });
            });
        }
        if let Some(path) = block {
            match model::block_rule(&path, Direction::Outbound, None, now_secs()) {
                Ok(rule) => self.send(Cmd::Add(rule)),
                Err(k) => self.set_notice(Notice::Invalid(k)),
            }
        }
    }
}

/// The rows of the statistics tab. The program and destination columns share the width that is
/// left and truncate (full text on hover), so the table fits even in the smallest window.
fn stats_table(
    ui: &mut egui::Ui,
    apps: &[netgate_core::AppStat],
    now: u64,
    offset: i64,
    lang: Lang,
) {
    ui.spacing_mut().item_spacing.x = 6.0;
    let row_h = ui.spacing().interact_size.y;
    let [w_blocked, w_ours, w_allowed, w_seen] = [58.0, 58.0, 62.0, 66.0];
    let gaps = ui.spacing().item_spacing.x * 5.0;
    let rest = ui.available_width() - (w_blocked + w_ours + w_allowed + w_seen) - gaps - 16.0;
    let w_app = (rest * 0.5).max(60.0);
    let w_remote = (rest * 0.5).max(60.0);
    ui.horizontal(|ui| {
        for (w, k, help) in [
            (w_app, Key::ColProgram, Key::ColProgram),
            (w_blocked, Key::ColBlocked, Key::ColBlocked),
            (w_ours, Key::ColByNetgate, Key::ColByNetgateHelp),
            (w_allowed, Key::ColAllowed, Key::ColAllowed),
            (w_remote, Key::ColLastRemote, Key::ColLastRemote),
            (w_seen, Key::ColLastSeen, Key::ColLastSeen),
        ] {
            let text = egui::RichText::new(tr(lang, k)).strong();
            sized(ui, [w, row_h], egui::Label::new(text).truncate()).on_hover_text(tr(lang, help));
        }
    });
    ui.separator();
    egui::ScrollArea::vertical()
        .id_salt("stats_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, apps.len(), |ui, range| {
            for a in &apps[range] {
                ui.horizontal(|ui| {
                    stats_program(ui, a.app.as_deref(), [w_app, row_h], lang);
                    for (w, n) in [
                        (w_blocked, a.blocked),
                        (w_ours, a.by_netgate),
                        (w_allowed, a.allowed),
                    ] {
                        let n = n.to_string();
                        sized(ui, [w, row_h], egui::Label::new(&n).truncate()).on_hover_text(n);
                    }
                    // Only drops have a destination here.
                    let (remote, hover) = if a.blocked == 0 {
                        ("-".to_string(), "-".to_string())
                    } else {
                        let r = model::remote_label(a.last_remote, a.last_remote_port);
                        let hover = format!("{} {r}", model::proto_name(a.last_protocol));
                        (r, hover)
                    };
                    sized(ui, [w_remote, row_h], egui::Label::new(remote).truncate())
                        .on_hover_text(hover);
                    let seen = model::format_seen(a.last_seen, now, offset, lang);
                    sized(ui, [w_seen, row_h], egui::Label::new(&seen).truncate())
                        .on_hover_text(seen);
                });
            }
        });
}

/// The program cell: the file name, the whole path on hover; a path with characters that can
/// imitate another one has them spelled out and is marked.
fn stats_program(ui: &mut egui::Ui, path: Option<&str>, size: [f32; 2], lang: Lang) {
    let Some(path) = path else {
        let none = tr(lang, Key::StatsNoApp);
        sized(ui, size, egui::Label::new(none).truncate()).on_hover_text(none);
        return;
    };
    let shown = safe_path(path);
    let mut name = egui::RichText::new(model::file_name_of_shown(&shown));
    let mut hover = shown.clone();
    if path.chars().any(is_deceptive) {
        name = name.color(red(ui));
        hover.push('\n');
        hover.push_str(tr(lang, Key::TrackDeceptive));
    }
    sized(ui, size, egui::Label::new(name).truncate()).on_hover_text(hover);
}

/// A masked one-line field for a password.
fn password_field<'a>(text: &'a mut String, id: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(text)
        .id(egui::Id::unique(id))
        .password(true)
        .char_limit(lock::MAX_CHARS)
        .desired_width(220.0)
}

/// Drops what egui keeps about password fields: their undo history holds earlier contents.
fn forget_fields(ctx: &egui::Context, ids: &[&str]) {
    ctx.data_mut(|d| {
        for id in ids {
            d.remove::<egui::text_edit::TextEditState>(egui::Id::unique(id));
        }
    });
}

fn lock_error_text(lang: Lang, e: &LockError) -> String {
    let (min, max) = (lock::MIN_CHARS.to_string(), lock::MAX_CHARS.to_string());
    match e {
        LockError::Length => tr_fmt(lang, Key::LockErrLength, &[&min, &max]),
        LockError::Mismatch => tr(lang, Key::LockErrMismatch).into(),
        LockError::Wrong => tr(lang, Key::LockErrWrong).into(),
        LockError::Wait(s) => tr_fmt(lang, Key::LockErrWait, &[&s.to_string()]),
        LockError::Locked => tr(lang, Key::LockErrLocked).into(),
        LockError::Unavailable => tr(lang, Key::LockErrUnavailable).into(),
        LockError::NoService => tr(lang, Key::LockErrNoService).into(),
        LockError::NoFolder(p) => tr_fmt(lang, Key::LockErrNoFolder, &[p]),
        LockError::Failed(why) => tr_fmt(lang, Key::LockErrFailed, &[why]),
    }
}

/// Something the user chose on a log row (applied after the table is drawn).
enum LogAction {
    Block(String),
    Allow(String),
    Fill(String),
    Copy(String),
}

/// Something the user chose in the service's program list (applied after the list is drawn).
enum AppAction {
    /// First click on Allow.
    Arm(String),
    /// Confirming click on Allow.
    Allow(String),
    Block(String),
    Ignore(String),
    Unignore(String),
    Clear,
}

/// A program as two lines that never widen the panel: the file name, then the whole path (both
/// cut short when needed, the full path on hover).
fn path_lines(ui: &mut egui::Ui, path: &str) {
    // Invisible and reordering characters are spelled out: a look-alike must not look alike.
    let shown = safe_path(path);
    ui.add(
        egui::Label::new(egui::RichText::new(model::file_name_of_shown(&shown)).strong())
            .truncate(),
    )
    .on_hover_text(&shown);
    ui.add(egui::Label::new(egui::RichText::new(&shown).small().weak()).truncate())
        .on_hover_text(&shown);
}

/// A button of a program's row, named "`verb` `path`" for accessibility so rows can be told apart.
fn path_button(
    ui: &mut egui::Ui,
    enabled: bool,
    button: egui::Button<'_>,
    verb: &str,
    path: &str,
) -> egui::Response {
    let resp = ui.add_enabled(enabled, button);
    let enabled = resp.enabled();
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Button,
            enabled,
            format!("{verb} {}", safe_path(path)),
        )
    });
    resp
}

/// The text of a blocklist's row in the "Groups" part: its address count first, so that a long
/// name cannot push it out of sight; the first addresses on hover.
fn blocklist_label(ui: &mut egui::Ui, g: &model::GroupInfo, rules: &[Rule], lang: Lang) {
    let count = model::address_count(g.addresses, lang);
    let mut text = tr_fmt(lang, Key::BlocklistRow, &[&g.name, &count]);
    if g.program_rules > 0 {
        let n = g.program_rules.to_string();
        text.push_str(", ");
        text.push_str(&tr_fmt(lang, Key::BlocklistPrograms, &[&n]));
    }
    ui.add(egui::Label::new(&text).truncate())
        .on_hover_ui(|ui| {
            ui.label(&text);
            ui.label(model::address_preview(
                model::group_addresses(rules, &g.name),
                lang,
            ));
        });
}

/// Like [`section`] with a small title and little air, for a part that shares its column with a
/// table: it can be closed, and `open` says how it starts.
fn compact_section(
    ui: &mut egui::Ui,
    title: &str,
    open: bool,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(12, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::CollapsingHeader::new(egui::RichText::new(title).strong())
                // The count is in the title: without a fixed id it would close when it changes.
                .id_salt("compact_section")
                .default_open(open)
                .show_unindented(ui, add_contents);
        });
}

/// A framed group with a heading that fills the available width.
fn section(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading(title);
            ui.add_space(6.0);
            add_contents(ui);
        });
}

impl eframe::App for App {
    // A minimised or hidden window only runs `logic`, so the close request must be caught here too.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // A minimised window runs only this: keep the worker's flag right and its channel empty.
        let minimised = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        self.watch_idle(ctx);
        self.drain();
        self.tray_events(ctx);
        self.hide_when_minimised(ctx, minimised);
        // No input is counted here: while only `logic` runs egui still holds the last pass's.
        self.watch_lock(ctx, false);
        self.tell_stats_shown();
        if self.intercept_close(ctx) {
            // Hidden or minimised, the question must be seen.
            self.show_window(ctx);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    /// One frame of the whole window (apart from `eframe::App::ui` so tests can draw it too).
    fn draw(&mut self, ui: &mut egui::Ui) {
        self.watch_idle(ui.ctx());
        self.drain();
        // Keep the remaining-minutes text fresh even without worker messages; tick every second
        // while the allow-list countdown runs, a button is armed or a new state is awaited.
        let every = if self.pending.is_some()
            || self.pending_remove.is_some()
            || self.pending_group_remove.is_some()
            || self.pending_trust.is_some()
            || self.pending_allow.is_some()
            || self.awaiting_state.is_some()
        {
            1
        } else {
            5
        };
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(every));
        let ctx = ui.ctx().clone();
        self.watch_lock(&ctx, true);
        self.confirm_dialog(&ctx);
        self.lock_dialog(&ctx);
        self.panic_dialog(&ctx);
        self.close_guard(&ctx);
        self.blocked_window(&ctx);

        let margin = egui::Margin::symmetric(14, 10);
        egui::Panel::top("top")
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(margin))
            .show(ui, |ui| self.top_bar(ui));
        // The tables need ~480 px, so the left panel gives way in a small window.
        let left_max = (ui.available_width() - 480.0).clamp(260.0, 560.0);
        egui::Panel::left("left")
            .resizable(true)
            .default_size(
                (ui.available_width() * 0.34)
                    .clamp(260.0, 380.0)
                    .min(left_max),
            )
            .size_range(260.0..=left_max)
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(margin))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("left_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let up = self.link_up();
                        section(ui, self.t(Key::ModeHeading), |ui| {
                            ui.add_enabled_ui(up, |ui| self.mode_panel(ui));
                        });
                        ui.add_space(10.0);
                        section(ui, self.t(Key::AddHeading), |ui| {
                            ui.add_enabled_ui(up, |ui| self.add_rule_form(ui));
                        });
                        ui.add_space(10.0);
                        section(ui, self.t(Key::NewAppsHeading), |ui| {
                            self.new_apps_section(ui)
                        });
                    });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(margin))
            .show(ui, |ui| {
                let lang = self.lang;
                if let Link::Down(e) = &self.link {
                    let detail = i18n::describe_error(lang, e);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.colored_label(
                            red(ui),
                            egui::RichText::new(tr(lang, Key::DownTitle)).strong(),
                        );
                        ui.label(detail);
                        ui.label(egui::RichText::new(tr(lang, Key::DownHelp)).small());
                    });
                    ui.add_space(6.0);
                }
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Rules, tr(lang, Key::TabRules));
                    ui.selectable_value(&mut self.tab, Tab::Log, tr(lang, Key::TabLog));
                    ui.selectable_value(&mut self.tab, Tab::Stats, tr(lang, Key::TabStats));
                });
                self.tell_stats_shown();
                ui.add_space(6.0);
                match self.tab {
                    Tab::Rules => self.rules_tab(ui),
                    Tab::Log => self.log_tab(ui),
                    Tab::Stats => self.stats_tab(ui),
                }
            });
    }
}

/// Bigger text, more air and visible input borders.
fn apply_style(ctx: &egui::Context) {
    use egui::{FontFamily, FontId, TextStyle};
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(20.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(15.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(13.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(14.0, FontFamily::Monospace),
            ),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 28.0;
        // Text inputs draw their frame with the inactive widget stroke: make it visible.
        style.visuals.widgets.inactive.bg_stroke =
            egui::Stroke::new(1.0, egui::Color32::from_gray(128));
    });
}

/// egui's bundled fonts may lack some Vietnamese diacritics; add Segoe UI as a fallback when present.
fn install_fonts(ctx: &egui::Context) {
    // Read once per process: the UI tests build hundreds of contexts.
    static SEGOE: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    let Some(bytes) = SEGOE.get_or_init(|| std::fs::read(r"C:\Windows\Fonts\segoeui.ttf").ok())
    else {
        return;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "segoe".into(),
        std::sync::Arc::new(egui::FontData::from_static(bytes)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            list.push("segoe".into());
        }
    }
    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result {
    if std::env::args().nth(1).as_deref() == Some(elevate::FLAG) {
        elevate::relaunch();
        return Ok(());
    }
    gpu::run(|wgpu_options, created| {
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("netgate")
                .with_inner_size([1100.0, 700.0])
                .with_min_inner_size([820.0, 480.0]),
            wgpu_options,
            ..Default::default()
        };
        eframe::run_native(
            "netgate",
            options,
            Box::new(|cc| {
                created.set(true);
                Ok(Box::new(App::new(cc)))
            }),
        )
    })
}

/// Headless rendering of every screen with fake state: layout assertions always run; PNG snapshots
/// are written when `NETGATE_UI_SNAPSHOTS` names a directory (they need a GPU adapter).
#[cfg(test)]
mod render_tests {
    use super::*;
    use egui_kittest::kittest::{NodeT, Queryable};
    use egui_kittest::Harness;
    use model::LogRow;

    const BIG: egui::Vec2 = egui::vec2(1100.0, 700.0);
    /// The smallest window the app allows (`with_min_inner_size`).
    const MIN: egui::Vec2 = egui::vec2(820.0, 480.0);

    fn app(lang: Lang) -> App {
        let (worker, tx, rx) = worker::detached();
        // Keep both ends alive for the whole test so nothing sees a closed channel.
        std::mem::forget((tx, rx));
        App::with_worker(
            worker,
            LangSetting::Auto,
            lang,
            None,
            Arc::new(AtomicBool::new(false)),
        )
    }

    fn rule(id: u64, path: &str, action: RuleAction, expires_at: Option<u64>) -> Rule {
        Rule {
            id,
            app: netgate_core::AppId::Exe(path.to_string()),
            direction: Direction::Outbound,
            action,
            scope: netgate_core::Scope::default(),
            expires_at,
            pin: None,
            group: None,
            schedule: None,
        }
    }

    fn long_path() -> String {
        format!(
            "C:\\Users\\someone\\AppData\\Local\\Temp\\{}\\ngtest-long-path-app.exe",
            "a-very-long-folder-name-".repeat(6)
        )
    }

    fn connected(lang: Lang) -> App {
        let mut a = app(lang);
        a.link = Link::Up;
        a.mode = Some(Mode::BlockList);
        let now = now_secs();
        a.rules = vec![
            rule(1, r"C:\Tools\ngtest-curl.exe", RuleAction::Block, None),
            rule(2, &long_path(), RuleAction::Block, None),
            rule(
                3,
                r"C:\Windows\System32\notepad.exe",
                RuleAction::Block,
                Some(now + 1800),
            ),
            rule(
                4,
                r"C:\Program Files\Chrome\chrome.exe",
                RuleAction::Allow,
                None,
            ),
        ];
        for i in 0..40u64 {
            let (app, remote) = match i % 4 {
                0 => (
                    r"C:\Tools\ngtest-curl.exe".to_string(),
                    "192.168.102.6:39655",
                ),
                1 => ("?".to_string(), "52.4.13.49:443"),
                2 => (long_path(), "2001:db8:85a3:0:0:8a2e:370:7334:443"),
                _ => (
                    r"C:\Users\someone\bin\unknown-tool.exe".to_string(),
                    "10.0.0.5:8080",
                ),
            };
            a.log.push(LogRow {
                seq: i,
                time: format!("21:{:02}:{:02}", 10 + i / 60, i % 60),
                kind: if i % 3 == 0 {
                    EventKind::Allow
                } else {
                    EventKind::Drop
                },
                app,
                proto: "TCP".into(),
                remote: remote.into(),
                cause: None,
            });
        }
        a
    }

    #[test]
    fn a_dropped_link_is_not_shown_as_empty_lists() {
        for tab in [Tab::Rules, Tab::Log] {
            let mut a = app(Lang::En);
            a.link = Link::Down("service is not running".into());
            a.tab = tab;
            let mut h = harness(BIG, a);
            h.run_steps(3);
            for stale in ["No apps.", "No events yet.", "Connecting to the service..."] {
                assert!(h.query_by_label(stale).is_none(), "{stale}");
            }
            assert!(h.query_all_by_label("Not connected.").count() >= 2);
        }
    }

    #[test]
    fn the_log_filter_has_a_name_and_busy_block_buttons_say_disabled() {
        let mut a = connected(Lang::En);
        a.tab = Tab::Log;
        a.in_flight.set(1);
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(h
            .query_all_by_role(egui::accesskit::Role::TextInput)
            .any(|n| n
                .accesskit_node()
                .label()
                .is_some_and(|l| l.contains("Filter"))));
        let blocks: Vec<_> = h
            .query_all_by_role(egui::accesskit::Role::Button)
            .filter(|n| {
                n.accesskit_node()
                    .label()
                    .is_some_and(|l| l.starts_with("Block C:"))
            })
            .collect();
        assert!(!blocks.is_empty());
        assert!(blocks.iter().all(|n| n.accesskit_node().is_disabled()));
    }

    #[test]
    fn the_program_field_takes_the_focus_when_asked() {
        let mut a = connected(Lang::En);
        a.focus_exe = true;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(!h.state().focus_exe);
        assert!(h
            .query_all_by_role(egui::accesskit::Role::TextInput)
            .any(|n| n.accesskit_node().is_focused()));
    }

    /// A harness around `app`; fonts and style are set before its very first frame.
    fn harness(size: egui::Vec2, app: App) -> Harness<'static, App> {
        styled_harness(size, egui::Theme::Dark, 1.0, app)
    }

    /// `harness` with a theme and a scale factor; `size` stays in points.
    fn styled_harness(
        size: egui::Vec2,
        theme: egui::Theme,
        scale: f32,
        app: App,
    ) -> Harness<'static, App> {
        Harness::builder()
            .with_size(size)
            .with_theme(theme)
            .with_pixels_per_point(scale)
            .with_context_setup(|ctx| {
                install_fonts(ctx);
                apply_style(ctx);
            })
            .build_ui_state(|ui, app: &mut App| app.draw(ui), app)
    }

    const CONTROLS: [egui::accesskit::Role; 6] = [
        egui::accesskit::Role::Button,
        egui::accesskit::Role::TextInput,
        egui::accesskit::Role::CheckBox,
        egui::accesskit::Role::RadioButton,
        egui::accesskit::Role::ComboBox,
        egui::accesskit::Role::SpinButton,
    ];

    /// What is wrong with the controls of the last frame. Sideways, every control must be inside
    /// the window and inside the clip area of its panel or scroll area. Vertically the panels and
    /// tables scroll, but a control of a window above them (a dialog) must be wholly visible.
    fn layout_faults(h: &Harness<'static, App>, size: egui::Vec2) -> Vec<String> {
        let widgets: std::collections::HashMap<_, _> = h.ctx.viewport(|v| {
            let w = &v.prev_pass.widgets;
            w.layer_ids()
                .flat_map(|l| w.get_layer(l))
                .map(|r| (r.id.accesskit_id(), *r))
                .collect()
        });
        // A vertical scroll bar is a tall, narrow strip that takes drags. egui's bars float over
        // the content, so a control under one is inside the clip area and still partly covered.
        let bars: Vec<egui::WidgetRect> = widgets
            .values()
            .filter(|w| {
                let r = w.interact_rect;
                w.sense.senses_drag() && r.width() <= 14.0 && r.height() >= 40.0
            })
            .copied()
            .collect();
        let mut faults = Vec::new();
        for role in CONTROLS {
            for node in h.query_all_by_role(role) {
                let r = node.rect();
                let name = node.accesskit_node().label().unwrap_or_default();
                let mut fault =
                    |what: &str| faults.push(format!("{role:?} {name:?} {what}: {r:?}"));
                if r.min.x < -1.0 || r.max.x > size.x + 1.0 {
                    fault("sticks out of the window sideways");
                }
                let Some(w) = widgets.get(&node.accesskit_node().locate().0) else {
                    fault("has no widget rectangle to check");
                    continue;
                };
                let seen = w.interact_rect;
                if seen.min.x > w.rect.min.x + 1.0 || seen.max.x < w.rect.max.x - 1.0 {
                    fault(&format!("is cut off sideways (visible {seen:?})"));
                }
                for bar in bars.iter().filter(|b| b.layer_id == w.layer_id) {
                    let both = bar.interact_rect.intersect(seen);
                    if both.width() > 1.0 && both.height() > 1.0 {
                        fault(&format!("is under a scroll bar at {:?}", bar.interact_rect));
                    }
                }
                if w.layer_id.order != egui::Order::Background
                    && (r.min.y < -1.0
                        || r.max.y > size.y + 1.0
                        || seen.height() < w.rect.height() - 1.0)
                {
                    fault(&format!(
                        "of a dialog is not wholly visible (visible {seen:?})"
                    ));
                }
            }
        }
        faults
    }

    /// Draws `app` and checks the layout; optionally saves a PNG.
    fn check(name: &str, app: App, size: egui::Vec2) {
        check_styled(name, app, size, egui::Theme::Dark, 1.0);
    }

    fn check_styled(name: &str, app: App, size: egui::Vec2, theme: egui::Theme, scale: f32) {
        let mut h = styled_harness(size, theme, scale, app);
        h.run_steps(3);
        let faults = layout_faults(&h, size);
        assert!(
            faults.is_empty(),
            "{name} at {size:?}:\n{}",
            faults.join("\n")
        );
        snapshot(&mut h, name);
    }

    /// Writes `<name>.png` when `NETGATE_UI_SNAPSHOTS` names a directory.
    fn snapshot(h: &mut Harness<'static, App>, name: &str) {
        if let Ok(dir) = std::env::var("NETGATE_UI_SNAPSHOTS") {
            let img = h
                .render()
                .unwrap_or_else(|e| panic!("{name}: render failed: {e}"));
            std::fs::create_dir_all(&dir).expect("snapshot dir");
            img.save(std::path::Path::new(&dir).join(format!("{name}.png")))
                .expect("save png");
        }
    }

    /// `connected` with a password "open sesame" in a private folder; locked like a fresh start.
    fn locked(lang: Lang, name: &str) -> (App, lock::TestDir) {
        let dir = lock::TestDir::new(name);
        let mut l = Lock::open_for_test(dir.file());
        l.set("", "open sesame", "open sesame", true, Instant::now())
            .expect("set");
        let mut a = connected(lang);
        a.lock = Lock::open_for_test(dir.file());
        assert!(a.lock.is_locked());
        (a, dir)
    }

    fn type_into(h: &mut Harness<'static, App>, label: &str, text: &str) {
        h.get_by_label(label).focus();
        h.run_steps(2);
        h.event(egui::Event::Text(text.into()));
        h.run_steps(2);
    }

    #[test]
    fn tests_start_without_a_lock() {
        let a = app(Lang::En);
        assert!(a.lock.path().is_none() && !a.lock.has_password() && !a.lock.is_locked());
    }

    #[test]
    fn a_locked_window_sends_nothing_but_panic() {
        let (mut a, _dir) = locked(Lang::En, "send");
        let (worker, _tx, cmds) = worker::detached();
        a.worker = worker;
        assert!(a.idle() && !a.can_act());
        let one = rule(0, r"C:\a.exe", RuleAction::Block, None);
        for c in [
            Cmd::Add(one.clone()),
            Cmd::AddPinned(one),
            Cmd::Pin {
                id: 1,
                expect: String::new(),
            },
            Cmd::Remove(1),
            Cmd::GroupSet {
                name: "g".into(),
                enabled: false,
            },
            Cmd::GroupRemove("g".into()),
            Cmd::SetMode {
                mode: Mode::AllowList,
                confirm: true,
            },
            Cmd::Confirm,
            Cmd::AppsTrack(true),
            Cmd::AppsIgnore("a".into()),
            Cmd::AppsUnignore("a".into()),
            Cmd::AppsClear,
            Cmd::StatsClear,
            Cmd::LogFile(true),
        ] {
            a.send(c);
        }
        assert!(cmds.try_recv().is_err());
        assert!(a.idle() && !a.enabling.get(), "nothing is waited for");
        a.send(Cmd::Panic);
        assert!(matches!(cmds.try_recv(), Ok(Cmd::Panic)));
    }

    #[test]
    fn panic_and_viewing_work_while_locked() {
        let (mut a, _dir) = locked(Lang::En, "panic");
        let (worker, _tx, cmds) = worker::detached();
        a.worker = worker;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        let remove = h.query_all_by_label_contains("Remove 1 ").next().unwrap();
        assert!(remove.accesskit_node().is_disabled());
        assert!(h.query_by_label("Lock now").is_none());
        press(&mut h, "Log");
        assert!(h
            .get_by_label("Password lock...")
            .accesskit_node()
            .is_disabled());
        assert!(h
            .get_by_label(tr(Lang::En, Key::TrayCheck))
            .accesskit_node()
            .is_disabled());
        press(&mut h, "PANIC");
        press(&mut h, "PANIC now");
        assert!(matches!(cmds.try_recv(), Ok(Cmd::Panic)));
        assert!(cmds.try_recv().is_err());
        assert!(h.state().lock.is_locked());
    }

    #[test]
    fn the_password_unlocks_and_enter_works() {
        let (a, _dir) = locked(Lang::En, "unlock");
        let mut h = harness(BIG, a);
        h.run_steps(3);
        type_into(&mut h, "Password:", "not it");
        press(&mut h, "Unlock");
        assert!(h.state().lock.is_locked());
        assert_eq!(h.state().unlock_error, Some(LockError::Wrong));
        assert!(h.state().unlock_input.is_empty());
        assert!(h.get_by_label("Unlock").accesskit_node().is_disabled());
        // A new lock object, as after the wait.
        let path = h.state().lock.path().unwrap().to_path_buf();
        h.state_mut().lock = Lock::open_for_test(path);
        h.run_steps(2);
        type_into(&mut h, "Password:", "open sesame");
        h.key_press(egui::Key::Enter);
        h.run_steps(3);
        assert!(!h.state().lock.is_locked());
        assert!(h.state().unlock_input.is_empty() && h.state().unlock_error.is_none());
        assert!(h.query_by_label("Unlock").is_none());
        assert!(h.state().can_act());
    }

    /// An unlocked window with a password and every change armed or open.
    fn armed(name: &str) -> (App, lock::TestDir) {
        let (mut a, dir) = locked(Lang::En, name);
        a.lock
            .unlock("open sesame", Instant::now())
            .expect("unlock");
        let at = Instant::now();
        a.pending_remove = Some((1, at));
        a.pending_group_remove = Some(("g".into(), at));
        a.pending_trust = Some((4, "ab".into(), at));
        a.pending_allow = Some((TOOL.into(), at));
        a.confirm_open = true;
        a.confirm_understood = true;
        a.lock_form = Some(lock::Form::default());
        a.unlock_input = "typed".into();
        (a, dir)
    }

    fn assert_disarmed(a: &App) {
        assert!(a.lock.is_locked());
        assert!(a.pending_remove.is_none() && a.pending_group_remove.is_none());
        assert!(a.pending_trust.is_none() && a.pending_allow.is_none());
        assert!(!a.confirm_open && !a.confirm_understood);
        assert!(a.lock_form.is_none() && a.unlock_input.is_empty());
    }

    #[test]
    fn lock_now_takes_back_everything_half_done() {
        let (mut a, _dir) = armed("now");
        a.lock_form = None;
        a.confirm_open = false;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        h.state_mut().confirm_open = true;
        h.state_mut().unlock_input = "typed".into();
        press(&mut h, "Lock now");
        assert_disarmed(h.state());
        assert!(h.query_by_label("Unlock").is_some());
    }

    #[test]
    fn minimising_hiding_and_idling_lock() {
        let ctx = egui::Context::default();
        let (mut a, _dir) = armed("hidden");
        a.watch_lock(&ctx, false);
        assert!(!a.lock.is_locked(), "in sight and just used");
        a.hidden = true;
        a.watch_lock(&ctx, false);
        assert_disarmed(&a);

        let (mut a, _dir) = armed("minimised");
        a.icon_up = false;
        let mut input = egui::RawInput::default();
        input
            .viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .minimized = Some(true);
        let _ = ctx.run_logic(&input, |ctx| a.watch_lock(ctx, false));
        assert_disarmed(&a);

        let (mut a, _dir) = armed("idle");
        a.lock.idle_after = std::time::Duration::ZERO;
        let mut h = harness(BIG, a);
        h.run_steps(1);
        assert_disarmed(h.state());
    }

    #[test]
    fn without_a_password_nothing_locks() {
        let ctx = egui::Context::default();
        let mut a = connected(Lang::En);
        a.lock.idle_after = std::time::Duration::ZERO;
        a.pending_remove = Some((1, Instant::now()));
        a.hidden = true;
        a.watch_lock(&ctx, false);
        assert!(!a.lock.is_locked() && a.pending_remove.is_some() && a.can_act());
    }

    #[test]
    fn locking_stops_an_open_blocked_dialog_from_allowing() {
        let (mut a, _dir) = locked(Lang::En, "blocked");
        a.mode = Some(Mode::AllowList);
        a.blocked_dialog = dialog(Lang::En, r"C:\Tools\new.exe").blocked_dialog;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        let allow = h.get_by_label("Allow outbound for 10 minutes");
        assert!(allow.accesskit_node().is_disabled());
    }

    /// A connected window on an empty lock folder, and the commands it sends.
    fn unlocked_on(dir: &lock::TestDir) -> (App, worker::Commands) {
        let (worker, _tx, cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        a.lock = Lock::open_for_test(dir.file());
        (a, cmds)
    }

    /// Another window sets (or changes) the password of the same record.
    fn set_elsewhere(dir: &lock::TestDir, current: &str, new: &str) {
        let mut other = Lock::open_for_test(dir.file());
        if other.is_locked() {
            other.unlock(current, Instant::now()).expect("unlock");
        }
        other
            .set(current, new, new, true, Instant::now())
            .expect("set");
    }

    #[test]
    fn a_command_reads_the_password_file_first() {
        let dir = lock::TestDir::new("command");
        let (mut a, cmds) = unlocked_on(&dir);
        a.send(Cmd::Remove(1));
        assert!(matches!(cmds.try_recv(), Ok(Cmd::Remove(1))));
        set_elsewhere(&dir, "", "abcd");
        a.pending_remove = Some((1, Instant::now()));
        a.exe = r"C:\Tools\new.exe".into();
        a.submit_rule();
        a.send(Cmd::Remove(1));
        assert!(cmds.try_recv().is_err());
        assert!(a.lock.is_locked() && !a.adding);
        a.send(Cmd::Panic);
        assert!(matches!(cmds.try_recv(), Ok(Cmd::Panic)));
        a.watch_lock(&egui::Context::default(), false);
        assert!(a.pending_remove.is_none());
        std::fs::remove_file(dir.file()).unwrap();
        a.send(Cmd::Remove(2));
        assert!(
            matches!(cmds.try_recv(), Ok(Cmd::Remove(2))),
            "removed: open again"
        );
    }

    #[test]
    fn a_window_that_comes_back_knows_the_new_password_at_once() {
        let ctx = egui::Context::default();
        let dir = lock::TestDir::new("back");
        let (mut a, _cmds) = unlocked_on(&dir);
        a.hidden = true;
        a.watch_lock(&ctx, false);
        assert!(!a.lock.is_locked());
        set_elsewhere(&dir, "", "abcd");
        a.pending_remove = Some((1, Instant::now()));
        a.hidden = false;
        // Well within the throttle.
        a.watch_lock(&ctx, true);
        assert!(a.lock.is_locked() && a.pending_remove.is_none());
        std::fs::remove_file(dir.file()).unwrap();
        a.hidden = true;
        a.watch_lock(&ctx, false);
        assert!(!a.lock.is_locked(), "removed meanwhile");
    }

    #[test]
    fn checking_again_counts_no_wrong_password() {
        let dir = lock::TestDir::new("again");
        std::fs::write(dir.file(), b"junk").unwrap();
        let (a, _cmds) = unlocked_on(&dir);
        let mut h = harness(BIG, a);
        h.run_steps(3);
        std::fs::remove_file(dir.file()).unwrap();
        set_elsewhere(&dir, "", "abcd");
        press(&mut h, "Check again");
        let a = h.state();
        assert!(a.lock.is_locked() && a.lock.broken().is_none());
        assert!(a.unlock_error.is_none() && a.lock.wait_left(Instant::now()).is_none());
        assert!(h.query_by_label("Unlock").is_some());
    }

    #[test]
    fn a_first_password_waits_for_the_service() {
        let dir = lock::TestDir::new("noservice");
        let (mut a, _cmds) = unlocked_on(&dir);
        a.link = Link::Down("service is not running".into());
        a.lock_form = Some(lock::Form {
            current: String::new(),
            new: "abcd".into(),
            repeat: "abcd".into(),
            error: None,
        });
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Set password");
        let form = h.state().lock_form.as_ref().unwrap();
        assert_eq!(form.error, Some(LockError::NoService));
        assert!(!dir.file().exists());
        assert!(h
            .query_by_label_contains("Connect to the netgate service first")
            .is_some());
    }

    #[test]
    fn the_password_is_set_and_removed_in_the_dialog() {
        let dir = lock::TestDir::new("dialog");
        let mut a = connected(Lang::En);
        a.tab = Tab::Log;
        a.lock = Lock::open_for_test(dir.file());
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Password lock...");
        type_into(&mut h, "New password:", "abcd");
        type_into(&mut h, "Repeat it:", "abce");
        press(&mut h, "Set password");
        let form = h.state().lock_form.as_ref().unwrap();
        assert_eq!(form.error, Some(LockError::Mismatch));
        assert!(form.new.is_empty() && form.repeat.is_empty());
        type_into(&mut h, "New password:", "abcd");
        type_into(&mut h, "Repeat it:", "abcd");
        press(&mut h, "Set password");
        assert!(h.state().lock_form.is_none() && dir.file().exists());
        assert!(!h.state().lock.is_locked());
        assert!(h.query_by_label("Lock now").is_some());
        press(&mut h, "Password lock...");
        type_into(&mut h, "Current password:", "abcd");
        press(&mut h, "Remove password");
        assert!(h.state().lock_form.is_none() && !dir.file().exists());
        assert!(h.query_by_label("Lock now").is_none());
    }

    #[test]
    fn a_password_that_cannot_be_saved_is_reported() {
        let dir = lock::TestDir::new("unsaved");
        let mut a = connected(Lang::En);
        a.lock = Lock::open_for_test(dir.0.join("missing").join("ui-lock.json"));
        a.lock_form = Some(lock::Form {
            current: String::new(),
            new: "abcd".into(),
            repeat: "abcd".into(),
            error: None,
        });
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Set password");
        let form = h.state().lock_form.as_ref().unwrap();
        assert!(matches!(form.error, Some(LockError::NoFolder(_))));
        assert!(h.query_by_label_contains("does not exist").is_some());
    }

    /// PANIC stays at the top and the tabs stay in the upper half, however many frames pass.
    fn assert_top_bar_stays_small(h: &mut Harness<'static, App>, lang: Lang, what: &str) {
        h.run_steps(3);
        let early = h.get_by_label(tr(lang, Key::TabStats)).rect();
        h.run_steps(20);
        let panic = h.get_by_label(tr(lang, Key::Panic)).rect();
        assert!(panic.max.y <= 70.0, "{what}: {panic:?}");
        let tab = h.get_by_label(tr(lang, Key::TabStats)).rect();
        assert_eq!(tab, early, "{what}");
        assert!(tab.max.y <= MIN.y - 60.0, "{what}: {tab:?}");
    }

    #[test]
    fn lines_under_the_top_row_do_not_make_the_top_bar_grow() {
        for lang in [Lang::En, Lang::Vi] {
            let mut a = connected(lang);
            a.warning = Some("a rule was not applied".into());
            a.set_notice(Notice::Info("done".into()));
            a.awaiting_state = Some(Instant::now());
            assert_top_bar_stays_small(&mut harness(MIN, a), lang, "notices");

            let (a, dir) = locked(lang, &format!("top-{lang:?}"));
            assert_top_bar_stays_small(&mut harness(MIN, a), lang, "locked");

            std::fs::write(dir.file(), b"junk").unwrap();
            let mut a = connected(lang);
            a.lock = Lock::open_for_test(dir.file());
            a.link = Link::Down("service is not running".into());
            assert_top_bar_stays_small(&mut harness(MIN, a), lang, "broken");
        }
    }

    #[test]
    fn the_lock_screens_fit_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                let (mut a, dir) = locked(lang, &format!("fit-{lang:?}-{n}"));
                a.unlock_error = Some(LockError::Wrong);
                a.tab = Tab::Log;
                a.tray_wanted = true;
                check(&format!("locked_{lang:?}_{n}"), a, size);

                let mut a = connected(lang);
                std::fs::write(dir.file(), b"junk").unwrap();
                a.lock = Lock::open_for_test(dir.file());
                a.link = Link::Down("service is not running".into());
                check(&format!("lock_broken_{lang:?}_{n}"), a, size);

                // The unlocked window with a password: the top bar button and the full dialog.
                std::fs::remove_file(dir.file()).unwrap();
                let mut l = Lock::open_for_test(dir.file());
                l.set("", "abcd", "abcd", true, Instant::now())
                    .expect("set");
                let mut a = connected(lang);
                a.tab = Tab::Log;
                a.lock = l;
                a.lock_form = Some(lock::Form {
                    current: String::new(),
                    new: String::new(),
                    repeat: String::new(),
                    error: Some(LockError::Failed("Access is denied. (os error 5)".into())),
                });
                let mut h = harness(size, a);
                h.run_steps(3);
                for k in [
                    Key::LockChange,
                    Key::LockRemove,
                    Key::Close,
                    Key::LockNow,
                    Key::LockSettings,
                ] {
                    let r = h.get_by_label(tr(lang, k)).rect();
                    assert!(
                        r.min.x >= 0.0 && r.min.y >= 0.0 && r.max.x <= size.x && r.max.y <= size.y,
                        "{k:?} {r:?}"
                    );
                }
                snapshot(&mut h, &format!("lock_dialog_{lang:?}_{n}"));
            }
        }
    }

    #[test]
    fn row_buttons_have_names_that_tell_the_rows_apart() {
        let mut h = harness(BIG, connected(Lang::En));
        h.run_steps(3);
        // Rule ids 1..=4 exist; each Remove button is named with its id.
        for id in 1..=4 {
            let n = h
                .query_all_by_label_contains(&format!("Remove {id} "))
                .count();
            assert_eq!(n, 1, "Remove button of rule {id}");
        }
        let mut log = connected(Lang::En);
        log.tab = Tab::Log;
        let mut h = harness(BIG, log);
        h.run_steps(3);
        // A log Block button is named with the app it would block.
        assert!(h.query_all_by_label_contains("Block C:").count() > 0);
    }

    #[test]
    fn buttons_stay_off_until_the_state_after_a_command_arrives() {
        let mut a = connected(Lang::En);
        assert!(a.can_act());
        a.awaiting_state = Some(std::time::Instant::now());
        assert!(!a.idle() && !a.can_act(), "Done seen, state not yet");
        a.awaiting_state =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(SETTLE_SECS + 1));
        assert!(
            a.idle(),
            "a state that never comes must not lock the buttons"
        );
        a.awaiting_state = None;
        a.link = Link::Down("gone".into());
        assert!(
            a.idle() && !a.can_act(),
            "no row actions while disconnected"
        );
    }

    #[test]
    fn closing_right_after_enabling_allow_list_is_still_asked() {
        let mut a = connected(Lang::En);
        assert!(!a.allow_list_may_be_counting());
        a.send(Cmd::SetMode {
            mode: Mode::AllowList,
            confirm: true,
        });
        assert!(
            a.allow_list_may_be_counting(),
            "command sent, countdown unknown"
        );
        a.in_flight.set(0);
        a.enabling.set(false);
        assert!(!a.allow_list_may_be_counting());
    }

    #[test]
    fn the_close_question_offers_both_ways_out() {
        let mut a = connected(Lang::En);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 40));
        a.close_open = true;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(h.query_by_label("Close anyway").is_some());
        assert!(h.query_by_label("Keep the window open").is_some());
    }

    #[test]
    fn the_window_state_reaches_the_worker_flag() {
        let a = app(Lang::En);
        assert!(!a.idle.load(Ordering::Relaxed));
        a.set_idle(true);
        assert!(a.idle.load(Ordering::Relaxed));
        a.set_idle(false);
        assert!(!a.idle.load(Ordering::Relaxed));
    }

    #[test]
    fn digits_are_those_of_the_written_number() {
        for n in [0, 1, 9, 10, 99, 100, 12_345, u64::MAX] {
            assert_eq!(digits(n), n.to_string().len(), "{n}");
        }
    }

    #[test]
    fn a_hidden_window_nudges_the_worker_once_and_not_in_every_pass() {
        use eframe::App as _;
        let (worker, _tx, cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        let mut h = harness(BIG, a);
        let ctx = h.ctx.clone();
        let mut frame = eframe::Frame::_new_kittest();
        // Hidden behind the icon, but not minimised as egui sees it: the two answers differ.
        for (hidden, nudges) in [(false, 0), (true, 1), (false, 1)] {
            h.state_mut().hidden = hidden;
            for _ in 0..3 {
                h.state_mut().logic(&ctx, &mut frame);
                h.run_steps(1);
            }
            assert_eq!(cmds.nudges(), nudges, "hidden: {hidden}");
            assert_eq!(h.state().idle.load(Ordering::Relaxed), hidden);
            assert_eq!(h.state().in_flight.get(), 0, "a nudge is not waited for");
        }
        h.state_mut().tab = Tab::Stats;
        h.run_steps(3);
        assert_eq!(cmds.nudges(), 1, "the statistics are wanted now");
    }

    #[test]
    fn rules_tab_fits_at_both_sizes() {
        for (n, size) in [("rules_big", BIG), ("rules_min", MIN)] {
            check(n, connected(Lang::En), size);
        }
    }

    #[test]
    fn log_tab_fits_at_both_sizes() {
        for (n, size) in [("log_big", BIG), ("log_min", MIN)] {
            let mut a = connected(Lang::En);
            a.tab = Tab::Log;
            check(n, a, size);
        }
    }

    #[test]
    fn vietnamese_screens_fit() {
        let mut a = connected(Lang::Vi);
        check("rules_vi", connected(Lang::Vi), MIN);
        a.tab = Tab::Log;
        check("log_vi", a, MIN);
    }

    #[test]
    fn dialogs_and_states_render() {
        let mut a = connected(Lang::En);
        a.panic_open = true;
        check("dialog_panic", a, BIG);

        let mut a = connected(Lang::En);
        a.confirm_open = true;
        check("dialog_allow_list", a, BIG);

        let mut a = connected(Lang::Vi);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 40));
        a.close_open = true;
        check("dialog_close_vi", a, MIN);

        let mut a = connected(Lang::Vi);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 45));
        check("allow_list_pending_vi", a, MIN);

        let mut a = connected(Lang::En);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 45));
        check("allow_list_pending", a, BIG);

        let mut a = app(Lang::En);
        a.link = Link::Down("service is not running (start netgate-service run, elevated)".into());
        check("disconnected", a, BIG);

        let mut a = app(Lang::Vi);
        a.link = Link::Down("access denied: run this from an elevated shell".into());
        check("disconnected_vi_min", a, MIN);
    }

    fn with_pin_problems(lang: Lang) -> App {
        let mut a = connected(lang);
        a.pin_problems = vec![
            PinProblem {
                id: 4,
                kind: PinKind::Changed,
                detail: "ab".repeat(32),
                still_allowed: true,
            },
            PinProblem {
                id: 2,
                kind: PinKind::Unreadable,
                detail: "The system cannot find the file specified.".into(),
                still_allowed: false,
            },
        ];
        a
    }

    #[test]
    fn pin_problems_fit_and_only_a_changed_file_can_be_trusted() {
        check("pin_problems", with_pin_problems(Lang::En), BIG);
        check("pin_problems_vi_min", with_pin_problems(Lang::Vi), MIN);
        let mut h = harness(BIG, with_pin_problems(Lang::En));
        h.run_steps(3);
        assert_eq!(h.query_all_by_label("Trust new file").count(), 1);
    }

    const TOOL: &str = r"C:\Tools\ngtest-new.exe";
    const HOST: &str = r"C:\Windows\System32\svchost.exe";
    const HIDDEN: &str = r"C:\Tools\ngtest-hidden.exe";

    fn program(path: &str) -> netgate_core::SeenProgram {
        netgate_core::SeenProgram {
            path: path.into(),
            first_seen: 1,
            last_seen: 2,
            blocked: 3,
            connected: 4,
            listens: true,
        }
    }

    /// A long path that none of the rules of `connected` names.
    fn long_new() -> String {
        long_path().replace("ngtest-long-path-app", "ngtest-long-new-app")
    }

    fn tracking(lang: Lang) -> App {
        let mut a = connected(lang);
        a.noticed = Some(ServiceApps {
            tracking: true,
            apps: vec![program(TOOL), program(HOST), program(&long_new())],
            ignored: vec![HIDDEN.into(), long_new()],
            evicted: 7,
        });
        a
    }

    /// A connected, tracking app whose commands and messages the test can see.
    fn wired() -> (App, std::sync::mpsc::Sender<Msg>, worker::Commands) {
        let (worker, tx, rx) = worker::detached();
        let mut a = tracking(Lang::En);
        a.worker = worker;
        (a, tx, rx)
    }

    /// Tall enough that the whole left panel is on screen, so rows can be clicked.
    const TALL: egui::Vec2 = egui::vec2(1100.0, 1800.0);

    fn press(h: &mut Harness<'static, App>, label: &str) {
        h.get_by_label(label).click_accesskit();
        h.run_steps(3);
    }

    /// Lets the next command through (the detached worker never answers).
    fn answered(h: &mut Harness<'static, App>) {
        h.state_mut().in_flight.set(0);
        h.run_steps(2);
    }

    fn dialog(lang: Lang, path: &str) -> App {
        let mut a = connected(lang);
        a.mode = Some(Mode::AllowList);
        a.blocked_dialog = Some(Some(Blocked {
            path: path.into(),
            remote: Some("2001:db8::1".parse().unwrap()),
            remote_port: 443,
        }));
        a
    }

    #[test]
    fn the_blocked_dialog_and_the_icon_boxes_fit_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                let p = format!(r"C:\Tools\{}\app.exe", "long folder name ".repeat(12));
                check(&format!("blocked_{lang:?}_{n}"), dialog(lang, &p), size);
                let mut a = connected(lang);
                a.tab = Tab::Log;
                a.tray_wanted = true;
                let mut h = harness(size, a);
                h.run_steps(3);
                for k in [Key::TrayCheck, Key::NotifyCheck] {
                    let r = h.get_by_label(tr(lang, k)).rect();
                    assert!(r.max.x <= size.x && r.max.y <= size.y, "{r:?}");
                }
            }
        }
    }

    #[test]
    fn allowing_a_blocked_program_takes_a_click_and_ends_by_itself() {
        let (worker, _tx, cmds) = worker::detached();
        let mut a = dialog(Lang::En, r"C:\Tools\new.exe");
        a.worker = worker;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(cmds.try_recv().is_err());
        press(&mut h, "Allow outbound for 10 minutes");
        match cmds.try_recv() {
            Ok(Cmd::Add(r)) => {
                assert_eq!(r.action, RuleAction::Allow);
                assert_eq!(r.direction, Direction::Outbound);
                let left = r.expires_at.unwrap() - now_secs();
                assert!((590..=600).contains(&left), "{left}");
            }
            _ => panic!("no rule was sent"),
        }
        assert!(h.state().blocked_dialog.is_none());
    }

    #[test]
    fn no_allow_button_where_it_would_mislead() {
        let label = "Allow outbound for 10 minutes";
        let mut block_list = dialog(Lang::En, r"C:\Tools\new.exe");
        block_list.mode = Some(Mode::BlockList);
        for a in [
            block_list,
            dialog(Lang::En, r"C:\Windows\System32\svchost.exe"),
            dialog(Lang::En, "C:\\Tools\\a\u{202e}.exe"),
            // Has a rule already.
            dialog(Lang::En, r"C:\Tools\ngtest-curl.exe"),
        ] {
            let mut h = harness(BIG, a);
            h.run_steps(3);
            assert!(h.query_by_label(label).is_none());
        }
    }

    #[test]
    fn a_later_blocked_program_is_offered_without_changing_the_target() {
        let (worker, _tx, cmds) = worker::detached();
        let mut a = dialog(Lang::En, r"C:\Tools\first.exe");
        a.worker = worker;
        a.last_blocked = Some(Blocked {
            path: r"C:\Tools\second.exe".into(),
            remote: None,
            remote_port: 0,
        });
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Show it");
        assert!(cmds.try_recv().is_err());
        let shown = h.state().blocked_dialog.clone().flatten().unwrap();
        assert_eq!(shown.path, r"C:\Tools\second.exe");
        assert!(h.query_by_label("Show it").is_none());
    }

    #[test]
    fn the_window_is_hidden_only_while_the_icon_is_there() {
        let mut a = connected(Lang::En);
        let ctx = egui::Context::default();
        a.hide_when_minimised(&ctx, true);
        assert!(!a.hidden);
        a.icon_state(&ctx, true);
        a.hide_when_minimised(&ctx, true);
        assert!(a.hidden);
        // Explorer lost the icon: the window comes back and stays.
        a.icon_state(&ctx, false);
        assert!(!a.hidden && a.icon_missing && a.notice.is_none());
        a.hide_when_minimised(&ctx, false);
        a.hide_when_minimised(&ctx, true);
        assert!(!a.hidden);
        // Shown again, it is not hidden before it has been seen restored.
        a.icon_state(&ctx, true);
        a.hide_when_minimised(&ctx, true);
        a.tray_event(&ctx, TrayEvent::Open);
        a.hide_when_minimised(&ctx, true);
        assert!(!a.hidden);
    }

    #[test]
    fn without_the_icon_a_blocked_program_is_only_remembered() {
        let (worker, tx, _cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        tx.send(Msg::Events(vec![netgate_core::LoggedEvent {
            seq: 1,
            event: netgate_core::NetEvent {
                time: now_secs(),
                kind: EventKind::Drop,
                app: Some(r"C:\Tools\new.exe".into()),
                protocol: 6,
                remote: None,
                remote_port: 443,
                local_port: 0,
                filter_id: None,
            },
            cause: Some(netgate_core::Cause::NoRule),
        }]))
        .unwrap();
        a.drain();
        assert_eq!(a.last_blocked.as_ref().unwrap().path, r"C:\Tools\new.exe");
        assert!(a.blocked_dialog.is_none() && a.tray.is_none() && !a.hidden);
    }

    #[test]
    fn the_program_list_fits_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN), ("tall", TALL)] {
                check(&format!("apps_{lang:?}_{n}"), tracking(lang), size);
                let mut off = tracking(lang);
                off.noticed = Some(ServiceApps::default());
                check(&format!("apps_off_{lang:?}_{n}"), off, size);
                let mut dialog = tracking(lang);
                dialog.confirm_open = true;
                check(&format!("apps_dialog_{lang:?}_{n}"), dialog, size);
            }
        }
    }

    #[test]
    fn long_paths_do_not_push_the_left_panel_sideways() {
        let mut h = harness(BIG, tracking(Lang::Vi));
        h.run_steps(3);
        press(&mut h, "Chương trình đã bỏ qua (2)");
        h.run_steps(20);
        let long = long_new();
        for verb in ["Cho phép", "Chặn", "Bỏ qua", "Thôi bỏ qua"] {
            let r = h.get_by_label(&format!("{verb} {long}")).rect();
            // The left panel is about a third of the window.
            assert!(r.min.x >= 0.0 && r.max.x < 420.0, "{verb}: {r:?}");
        }
        let r = h
            .get_by_label("Theo dõi chương trình chưa có luật (dịch vụ lưu lại)")
            .rect();
        assert!(r.max.x < 420.0, "{r:?}");
    }

    #[test]
    fn rows_offer_their_own_buttons_and_no_allow_for_the_service_host() {
        let mut h = harness(TALL, tracking(Lang::En));
        h.run_steps(3);
        for path in [TOOL, HOST] {
            assert!(h.query_by_label(&format!("Block {path}")).is_some());
            assert!(h.query_by_label(&format!("Ignore {path}")).is_some());
        }
        assert!(h.query_by_label(&format!("Allow {TOOL}")).is_some());
        assert!(h.query_by_label(&format!("Allow {HOST}")).is_none());
        assert!(h.query_by_label("No Allow here").is_some());
        assert!(h.query_by_label("Clear list").is_some());
        // Ignored programs sit behind a closed header.
        assert!(h.query_by_label(&format!("Un-ignore {HIDDEN}")).is_none());
        assert!(h.query_by_label("Ignored programs (2)").is_some());
    }

    #[test]
    fn allow_takes_two_clicks_on_the_same_program_and_pins_only_when_asked() {
        let (a, _tx, cmds) = wired();
        let long = long_new();
        assert!(!a.allow_pinned, "unticked by default");
        let mut h = harness(TALL, a);
        h.run_steps(3);
        assert!(cmds.try_recv().is_err(), "nothing happens by itself");
        press(&mut h, &format!("Allow {TOOL}"));
        assert!(cmds.try_recv().is_err(), "one click only arms");
        // A click on another program arms that one instead.
        press(&mut h, &format!("Allow {long}"));
        assert!(cmds.try_recv().is_err());
        press(&mut h, &format!("Allow {TOOL}"));
        assert!(cmds.try_recv().is_err());
        press(&mut h, &format!("Sure? {TOOL}"));
        match cmds.try_recv() {
            Ok(Cmd::Add(r)) => {
                assert_eq!(r.app, netgate_core::AppId::Exe(TOOL.into()));
                assert_eq!(r.action, RuleAction::Allow);
                assert_eq!(r.direction, Direction::Outbound);
                assert_eq!(r.expires_at, None);
            }
            _ => panic!("expected an unpinned allow rule"),
        }
        assert!(cmds.try_recv().is_err());
        answered(&mut h);
        press(&mut h, "Pin the file content when allowing");
        press(&mut h, &format!("Allow {TOOL}"));
        press(&mut h, &format!("Sure? {TOOL}"));
        assert!(matches!(cmds.try_recv(), Ok(Cmd::AddPinned(r)) if r.action == RuleAction::Allow));
    }

    #[test]
    fn the_other_list_buttons_send_their_command() {
        let (a, _tx, cmds) = wired();
        let mut h = harness(TALL, a);
        h.run_steps(3);
        press(&mut h, &format!("Block {HOST}"));
        assert!(matches!(cmds.try_recv(), Ok(Cmd::Add(r)) if r.action == RuleAction::Block));
        answered(&mut h);
        press(&mut h, &format!("Ignore {TOOL}"));
        assert!(matches!(cmds.try_recv(), Ok(Cmd::AppsIgnore(p)) if p == TOOL));
        answered(&mut h);
        press(&mut h, "Clear list");
        assert!(matches!(cmds.try_recv(), Ok(Cmd::AppsClear)));
        answered(&mut h);
        press(&mut h, "Ignored programs (2)");
        h.run_steps(20);
        press(&mut h, &format!("Un-ignore {HIDDEN}"));
        assert!(matches!(cmds.try_recv(), Ok(Cmd::AppsUnignore(p)) if p == HIDDEN));
        answered(&mut h);
        press(
            &mut h,
            "Track programs without a rule (kept by the service)",
        );
        assert!(matches!(cmds.try_recv(), Ok(Cmd::AppsTrack(false))));
        assert!(
            h.state().noticed.as_ref().is_some_and(|n| n.tracking),
            "the box follows the service"
        );
    }

    #[test]
    fn list_buttons_are_off_while_a_command_is_pending() {
        let a = tracking(Lang::En);
        a.in_flight.set(1);
        let mut h = harness(TALL, a);
        h.run_steps(3);
        for label in [
            format!("Allow {TOOL}"),
            format!("Block {TOOL}"),
            format!("Ignore {TOOL}"),
            "Clear list".to_string(),
            "Track programs without a rule (kept by the service)".to_string(),
        ] {
            assert!(
                h.get_by_label(&label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
    }

    #[test]
    fn the_service_list_follows_the_link_and_the_rules() {
        let (mut a, tx, _cmds) = wired();
        a.pending_allow = Some((TOOL.into(), std::time::Instant::now()));
        let mut decided = a.rules.clone();
        decided.push(rule(9, TOOL, RuleAction::Block, None));
        tx.send(Msg::State {
            mode: Mode::BlockList,
            rules: decided,
            pending_secs: None,
            warning: None,
            pin_problems: Vec::new(),
            disabled_groups: Vec::new(),
            switched_off: Vec::new(),
            log_file: Some(false),
        })
        .unwrap();
        a.drain();
        assert_eq!(a.noticed_without_rule(), Some(2), "a decided program goes");
        tx.send(Msg::Link(Err("gone".into()))).unwrap();
        a.drain();
        assert!(a.noticed.is_none() && a.pending_allow.is_none());
    }

    #[test]
    fn without_tracking_the_events_list_stays() {
        let seen = |a: &mut App| {
            a.seen.record(&netgate_core::LoggedEvent {
                seq: 1,
                event: netgate_core::NetEvent {
                    time: 1,
                    kind: EventKind::Drop,
                    app: Some(HIDDEN.into()),
                    protocol: 6,
                    remote: None,
                    remote_port: 443,
                    local_port: 0,
                    filter_id: None,
                },
                cause: None,
            });
        };
        // Switched off, and a service that has no list at all (no switch then).
        for (noticed, switches) in [(Some(ServiceApps::default()), 1), (None, 0)] {
            let mut a = connected(Lang::En);
            a.noticed = noticed;
            seen(&mut a);
            let mut h = harness(TALL, a);
            h.run_steps(3);
            assert_eq!(
                h.query_all_by_label("Track programs without a rule (kept by the service)")
                    .count(),
                switches
            );
            assert!(h.query_by_label(&format!("Block {HIDDEN}")).is_some());
            assert!(h.query_by_label("Clear list").is_none());
        }
    }

    #[test]
    fn the_allow_list_question_counts_noticed_programs() {
        const LINE: &str =
            "3 noticed programs have no allow or block rule. The list may be incomplete.";
        let mut off = tracking(Lang::En);
        off.noticed.as_mut().expect("list").tracking = false;
        let mut empty = tracking(Lang::En);
        empty.noticed.as_mut().expect("list").apps.clear();
        for (mut a, shown) in [(tracking(Lang::En), true), (off, false), (empty, false)] {
            a.confirm_open = true;
            let mut h = harness(BIG, a);
            h.run_steps(3);
            assert_eq!(h.query_by_label(LINE).is_some(), shown);
            assert_eq!(
                h.query_all_by_label_contains("noticed programs have")
                    .count(),
                usize::from(shown)
            );
        }
    }

    #[test]
    fn a_look_alike_path_is_spelled_out_and_offers_no_allow_button() {
        let fake = "C:\\Program\u{200b} Files\\chrome.exe";
        let mut a = connected(Lang::En);
        a.noticed = Some(ServiceApps {
            tracking: true,
            apps: vec![program(fake)],
            ignored: vec![],
            evicted: 0,
        });
        let mut h = harness(egui::vec2(1100.0, 1400.0), a);
        h.run_steps(3);
        let shown = safe_path(fake);
        assert_eq!(h.query_all_by_label(&format!("Block {shown}")).count(), 1);
        assert_eq!(h.query_all_by_label(&format!("Allow {shown}")).count(), 0);
    }

    const CURL: &str = r"C:\Tools\ngtest-curl.exe";
    const LONG_GROUP: &str = "a-very-long-group-name-a-very-long-group-name-a-very-long-group1";

    fn weekdays() -> netgate_core::Schedule {
        netgate_core::Schedule {
            days: 0b001_1111,
            start: 8 * 60,
            end: 17 * 60,
            utc_offset: 420,
        }
    }

    /// Rules 1 and 2 are in a switched-off group, rule 3 is outside its schedule, rule 4 is in a
    /// group with a very long name.
    fn grouped(lang: Lang) -> App {
        let mut a = connected(lang);
        a.rules[0].group = Some("games".into());
        a.rules[1].group = Some("Games".into());
        a.rules[2].schedule = Some(weekdays());
        a.rules[3].group = Some(LONG_GROUP.into());
        a.disabled_groups = vec!["games".into()];
        a.switched_off = vec![1, 2, 3];
        a
    }

    #[test]
    fn groups_and_switched_off_rules_fit_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                check(&format!("groups_{lang:?}_{n}"), grouped(lang), size);
                let mut both = grouped(lang);
                both.pin_problems = with_pin_problems(lang).pin_problems;
                check(&format!("groups_pins_{lang:?}_{n}"), both, size);
                let mut armed = grouped(lang);
                armed.pending_group_remove = Some((LONG_GROUP.into(), std::time::Instant::now()));
                check(&format!("groups_armed_{lang:?}_{n}"), armed, size);
            }
        }
    }

    #[test]
    fn the_rule_table_keeps_rows_below_pins_and_groups_in_the_smallest_window() {
        for pins in [false, true] {
            let mut a = grouped(Lang::Vi);
            if pins {
                a.pin_problems = with_pin_problems(Lang::Vi).pin_problems;
            }
            let mut h = harness(MIN, a);
            h.run_steps(3);
            let r = h.get_by_label(&format!("Xóa 1 {CURL}")).rect();
            assert!(r.max.y <= MIN.y, "the first rule row is off screen: {r:?}");
            // With little room the groups start closed; the header opens them.
            assert_eq!(h.query_by_label("Xóa nhóm games").is_some(), !pins);
            if pins {
                press(&mut h, "Nhóm luật (2)");
                h.run_steps(20);
                assert!(h.query_by_label("Xóa nhóm games").is_some());
            }
        }
    }

    #[test]
    fn switched_off_rules_are_marked() {
        for (lang, mark) in [(Lang::En, "[off]"), (Lang::Vi, "[tắt]")] {
            let mut h = harness(BIG, grouped(lang));
            h.run_steps(3);
            assert_eq!(h.query_all_by_label_contains(mark).count(), 3);
            assert!(h.query_by_label(&format!("{mark} {CURL}")).is_some());
        }
        let mut h = harness(BIG, connected(Lang::En));
        h.run_steps(3);
        assert_eq!(h.query_all_by_label_contains("[off]").count(), 0);
    }

    #[test]
    fn hovering_a_switched_off_rule_says_why() {
        let mut h = harness(BIG, grouped(Lang::En));
        h.run_steps(3);
        // A pointer event of the headless harness only; the real mouse is not involved.
        h.get_by_label(&format!("[off] {CURL}")).hover();
        h.run_steps(20);
        assert!(h
            .query_by_label_contains("Off: the group games is switched off.")
            .is_some());
    }

    #[test]
    fn the_groups_part_needs_a_group() {
        let mut h = harness(BIG, connected(Lang::En));
        h.run_steps(3);
        assert_eq!(h.query_all_by_label_contains("Groups (").count(), 0);
        let mut h = harness(BIG, grouped(Lang::En));
        h.run_steps(3);
        assert!(h.query_by_label("Groups (2)").is_some());
        // The two spellings are one group.
        assert!(h.query_by_label("games (2 rule(s))").is_some());
        assert_eq!(h.query_all_by_label_contains("Group on: ").count(), 2);
        assert!(h.query_by_label("Remove group games").is_some());
        let mut h = harness(BIG, grouped(Lang::Vi));
        h.run_steps(3);
        assert!(h.query_by_label("Bật nhóm: games").is_some());
        assert!(h.query_by_label("Xóa nhóm games").is_some());
    }

    #[test]
    fn a_group_switch_sends_its_command_and_remove_takes_two_clicks() {
        let (worker, _tx, cmds) = worker::detached();
        let mut a = grouped(Lang::En);
        a.worker = worker;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Group on: games");
        assert!(matches!(
            cmds.try_recv(),
            Ok(Cmd::GroupSet { name, enabled: true }) if name == "games"
        ));
        answered(&mut h);
        press(&mut h, &format!("Group on: {LONG_GROUP}"));
        assert!(matches!(
            cmds.try_recv(),
            Ok(Cmd::GroupSet { name, enabled: false }) if name == LONG_GROUP
        ));
        answered(&mut h);
        press(&mut h, "Remove group games");
        assert!(cmds.try_recv().is_err(), "one click only arms");
        press(&mut h, "Sure? group games");
        assert!(matches!(cmds.try_recv(), Ok(Cmd::GroupRemove(n)) if n == "games"));
        assert!(cmds.try_recv().is_err());
    }

    #[test]
    fn group_buttons_are_off_while_a_command_is_pending() {
        let a = grouped(Lang::En);
        a.in_flight.set(1);
        let mut h = harness(BIG, a);
        h.run_steps(3);
        for label in ["Group on: games", "Remove group games"] {
            assert!(
                h.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
    }

    #[test]
    fn group_state_follows_the_service_and_goes_with_the_link() {
        let (worker, tx, _cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        let rules = grouped(Lang::En).rules;
        tx.send(Msg::State {
            mode: Mode::BlockList,
            rules,
            pending_secs: None,
            warning: None,
            pin_problems: Vec::new(),
            disabled_groups: vec!["games".into()],
            switched_off: vec![1, 2],
            log_file: Some(false),
        })
        .unwrap();
        a.drain();
        assert_eq!(a.disabled_groups, ["games"]);
        assert_eq!(a.switched_off, [1, 2]);
        a.pending_group_remove = Some(("games".into(), std::time::Instant::now()));
        tx.send(Msg::Link(Err("gone".into()))).unwrap();
        a.drain();
        assert!(a.disabled_groups.is_empty() && a.switched_off.is_empty());
        assert!(a.pending_group_remove.is_none());
    }

    #[test]
    fn the_form_sends_group_and_schedule_and_is_cleared_when_accepted() {
        let (worker, tx, cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        a.exe = r"C:\Tools\ngtest-new.exe".into();
        a.group = " games ".into();
        a.schedule = ScheduleForm {
            on: true,
            days: 0b111_1111,
            start: "08:00".into(),
            end: "17:30".into(),
        };
        let mut h = harness(TALL, a);
        h.run_steps(3);
        // Closed by default; the header says that a schedule is on.
        assert!(h.query_by_label("Only during these hours").is_none());
        press(&mut h, "Schedule (on)");
        h.run_steps(20);
        assert!(h.query_by_label("Only during these hours").is_some());
        let offset = model::offset_minutes(local_utc_offset_secs());
        assert!(h
            .query_by_label_contains(&model::offset_label(offset))
            .is_some());
        press(&mut h, "Sun");
        press(&mut h, "Block this app");
        match cmds.try_recv() {
            Ok(Cmd::Add(r)) => {
                assert_eq!(r.group.as_deref(), Some("games"));
                assert_eq!(
                    r.schedule,
                    Some(netgate_core::Schedule {
                        days: 0b011_1111,
                        start: 480,
                        end: 1050,
                        utc_offset: offset,
                    })
                );
            }
            _ => panic!("expected an add command"),
        }
        tx.send(Msg::Done(Ok("rule 5 added".into()))).unwrap();
        h.run_steps(3);
        assert!(h.state().group.is_empty());
        assert_eq!(h.state().schedule, ScheduleForm::default());
    }

    #[test]
    fn a_bad_group_or_schedule_is_reported_and_nothing_is_sent() {
        for (group, start, key) in [
            ("two words", "08:00", Key::ErrGroupInvalid),
            ("", "8h", Key::ErrScheduleTime),
            ("", "17:30", Key::ErrScheduleEmpty),
        ] {
            let (worker, _tx, cmds) = worker::detached();
            let mut a = connected(Lang::En);
            a.worker = worker;
            a.exe = r"C:\Tools\ngtest-new.exe".into();
            a.group = group.into();
            a.schedule = ScheduleForm {
                on: true,
                days: 1,
                start: start.into(),
                end: "17:30".into(),
            };
            a.submit_rule();
            assert_eq!(a.notice, Some(Notice::Invalid(key)));
            assert!(cmds.try_recv().is_err());
            assert!(a.schedule.on, "the form keeps what was typed");
        }
    }

    #[test]
    fn the_open_schedule_part_fits_in_both_languages_and_sizes() {
        for (lang, title) in [(Lang::En, "Schedule (on)"), (Lang::Vi, "Lịch (đang bật)")] {
            for (n, size) in [("big", BIG), ("min", MIN), ("tall", TALL)] {
                let mut a = grouped(lang);
                a.schedule.on = true;
                let mut h = harness(size, a);
                h.run_steps(3);
                h.get_by_label(title).click_accesskit();
                h.run_steps(20);
                for key in model::DAY_KEYS {
                    let r = h.get_by_label(tr(lang, key)).rect();
                    // Inside the left panel.
                    assert!(r.min.x >= 0.0 && r.max.x < 420.0, "{n} {key:?}: {r:?}");
                }
                snapshot(&mut h, &format!("schedule_{lang:?}_{n}"));
            }
        }
    }

    const LONG_LIST: &str = "bl.a-very-long-blocklist-name-a-very-long-blocklist-name-a-very1";

    fn entries(n: usize) -> Vec<netgate_core::AddrSpec> {
        (0..n)
            .map(|i| {
                format!("2001:db8:85a3:1234:5678:8a2e:370:{:x}", i + 1)
                    .parse()
                    .expect("address")
            })
            .collect()
    }

    /// The four program rules, a big list, a switched-off list with a long name and one rule for
    /// every application that belongs to no list.
    fn blocklists(lang: Lang) -> App {
        let mut a = connected(lang);
        let mut rules = netgate_core::blocklist::rules_for("bl.ads", &entries(10_000));
        rules.extend(netgate_core::blocklist::rules_for(LONG_LIST, &entries(1)));
        let mut single = netgate_core::blocklist::rules_for("bl.tmp", &entries(64)).remove(0);
        single.group = None;
        rules.push(single);
        for (id, r) in (5u64..).zip(&mut rules) {
            r.id = id;
        }
        a.rules.extend(rules);
        a.disabled_groups = vec![LONG_LIST.into()];
        a
    }

    /// 4 program rules, 157 + 1 list rules and the single one.
    const ALL_RULES: usize = 4 + 157 + 1 + 1;
    const SINGLE_ID: u64 = 163;

    #[test]
    fn blocklists_fit_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                check(&format!("blocklists_{lang:?}_{n}"), blocklists(lang), size);
                let mut armed = blocklists(lang);
                armed.pending_group_remove = Some((LONG_LIST.into(), std::time::Instant::now()));
                check(&format!("blocklists_armed_{lang:?}_{n}"), armed, size);
                let mut only = blocklists(lang);
                only.rules.retain(model::only_in_groups);
                check(&format!("blocklists_only_{lang:?}_{n}"), only, size);
                let mut panic = blocklists(lang);
                panic.panic_open = true;
                check(&format!("blocklists_panic_{lang:?}_{n}"), panic, size);
            }
        }
    }

    #[test]
    fn blocklist_rules_are_counted_in_the_groups_and_hidden_from_the_table() {
        for (lang, big, long, hidden, any, remove) in [
            (
                Lang::En,
                "Blocklist (10000 addresses): bl.ads".to_string(),
                format!("Blocklist (1 address): {LONG_LIST}"),
                "158 blocklist rule(s) hidden (see Groups). Update: netgate blocklist update",
                "Any application (64 addresses)",
                "Remove",
            ),
            (
                Lang::Vi,
                "Danh sách chặn (10000 địa chỉ): bl.ads".to_string(),
                format!("Danh sách chặn (1 địa chỉ): {LONG_LIST}"),
                "Ẩn 158 luật danh sách chặn (xem Nhóm). Cập nhật: netgate blocklist update",
                "Mọi ứng dụng (64 địa chỉ)",
                "Xóa",
            ),
        ] {
            for size in [BIG, MIN] {
                let mut h = harness(size, blocklists(lang));
                h.run_steps(3);
                assert!(h.query_by_label(&big).is_some(), "{big}");
                assert!(h.query_by_label(&long).is_some(), "{long}");
                assert!(h.query_by_label(hidden).is_some(), "{hidden}");
                // The rule outside a list is the only one for every application in the table
                // (the fifth row: below the fold of the smallest window).
                if size == BIG {
                    assert_eq!(h.query_all_by_label(any).count(), 1);
                    let single = format!("{remove} {SINGLE_ID} {any}");
                    assert!(h.get_by_label(&single).rect().max.x <= size.x);
                }
                assert!(h.query_by_label_contains(&format!("{remove} 5 ")).is_none());
                let r = h.get_by_label(&format!("{remove} 1 {CURL}")).rect();
                assert!(r.max.y <= size.y, "the first rule row is off screen: {r:?}");
            }
        }
        let mut h = harness(BIG, connected(Lang::En));
        h.run_steps(3);
        assert_eq!(h.query_all_by_label_contains("hidden (see").count(), 0);
        assert_eq!(h.query_all_by_label_contains("Blocklist (").count(), 0);
    }

    #[test]
    fn a_table_of_blocklist_rules_only_is_not_called_empty() {
        let mut a = blocklists(Lang::En);
        a.rules.retain(model::only_in_groups);
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(h.query_by_label_contains("158 blocklist rule(s)").is_some());
        assert!(h.query_by_label("No rules yet.").is_none());
        assert!(h.query_by_label("Application").is_none(), "no empty table");
    }

    #[test]
    fn the_panic_warning_counts_hidden_rules_too() {
        for lang in [Lang::En, Lang::Vi] {
            let mut a = blocklists(lang);
            assert_eq!(a.rules.len(), ALL_RULES);
            a.panic_open = true;
            let mut h = harness(BIG, a);
            h.run_steps(3);
            let warn = tr_fmt(lang, Key::PanicWarn, &[&ALL_RULES.to_string()]);
            assert!(h.query_by_label(&warn).is_some(), "{warn}");
        }
    }

    #[test]
    fn hovering_a_blocklist_shows_only_its_first_addresses() {
        for (lang, row, more) in [
            (
                Lang::En,
                "Blocklist (10000 addresses): bl.ads",
                "and 9992 more",
            ),
            (
                Lang::Vi,
                "Danh sách chặn (10000 địa chỉ): bl.ads",
                "và 9992 địa chỉ nữa",
            ),
        ] {
            let mut h = harness(BIG, blocklists(lang));
            h.run_steps(3);
            assert!(h.query_by_label_contains(more).is_none());
            // A pointer event of the headless harness only; the real mouse is not involved.
            h.get_by_label(row).hover();
            h.run_steps(20);
            let tip = h.get_by_label_contains(more);
            let text = tip
                .accesskit_node()
                .label()
                .or_else(|| tip.accesskit_node().value())
                .expect("tooltip text");
            assert_eq!(text.lines().count(), model::PREVIEW_ADDRS + 1, "{text}");
        }
    }

    #[test]
    fn hovering_a_rule_for_every_application_shows_its_first_addresses() {
        let mut h = harness(BIG, blocklists(Lang::En));
        h.run_steps(3);
        h.get_by_label("Any application (64 addresses)").hover();
        h.run_steps(20);
        assert!(h.query_by_label_contains("and 56 more").is_some());
    }

    #[test]
    fn a_blocklist_switches_and_is_removed_like_a_group() {
        let (worker, _tx, cmds) = worker::detached();
        let mut a = blocklists(Lang::En);
        a.worker = worker;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, "Group on: bl.ads");
        assert!(matches!(
            cmds.try_recv(),
            Ok(Cmd::GroupSet { name, enabled: false }) if name == "bl.ads"
        ));
        answered(&mut h);
        press(&mut h, "Remove group bl.ads");
        assert!(cmds.try_recv().is_err(), "one click only arms");
        press(&mut h, "Sure? group bl.ads");
        assert!(matches!(cmds.try_recv(), Ok(Cmd::GroupRemove(n)) if n == "bl.ads"));
        assert!(cmds.try_recv().is_err());
    }

    const FAKE: &str = "C:\\Program\u{200b} Files\\chrome.exe";

    fn app_stat(path: Option<&str>, blocked: u64, allowed: u64) -> netgate_core::AppStat {
        netgate_core::AppStat {
            app: path.map(String::from),
            blocked,
            by_netgate: blocked / 2,
            allowed,
            first_seen: 1,
            last_seen: now_secs(),
            last_remote: Some("2001:db8:85a3:1234:5678:8a2e:370:7334".parse().unwrap()),
            last_remote_port: 443,
            last_protocol: 6,
        }
    }

    fn with_stats(lang: Lang) -> App {
        let mut a = connected(lang);
        a.tab = Tab::Stats;
        let mut apps = vec![
            app_stat(Some(&long_path()), 1_234_567_890, 987_654_321),
            app_stat(Some(FAKE), 6, 0),
            app_stat(None, 4, 1),
            app_stat(Some(CURL), 0, 3),
        ];
        apps.extend((0..40).map(|i| app_stat(Some(&format!(r"C:\Tools\p{i}.exe")), 1, 0)));
        a.stats = Some(ServiceStats {
            since: now_secs() - 3 * 86_400,
            apps,
            missed: 12,
            evicted: 3,
        });
        a
    }

    #[test]
    fn statistics_fit_in_both_languages_and_sizes() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                check(&format!("stats_{lang:?}_{n}"), with_stats(lang), size);
                let mut empty = with_stats(lang);
                empty.stats = Some(ServiceStats::default());
                check(&format!("stats_empty_{lang:?}_{n}"), empty, size);
                let mut none = with_stats(lang);
                none.stats = None;
                check(&format!("stats_none_{lang:?}_{n}"), none, size);
                let mut h = harness(size, with_stats(lang));
                h.run_steps(3);
                // The last column and the first row stay inside the window.
                for label in [
                    tr(lang, Key::ColLastSeen),
                    tr(lang, Key::TabStats),
                    "ngtest-long-path-app.exe",
                ] {
                    let r = h.get_by_label(label).rect();
                    assert!(r.max.x <= size.x && r.max.y <= size.y, "{label}: {r:?}");
                }
            }
        }
    }

    #[test]
    fn statistics_show_the_notes_and_spell_out_a_look_alike_path() {
        let mut h = harness(BIG, with_stats(Lang::En));
        h.run_steps(3);
        for label in [
            "Counting since 3 d ago",
            "12 event(s) came too fast and were not counted.",
            "Too many programs: 3 were dropped from the counts.",
            tr(Lang::En, Key::StatsNote),
            "(no program)",
        ] {
            assert!(h.query_by_label(label).is_some(), "{label}");
        }
        let shown = safe_path(FAKE);
        assert!(h
            .query_by_label(model::file_name_of_shown(&shown))
            .is_some());
        assert_eq!(h.query_all_by_label_contains("\u{200b}").count(), 0);
        let mut a = with_stats(Lang::En);
        a.stats = Some(ServiceStats::default());
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(h.query_by_label("Nothing counted yet.").is_some());
        assert_eq!(h.query_all_by_label_contains("came too fast").count(), 0);
        assert_eq!(
            h.query_all_by_label_contains("Too many programs").count(),
            0
        );
    }

    #[test]
    fn statistics_clear_and_follow_the_link_and_the_tab() {
        let (worker, tx, cmds) = worker::detached();
        let mut a = with_stats(Lang::En);
        a.worker = worker;
        a.tab = Tab::Rules;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        assert!(!h.state().stats_shown.load(Ordering::Relaxed));
        press(&mut h, "Statistics");
        assert!(h.state().stats_shown.load(Ordering::Relaxed));
        press(&mut h, "Clear");
        assert!(matches!(cmds.try_recv(), Ok(Cmd::StatsClear)));
        assert!(h.get_by_label("Clear").accesskit_node().is_disabled());
        tx.send(Msg::LogReset).unwrap();
        h.run_steps(3);
        assert!(h.state().stats.is_none());
        tx.send(Msg::Stats(ServiceStats::default())).unwrap();
        h.run_steps(3);
        assert!(h.state().stats.is_some());
        tx.send(Msg::Link(Err("gone".into()))).unwrap();
        h.run_steps(3);
        assert!(h.state().stats.is_none());
        press(&mut h, "Log");
        assert!(!h.state().stats_shown.load(Ordering::Relaxed));
    }

    #[test]
    fn the_log_file_box_follows_the_service_and_needs_the_link() {
        const EN: &str = "Write connections to the log file";
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("big", BIG), ("min", MIN)] {
                let mut a = connected(lang);
                a.tab = Tab::Log;
                a.log_file = Some(true);
                check(&format!("log_file_{lang:?}_{n}"), a, size);
                let mut a = connected(lang);
                a.tab = Tab::Log;
                let mut h = harness(size, a);
                h.run_steps(3);
                let r = h.get_by_label(tr(lang, Key::LogFileCheck)).rect();
                assert!(r.max.x <= size.x && r.max.y <= size.y, "{r:?}");
            }
        }
        let (worker, tx, cmds) = worker::detached();
        let mut a = connected(Lang::En);
        a.worker = worker;
        a.tab = Tab::Log;
        a.log_file = Some(false);
        // Also offered while the log is empty.
        a.log.clear();
        let mut h = harness(BIG, a);
        h.run_steps(3);
        press(&mut h, EN);
        assert!(matches!(cmds.try_recv(), Ok(Cmd::LogFile(true))));
        assert_ne!(
            h.state().log_file,
            Some(true),
            "the box follows the service"
        );
        answered(&mut h);
        tx.send(Msg::State {
            mode: Mode::BlockList,
            rules: Vec::new(),
            pending_secs: None,
            warning: None,
            pin_problems: Vec::new(),
            disabled_groups: Vec::new(),
            switched_off: Vec::new(),
            log_file: Some(true),
        })
        .unwrap();
        h.run_steps(3);
        assert_eq!(h.state().log_file, Some(true));
        press(&mut h, EN);
        assert!(matches!(cmds.try_recv(), Ok(Cmd::LogFile(false))));
        answered(&mut h);
        tx.send(Msg::Link(Err("gone".into()))).unwrap();
        h.run_steps(3);
        assert_eq!(h.state().log_file, None);
        assert!(h.get_by_label(EN).accesskit_node().is_disabled());
    }

    #[test]
    fn hovering_a_dropped_row_says_why() {
        for (cause, why) in [
            (netgate_core::Cause::NoRule, "no rule allows it"),
            (netgate_core::Cause::Rule { id: 7 }, "rule 7"),
            (netgate_core::Cause::Other, "not a current netgate filter"),
        ] {
            let mut a = connected(Lang::En);
            a.tab = Tab::Log;
            a.log.clear();
            a.log.push(LogRow {
                seq: 1,
                time: "21:00:00".into(),
                kind: EventKind::Drop,
                app: CURL.into(),
                proto: "TCP".into(),
                remote: "10.0.0.5:80".into(),
                cause: Some(cause),
            });
            let mut h = harness(BIG, a);
            h.run_steps(3);
            assert!(h.query_by_label(why).is_none());
            // A pointer event of the headless harness only; the real mouse is not involved.
            h.get_by_label("Dropped").hover();
            h.run_steps(20);
            assert!(h.query_by_label(why).is_some(), "{why}");
        }
    }

    #[test]
    fn a_blocked_app_row_offers_no_second_block_button() {
        let mut a = connected(Lang::En);
        a.tab = Tab::Log;
        let mut h = harness(BIG, a);
        h.run_steps(3);
        // Rows of ngtest-curl.exe have a rule, so only the other known apps get a Block button.
        let blocks = h.query_all_by_label("Block").count();
        let has_rule = h.query_all_by_label("has a rule").count();
        assert!(
            blocks > 0 && has_rule > 0,
            "blocks={blocks} has_rule={has_rule}"
        );
    }

    #[test]
    fn the_layout_check_reports_a_dialog_that_does_not_fit_and_a_narrow_window() {
        let faults_at = |size: egui::Vec2, a: App| {
            let mut h = harness(size, a);
            h.run_steps(3);
            layout_faults(&h, size).join("\n")
        };
        let mut a = connected(Lang::En);
        a.panic_open = true;
        let low = faults_at(egui::vec2(820.0, 100.0), a);
        assert!(low.contains("of a dialog is not wholly visible"), "{low}");
        let narrow = faults_at(egui::vec2(420.0, 480.0), connected(Lang::En));
        assert!(narrow.contains("sideways"), "{narrow}");
    }

    /// Every screen and dialog, by name. The folders hold the password files of the lock scenes.
    fn scenes(lang: Lang) -> (Vec<(&'static str, App)>, Vec<lock::TestDir>) {
        let mut out = vec![("rules", connected(lang))];
        let tab = |tab| {
            let mut a = connected(lang);
            a.tab = tab;
            a
        };
        out.push(("log", tab(Tab::Log)));
        out.push(("stats", with_stats(lang)));

        let mut a = connected(lang);
        a.panic_open = true;
        out.push(("panic_dialog", a));
        let mut a = tracking(lang);
        a.confirm_open = true;
        out.push(("allow_list_dialog", a));
        let mut a = connected(lang);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 45));
        out.push(("allow_list_pending", a));
        let mut a = connected(lang);
        a.mode = Some(Mode::AllowList);
        a.pending = Some((std::time::Instant::now(), 40));
        a.close_open = true;
        out.push(("close_dialog", a));
        let mut a = app(lang);
        a.link = Link::Down("service is not running (start netgate-service run, elevated)".into());
        out.push(("disconnected", a));
        let mut a = grouped(lang);
        a.pin_problems = with_pin_problems(lang).pin_problems;
        a.warning = Some("a rule was not applied".into());
        out.push(("groups_and_pins", a));
        let mut a = grouped(lang);
        a.schedule.on = true;
        out.push(("schedule", a));
        out.push(("programs", tracking(lang)));
        out.push(("blocklists", blocklists(lang)));
        let p = format!(r"C:\Tools\{}\app.exe", "long folder name ".repeat(12));
        out.push(("blocked_dialog", dialog(lang, &p)));

        let mut dirs = Vec::new();
        let (mut a, dir) = locked(lang, &format!("scene-locked-{lang:?}-{}", unique()));
        a.unlock_error = Some(LockError::Wrong);
        out.push(("locked", a));
        let (_, open_dir) = locked(lang, &format!("scene-open-{lang:?}-{}", unique()));
        std::fs::remove_file(open_dir.file()).expect("remove");
        let mut l = Lock::open_for_test(open_dir.file());
        l.set("", "abcd", "abcd", true, Instant::now())
            .expect("set");
        let mut a = tab(Tab::Log);
        a.lock = l;
        a.lock_form = Some(lock::Form {
            current: String::new(),
            new: String::new(),
            repeat: String::new(),
            error: Some(LockError::Failed("Access is denied. (os error 5)".into())),
        });
        out.push(("lock_dialog", a));
        dirs.extend([dir, open_dir]);
        (out, dirs)
    }

    /// A number no other test of this run gets, for folder names.
    fn unique() -> u32 {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// Between the smallest and the default window, and a maximised full HD one.
    const MID: egui::Vec2 = egui::vec2(960.0, 600.0);
    const WIDE: egui::Vec2 = egui::vec2(1920.0, 1080.0);

    fn check_scenes(sizes: &[(&str, egui::Vec2)], theme: egui::Theme, scale: f32) {
        let mut faults = Vec::new();
        for lang in [Lang::En, Lang::Vi] {
            for &(n, size) in sizes {
                let (all, _dirs) = scenes(lang);
                for (scene, a) in all {
                    let name = format!("scene_{scene}_{lang:?}_{n}_{theme:?}_{scale}");
                    let mut h = styled_harness(size, theme, scale, a);
                    h.run_steps(3);
                    let found = layout_faults(&h, size);
                    faults.extend(found.into_iter().map(|f| format!("{name}: {f}")));
                    snapshot(&mut h, &name);
                }
            }
        }
        assert!(faults.is_empty(), "{}", faults.join("\n"));
    }

    #[test]
    fn every_scene_fits_at_every_width() {
        let sizes = [("min", MIN), ("mid", MID), ("big", BIG), ("wide", WIDE)];
        check_scenes(&sizes, egui::Theme::Dark, 1.0);
    }

    #[test]
    fn every_scene_fits_in_the_light_theme() {
        check_scenes(&[("min", MIN), ("big", BIG)], egui::Theme::Light, 1.0);
    }

    #[test]
    fn every_scene_fits_when_scaled_up() {
        check_scenes(&[("min", MIN), ("big", BIG)], egui::Theme::Dark, 1.5);
    }

    /// As much of everything as the window keeps: a full log, a full program list, hundreds of
    /// rules in many groups, long paths and huge counts.
    fn worst_case(lang: Lang) -> App {
        let mut a = connected(lang);
        let deep = |i: usize| long_path().replace("ngtest-long", &format!("ngtest-{i}"));
        a.rules = (0..400u64)
            .map(|i| {
                let mut r = rule(100_000 + i, &deep(i as usize), RuleAction::Block, None);
                r.group = Some(format!("{LONG_GROUP:.50}-{}", i % 40));
                r
            })
            .collect();
        for i in 0..model::MAX_ROWS as u64 {
            a.log.push(LogRow {
                seq: 1000 + i,
                time: "23:59:59".into(),
                kind: EventKind::Drop,
                app: deep(i as usize),
                proto: "ICMPv6".into(),
                remote: "[2001:db8:85a3:1234:5678:8a2e:370:7334]:65535".into(),
                cause: None,
            });
        }
        a.noticed = Some(ServiceApps {
            tracking: true,
            apps: (0..model::MAX_SEEN_APPS)
                .map(|i| program(&deep(1000 + i)))
                .collect(),
            ignored: (0..model::MAX_SEEN_APPS).map(|i| deep(2000 + i)).collect(),
            evicted: u64::MAX,
        });
        a.stats = Some(ServiceStats {
            since: 1,
            apps: (0..500)
                .map(|i| app_stat(Some(&deep(i)), u64::MAX / 2, u64::MAX / 2))
                .collect(),
            missed: u64::MAX,
            evicted: u64::MAX,
        });
        a
    }

    #[test]
    fn a_very_full_window_still_fits() {
        for lang in [Lang::En, Lang::Vi] {
            for (n, size) in [("min", MIN), ("big", BIG)] {
                for tab in [Tab::Rules, Tab::Log, Tab::Stats] {
                    let mut a = worst_case(lang);
                    let name = format!(
                        "full_{}_{lang:?}_{n}",
                        match tab {
                            Tab::Rules => "rules",
                            Tab::Log => "log",
                            Tab::Stats => "stats",
                        }
                    );
                    a.tab = tab;
                    check(&name, a, size);
                }
                let mut a = worst_case(lang);
                a.panic_open = true;
                check(&format!("full_panic_{lang:?}_{n}"), a, size);
                let mut a = worst_case(lang);
                a.confirm_open = true;
                check(&format!("full_allow_list_{lang:?}_{n}"), a, size);
            }
        }
    }
}
