//! Pure UI logic: no egui types, fully unit-testable. User-facing text comes from `i18n`.

use crate::i18n::{self, Key, Lang};
use netgate_core::blocklist::GROUP_PREFIX;
use netgate_core::{
    valid_group, AddrSpec, AppId, AppStat, Cause, Direction, EventKind, LoggedEvent, Rule,
    RuleAction, Schedule, ScheduleError, Scope, SeenProgram, ALL_DAYS,
};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

/// Most log rows kept in memory.
pub const MAX_ROWS: usize = 2000;
/// Most distinct apps remembered for the "new apps" panel.
pub const MAX_SEEN_APPS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRow {
    pub seq: u64,
    pub time: String,
    pub kind: EventKind,
    pub app: String,
    pub proto: String,
    pub remote: String,
    /// For a drop, what the service found out about it.
    pub cause: Option<Cause>,
}

/// `HH:MM:SS` for a unix timestamp shifted by `utc_offset_secs` (positive = east of UTC).
pub fn format_time(unix: u64, utc_offset_secs: i64) -> String {
    let local = i64::try_from(unix)
        .unwrap_or(i64::MAX)
        .saturating_add(utc_offset_secs);
    let s = local.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

/// UTC offset in seconds from Windows time-zone biases (minutes, `UTC = local + bias`).
/// `extra_bias_minutes` is the standard or daylight bias that currently applies.
pub fn offset_from_bias(bias_minutes: i32, extra_bias_minutes: i32) -> i64 {
    -(i64::from(bias_minutes) + i64::from(extra_bias_minutes)) * 60
}

pub fn proto_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        n => n.to_string(),
    }
}

/// Language-neutral name of an event kind (also matched by the log filter).
pub fn kind_label(k: EventKind) -> &'static str {
    match k {
        EventKind::Drop => "Drop",
        EventKind::Allow => "Allow",
    }
}

pub fn kind_key(k: EventKind) -> Key {
    match k {
        EventKind::Drop => Key::KindDrop,
        EventKind::Allow => Key::KindAllow,
    }
}

/// `address:port`, with `?` for an address that was not reported.
pub fn remote_label(remote: Option<IpAddr>, port: u16) -> String {
    remote.map_or_else(
        || format!("?:{port}"),
        |a| std::net::SocketAddr::new(a, port).to_string(),
    )
}

/// Why a connection was dropped, in a few words.
pub fn cause_label(cause: Cause, lang: Lang) -> String {
    match cause {
        Cause::NoRule => i18n::tr(lang, Key::CauseNoRule).into(),
        Cause::Rule { id } => i18n::tr_fmt(lang, Key::CauseRule, &[&id.to_string()]),
        Cause::Other => i18n::tr(lang, Key::CauseOther).into(),
    }
}

/// A moment of the service as a time of day, or as a number of days once it is a day old (a time
/// of day alone would then mislead).
pub fn format_seen(unix: u64, now: u64, utc_offset_secs: i64, lang: Lang) -> String {
    match now.saturating_sub(unix) / 86_400 {
        0 => format_time(unix, utc_offset_secs),
        days => i18n::tr_fmt(lang, Key::DaysAgo, &[&days.to_string()]),
    }
}

/// The service's counts per program (`Response::Stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceStats {
    /// When counting started (unix seconds).
    pub since: u64,
    /// In the service's order.
    pub apps: Vec<AppStat>,
    /// Events the service could not count.
    pub missed: u64,
    /// Programs dropped from the counts because there were too many.
    pub evicted: u64,
}

pub fn event_to_row(e: &LoggedEvent, utc_offset_secs: i64) -> LogRow {
    let x = &e.event;
    let remote = remote_label(x.remote, x.remote_port);
    LogRow {
        seq: e.seq,
        time: format_time(x.time, utc_offset_secs),
        kind: x.kind,
        app: x.app.clone().unwrap_or_else(|| "?".into()),
        proto: proto_name(x.protocol),
        remote,
        cause: e.cause.filter(|_| x.kind == EventKind::Drop),
    }
}

/// Case-insensitive substring filter over app, protocol, remote, time and kind (neutral and
/// localized name). Prepared once for a whole pass over the rows: the filter is trimmed and
/// lower-cased, and so are the names of each kind.
struct Matcher {
    needle: String,
    drop_names: (String, String),
    allow_names: (String, String),
}

impl Matcher {
    /// `None` for an empty filter, which keeps every row without allocating.
    fn new(filter: &str, lang: Lang) -> Option<Self> {
        let f = filter.trim();
        if f.is_empty() {
            return None;
        }
        let names = |k: EventKind| {
            (
                kind_label(k).to_lowercase(),
                i18n::tr(lang, kind_key(k)).to_lowercase(),
            )
        };
        Some(Self {
            needle: f.to_lowercase(),
            drop_names: names(EventKind::Drop),
            allow_names: names(EventKind::Allow),
        })
    }

    fn matches(&self, row: &LogRow) -> bool {
        let (neutral, localized) = match row.kind {
            EventKind::Drop => &self.drop_names,
            EventKind::Allow => &self.allow_names,
        };
        [
            row.app.as_str(),
            row.proto.as_str(),
            row.remote.as_str(),
            row.time.as_str(),
        ]
        .iter()
        .any(|s| contains_lowered(s, &self.needle))
            || neutral.contains(&self.needle)
            || localized.contains(&self.needle)
    }
}

/// Whether `hay` contains `needle` once both are lower-cased. `needle` must already be
/// lower-cased and non-empty. ASCII on both sides skips the allocation; anything else takes
/// the full Unicode path, so the result is the same as lowering `hay` first.
fn contains_lowered(hay: &str, needle: &str) -> bool {
    if hay.is_ascii() && needle.is_ascii() {
        hay.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        hay.to_lowercase().contains(needle)
    }
}

/// Bounded log with a pause switch: while paused, new rows wait and appear on resume.
#[derive(Debug, Default)]
pub struct LogBuffer {
    rows: VecDeque<LogRow>,
    pending: VecDeque<LogRow>,
    pub paused: bool,
}

impl LogBuffer {
    pub fn push(&mut self, row: LogRow) {
        let q = if self.paused {
            &mut self.pending
        } else {
            &mut self.rows
        };
        q.push_back(row);
        while q.len() > MAX_ROWS {
            q.pop_front();
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if !paused {
            while let Some(r) = self.pending.pop_front() {
                self.push(r);
            }
        }
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.pending.clear();
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Rows matching `filter`, newest first.
    pub fn filtered<'a>(&'a self, filter: &'a str, lang: Lang) -> impl Iterator<Item = &'a LogRow> {
        let matcher = Matcher::new(filter, lang);
        self.rows
            .iter()
            .rev()
            .filter(move |r| matcher.as_ref().is_none_or(|m| m.matches(r)))
    }
}

/// An app seen in connection events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenApp {
    pub path: String,
    pub drops: u32,
    pub allows: u32,
    pub last_time: u64,
}

/// Distinct apps seen in events (keyed case-insensitively, like Windows paths).
#[derive(Debug, Default)]
pub struct SeenApps {
    apps: BTreeMap<String, SeenApp>,
}

impl SeenApps {
    pub fn record(&mut self, e: &LoggedEvent) {
        let Some(path) = e.event.app.as_deref().filter(|p| !p.is_empty()) else {
            return;
        };
        let key = path.to_lowercase();
        if !self.apps.contains_key(&key) && self.apps.len() >= MAX_SEEN_APPS {
            // Full: make room by dropping the app seen longest ago, unless this event is older
            // than all of them. A long session keeps learning new apps.
            let oldest = self
                .apps
                .iter()
                .min_by_key(|(_, a)| a.last_time)
                .map(|(k, a)| (k.clone(), a.last_time));
            match oldest {
                Some((k, t)) if t <= e.event.time => {
                    self.apps.remove(&k);
                }
                _ => return,
            }
        }
        let a = self.apps.entry(key).or_insert_with(|| SeenApp {
            path: path.to_string(),
            drops: 0,
            allows: 0,
            last_time: 0,
        });
        match e.event.kind {
            EventKind::Drop => a.drops = a.drops.saturating_add(1),
            EventKind::Allow => a.allows = a.allows.saturating_add(1),
        }
        a.last_time = a.last_time.max(e.event.time);
    }

    pub fn clear(&mut self) {
        self.apps.clear();
    }

    /// Seen apps that have no exe rule yet, most recently seen first.
    pub fn without_rule(&self, rules: &[Rule]) -> Vec<SeenApp> {
        let ruled = ruled_exes(rules);
        let mut v: Vec<SeenApp> = self
            .apps
            .iter()
            .filter(|(k, _)| !ruled.contains(*k))
            .map(|(_, a)| a.clone())
            .collect();
        v.sort_by(|a, b| b.last_time.cmp(&a.last_time).then(a.path.cmp(&b.path)));
        v
    }
}

/// The service's list of programs without a rule (`Response::Apps`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceApps {
    /// The service is collecting them.
    pub tracking: bool,
    /// In the service's order.
    pub apps: Vec<SeenProgram>,
    pub ignored: Vec<String>,
    /// Programs dropped from the list because it was full.
    pub evicted: u64,
}

impl ServiceApps {
    /// Drops programs that an unexpired exe rule names. The service already does this; it matters
    /// when a rule list arrives without a fresh program list, so a decided row is not offered again.
    pub fn drop_ruled(&mut self, rules: &[Rule], now: u64) {
        let ruled: std::collections::HashSet<String> = rules
            .iter()
            .filter(|r| !r.is_expired(now))
            .filter_map(|r| match &r.app {
                AppId::Exe(p) => Some(p.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        self.apps
            .retain(|a| !ruled.contains(&a.path.to_ascii_lowercase()));
    }
}

/// The last component of a Windows path.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// [`file_name`] of a path already made safe to show: the `\u{..}` spellings contain no
/// separator of their own, a backslash followed by `u{` stays with the name.
pub fn file_name_of_shown(shown: &str) -> &str {
    let mut end = shown.len();
    while let Some(i) = shown[..end].rfind(['\\', '/']) {
        if shown[i + 1..].starts_with("u{") {
            end = i;
        } else {
            return &shown[i + 1..];
        }
    }
    shown
}

/// `svchost.exe` hosts many services at once: allowing the program would allow all of them.
pub fn is_service_host(path: &str) -> bool {
    file_name(path).eq_ignore_ascii_case("svchost.exe")
}

/// Remaining lifetime of a rule, in the given language.
pub fn format_remaining(expires_at: Option<u64>, now: u64, lang: Lang) -> String {
    match expires_at {
        None => i18n::tr(lang, Key::RemPermanent).into(),
        Some(t) if t <= now => i18n::tr(lang, Key::RemExpired).into(),
        Some(t) => i18n::tr_fmt(
            lang,
            Key::RemMinutes,
            &[&(t - now).div_ceil(60).to_string()],
        ),
    }
}

pub fn direction_label(d: Direction, lang: Lang) -> &'static str {
    i18n::tr(
        lang,
        match d {
            Direction::Outbound => Key::DirOut,
            Direction::Inbound => Key::DirIn,
            Direction::Both => Key::DirBoth,
        },
    )
}

pub fn action_label(a: RuleAction, lang: Lang) -> &'static str {
    i18n::tr(
        lang,
        match a {
            RuleAction::Block => Key::ActionBlock,
            RuleAction::Allow => Key::ActionAllow,
        },
    )
}

pub fn app_label(a: &AppId, lang: Lang) -> String {
    match a {
        AppId::Exe(p) => netgate_core::safe_path(p),
        AppId::Package(p) => i18n::tr_fmt(lang, Key::AppPackage, &[p]),
        AppId::Service(s) => i18n::tr_fmt(lang, Key::AppService, &[s]),
        AppId::Any => i18n::tr(lang, Key::AppAny).into(),
    }
}

/// [`app_label`] of a rule's program; a rule for every application also says how many addresses
/// it names (the addresses themselves are only shown as a short [`address_preview`]).
pub fn rule_label(rule: &Rule, lang: Lang) -> String {
    match rule.app {
        AppId::Any => i18n::tr_fmt(
            lang,
            Key::AppAnyCount,
            &[&address_count(rule.scope.remote_addr.len(), lang)],
        ),
        _ => app_label(&rule.app, lang),
    }
}

/// `1 address`, `5 addresses` (entries of a list: addresses, blocks and ranges).
pub fn address_count(n: usize, lang: Lang) -> String {
    if n == 1 {
        i18n::tr(lang, Key::AddressOne).into()
    } else {
        i18n::tr_fmt(lang, Key::AddressMany, &[&n.to_string()])
    }
}

/// Most addresses a hover text spells out.
pub const PREVIEW_ADDRS: usize = 8;

/// The first [`PREVIEW_ADDRS`] addresses, one per line, then how many more there are.
pub fn address_preview<'a>(addrs: impl Iterator<Item = &'a AddrSpec>, lang: Lang) -> String {
    let mut addrs = addrs;
    let mut lines: Vec<String> = addrs
        .by_ref()
        .take(PREVIEW_ADDRS)
        .map(ToString::to_string)
        .collect();
    let more = addrs.count();
    if more > 0 {
        lines.push(i18n::tr_fmt(lang, Key::AddressMore, &[&more.to_string()]));
    }
    lines.join("\n")
}

/// Whether a group is a blocklist, by its name (ignoring ASCII case, as groups are compared).
pub fn is_blocklist_name(name: &str) -> bool {
    name.get(..GROUP_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GROUP_PREFIX))
}

/// A rule of a blocklist: a list has many, so the rule table leaves them to the "Groups" part.
/// A rule for every application outside such a group stays in the table, where it can be removed.
pub fn only_in_groups(rule: &Rule) -> bool {
    rule.app == AppId::Any && rule.group.as_deref().is_some_and(is_blocklist_name)
}

/// The addresses of the rules for every application in the group `name`.
pub fn group_addresses<'a>(rules: &'a [Rule], name: &'a str) -> impl Iterator<Item = &'a AddrSpec> {
    rules
        .iter()
        .filter(move |r| {
            r.app == AppId::Any
                && r.group
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(name))
        })
        .flat_map(|r| &r.scope.remote_addr)
}

/// A message shown under the top bar. Resolved to text at draw time so a language switch applies at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Success text from the service (translated when known, otherwise shown as is).
    Info(String),
    /// Local validation error.
    Invalid(Key),
    /// Error text from the service or pipe client (translated when known).
    ServiceError(String),
}

impl Notice {
    pub fn is_error(&self) -> bool {
        !matches!(self, Notice::Info(_))
    }

    pub fn text(&self, lang: Lang) -> String {
        match self {
            Notice::Info(m) => i18n::describe_info(lang, m),
            Notice::Invalid(k) => i18n::tr(lang, *k).into(),
            Notice::ServiceError(m) => i18n::describe_error(lang, m),
        }
    }
}

/// Parses the optional minutes field. Empty means permanent.
pub fn parse_minutes(text: &str) -> Result<Option<u64>, Key> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<u64>() {
        Ok(0) | Err(_) => Err(Key::ErrMinutesInvalid),
        Ok(m) => Ok(Some(m)),
    }
}

/// Builds a block rule (exe, no scope).
pub fn block_rule(
    exe: &str,
    direction: Direction,
    minutes: Option<u64>,
    now: u64,
) -> Result<Rule, Key> {
    build_rule(exe, direction, RuleAction::Block, minutes, now)
}

/// Builds a rule the service accepts (exe, no scope). Allow rules only take effect in allow-list mode.
pub fn build_rule(
    exe: &str,
    direction: Direction,
    action: RuleAction,
    minutes: Option<u64>,
    now: u64,
) -> Result<Rule, Key> {
    let exe = exe.trim();
    if exe.is_empty() {
        return Err(Key::ErrExeEmpty);
    }
    let expires_at = match minutes {
        Some(m) => Some(Rule::expiry_after_minutes(now, m).ok_or(Key::ErrMinutesTooLarge)?),
        None => None,
    };
    Ok(Rule {
        id: 0,
        app: AppId::Exe(exe.to_string()),
        direction,
        action,
        scope: Scope::default(),
        expires_at,
        pin: None,
        group: None,
        schedule: None,
    })
}

/// The optional group field of the add-rule form. Empty means no group.
pub fn parse_group(text: &str) -> Result<Option<String>, Key> {
    let t = text.trim();
    if t.is_empty() {
        Ok(None)
    } else if valid_group(t) {
        Ok(Some(t.to_string()))
    } else {
        Err(Key::ErrGroupInvalid)
    }
}

/// The schedule part of the add-rule form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleForm {
    pub on: bool,
    /// Bit 0 = Monday, as in [`Schedule::days`].
    pub days: u8,
    pub start: String,
    pub end: String,
}

impl Default for ScheduleForm {
    fn default() -> Self {
        Self {
            on: false,
            days: ALL_DAYS,
            start: String::new(),
            end: String::new(),
        }
    }
}

impl ScheduleForm {
    /// The schedule to store in the rule, `None` when the box is not ticked.
    /// `utc_offset_secs` is the current offset of this PC; the rule keeps it.
    pub fn build(&self, utc_offset_secs: i64) -> Result<Option<Schedule>, Key> {
        if !self.on {
            return Ok(None);
        }
        let hours = format!("{}-{}", self.start, self.end);
        let (start, end) = Schedule::parse_hours(&hours).map_err(schedule_error_key)?;
        let schedule = Schedule {
            days: self.days,
            start,
            end,
            utc_offset: offset_minutes(utc_offset_secs),
        };
        schedule.validate().map_err(schedule_error_key)?;
        Ok(Some(schedule))
    }
}

fn schedule_error_key(e: ScheduleError) -> Key {
    match e {
        ScheduleError::Days => Key::ErrScheduleDays,
        ScheduleError::Time => Key::ErrScheduleTime,
        ScheduleError::Empty => Key::ErrScheduleEmpty,
        ScheduleError::Offset => Key::ErrScheduleOffset,
    }
}

/// Whole minutes of an offset; a value that does not fit becomes one `validate` refuses.
pub fn offset_minutes(utc_offset_secs: i64) -> i16 {
    i16::try_from(utc_offset_secs / 60).unwrap_or(i16::MAX)
}

/// `UTC+07:00`.
pub fn offset_label(minutes: i16) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let m = minutes.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", m / 60, m % 60)
}

/// Short names of the days, Monday first (the bit order of [`Schedule::days`]).
pub const DAY_KEYS: [Key; 7] = [
    Key::DayMon,
    Key::DayTue,
    Key::DayWed,
    Key::DayThu,
    Key::DayFri,
    Key::DaySat,
    Key::DaySun,
];

/// A schedule as one line of text in the given language, with its own offset from UTC.
pub fn schedule_label(s: &Schedule, lang: Lang) -> String {
    let days = if s.days == ALL_DAYS {
        i18n::tr(lang, Key::EveryDay).to_string()
    } else {
        DAY_KEYS
            .iter()
            .enumerate()
            .filter(|(i, _)| s.days & (1 << i) != 0)
            .map(|(_, k)| i18n::tr(lang, *k))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let clock = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
    let mut end = clock(s.end);
    if s.end <= s.start {
        end = i18n::tr_fmt(lang, Key::NextDay, &[&end]);
    }
    format!(
        "{days}, {}-{end}, {}",
        clock(s.start),
        offset_label(s.utc_offset)
    )
}

/// Whether `name` is one of the switched-off groups (compared as the service does).
fn is_off(name: &str, disabled_groups: &[String]) -> bool {
    disabled_groups.iter().any(|g| g.eq_ignore_ascii_case(name))
}

/// The hover lines of a rule about its group and schedule, and why it has no effect when the
/// service says it is `switched_off`. Empty for an ordinary rule.
pub fn rule_notes(
    rule: &Rule,
    disabled_groups: &[String],
    switched_off: bool,
    now: u64,
    lang: Lang,
) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(g) = &rule.group {
        notes.push(i18n::tr_fmt(lang, Key::HoverGroup, &[g]));
    }
    if let Some(s) = &rule.schedule {
        notes.push(i18n::tr_fmt(
            lang,
            Key::HoverSchedule,
            &[&schedule_label(s, lang)],
        ));
    }
    if !switched_off {
        return notes;
    }
    let group_off = rule.group.as_deref().filter(|g| is_off(g, disabled_groups));
    if let Some(g) = group_off {
        notes.push(i18n::tr_fmt(lang, Key::OffGroup, &[g]));
    }
    // With its group on, only the schedule can be the reason (the service's clock decides, so
    // this PC's view of the window is only asked when the group explains it already).
    let outside = rule
        .schedule
        .is_some_and(|s| group_off.is_none() || !s.active_at(now));
    if outside {
        notes.push(i18n::tr(lang, Key::OffSchedule).to_string());
    }
    if group_off.is_none() && !outside {
        notes.push(i18n::tr(lang, Key::OffOther).to_string());
    }
    notes
}

/// A group as listed in the "Groups" part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    /// The spelling of the first rule that names it.
    pub name: String,
    pub rules: usize,
    pub enabled: bool,
    /// Addresses named by its rules for every application.
    pub addresses: usize,
    /// Its rules that name one program (a blocklist normally has none).
    pub program_rules: usize,
}

/// The groups the rules name (ignoring ASCII case), sorted by name.
pub fn groups(rules: &[Rule], disabled_groups: &[String]) -> Vec<GroupInfo> {
    let mut found: BTreeMap<String, GroupInfo> = BTreeMap::new();
    // The lower-cased key of the previous rule's name, reused while the name repeats.
    let mut key = String::new();
    let mut key_of: Option<&str> = None;
    for rule in rules {
        let Some(name) = rule.group.as_deref() else {
            continue;
        };
        if key_of != Some(name) {
            key.clear();
            key.push_str(name);
            key.make_ascii_lowercase();
            key_of = Some(name);
        }
        if !found.contains_key(key.as_str()) {
            found.insert(
                key.clone(),
                GroupInfo {
                    name: name.to_string(),
                    rules: 0,
                    enabled: !is_off(name, disabled_groups),
                    addresses: 0,
                    program_rules: 0,
                },
            );
        }
        let g = found
            .get_mut(key.as_str())
            .expect("the group was inserted above");
        g.rules += 1;
        if rule.app == AppId::Any {
            g.addresses = g.addresses.saturating_add(rule.scope.remote_addr.len());
        } else {
            g.program_rules += 1;
        }
    }
    found.into_values().collect()
}

/// Lower-cased exe paths that already have a rule (for marking log rows).
pub fn ruled_exes(rules: &[Rule]) -> std::collections::HashSet<String> {
    rules
        .iter()
        .filter_map(|r| match &r.app {
            AppId::Exe(p) => Some(p.to_lowercase()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netgate_core::NetEvent;

    fn ev(seq: u64, app: Option<&str>, kind: EventKind, time: u64) -> LoggedEvent {
        LoggedEvent {
            seq,
            event: NetEvent {
                time,
                kind,
                app: app.map(String::from),
                protocol: 6,
                remote: Some("1.2.3.4".parse().unwrap()),
                remote_port: 443,
                local_port: 5000,
                filter_id: None,
            },
            cause: None,
        }
    }

    fn row_matches(row: &LogRow, filter: &str, lang: Lang) -> bool {
        Matcher::new(filter, lang).is_none_or(|m| m.matches(row))
    }

    fn rule_for(p: &str) -> Rule {
        block_rule(p, Direction::Outbound, None, 0).unwrap()
    }

    #[test]
    fn time_and_remaining() {
        assert_eq!(format_time(3661, 0), "01:01:01");
        assert_eq!(format_time(86_400 + 5, 0), "00:00:05");
        // UTC+7 crosses midnight forward, UTC-5 crosses it backward.
        assert_eq!(format_time(20 * 3600, 7 * 3600), "03:00:00");
        assert_eq!(format_time(3600, -5 * 3600), "20:00:00");
        assert_eq!(format_time(0, -1), "23:59:59");
        assert_eq!(format_time(u64::MAX, 3600).len(), 8);
        // Vietnam: bias -420; US Pacific: bias 480 standard, -60 daylight.
        assert_eq!(offset_from_bias(-420, 0), 7 * 3600);
        assert_eq!(offset_from_bias(480, 0), -8 * 3600);
        assert_eq!(offset_from_bias(480, -60), -7 * 3600);
        assert_eq!(format_remaining(None, 10, Lang::Vi), "vĩnh viễn");
        assert_eq!(format_remaining(Some(10), 10, Lang::Vi), "đã hết hạn");
        assert_eq!(format_remaining(Some(70), 10, Lang::Vi), "còn 1 phút");
        assert_eq!(format_remaining(Some(71), 10, Lang::Vi), "còn 2 phút");
        assert_eq!(format_remaining(None, 10, Lang::En), "permanent");
        assert_eq!(format_remaining(Some(10), 10, Lang::En), "expired");
        assert_eq!(format_remaining(Some(71), 10, Lang::En), "2 min left");
    }

    #[test]
    fn causes_and_moments_read_in_both_languages() {
        let mut e = ev(1, None, EventKind::Drop, 0);
        e.cause = Some(Cause::Rule { id: 4 });
        assert_eq!(event_to_row(&e, 0).cause, Some(Cause::Rule { id: 4 }));
        e.event.kind = EventKind::Allow;
        assert_eq!(event_to_row(&e, 0).cause, None, "only a drop has a cause");
        assert_eq!(cause_label(Cause::NoRule, Lang::En), "no rule allows it");
        assert_eq!(cause_label(Cause::Rule { id: 4 }, Lang::En), "rule 4");
        assert_eq!(
            cause_label(Cause::Other, Lang::En),
            "not a current netgate filter"
        );
        assert_eq!(cause_label(Cause::Rule { id: 4 }, Lang::Vi), "luật 4");
        assert_eq!(format_seen(60, 100, 0, Lang::En), "00:01:00");
        // A clock behind the service's does not underflow.
        assert_eq!(format_seen(60, 0, 0, Lang::En), "00:01:00");
        assert_eq!(format_seen(60, 60 + 2 * 86_400, 0, Lang::En), "2 d ago");
        assert_eq!(format_seen(60, 60 + 86_400, 0, Lang::Vi), "1 ngày trước");
    }

    #[test]
    fn row_formatting() {
        let r = event_to_row(&ev(7, Some("C:\\a.exe"), EventKind::Drop, 60), 0);
        assert_eq!(r.seq, 7);
        assert_eq!(r.time, "00:01:00");
        assert_eq!(
            event_to_row(&ev(8, None, EventKind::Drop, 60), 3600).time,
            "01:01:00"
        );
        assert_eq!(r.proto, "TCP");
        assert_eq!(r.remote, "1.2.3.4:443");
        assert_eq!(r.app, "C:\\a.exe");
        let mut e = ev(1, None, EventKind::Allow, 0);
        e.event.remote = None;
        e.event.protocol = 99;
        let r = event_to_row(&e, 0);
        assert_eq!(
            (r.app.as_str(), r.proto.as_str(), r.remote.as_str()),
            ("?", "99", "?:443")
        );
    }

    const L: Lang = Lang::En;

    #[test]
    fn filtering() {
        let r = event_to_row(&ev(1, Some("C:\\Tools\\Curl.exe"), EventKind::Drop, 0), 0);
        assert!(row_matches(&r, "", L));
        assert!(row_matches(&r, "  ", L));
        assert!(row_matches(&r, "curl", L));
        assert!(row_matches(&r, "DROP", L));
        assert!(row_matches(&r, "1.2.3", L));
        assert!(row_matches(&r, "tcp", L));
        assert!(!row_matches(&r, "firefox", L));
        assert!(!row_matches(&r, "allow", L));
        // The localized kind name matches too, but only in that language.
        assert!(row_matches(&r, "chặn", Lang::Vi));
        assert!(!row_matches(&r, "chặn", Lang::En));
    }

    #[test]
    fn buffer_is_bounded_and_pauses() {
        let mut b = LogBuffer::default();
        for i in 0..(MAX_ROWS as u64 + 50) {
            b.push(event_to_row(&ev(i, Some("a"), EventKind::Drop, 0), 0));
        }
        assert_eq!(b.len(), MAX_ROWS);
        assert_eq!(
            b.filtered("", Lang::En).next().map(|r| r.seq),
            Some(MAX_ROWS as u64 + 49)
        );

        let mut b = LogBuffer::default();
        b.push(event_to_row(&ev(1, Some("a"), EventKind::Drop, 0), 0));
        b.set_paused(true);
        b.push(event_to_row(&ev(2, Some("a"), EventKind::Drop, 0), 0));
        assert_eq!(b.len(), 1);
        b.set_paused(false);
        assert_eq!(b.len(), 2);
        assert_eq!(b.filtered("", Lang::En).next().map(|r| r.seq), Some(2));
        b.clear();
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn seen_apps_minus_rules() {
        let mut s = SeenApps::default();
        s.record(&ev(1, Some("C:\\A.exe"), EventKind::Drop, 10));
        s.record(&ev(2, Some("c:\\a.EXE"), EventKind::Allow, 30));
        s.record(&ev(3, Some("C:\\B.exe"), EventKind::Allow, 20));
        s.record(&ev(4, None, EventKind::Drop, 99));
        s.record(&ev(5, Some(""), EventKind::Drop, 99));

        let all = s.without_rule(&[]);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].path, "C:\\A.exe");
        assert_eq!((all[0].drops, all[0].allows, all[0].last_time), (1, 1, 30));
        assert_eq!(all[1].path, "C:\\B.exe");

        let left = s.without_rule(&[rule_for("c:\\a.exe")]);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].path, "C:\\B.exe");
        s.clear();
        assert!(s.without_rule(&[]).is_empty());
    }

    #[test]
    fn seen_apps_is_bounded() {
        let mut s = SeenApps::default();
        for i in 0..(MAX_SEEN_APPS + 10) {
            s.record(&ev(
                i as u64,
                Some(&format!("C:\\{i}.exe")),
                EventKind::Drop,
                0,
            ));
        }
        assert_eq!(s.without_rule(&[]).len(), MAX_SEEN_APPS);
    }

    #[test]
    fn a_full_list_forgets_the_oldest_app_and_keeps_learning() {
        let mut s = SeenApps::default();
        for i in 0..MAX_SEEN_APPS {
            s.record(&ev(
                i as u64,
                Some(&format!("app-{i}.exe")),
                EventKind::Drop,
                100 + i as u64,
            ));
        }
        s.record(&ev(9_999, Some("app-new.exe"), EventKind::Drop, 10_000));
        let paths: Vec<String> = s.without_rule(&[]).into_iter().map(|a| a.path).collect();
        assert_eq!(paths.len(), MAX_SEEN_APPS);
        assert!(paths.iter().any(|p| p == "app-new.exe"));
        assert!(
            !paths.iter().any(|p| p == "app-0.exe"),
            "the oldest is gone"
        );
        // An event older than everything kept is not worth a slot.
        s.record(&ev(10_000, Some("app-ancient.exe"), EventKind::Drop, 1));
        let n = s
            .without_rule(&[])
            .iter()
            .filter(|a| a.path == "app-ancient.exe")
            .count();
        assert_eq!(n, 0);
    }

    #[test]
    fn service_list_drops_decided_programs_and_keeps_the_order() {
        let program = |p: &str| SeenProgram {
            path: p.into(),
            first_seen: 0,
            last_seen: 0,
            blocked: 0,
            connected: 0,
            listens: false,
        };
        let mut s = ServiceApps {
            tracking: true,
            apps: vec![
                program(r"C:\z.exe"),
                program(r"C:\A.exe"),
                program(r"C:\b.exe"),
            ],
            ..ServiceApps::default()
        };
        let mut over = rule_for(r"C:\b.exe");
        over.expires_at = Some(5);
        s.drop_ruled(&[rule_for(r"c:\a.EXE"), over], 10);
        let left: Vec<&str> = s.apps.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(left, [r"C:\z.exe", r"C:\b.exe"]);
    }

    #[test]
    fn service_host_is_recognised_by_its_file_name() {
        assert!(is_service_host(r"C:\Windows\System32\svchost.exe"));
        assert!(is_service_host(r"C:\Windows\System32\SvcHost.EXE"));
        assert!(!is_service_host(r"C:\x\notsvchost.exe"));
        assert!(!is_service_host(r"C:\svchost.exe\app.exe"));
        assert_eq!(file_name(r"C:\a\b.exe"), "b.exe");
        assert_eq!(file_name_of_shown(r"C:\a\b\u{200b}.exe"), r"b\u{200b}.exe");
        assert_eq!(file_name_of_shown(r"C:\a\b.exe"), "b.exe");
    }

    #[test]
    fn minutes_and_rule_building() {
        assert_eq!(parse_minutes(""), Ok(None));
        assert_eq!(parse_minutes(" 15 "), Ok(Some(15)));
        assert_eq!(parse_minutes("0"), Err(Key::ErrMinutesInvalid));
        assert!(parse_minutes("-1").is_err());
        assert!(parse_minutes("abc").is_err());

        assert_eq!(
            block_rule("  ", Direction::Both, None, 0),
            Err(Key::ErrExeEmpty)
        );
        let r = block_rule(" C:\\a.exe ", Direction::Inbound, Some(2), 100).unwrap();
        assert_eq!(r.app, AppId::Exe("C:\\a.exe".into()));
        assert_eq!(r.action, RuleAction::Block);
        assert_eq!(r.direction, Direction::Inbound);
        assert_eq!(r.expires_at, Some(220));
        assert_eq!(
            block_rule("C:\\a.exe", Direction::Both, Some(u64::MAX), 100),
            Err(Key::ErrMinutesTooLarge)
        );
    }

    #[test]
    fn allow_rules_and_countdown() {
        let r = build_rule(r"C:\a.exe", Direction::Outbound, RuleAction::Allow, None, 0).unwrap();
        assert_eq!(r.action, RuleAction::Allow);
        assert_eq!(
            build_rule(" ", Direction::Both, RuleAction::Allow, None, 0),
            Err(Key::ErrExeEmpty)
        );
    }

    #[test]
    fn ruled_exes_are_lowercase_exe_paths_only() {
        let mut service = rule_for(r"C:\A.exe");
        service.app = AppId::Service("svc".into());
        let set = ruled_exes(&[rule_for(r"C:\Tools\Curl.EXE"), service]);
        assert_eq!(set.len(), 1);
        assert!(set.contains(r"c:\tools\curl.exe"));
    }

    #[test]
    fn group_field_is_optional_and_checked() {
        assert_eq!(parse_group("  "), Ok(None));
        assert_eq!(parse_group(" games-1 "), Ok(Some("games-1".into())));
        for bad in ["two words", "trò-chơi", "a:b", &"g".repeat(65)] {
            assert_eq!(parse_group(bad), Err(Key::ErrGroupInvalid), "{bad:?}");
        }
    }

    fn form(days: u8, start: &str, end: &str) -> ScheduleForm {
        ScheduleForm {
            on: true,
            days,
            start: start.into(),
            end: end.into(),
        }
    }

    #[test]
    fn schedule_form_builds_with_the_offset_of_this_pc() {
        assert_eq!(ScheduleForm::default().build(0), Ok(None));
        // An unticked box ignores whatever the fields hold.
        let mut off = form(0, "x", "y");
        off.on = false;
        assert_eq!(off.build(0), Ok(None));
        assert_eq!(
            form(0b1_0001, " 8:00", "17:30 ").build(7 * 3600),
            Ok(Some(Schedule {
                days: 0b1_0001,
                start: 480,
                end: 1050,
                utc_offset: 420,
            }))
        );
        for (f, offset, key) in [
            (form(0, "08:00", "09:00"), 0, Key::ErrScheduleDays),
            (form(1, "", ""), 0, Key::ErrScheduleTime),
            (form(1, "8", "9"), 0, Key::ErrScheduleTime),
            (form(1, "08:00-09:00", ""), 0, Key::ErrScheduleTime),
            (form(1, "24:00", "09:00"), 0, Key::ErrScheduleTime),
            (form(1, "08:00", "00:00"), 0, Key::ErrScheduleTime),
            (form(1, "08:00", "08:00"), 0, Key::ErrScheduleEmpty),
            (form(1, "08:00", "09:00"), 15 * 3600, Key::ErrScheduleOffset),
            (form(1, "08:00", "09:00"), i64::MIN, Key::ErrScheduleOffset),
        ] {
            assert_eq!(f.build(offset), Err(key), "{f:?} {offset}");
        }
    }

    #[test]
    fn schedules_and_offsets_read_in_both_languages() {
        assert_eq!(offset_label(420), "UTC+07:00");
        assert_eq!(offset_label(-330), "UTC-05:30");
        let s = form(0b1_0001, "22:00", "06:00")
            .build(7 * 3600)
            .unwrap()
            .unwrap();
        assert_eq!(
            schedule_label(&s, Lang::En),
            "Mon, Fri, 22:00-06:00 (next day), UTC+07:00"
        );
        assert_eq!(
            schedule_label(&s, Lang::Vi),
            "T2, T6, 22:00-06:00 (hôm sau), UTC+07:00"
        );
        let all = Schedule {
            days: ALL_DAYS,
            start: 0,
            end: 1440,
            utc_offset: 0,
        };
        assert_eq!(
            schedule_label(&all, Lang::En),
            "every day, 00:00-24:00, UTC+00:00"
        );
    }

    #[test]
    fn notes_say_why_a_rule_is_off() {
        let mut r = rule_for(r"C:\a.exe");
        assert!(rule_notes(&r, &[], false, 0, L).is_empty());
        r.group = Some("Games".into());
        let off = vec!["games".to_string()];
        assert_eq!(rule_notes(&r, &[], false, 0, L), ["Group: Games"]);
        assert_eq!(
            rule_notes(&r, &off, true, 0, L),
            ["Group: Games", "Off: the group Games is switched off."]
        );
        // 1 January 1970 00:00 was a Thursday: a Monday-only window is closed then.
        r.schedule = form(1, "08:00", "09:00").build(0).unwrap();
        let outside = "Off: outside its schedule.";
        let both = rule_notes(&r, &off, true, 0, L);
        assert!(both.iter().any(|n| n == outside), "{both:?}");
        assert!(both.iter().any(|n| n.contains("switched off")), "{both:?}");
        let only = rule_notes(&r, &[], true, 0, L);
        assert!(only.iter().any(|n| n == outside), "{only:?}");
        assert!(!only.iter().any(|n| n.contains("switched off")), "{only:?}");
        // Inside the window with the group off: the group alone is the reason.
        let monday = 4 * 86_400 + 8 * 3600;
        let group = rule_notes(&r, &off, true, monday, L);
        assert!(!group.iter().any(|n| n == outside), "{group:?}");
        let unknown = rule_notes(&rule_for(r"C:\a.exe"), &[], true, 0, Lang::Vi);
        assert_eq!(unknown, ["Đang tắt."]);
    }

    #[test]
    fn groups_are_counted_ignoring_case() {
        let mut a = rule_for(r"C:\a.exe");
        a.group = Some("work".into());
        let mut b = rule_for(r"C:\b.exe");
        b.group = Some("Games".into());
        let mut c = rule_for(r"C:\c.exe");
        c.group = Some("games".into());
        let g = groups(&[a, b, c, rule_for(r"C:\d.exe")], &["GAMES".into()]);
        let seen: Vec<_> = g
            .iter()
            .map(|g| (g.name.as_str(), g.rules, g.enabled))
            .collect();
        assert_eq!(seen, [("Games", 2, false), ("work", 1, true)]);
    }

    #[test]
    fn groups_repeated_and_interleaved_spellings() {
        let named = |path: &str, group: &str| {
            let mut r = rule_for(path);
            r.group = Some(group.into());
            r
        };
        let rules = [
            named(r"C:\a.exe", "Games"),
            named(r"C:\b.exe", "Games"),
            named(r"C:\c.exe", "work"),
            named(r"C:\d.exe", "GAMES"),
            named(r"C:\e.exe", "GAMES"),
            named(r"C:\f.exe", "Games"),
        ];
        let g = groups(&rules, &[]);
        let seen: Vec<_> = g.iter().map(|g| (g.name.as_str(), g.rules)).collect();
        assert_eq!(seen, [("Games", 5), ("work", 1)]);
    }

    #[test]
    fn filter_ignores_case_and_accents_only_as_lowercase() {
        let row = event_to_row(&ev(1, Some("ÉCOLE.exe"), EventKind::Drop, 0), 0);
        assert!(row_matches(&row, "école", Lang::En));
        assert!(row_matches(&row, "ÉCOLE", Lang::En));
        assert!(!row_matches(&row, "ecole", Lang::En), "no accent folding");
        assert!(row_matches(&row, "drop", Lang::Vi), "neutral kind name");
        assert!(row_matches(&row, "CHẶN", Lang::Vi), "localized kind name");
        assert!(!row_matches(&row, "allow", Lang::Vi));
        assert!(row_matches(&row, "  TCP ", Lang::En), "trimmed and cased");
        // A Kelvin sign lower-cases to an ASCII 'k', so it must still match.
        let kelvin = LogRow {
            app: "\u{212A}elvin.exe".into(),
            ..row.clone()
        };
        assert!(row_matches(&kelvin, "kelvin", Lang::En));
        assert!(contains_lowered("abcDEF", "cde"));
        assert!(!contains_lowered("ab", "abc"));
        assert!(contains_lowered("İstanbul", "i̇s"));
    }

    fn list(group: &str, n: usize) -> Vec<Rule> {
        let entries: Vec<AddrSpec> = (0..n)
            .map(|i| format!("11.0.{}.{}", i / 256, i % 256).parse().unwrap())
            .collect();
        netgate_core::blocklist::rules_for(group, &entries)
    }

    #[test]
    fn rules_for_every_application_are_named_by_their_address_count() {
        let one = list("bl.x", 1).remove(0);
        assert_eq!(rule_label(&one, Lang::En), "Any application (1 address)");
        assert_eq!(rule_label(&one, Lang::Vi), "Mọi ứng dụng (1 địa chỉ)");
        let full = list("bl.x", 64).remove(0);
        assert_eq!(
            rule_label(&full, Lang::En),
            "Any application (64 addresses)"
        );
        assert_eq!(rule_label(&full, Lang::Vi), "Mọi ứng dụng (64 địa chỉ)");
        assert_eq!(rule_label(&rule_for(r"C:\a.exe"), L), r"C:\a.exe");
    }

    #[test]
    fn the_address_preview_stays_short() {
        let rules = list("bl.x", 10_000);
        let text = address_preview(group_addresses(&rules, "BL.X"), L);
        assert_eq!(text.lines().count(), PREVIEW_ADDRS + 1);
        assert!(text.starts_with("11.0.0.0\n11.0.0.1\n"), "{text}");
        assert!(text.ends_with("and 9992 more"), "{text}");
        assert!(text.len() < 400);
        let few = list("bl.y", 2);
        assert_eq!(
            address_preview(group_addresses(&few, "bl.y"), L),
            "11.0.0.0\n11.0.0.1"
        );
    }

    #[test]
    fn only_rules_of_a_blocklist_leave_the_table() {
        assert!(is_blocklist_name("bl.x") && is_blocklist_name("BL.x"));
        for other in ["bl", "blx", "games", "x.bl.", "bé.x", ""] {
            assert!(!is_blocklist_name(other), "{other:?}");
        }
        let mut any = list("bl.x", 1).remove(0);
        assert!(only_in_groups(&any));
        any.group = Some("games".into());
        assert!(!only_in_groups(&any), "not a blocklist");
        any.group = None;
        assert!(!only_in_groups(&any), "no other place to show it");
        let mut exe = rule_for(r"C:\a.exe");
        exe.group = Some("bl.x".into());
        assert!(!only_in_groups(&exe), "a program rule stays");

        let mut rules = list("bl.x", 150);
        rules.push(exe);
        let g = groups(&rules, &[]);
        assert_eq!(
            (g.len(), g[0].rules, g[0].addresses, g[0].program_rules),
            (1, 4, 150, 1)
        );
    }

    #[test]
    fn labels() {
        assert_eq!(direction_label(Direction::Both, Lang::Vi), "Cả hai");
        assert_eq!(direction_label(Direction::Outbound, Lang::En), "Out");
        assert_eq!(action_label(RuleAction::Block, Lang::Vi), "Chặn");
        assert_eq!(action_label(RuleAction::Allow, Lang::En), "Allow");
        assert_eq!(
            app_label(&AppId::Service("x".into()), Lang::Vi),
            "dịch vụ: x"
        );
        assert_eq!(
            app_label(&AppId::Package("p".into()), Lang::En),
            "package: p"
        );
        assert_eq!(
            app_label(&AppId::Exe("C:\\a.exe".into()), Lang::En),
            "C:\\a.exe"
        );
        assert_eq!(kind_key(EventKind::Drop), Key::KindDrop);
    }

    #[test]
    fn notices_resolve_per_language() {
        let n = Notice::Invalid(Key::ErrExeEmpty);
        assert!(n.is_error());
        assert_eq!(n.text(Lang::En), "Enter the path to the .exe file");
        assert_eq!(n.text(Lang::Vi), "Hãy nhập đường dẫn tới file .exe");
        let n = Notice::ServiceError("service is busy, try again".into());
        assert_eq!(n.text(Lang::En), "The service is busy, try again.");
        let n = Notice::ServiceError("weird".into());
        assert_eq!(n.text(Lang::Vi), "Lỗi: weird");
        let n = Notice::Info("done".into());
        assert!(!n.is_error());
        assert_eq!(n.text(Lang::Vi), "done");
    }
}
