//! Pure UI logic: no egui types, fully unit-testable. User-facing strings are Vietnamese.

use netgate_core::{AppId, Direction, EventKind, LoggedEvent, Rule, RuleAction, Scope};
use std::collections::{BTreeMap, VecDeque};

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

pub fn kind_label(k: EventKind) -> &'static str {
    match k {
        EventKind::Drop => "Drop",
        EventKind::Allow => "Allow",
    }
}

pub fn event_to_row(e: &LoggedEvent, utc_offset_secs: i64) -> LogRow {
    let x = &e.event;
    let ip = x.remote.map_or_else(|| "?".to_string(), |a| a.to_string());
    LogRow {
        seq: e.seq,
        time: format_time(x.time, utc_offset_secs),
        kind: x.kind,
        app: x.app.clone().unwrap_or_else(|| "?".into()),
        proto: proto_name(x.protocol),
        remote: format!("{ip}:{}", x.remote_port),
    }
}

/// Case-insensitive substring filter over app, protocol, remote and kind. Empty filter keeps all.
pub fn row_matches(row: &LogRow, filter: &str) -> bool {
    let f = filter.trim().to_lowercase();
    if f.is_empty() {
        return true;
    }
    [
        row.app.as_str(),
        row.proto.as_str(),
        row.remote.as_str(),
        kind_label(row.kind),
        row.time.as_str(),
    ]
    .iter()
    .any(|s| s.to_lowercase().contains(&f))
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
    pub fn filtered<'a>(&'a self, filter: &'a str) -> impl Iterator<Item = &'a LogRow> {
        self.rows
            .iter()
            .rev()
            .filter(move |r| row_matches(r, filter))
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
            return;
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
        let ruled: Vec<String> = rules
            .iter()
            .filter_map(|r| match &r.app {
                AppId::Exe(p) => Some(p.to_lowercase()),
                _ => None,
            })
            .collect();
        let mut v: Vec<SeenApp> = self
            .apps
            .iter()
            .filter(|(k, _)| !ruled.contains(k))
            .map(|(_, a)| a.clone())
            .collect();
        v.sort_by(|a, b| b.last_time.cmp(&a.last_time).then(a.path.cmp(&b.path)));
        v
    }
}

/// Remaining lifetime of a rule, in Vietnamese.
pub fn format_remaining(expires_at: Option<u64>, now: u64) -> String {
    match expires_at {
        None => "vĩnh viễn".into(),
        Some(t) if t <= now => "đã hết hạn".into(),
        Some(t) => format!("còn {} phút", (t - now).div_ceil(60)),
    }
}

pub fn direction_label(d: Direction) -> &'static str {
    match d {
        Direction::Outbound => "Đi ra",
        Direction::Inbound => "Đi vào",
        Direction::Both => "Cả hai",
    }
}

pub fn action_label(a: RuleAction) -> &'static str {
    match a {
        RuleAction::Block => "Chặn",
        RuleAction::Allow => "Cho phép",
    }
}

pub fn app_label(a: &AppId) -> String {
    match a {
        AppId::Exe(p) => p.clone(),
        AppId::Package(p) => format!("gói: {p}"),
        AppId::Service(s) => format!("dịch vụ: {s}"),
    }
}

/// Parses the optional minutes field. Empty means permanent.
pub fn parse_minutes(text: &str) -> Result<Option<u64>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<u64>() {
        Ok(0) | Err(_) => Err("Số phút phải là số nguyên dương".into()),
        Ok(m) => Ok(Some(m)),
    }
}

/// Builds the block rule the service accepts today (exe, no scope).
pub fn block_rule(
    exe: &str,
    direction: Direction,
    minutes: Option<u64>,
    now: u64,
) -> Result<Rule, String> {
    let exe = exe.trim();
    if exe.is_empty() {
        return Err("Hãy nhập đường dẫn tới file .exe".into());
    }
    let expires_at = match minutes {
        Some(m) => Some(Rule::expiry_after_minutes(now, m).ok_or("Số phút quá lớn")?),
        None => None,
    };
    Ok(Rule {
        id: 0,
        app: AppId::Exe(exe.to_string()),
        direction,
        action: RuleAction::Block,
        scope: Scope::default(),
        expires_at,
    })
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
        }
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
        assert_eq!(format_remaining(None, 10), "vĩnh viễn");
        assert_eq!(format_remaining(Some(10), 10), "đã hết hạn");
        assert_eq!(format_remaining(Some(70), 10), "còn 1 phút");
        assert_eq!(format_remaining(Some(71), 10), "còn 2 phút");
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

    #[test]
    fn filtering() {
        let r = event_to_row(&ev(1, Some("C:\\Tools\\Curl.exe"), EventKind::Drop, 0), 0);
        assert!(row_matches(&r, ""));
        assert!(row_matches(&r, "  "));
        assert!(row_matches(&r, "curl"));
        assert!(row_matches(&r, "DROP"));
        assert!(row_matches(&r, "1.2.3"));
        assert!(row_matches(&r, "tcp"));
        assert!(!row_matches(&r, "firefox"));
        assert!(!row_matches(&r, "allow"));
    }

    #[test]
    fn buffer_is_bounded_and_pauses() {
        let mut b = LogBuffer::default();
        for i in 0..(MAX_ROWS as u64 + 50) {
            b.push(event_to_row(&ev(i, Some("a"), EventKind::Drop, 0), 0));
        }
        assert_eq!(b.len(), MAX_ROWS);
        assert_eq!(
            b.filtered("").next().map(|r| r.seq),
            Some(MAX_ROWS as u64 + 49)
        );

        let mut b = LogBuffer::default();
        b.push(event_to_row(&ev(1, Some("a"), EventKind::Drop, 0), 0));
        b.set_paused(true);
        b.push(event_to_row(&ev(2, Some("a"), EventKind::Drop, 0), 0));
        assert_eq!(b.len(), 1);
        b.set_paused(false);
        assert_eq!(b.len(), 2);
        assert_eq!(b.filtered("").next().map(|r| r.seq), Some(2));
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
    fn minutes_and_rule_building() {
        assert_eq!(parse_minutes(""), Ok(None));
        assert_eq!(parse_minutes(" 15 "), Ok(Some(15)));
        assert!(parse_minutes("0").is_err());
        assert!(parse_minutes("-1").is_err());
        assert!(parse_minutes("abc").is_err());

        assert!(block_rule("  ", Direction::Both, None, 0).is_err());
        let r = block_rule(" C:\\a.exe ", Direction::Inbound, Some(2), 100).unwrap();
        assert_eq!(r.app, AppId::Exe("C:\\a.exe".into()));
        assert_eq!(r.action, RuleAction::Block);
        assert_eq!(r.direction, Direction::Inbound);
        assert_eq!(r.expires_at, Some(220));
        assert!(block_rule("C:\\a.exe", Direction::Both, Some(u64::MAX), 100).is_err());
    }

    #[test]
    fn labels() {
        assert_eq!(direction_label(Direction::Both), "Cả hai");
        assert_eq!(action_label(RuleAction::Block), "Chặn");
        assert_eq!(app_label(&AppId::Service("x".into())), "dịch vụ: x");
    }
}
