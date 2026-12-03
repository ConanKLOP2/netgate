//! `netgate` command line client. Talks to the elevated service over the local named pipe.
//!
//! netgate status | list | panic | events [after-seq]
//! netgate stats [clear]        (connections counted per program; no bytes are measured)
//! netgate log on | off | status (log file; off by default, records the other end of connections)
//! netgate add (--exe <path> | --service <name> | --package <family>) [--allow] [--out|--in|--both] [--minutes N]
//!             [--proto tcp|udp|icmp] [--port N|A-B] [--addr A]... [--local-port N|A-B] [--local-addr A]...
//!             [--group NAME] [--days mon-fri,sun] [--hours 08:00-17:00] [--utc-offset +07:00]
//! netgate group list | on <name> | off <name>   (switch the rules of a group on or off)
//! netgate group remove <name> --yes             (deletes every rule of the group)
//! netgate remove <id>
//! netgate pin <id> [sha256]    (trust what the rule's file contains now)
//! netgate mode block_list | allow_list --yes   (allow_list can cut the network off, see README)
//! netgate confirm                              (keep allow-list mode within 60 s)
//! netgate export [file] [--force]    (rules as JSON, to stdout when no file)
//! netgate import <file>              (all or nothing, duplicates skipped)
//! netgate apps [--ignored]           (programs without a rule that were noticed; not a complete list)
//! netgate apps on | off | clear      (noticing is off by default and never creates a rule)
//! netgate apps ignore <path> | unignore <path>
//! netgate blocklist update <name> <https-url | file> [--sha256 HEX] [--yes]
//!                                              (shows the change; --yes with --sha256 applies it)
//! netgate blocklist list | on <name> | off <name> | remove <name> --yes

mod fetch;
mod lists;

use netgate_core::client::call;
use netgate_core::discovery::SeenProgram;
use netgate_core::journal::{FILE_NAME as LOG_FILE_NAME, MAX_FILE_BYTES, ROTATED};
use netgate_core::proto::{Request, Response, MAX_REQUEST};
use netgate_core::transfer::{export_rules, import_rules, is_blocklist_rule, MAX_BYTES};
use netgate_core::{
    is_deceptive, safe_path, valid_group, AddrSpec, AppId, AppStat, Cause, Config, Direction,
    LoggedEvent, Mode, PinKind, PinProblem, Protocol, Rule, RuleAction, RuleError, Schedule,
    ScheduleError, Scope, ALL_DAYS, PIN_LEN,
};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  netgate status | list | panic | events [after-seq]
  netgate stats                   (connections counted per program; no bytes are measured, and
                                   allowed ones are counted only where Windows audits them)
  netgate stats clear             (start counting again)
  netgate log on | off | status   (log file, OFF by default; while on it records blocked connections
                                   with their addresses (allowed ones too where audited) and changes)
  netgate add (--exe <path> | --service <name> | --package <family>) [--allow] [--out|--in|--both] [--minutes N]
              [--proto tcp|udp|icmp] [--port N|A-B] [--addr A]... [--local-port N|A-B] [--local-addr A]...
              (A = IP, CIDR block 10.0.0.0/8, or range 1.1.1.1-1.1.1.9; --addr and --local-addr may repeat)
              [--pin]  (--exe only: an allow rule then grants nothing once the file's content changes)
              [--group NAME]  (rules of a group are switched on and off together)
              [--days mon-fri,sun] [--hours 08:00-17:00] [--utc-offset +07:00]
              (the rule has effect only in that weekly window; --days alone = all day, --hours alone =
               every day; the offset defaults to this machine's current one and stays fixed with the
               rule, so daylight saving is not followed)
  netgate group list
  netgate group on <name> | off <name>
  netgate group remove <name> --yes   (deletes every rule of the group)
  netgate remove <id>
  netgate pin <id> [sha256]       (trust what the rule's file contains now)
  netgate mode block_list
  netgate mode allow_list --yes   (blocks everything except allowed apps; see README)
  netgate confirm                 (keep allow-list mode, within 60 s)
  netgate export [file] [--force]
  netgate import <file>
  netgate apps [--ignored]        (programs without a rule that were noticed; not a complete list)
  netgate apps on | off | clear   (noticing them is off by default; it never creates a rule)
  netgate apps ignore <path>      (hide a listed program; it stays without a rule)
  netgate apps unignore <path>
  netgate blocklist update <name> <https-url | file> [--sha256 HEX] [--yes]
              (blocks the addresses of a list for EVERY application; one address, CIDR block or range
               per line. Without --yes it only shows the change and prints the command that applies
               it; --yes needs the --sha256 shown. Only https:// is downloaded)
  netgate blocklist list
  netgate blocklist on <name> | off <name>
  netgate blocklist remove <name> --yes   (deletes the list)";

/// Printed (exit code 2, service not contacted) when `mode allow_list` comes without `--yes`.
const ALLOW_LIST_WARNING: &str = "WARNING: allow-list mode blocks ALL network traffic except loopback, DHCP, DNS, ICMPv6
and apps that have an allow rule. It can cut this machine off the network.
Before you start: make sure you have a second way in (VM, phone hotspot) and add allow rules first.
What happens: the service installs the filters and starts a 60 second timer. Unless you run
`netgate confirm` in that time it returns to block_list by itself. `netgate panic`, `netgate mode block_list`
or closing the service window also restore the network.
To go ahead: netgate mode allow_list --yes";

/// `--port` value: `N` or `A-B` (inclusive). Port 0 and `A > B` are refused with the core wording.
fn parse_port(v: &str) -> Result<(u16, u16), String> {
    let num = |s: &str| {
        s.trim()
            .parse::<u16>()
            .map_err(|_| format!("--port must be N or A-B with numbers 1-65535, got {v}"))
    };
    let (lo, hi) = match v.split_once('-') {
        Some((a, b)) => (num(a)?, num(b)?),
        None => {
            let n = num(v)?;
            (n, n)
        }
    };
    if lo == 0 || lo > hi {
        return Err(netgate_core::RuleError::PortRange.to_string());
    }
    Ok((lo, hi))
}

/// `--addr` value: IP, CIDR block or range (the core wording for errors).
fn parse_addr(flag: &str, v: &str) -> Result<AddrSpec, String> {
    v.parse().map_err(|e| format!("{flag}: {e}"))
}

/// Longest address list written out in full in `list` output.
const ADDRS_IN_FULL: usize = 5;
/// Addresses shown of a longer list.
const ADDRS_SHOWN: usize = 3;

/// Short text for the scope in `list` output; empty for the default scope.
fn scope_text(s: &Scope) -> String {
    let mut parts = Vec::new();
    match s.protocol {
        Protocol::Any => {}
        Protocol::Tcp => parts.push("tcp".to_string()),
        Protocol::Udp => parts.push("udp".to_string()),
        Protocol::Icmp => parts.push("icmp".to_string()),
    }
    for (label, ports) in [("port", s.remote_port), ("local-port", s.local_port)] {
        if let Some((lo, hi)) = ports {
            parts.push(if lo == hi {
                format!("{label} {lo}")
            } else {
                format!("{label} {lo}-{hi}")
            });
        }
    }
    for (label, list) in [("addr", &s.remote_addr), ("local-addr", &s.local_addr)] {
        if !list.is_empty() {
            let long = list.len() > ADDRS_IN_FULL;
            let shown = if long { ADDRS_SHOWN } else { list.len() };
            let items: Vec<String> = list.iter().take(shown).map(ToString::to_string).collect();
            parts.push(if long {
                format!("{label} ({} entries) {},...", list.len(), items.join(","))
            } else {
                format!("{label} {}", items.join(","))
            });
        }
    }
    parts.join(" ")
}

/// `--utc-offset` value: `+HH:MM` or `-HH:MM`, in minutes ahead of UTC.
fn parse_offset(v: &str) -> Result<i16, String> {
    let bad = || format!("--utc-offset must look like +07:00 or -05:30, got {v}");
    let (sign, rest) = match (v.strip_prefix('+'), v.strip_prefix('-')) {
        (Some(rest), _) => (1, rest),
        (_, Some(rest)) => (-1, rest),
        _ => return Err(bad()),
    };
    let (h, m) = rest.split_once(':').ok_or_else(bad)?;
    let num = |s: &str, shortest: usize| {
        if s.len() < shortest || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        s.parse::<i16>().map_err(|_| bad())
    };
    let (h, m) = (num(h, 1)?, num(m, 2)?);
    if m > 59 {
        return Err(bad());
    }
    // Two digits each: at most 99 * 60 + 59, which fits. The range itself is checked by the core.
    Ok(sign * (h * 60 + m))
}

/// Minutes ahead of UTC from the biases of Windows (UTC = local time + bias). `id` is the return
/// value of `GetTimeZoneInformation` and says which extra bias applies now; `None` when it failed.
fn offset_from_bias(id: u32, bias: i32, standard: i32, daylight: i32) -> Option<i16> {
    let extra = match id {
        // TIME_ZONE_ID_UNKNOWN: a zone without daylight saving, only the base bias applies.
        0 => 0,
        // TIME_ZONE_ID_STANDARD
        1 => standard,
        // TIME_ZONE_ID_DAYLIGHT
        2 => daylight,
        // TIME_ZONE_ID_INVALID: the buffer cannot be trusted.
        _ => return None,
    };
    let ahead = bias.checked_add(extra)?.checked_neg()?;
    i16::try_from(ahead).ok()
}

/// The offset from UTC this machine has right now, daylight saving included.
#[cfg(windows)]
fn local_utc_offset() -> Option<i16> {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz = TIME_ZONE_INFORMATION::default();
    // SAFETY: `tz` is a valid, writable TIME_ZONE_INFORMATION that outlives the call.
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    offset_from_bias(id, tz.Bias, tz.StandardBias, tz.DaylightBias)
}

#[cfg(not(windows))]
fn local_utc_offset() -> Option<i16> {
    None
}

/// The schedule named by `--days`, `--hours` and `--utc-offset`; `None` when none was given.
fn schedule_from(
    days: Option<&str>,
    hours: Option<&str>,
    offset: Option<&str>,
) -> Result<Option<Schedule>, String> {
    if days.is_none() && hours.is_none() {
        return match offset {
            Some(_) => Err("--utc-offset needs --days or --hours".into()),
            None => Ok(None),
        };
    }
    let core = |e: ScheduleError| RuleError::Schedule(e).to_string();
    let days = match days {
        Some(d) => Schedule::parse_days(d).map_err(core)?,
        None => ALL_DAYS,
    };
    let (start, end) = match hours {
        Some(h) => Schedule::parse_hours(h).map_err(core)?,
        None => (0, 24 * 60),
    };
    let utc_offset = match offset {
        Some(o) => parse_offset(o)?,
        // Never guess UTC: the window would silently be hours away from what was meant.
        None => local_utc_offset()
            .ok_or("cannot read the time zone of this machine, give --utc-offset")?,
    };
    let schedule = Schedule {
        days,
        start,
        end,
        utc_offset,
    };
    schedule.validate().map_err(core)?;
    Ok(Some(schedule))
}

/// A group name given to `netgate group`.
fn group_name(v: &str) -> Result<String, String> {
    if valid_group(v) {
        Ok(v.to_string())
    } else {
        Err(RuleError::BadName("group").to_string())
    }
}

/// `netgate group ...`
fn parse_group(args: &[String]) -> Result<Request, String> {
    let name = |what: &str| {
        args.get(2)
            .ok_or_else(|| format!("group {what} needs a name"))
            .and_then(|n| group_name(n))
    };
    match args.get(1).map(String::as_str) {
        Some("list") => Ok(Request::List),
        Some(what @ ("on" | "off")) => Ok(Request::GroupSet {
            name: name(what)?,
            enabled: what == "on",
        }),
        Some("remove") => {
            let name = name("remove")?;
            match args.get(3).map(String::as_str) {
                Some("--yes") => Ok(Request::GroupRemove { name }),
                None => Err(format!(
                    "group remove DELETES every rule of group {name}.\nTo only switch them off: netgate group off {name}\nTo delete them: netgate group remove {name} --yes"
                )),
                Some(other) => Err(format!(
                    "unknown option {other}\n(group remove takes only --yes)"
                )),
            }
        }
        _ => Err("group needs list, on <name>, off <name> or remove <name> --yes".into()),
    }
}

/// The whole output of `netgate group list`. Names that differ only in ASCII case are one group.
fn groups_text(rules: &[Rule], disabled: &[String]) -> String {
    let mut groups: BTreeMap<String, (&str, usize)> = BTreeMap::new();
    for name in rules.iter().filter_map(|r| r.group.as_deref()) {
        groups
            .entry(name.to_ascii_lowercase())
            .or_insert((name, 0))
            .1 += 1;
    }
    if groups.is_empty() {
        return "no groups (put a rule in one with: netgate add ... --group <name>)".into();
    }
    let lines: Vec<String> = groups
        .values()
        .map(|(name, count)| {
            let state = if is_disabled(disabled, name) {
                "switched off"
            } else {
                "on"
            };
            format!("  {name}  {count} rule(s)  {state}")
        })
        .collect();
    lines.join("\n")
}

fn is_disabled(disabled: &[String], group: &str) -> bool {
    disabled.iter().any(|d| d.eq_ignore_ascii_case(group))
}

/// The mark of a rule the service reports as switched off now; empty for the others.
fn off_text(r: &Rule, disabled: &[String], switched_off: &[u64]) -> &'static str {
    if !switched_off.contains(&r.id) {
        ""
    } else if r.group.as_deref().is_some_and(|g| is_disabled(disabled, g)) {
        "  (off now: its group is switched off)"
    } else if r.schedule.is_some() {
        "  (off now: outside its schedule)"
    } else {
        "  (off now)"
    }
}

/// One line of `list` output. An allow rule is marked inactive while the mode is block_list, and a
/// rule in `switched_off` is marked with the reason.
fn rule_line(r: &Rule, mode: Mode, disabled: &[String], switched_off: &[u64]) -> String {
    let sc = scope_text(&r.scope);
    let action = match r.action {
        RuleAction::Allow => "allow",
        RuleAction::Block => "block",
    };
    let inactive = if r.action == RuleAction::Allow && mode == Mode::BlockList {
        "  (inactive: allow rules only apply in allow_list mode)"
    } else {
        ""
    };
    let app = match &r.app {
        AppId::Exe(p) => format!("exe {}", safe_path(p)),
        AppId::Package(n) => format!("package {}", safe_path(n)),
        AppId::Service(n) => format!("service {}", safe_path(n)),
        AppId::Any => "any application".to_string(),
    };
    let expires = r
        .expires_at
        .map_or("never".to_string(), |t| format!("unix {t}"));
    let pinned = r.pin.as_ref().map_or(String::new(), |p| {
        format!("  pinned {}", p.get(..12).unwrap_or(p))
    });
    let group = r
        .group
        .as_ref()
        .map_or(String::new(), |g| format!("  group {g}"));
    let schedule = r
        .schedule
        .map_or(String::new(), |s| format!("  schedule {s}"));
    let off = off_text(r, disabled, switched_off);
    format!(
        "{:>4}  {action} {:?} {app}{}{}{pinned}{group}{schedule}  expires {expires}{off}{inactive}",
        r.id,
        r.direction,
        if sc.is_empty() { "" } else { "  scope: " },
        sc,
    )
}

/// The extra line under a pinned rule whose file does not match; empty otherwise.
fn pin_problem_line(id: u64, problems: &[PinProblem]) -> Option<String> {
    let p = problems.iter().find(|p| p.id == id)?;
    let what = match p.kind {
        PinKind::Changed => format!("the program CHANGED, it is now {}", p.detail),
        PinKind::Unreadable => format!("the program cannot be read: {}", p.detail),
        PinKind::Unchecked => "the program is not checked yet, nothing is granted".to_string(),
    };
    let permit = if p.still_allowed {
        " (its permit could NOT be withdrawn yet)"
    } else {
        ""
    };
    Some(format!("      ! {what}{permit}"))
}

/// One program in `apps` output.
fn app_line(a: &SeenProgram) -> String {
    format!(
        "  blocked {:>5}  connected {:>5}  listens {:<3}  {}",
        a.blocked,
        a.connected,
        if a.listens { "yes" } else { "no" },
        safe_path(&a.path)
    )
}

/// The whole output of `netgate apps`.
fn apps_text(
    tracking: bool,
    apps: &[SeenProgram],
    ignored: &[String],
    evicted: u64,
    mode: Mode,
    show_ignored: bool,
) -> String {
    let mut out = vec![format!("tracking: {}", if tracking { "on" } else { "off" })];
    out.push(match mode {
        Mode::BlockList => {
            "mode: block_list (netgate blocks only what a block rule names)".to_string()
        }
        Mode::AllowList => {
            "mode: allow_list (netgate blocks what no rule or fixed permit allows)".to_string()
        }
    });
    if apps.is_empty() {
        out.push("no programs listed".into());
    } else {
        out.push(format!("programs without a rule ({}):", apps.len()));
        out.extend(apps.iter().map(app_line));
    }
    if apps.iter().any(|a| a.path.chars().any(is_deceptive))
        || (show_ignored && ignored.iter().any(|p| p.chars().any(is_deceptive)))
    {
        out.push("WARNING: a path above contains invisible or reordering characters, shown as \\u{..}. That text is NOT the real path: do not copy it into add or ignore.".into());
    }
    if evicted > 0 {
        out.push(format!(
            "{evicted} program(s) were dropped from the list because it was full"
        ));
    }
    let hint = if ignored.is_empty() || show_ignored {
        ""
    } else {
        "  (netgate apps --ignored shows them)"
    };
    out.push(format!("ignored: {}{hint}", ignored.len()));
    if show_ignored {
        out.extend(ignored.iter().map(|p| format!("  {}", safe_path(p))));
    }
    out.push(
        "This list is not complete, and the first connection of a program cannot be held.".into(),
    );
    out.push("To decide about a program: netgate add --exe <path> [--allow] [--pin]".into());
    out.push("(without --allow the rule blocks; allow rules only apply in allow_list mode)".into());
    if !tracking {
        out.push("Tracking is off, nothing new is noticed. To turn it on: netgate apps on".into());
    }
    out.join("\n")
}

/// What `events` says about who dropped a connection; empty when the service says nothing.
fn cause_text(cause: Option<Cause>) -> String {
    match cause {
        None => String::new(),
        Some(Cause::NoRule) => "no rule".to_string(),
        Some(Cause::Rule { id }) => format!("rule {id}"),
        Some(Cause::Other) => "not a current netgate filter".to_string(),
    }
}

/// One line of `events` output. The cause comes before the path, so that a file name cannot pass
/// for it.
fn event_line(e: &LoggedEvent) -> String {
    let x = &e.event;
    let cause = cause_text(e.cause);
    let cause = if cause.is_empty() {
        cause
    } else {
        format!("({cause})  ")
    };
    format!(
        "{:>6}  {:?}  {}  proto {}  -> {}:{}  {cause}{}",
        e.seq,
        x.kind,
        x.time,
        x.protocol,
        x.remote.map_or("?".into(), |a| a.to_string()),
        x.remote_port,
        x.app.as_deref().map_or("?".into(), safe_path)
    )
}

/// The last dropped connection of a program, as `stats` shows it.
fn destination_text(remote: Option<IpAddr>, port: u16, protocol: u8) -> String {
    let Some(ip) = remote else {
        return "-".into();
    };
    let to = if port == 0 {
        ip.to_string()
    } else {
        SocketAddr::new(ip, port).to_string()
    };
    match protocol {
        1 | 58 => format!("{to} icmp"),
        6 => format!("{to} tcp"),
        17 => format!("{to} udp"),
        n => format!("{to} proto {n}"),
    }
}

/// One program in `stats` output.
fn stat_line(s: &AppStat) -> String {
    format!(
        "{:>8}  {:>10}  {:>8}  {:<28}  {}",
        s.blocked,
        s.by_netgate,
        s.allowed,
        destination_text(s.last_remote, s.last_remote_port, s.last_protocol),
        s.app
            .as_deref()
            .map_or("(no program named)".into(), safe_path)
    )
}

/// The whole output of `netgate stats`. `now` is only used to say how long ago counting started.
fn stats_text(since: u64, apps: &[AppStat], missed: u64, evicted: u64, now: u64) -> String {
    let mut out = vec![format!(
        "counting since unix {since} ({} minute(s) ago)",
        now.saturating_sub(since) / 60
    )];
    if apps.is_empty() {
        out.push("no connections counted".into());
    } else {
        out.push(format!(
            "{:>8}  {:>10}  {:>8}  {:<28}  program",
            "blocked", "by netgate", "allowed", "last blocked peer"
        ));
        out.extend(apps.iter().map(stat_line));
    }
    if missed > 0 {
        out.push(format!(
            "{missed} event(s) came faster than the service could count them"
        ));
    }
    if evicted > 0 {
        out.push(format!(
            "{evicted} program(s) were dropped from the counts because there were too many"
        ));
    }
    out.push("\"by netgate\" is the part of \"blocked\" that a netgate filter dropped.".into());
    out.push(
        "Allowed connections are counted only where Windows audits them; no bytes are measured."
            .into(),
    );
    out.join("\n")
}

/// The whole output of `netgate log status`.
fn log_status_text(on: bool) -> String {
    format!(
        "log file: {}\n{}: %ProgramData%\\netgate\\logs\\{LOG_FILE_NAME}  ({} MiB per file, {ROTATED} older files)\nWhile on, it records blocked connections with their addresses (allowed ones too where Windows audits them), and changes.",
        if on { "on" } else { "off (the default)" },
        if on { "written to" } else { "when on, written to" },
        MAX_FILE_BYTES / (1024 * 1024),
    )
}

fn parse(args: &[String]) -> Result<Request, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Words after a complete command are an error, not silently ignored (`netgate remove 3 4`).
    let most = match args.first().map(String::as_str) {
        Some("status" | "list" | "panic" | "confirm") => 1,
        Some("remove" | "events") => 2,
        Some("pin") => 3,
        Some("group") => match args.get(1).map(String::as_str) {
            Some("list") => 2,
            Some("on" | "off") => 3,
            Some("remove") => 4,
            _ => usize::MAX,
        },
        Some("mode") if args.get(1).map(String::as_str) == Some("block_list") => 2,
        Some("stats") => match args.get(1).map(String::as_str) {
            None => 1,
            Some("clear") => 2,
            Some(_) => usize::MAX,
        },
        Some("log") => match args.get(1).map(String::as_str) {
            Some("on" | "off" | "status") => 2,
            _ => usize::MAX,
        },
        Some("apps") => match args.get(1).map(String::as_str) {
            None => 1,
            Some("--ignored" | "on" | "off" | "clear") => 2,
            Some("ignore" | "unignore") => 3,
            Some(_) => usize::MAX,
        },
        _ => usize::MAX,
    };
    if args.len() > most {
        return Err(format!("unexpected argument: {}", args[most]));
    }
    match args.first().map(String::as_str) {
        Some("status") => Ok(Request::Status),
        Some("list") => Ok(Request::List),
        Some("panic") => Ok(Request::Panic),
        Some("events") => Ok(Request::Events {
            after: match args.get(1) {
                Some(n) => n.parse().map_err(|_| "after must be a number")?,
                None => 0,
            },
        }),
        Some("remove") => {
            let id = args.get(1).ok_or("remove needs an id")?;
            Ok(Request::Remove {
                id: id.parse().map_err(|_| "id must be a number")?,
            })
        }
        Some("pin") => {
            let id = args.get(1).ok_or("pin needs an id")?;
            let expect = args.get(2).cloned();
            if let Some(d) = &expect {
                if d.len() != PIN_LEN || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(netgate_core::RuleError::BadPin.to_string());
                }
            }
            Ok(Request::Pin {
                id: id.parse().map_err(|_| "id must be a number")?,
                expect,
            })
        }
        Some("confirm") => Ok(Request::ConfirmMode),
        Some("stats") => match args.get(1).map(String::as_str) {
            None => Ok(Request::Stats),
            Some("clear") => Ok(Request::StatsClear),
            Some(other) => Err(format!(
                "unknown stats command {other}\n(use stats or stats clear)"
            )),
        },
        Some("log") => match args.get(1).map(String::as_str) {
            Some("on") => Ok(Request::LogFile { on: true }),
            Some("off") => Ok(Request::LogFile { on: false }),
            // The state comes with the rules (see `main`).
            Some("status") => Ok(Request::List),
            _ => Err("log needs on, off or status".into()),
        },
        Some("group") => parse_group(args),
        // `blocklist update` is not one request and never comes here (see `main`).
        Some("blocklist") => lists::parse_command(args),
        Some("apps") => {
            let path = |what: &str| {
                args.get(2)
                    .cloned()
                    .ok_or_else(|| format!("apps {what} needs a path"))
            };
            match args.get(1).map(String::as_str) {
                None | Some("--ignored") => Ok(Request::Apps),
                Some("on") => Ok(Request::AppsTrack { on: true }),
                Some("off") => Ok(Request::AppsTrack { on: false }),
                Some("clear") => Ok(Request::AppsClear),
                Some("ignore") => Ok(Request::AppsIgnore {
                    path: path("ignore")?,
                }),
                Some("unignore") => Ok(Request::AppsUnignore {
                    path: path("unignore")?,
                }),
                Some(other) => Err(format!(
                    "unknown apps command {other}\n(use on, off, clear, ignore <path>, unignore <path> or --ignored)"
                )),
            }
        }
        Some("mode") => match args.get(1).map(String::as_str) {
            Some("block_list") => Ok(Request::SetMode {
                mode: Mode::BlockList,
                confirm: false,
            }),
            Some("allow_list") => match args.get(2).map(String::as_str) {
                Some("--yes") if args.len() == 3 => Ok(Request::SetMode {
                    mode: Mode::AllowList,
                    confirm: true,
                }),
                None => Err(ALLOW_LIST_WARNING.into()),
                Some("--yes") => Err(format!("unexpected argument: {}", args[3])),
                Some(other) => Err(format!(
                    "unknown option {other}\n(allow_list takes only --yes)"
                )),
            },
            _ => Err("mode must be block_list or allow_list".into()),
        },
        Some("add") => {
            let (mut app, mut dir, mut minutes) = (None::<AppId>, Direction::Outbound, None::<u64>);
            let mut action = RuleAction::Block;
            let mut pin = false;
            let (mut saw_allow, mut saw_block) = (false, false);
            let mut scope = Scope::default();
            let mut group = None::<String>;
            let (mut days, mut hours, mut offset) = (None::<&str>, None::<&str>, None::<&str>);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--exe" | "--service" | "--package" => {
                        if app.is_some() {
                            return Err("give one of --exe, --service or --package, once".into());
                        }
                        let v = it
                            .next()
                            .ok_or_else(|| format!("{a} needs a value"))?
                            .clone();
                        app = Some(match a.as_str() {
                            "--exe" => AppId::Exe(v),
                            "--service" => AppId::Service(v),
                            _ => AppId::Package(v),
                        });
                    }
                    "--allow" => {
                        saw_allow = true;
                        action = RuleAction::Allow;
                    }
                    "--block" => {
                        saw_block = true;
                        action = RuleAction::Block;
                    }
                    "--pin" => pin = true,
                    "--group" => {
                        // A following option is not a name: `--group --allow` is a forgotten name.
                        let v = it
                            .next()
                            .filter(|v| !v.starts_with("--"))
                            .ok_or("--group needs a name")?;
                        if group.replace(v.clone()).is_some() {
                            return Err("give --group once".into());
                        }
                    }
                    "--days" => {
                        let v = it.next().ok_or("--days needs names such as mon-fri,sun")?;
                        if days.replace(v).is_some() {
                            return Err("give --days once (list days as mon-fri,sun)".into());
                        }
                    }
                    "--hours" => {
                        let v = it.next().ok_or("--hours needs HH:MM-HH:MM")?;
                        if hours.replace(v).is_some() {
                            return Err("give --hours once".into());
                        }
                    }
                    "--utc-offset" => {
                        let v = it.next().ok_or("--utc-offset needs +HH:MM or -HH:MM")?;
                        if offset.replace(v).is_some() {
                            return Err("give --utc-offset once".into());
                        }
                    }
                    "--out" => dir = Direction::Outbound,
                    "--in" => dir = Direction::Inbound,
                    "--both" => dir = Direction::Both,
                    "--minutes" => {
                        let v = it.next().ok_or("--minutes needs a number")?;
                        minutes = Some(v.parse().map_err(|_| "--minutes must be a number")?);
                    }
                    "--proto" => {
                        scope.protocol = match it.next().map(String::as_str) {
                            Some("tcp") => Protocol::Tcp,
                            Some("udp") => Protocol::Udp,
                            Some("icmp") => Protocol::Icmp,
                            _ => return Err("--proto must be tcp, udp or icmp".into()),
                        };
                    }
                    "--port" => {
                        let v = it.next().ok_or("--port needs N or A-B")?;
                        scope.remote_port = Some(parse_port(v)?);
                    }
                    "--local-port" => {
                        let v = it.next().ok_or("--local-port needs N or A-B")?;
                        scope.local_port = Some(parse_port(v)?);
                    }
                    "--addr" => {
                        let v = it.next().ok_or("--addr needs an IP, block or range")?;
                        scope.remote_addr.push(parse_addr("--addr", v)?);
                    }
                    "--local-addr" => {
                        let v = it
                            .next()
                            .ok_or("--local-addr needs an IP, block or range")?;
                        scope.local_addr.push(parse_addr("--local-addr", v)?);
                    }
                    other => return Err(format!("unknown option {other}")),
                }
            }
            let schedule = schedule_from(days, hours, offset)?;
            // The core wording for a port without a protocol, a port on icmp, a bad range, a bad
            // group name.
            let mut probe = Rule {
                id: 0,
                app: AppId::Service("probe".into()),
                direction: dir,
                action,
                scope: scope.clone(),
                expires_at: None,
                pin: None,
                group: group.clone(),
                schedule,
            };
            probe.validate().map_err(|e| e.to_string())?;
            if saw_allow && saw_block {
                return Err("--allow and --block cannot be used together".into());
            }
            let expires_at = match minutes {
                Some(m) => Some(Rule::expiry_after_minutes(now, m).ok_or("--minutes too large")?),
                None => None,
            };
            let rule = Rule {
                id: 0,
                app: app.ok_or("add needs --exe <path>, --service <name> or --package <family>")?,
                direction: dir,
                action,
                scope,
                expires_at,
                pin: None,
                group,
                schedule,
            };
            if !pin {
                Ok(Request::Add { rule })
            } else if matches!(rule.app, AppId::Exe(_)) {
                Ok(Request::AddPinned { rule })
            } else {
                Err(netgate_core::RuleError::PinNotExe.to_string())
            }
        }
        _ => Err(USAGE.into()),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("error: {m}");
    std::process::exit(1);
}

/// `netgate export [file] [--force]`: the rules come from the service (`List`), the file is written here.
fn export(args: &[String]) {
    let mut file = None;
    let mut force = false;
    for a in args {
        match a.as_str() {
            "--force" => force = true,
            f if !f.starts_with("--") && file.is_none() => file = Some(f),
            other => {
                eprintln!(
                    "unknown option {other}
{USAGE}"
                );
                std::process::exit(2);
            }
        }
    }
    let rules = match call(&Request::List) {
        Ok(Response::State { rules, .. }) => rules,
        Ok(Response::Error { message }) => die(message),
        Ok(_) => die("unexpected reply"),
        Err(m) => die(m),
    };
    let cfg = Config {
        rules,
        ..Config::default()
    };
    let text = match export_rules(&cfg) {
        Ok(t) => t + "\n",
        Err(e) => die(format!("cannot export: {e}")),
    };
    let lists = cfg.rules.iter().filter(|r| is_blocklist_rule(r)).count();
    if lists > 0 {
        eprintln!(
            "note: {lists} blocklist rule(s) are not exported; load the lists again with `netgate blocklist update`"
        );
    }
    match file {
        None => print!("{text}"),
        Some(f) => {
            let mut o = std::fs::OpenOptions::new();
            o.write(true);
            if force {
                o.create(true).truncate(true);
            } else {
                // create_new refuses to overwrite and avoids a check-then-write race.
                o.create_new(true);
            }
            let res = o
                .open(f)
                .and_then(|mut h| std::io::Write::write_all(&mut h, text.as_bytes()));
            match res {
                Ok(()) => println!("exported {} rule(s) to {f}", cfg.rules.len() - lists),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    die(format!("{f} exists, use --force to overwrite"))
                }
                Err(e) => die(format!("{f}: {e}")),
            }
        }
    }
}

/// Reads at most [`MAX_BYTES`] from the file, never more, whatever its size.
fn read_import_file(path: &str) -> Result<String, String> {
    let f = std::fs::File::open(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
    let limit = u64::try_from(MAX_BYTES)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or("limit overflow")?;
    let mut buf = Vec::new();
    f.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{path}: {e}"))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("{path} is larger than {MAX_BYTES} bytes"));
    }
    String::from_utf8(buf).map_err(|_| format!("{path} is not UTF-8 text"))
}

/// `netgate import <file>`: parse and validate locally, then send one `Import` request.
fn import(args: &[String]) -> Request {
    let [file] = args else {
        eprintln!(
            "import needs exactly one file
{USAGE}"
        );
        std::process::exit(2);
    };
    let text = read_import_file(file).unwrap_or_else(|m| die(m));
    let rules = import_rules(&text, now_secs()).unwrap_or_else(|e| die(e));
    let req = Request::Import { rules };
    match serde_json::to_string(&req) {
        Ok(j) if j.len() < MAX_REQUEST => req,
        Ok(_) => die(format!(
            "too many rules for one request (the pipe accepts at most {MAX_REQUEST} bytes); split the file"
        )),
        Err(e) => die(e),
    }
}

/// `netgate blocklist update ...`: reads the list, shows the change and, with `--yes`, applies it.
fn blocklist_update(args: &[String]) {
    let opts = match lists::parse_update(args) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("{m}");
            std::process::exit(2);
        }
    };
    lists::run_update(&opts, lists::read_source, call, &mut std::io::stdout())
        .unwrap_or_else(|m| die(m));
}

fn main() {
    // `args()` panics on a non-Unicode argument, and a lossy copy would name a different file
    // (U+FFFD): refuse it.
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                eprintln!("error: argument is not valid Unicode: {bad:?}");
                std::process::exit(2);
            }
        }
    }
    if args.first().map(String::as_str) == Some("export") {
        return export(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("blocklist")
        && args.get(1).map(String::as_str) == Some("update")
    {
        return blocklist_update(&args[2..]);
    }
    let req = if args.first().map(String::as_str) == Some("import") {
        import(&args[1..])
    } else {
        match parse(&args) {
            Ok(r) => r,
            Err(m) => {
                eprintln!("{m}");
                std::process::exit(2);
            }
        }
    };
    match call(&req) {
        Ok(Response::Ok { message }) => println!("{message}"),
        Ok(Response::State {
            mode,
            rules,
            warning,
            pin_problems,
            disabled_groups,
            switched_off,
            log_file,
            ..
        }) => {
            // `list`, `group list`, `blocklist list` and `log status` send the same request.
            if args.first().map(String::as_str) == Some("log") {
                match log_file {
                    Some(on) => println!("{}", log_status_text(on)),
                    None => {
                        println!("the running service is too old to have a log file: update it")
                    }
                }
            } else if args.first().map(String::as_str) == Some("group") {
                println!("{}", groups_text(&rules, &disabled_groups));
            } else if args.first().map(String::as_str) == Some("blocklist") {
                println!("{}", lists::lists_text(&rules, &disabled_groups));
            } else {
                println!("mode: {mode:?}");
                if log_file == Some(true) {
                    println!("log file: on (netgate log status)");
                }
                for r in rules {
                    println!("{}", rule_line(&r, mode, &disabled_groups, &switched_off));
                    if let Some(l) = pin_problem_line(r.id, &pin_problems) {
                        println!("{l}");
                    }
                }
            }
            // The service says when the listed rules are not all enforced (start-up trouble).
            if let Some(w) = warning {
                eprintln!("WARNING: {w}");
            }
        }
        Ok(Response::Events { events }) => {
            for e in events {
                println!("{}", event_line(&e));
            }
        }
        Ok(Response::Stats {
            since,
            apps,
            missed,
            evicted,
        }) => println!("{}", stats_text(since, &apps, missed, evicted, now_secs())),
        Ok(Response::Apps {
            tracking,
            apps,
            ignored,
            evicted,
            mode,
        }) => {
            // The parser accepts `--ignored` only as the one word after `apps`.
            let show_ignored = args.get(1).map(String::as_str) == Some("--ignored");
            println!(
                "{}",
                apps_text(tracking, &apps, &ignored, evicted, mode, show_ignored)
            );
        }
        Ok(Response::Error { message }) => {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
        Err(m) => {
            eprintln!("error: {m}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn scope_of(v: &[&str]) -> Result<Scope, String> {
        match parse(&a(v))? {
            Request::Add { rule } => Ok(rule.scope),
            _ => unreachable!(),
        }
    }

    #[test]
    fn apps_commands() {
        let p = r"C:\Program Files\x\a.exe";
        for (words, want) in [
            (&["apps"][..], Request::Apps),
            (&["apps", "--ignored"], Request::Apps),
            (&["apps", "on"], Request::AppsTrack { on: true }),
            (&["apps", "off"], Request::AppsTrack { on: false }),
            (&["apps", "clear"], Request::AppsClear),
            (
                &["apps", "ignore", p],
                Request::AppsIgnore { path: p.into() },
            ),
            (
                &["apps", "unignore", p],
                Request::AppsUnignore { path: p.into() },
            ),
        ] {
            assert_eq!(parse(&a(words)), Ok(want), "{words:?}");
        }
        for extra in [
            &["apps", "--ignored", "x"][..],
            &["apps", "on", "now"],
            &["apps", "off", "--ignored"],
            &["apps", "clear", "all"],
            &["apps", "ignore", p, "x"],
            &["apps", "unignore", p, "x"],
        ] {
            assert!(
                matches!(parse(&a(extra)), Err(ref m) if m.starts_with("unexpected argument")),
                "{extra:?}"
            );
        }
        assert!(parse(&a(&["apps", "ignore"])).is_err());
        assert!(parse(&a(&["apps", "unignore"])).is_err());
        assert!(parse(&a(&["apps", "allow", p]))
            .unwrap_err()
            .starts_with("unknown apps command"));
    }

    #[test]
    fn printed_paths_show_deceptive_characters() {
        let plain = "C:\\D\u{1ee5}ng c\u{1ee5}\\\u{65e5}.exe";
        assert_eq!(safe_path(plain), plain);
        assert_eq!(safe_path("C:\\a\u{202e}cod.exe"), r"C:\a\u{202e}cod.exe");
        for c in [
            '\0',
            '\n',
            '\r',
            '\u{1b}',
            '\u{7f}',
            '\u{9b}',
            '\u{61c}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{202a}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            let shown = safe_path(&format!("a{c}b"));
            assert_eq!(shown, format!(r"a\u{{{:x}}}b", u32::from(c)), "{c:?}");
        }
    }

    fn seen(path: &str) -> SeenProgram {
        SeenProgram {
            path: path.into(),
            first_seen: 1,
            last_seen: 2,
            blocked: 3,
            connected: 4,
            listens: true,
        }
    }

    #[test]
    fn apps_output() {
        let apps = [seen("C:\\a\u{200b}.exe"), seen(r"C:\b.exe")];
        let ignored = ["C:\\i\u{202e}.exe".to_string()];
        let text = apps_text(true, &apps, &ignored, 0, Mode::BlockList, false);
        assert!(text.starts_with("tracking: on\n"), "{text}");
        let line = text.lines().find(|l| l.contains(r"C:\b.exe")).unwrap();
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            [
                "blocked",
                "3",
                "connected",
                "4",
                "listens",
                "yes",
                r"C:\b.exe"
            ]
        );
        assert!(text.contains(r"C:\a\u{200b}.exe"), "{text}");
        assert!(text.contains("ignored: 1") && !text.contains(r"C:\i"));
        assert!(text.contains("netgate add --exe <path> [--allow] [--pin]"));
        assert!(text.contains("not complete"));
        assert!(!text.contains("netgate apps on") && !text.contains("dropped from"));

        let text = apps_text(false, &[], &ignored, 5, Mode::AllowList, true);
        assert!(text.starts_with("tracking: off\n"), "{text}");
        assert!(text.contains("no programs listed") && text.contains("allow_list"));
        assert!(text.contains("5 program(s) were dropped"));
        assert!(text.contains(r"  C:\i\u{202e}.exe"), "{text}");
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("netgate apps on"));
    }

    #[test]
    fn pin_flag_and_command() {
        assert!(matches!(
            parse(&a(&["add", "--exe", r"C:\a.exe", "--pin"])),
            Ok(Request::AddPinned { .. })
        ));
        assert!(parse(&a(&["add", "--service", "Dnscache", "--pin"])).is_err());
        assert_eq!(
            parse(&a(&["pin", "3"])),
            Ok(Request::Pin {
                id: 3,
                expect: None
            })
        );
        let d = "a".repeat(64);
        assert_eq!(
            parse(&a(&["pin", "3", &d])),
            Ok(Request::Pin {
                id: 3,
                expect: Some(d.clone())
            })
        );
        assert!(parse(&a(&["pin"])).is_err());
        assert!(parse(&a(&["pin", "x"])).is_err());
        assert!(parse(&a(&["pin", "3", "abc"])).is_err());
        assert!(parse(&a(&["pin", "3", &d, "x"])).is_err());
    }

    #[test]
    fn a_pin_and_its_problem_show_in_list() {
        let r = Rule {
            id: 7,
            app: AppId::Exe(r"C:\a.exe".into()),
            direction: Direction::Outbound,
            action: RuleAction::Allow,
            scope: Scope::default(),
            expires_at: None,
            pin: Some("0123456789abcdef".repeat(4)),
            group: None,
            schedule: None,
        };
        assert!(rule_line(&r, Mode::AllowList, &[], &[]).contains("pinned 0123456789ab "));
        let p = [PinProblem {
            id: 7,
            kind: PinKind::Changed,
            detail: "f".repeat(64),
            still_allowed: true,
        }];
        let line = pin_problem_line(7, &p).unwrap();
        assert!(line.contains("CHANGED") && line.contains("NOT be withdrawn"));
        assert_eq!(pin_problem_line(8, &p), None);
    }

    #[test]
    fn mode_allow_list_needs_yes() {
        let err = parse(&a(&["mode", "allow_list"])).unwrap_err();
        assert!(err.contains("--yes") && err.contains("60 second"));
        assert!(parse(&a(&["mode", "allow_list", "--no"])).is_err());
        assert!(parse(&a(&["mode", "allow_list", "--yes", "x"])).is_err());
        assert_eq!(
            parse(&a(&["mode", "allow_list", "--yes"])),
            Ok(Request::SetMode {
                mode: Mode::AllowList,
                confirm: true
            })
        );
        assert_eq!(
            parse(&a(&["mode", "block_list"])),
            Ok(Request::SetMode {
                mode: Mode::BlockList,
                confirm: false
            })
        );
        assert_eq!(parse(&a(&["confirm"])), Ok(Request::ConfirmMode));
        // Extra words after a complete command are refused, not ignored.
        for extra in [
            &["status", "x"][..],
            &["list", "x"],
            &["panic", "now"],
            &["confirm", "yes"],
            &["remove", "3", "4"],
            &["events", "5", "6"],
            &["mode", "block_list", "now"],
        ] {
            assert!(
                matches!(parse(&a(extra)), Err(ref m) if m.starts_with("unexpected argument")),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn add_allow_flag() {
        let act = |v: &[&str]| match parse(&a(v)).unwrap() {
            Request::Add { rule } => rule.action,
            _ => unreachable!(),
        };
        assert_eq!(act(&["add", "--exe", r"C:\a.exe"]), RuleAction::Block);
        assert_eq!(
            act(&["add", "--exe", r"C:\a.exe", "--allow"]),
            RuleAction::Allow
        );
    }

    #[test]
    fn list_marks_inactive_allow_rules() {
        let mut r = Rule {
            id: 3,
            app: AppId::Exe(r"C:\a.exe".into()),
            direction: Direction::Outbound,
            action: RuleAction::Allow,
            scope: Scope::default(),
            expires_at: None,
            pin: None,
            group: None,
            schedule: None,
        };
        let line_in = |r: &Rule, mode| rule_line(r, mode, &[], &[]);
        assert!(line_in(&r, Mode::BlockList).contains("inactive"));
        assert!(!line_in(&r, Mode::AllowList).contains("inactive"));
        assert!(line_in(&r, Mode::AllowList).contains("allow"));
        r.action = RuleAction::Block;
        assert!(!line_in(&r, Mode::BlockList).contains("inactive"));
        assert!(line_in(&r, Mode::BlockList).contains("block"));
        let line = line_in(&r, Mode::BlockList);
        assert!(
            !line.contains("group") && !line.contains("schedule") && !line.contains("off now"),
            "{line}"
        );
        assert!(
            line.contains(r"exe C:\a.exe") && line.contains("expires never"),
            "{line}"
        );
    }

    fn added(extra: &[&str]) -> Result<Rule, String> {
        let mut v = vec!["add", "--exe", r"C:\a.exe"];
        v.extend(extra);
        match parse(&a(&v))? {
            Request::Add { rule } | Request::AddPinned { rule } => Ok(rule),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn add_group_and_schedule() {
        let r = added(&[]).unwrap();
        assert_eq!((r.group, r.schedule), (None, None));
        let r = added(&["--group", "games"]).unwrap();
        assert_eq!((r.group.as_deref(), r.schedule), (Some("games"), None));
        let r = added(&[
            "--days",
            "mon-fri,sun",
            "--hours",
            "08:00-17:00",
            "--utc-offset",
            "+07:00",
            "--group",
            "work",
            "--pin",
        ])
        .unwrap();
        assert_eq!(r.group.as_deref(), Some("work"));
        assert_eq!(
            r.schedule,
            Some(Schedule {
                days: 0b101_1111,
                start: 8 * 60,
                end: 17 * 60,
                utc_offset: 7 * 60,
            })
        );
        // --days alone is all day, --hours alone is every day.
        let s = added(&["--days", "sat", "--utc-offset", "-05:30"])
            .unwrap()
            .schedule
            .unwrap();
        assert_eq!(
            (s.days, s.start, s.end, s.utc_offset),
            (1 << 5, 0, 1440, -330)
        );
        let s = added(&["--hours", "22:00-06:00", "--utc-offset", "+00:00"])
            .unwrap()
            .schedule
            .unwrap();
        assert_eq!(
            (s.days, s.start, s.end, s.utc_offset),
            (ALL_DAYS, 1320, 360, 0)
        );
    }

    #[test]
    fn the_offset_defaults_to_the_one_of_this_machine() {
        let here = local_utc_offset().expect("Windows reports a time zone");
        let s = added(&["--hours", "08:00-09:00"])
            .unwrap()
            .schedule
            .unwrap();
        assert_eq!(s.utc_offset, here);
    }

    #[test]
    fn add_group_and_schedule_errors() {
        for extra in [
            &["--group"][..],
            &["--group", "--allow"],
            &["--group", "a b"],
            &["--group", ""],
            &["--group", "a", "--group", "b"],
            &["--group", "a", "b"],
            &["--days"],
            &["--days", "monday"],
            &["--days", "mon", "tue"],
            &["--days", "mon", "--days", "tue"],
            &["--hours"],
            &["--hours", "8-9"],
            &["--hours", "08:00-08:00"],
            &["--hours", "08:00-09:00", "x"],
            &["--hours", "08:00-09:00", "--hours", "10:00-11:00"],
            &["--utc-offset", "+07:00"],
            &["--group", "a", "--utc-offset", "+07:00"],
            &["--days", "mon", "--utc-offset"],
            &["--days", "mon", "--utc-offset", "07:00"],
            &["--days", "mon", "--utc-offset", "+14:01"],
            &["--days", "mon", "--utc-offset", "+07:00", "x"],
            &[
                "--days",
                "mon",
                "--utc-offset",
                "+07:00",
                "--utc-offset",
                "+08:00",
            ],
        ] {
            assert!(added(extra).is_err(), "{extra:?}");
        }
        assert_eq!(
            added(&["--utc-offset", "+07:00"]).unwrap_err(),
            "--utc-offset needs --days or --hours"
        );
    }

    #[test]
    fn offset_forms() {
        assert_eq!(parse_offset("+07:00"), Ok(420));
        assert_eq!(parse_offset("+7:00"), Ok(420));
        assert_eq!(parse_offset("-05:30"), Ok(-330));
        assert_eq!(parse_offset("-00:30"), Ok(-30));
        for bad in [
            "", "+", "7", "07:00", "+0700", "+07", "+07:0", "+07:60", "+-7:00", "++7:00",
            "+007:00", "+07:000", " +07:00", "Z",
        ] {
            assert!(parse_offset(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn offsets_from_windows_biases() {
        // Vietnam: no daylight saving.
        assert_eq!(offset_from_bias(0, -420, 0, -60), Some(420));
        // US Eastern in winter and in summer.
        assert_eq!(offset_from_bias(1, 300, 0, -60), Some(-300));
        assert_eq!(offset_from_bias(2, 300, 0, -60), Some(-240));
        assert_eq!(offset_from_bias(u32::MAX, -420, 0, 0), None);
        assert_eq!(offset_from_bias(2, i32::MAX, 0, 1), None);
        assert_eq!(offset_from_bias(0, i32::MIN, 0, 0), None);
        assert_eq!(offset_from_bias(0, 100_000, 0, 0), None);
    }

    #[test]
    fn group_commands() {
        for (words, want) in [
            (&["group", "list"][..], Request::List),
            (
                &["group", "on", "games"],
                Request::GroupSet {
                    name: "games".into(),
                    enabled: true,
                },
            ),
            (
                &["group", "off", "games"],
                Request::GroupSet {
                    name: "games".into(),
                    enabled: false,
                },
            ),
            (
                &["group", "remove", "games", "--yes"],
                Request::GroupRemove {
                    name: "games".into(),
                },
            ),
        ] {
            assert_eq!(parse(&a(words)), Ok(want), "{words:?}");
        }
        let ask = parse(&a(&["group", "remove", "games"])).unwrap_err();
        assert!(
            ask.contains("DELETES") && ask.contains("netgate group remove games --yes"),
            "{ask}"
        );
        for bad in [
            &["group"][..],
            &["group", "show"],
            &["group", "on"],
            &["group", "off"],
            &["group", "remove"],
            &["group", "on", "a b"],
            &["group", "remove", "--yes"],
            &["group", "remove", "games", "--force"],
        ] {
            assert!(parse(&a(bad)).is_err(), "{bad:?}");
        }
        for extra in [
            &["group", "list", "x"][..],
            &["group", "on", "games", "x"],
            &["group", "off", "games", "--yes"],
            &["group", "remove", "games", "--yes", "x"],
        ] {
            assert!(
                matches!(parse(&a(extra)), Err(ref m) if m.starts_with("unexpected argument")),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn list_shows_group_schedule_and_what_is_off() {
        let mut r = added(&[
            "--group",
            "Games",
            "--days",
            "mon-fri",
            "--hours",
            "08:00-17:00",
            "--utc-offset",
            "+07:00",
        ])
        .unwrap();
        r.id = 4;
        let line = rule_line(&r, Mode::BlockList, &[], &[]);
        assert!(
            line.contains("group Games  schedule mon-fri 08:00-17:00 UTC+07:00  expires never"),
            "{line}"
        );
        assert!(!line.contains("off now"), "{line}");
        let off = ["games".to_string()];
        assert!(rule_line(&r, Mode::BlockList, &off, &[4]).contains("group is switched off"));
        assert!(rule_line(&r, Mode::BlockList, &[], &[4]).contains("outside its schedule"));
        // The service decides what is off; another rule's id marks nothing.
        assert!(!rule_line(&r, Mode::BlockList, &off, &[5]).contains("off now"));
        r.schedule = None;
        assert!(rule_line(&r, Mode::BlockList, &[], &[4]).ends_with("(off now)"));
    }

    #[test]
    fn group_list_output() {
        assert!(groups_text(&[], &[]).starts_with("no groups"));
        let in_group = |g: Option<&str>| {
            let mut r = added(&[]).unwrap();
            r.group = g.map(String::from);
            r
        };
        let rules = [
            in_group(Some("work")),
            in_group(Some("Games")),
            in_group(None),
            in_group(Some("games")),
        ];
        assert_eq!(
            groups_text(&rules, &["GAMES".to_string()]),
            "  Games  2 rule(s)  switched off\n  work  1 rule(s)  on"
        );
    }

    #[test]
    fn port_forms() {
        assert_eq!(parse_port("443"), Ok((443, 443)));
        assert_eq!(parse_port("5000-5010"), Ok((5000, 5010)));
        assert!(parse_port("0").is_err());
        assert!(parse_port("0-5").is_err());
        assert!(parse_port("9-5").is_err());
        assert!(parse_port("65536").is_err());
        assert!(parse_port("x").is_err());
        assert!(parse_port("1-").is_err());
        assert!(parse_port("-").is_err());
    }

    #[test]
    fn add_scope_options() {
        let base = ["add", "--exe", r"C:\a.exe"];
        let s = scope_of(&base).unwrap();
        assert_eq!(s, Scope::default());
        let mut v = base.to_vec();
        v.extend([
            "--proto",
            "udp",
            "--port",
            "5000-5010",
            "--addr",
            "2001:db8::1",
        ]);
        let s = scope_of(&v).unwrap();
        assert_eq!(s.protocol, Protocol::Udp);
        assert_eq!(s.remote_port, Some((5000, 5010)));
        assert_eq!(s.remote_addr, vec!["2001:db8::1".parse().unwrap()]);
        // --addr and --local-addr repeat; blocks and ranges are accepted.
        let mut v = base.to_vec();
        v.extend([
            "--addr",
            "10.0.0.1",
            "--addr",
            "10.1.0.0/16",
            "--addr",
            "1.1.1.1-1.1.1.9",
            "--local-addr",
            "192.168.0.0/16",
            "--proto",
            "tcp",
            "--local-port",
            "8000-8100",
        ]);
        let s = scope_of(&v).unwrap();
        assert_eq!(s.remote_addr.len(), 3);
        assert_eq!(s.local_addr.len(), 1);
        assert_eq!(s.local_port, Some((8000, 8100)));
        let mut v = base.to_vec();
        v.extend(["--proto", "icmp"]);
        assert_eq!(scope_of(&v).unwrap().protocol, Protocol::Icmp);
    }

    #[test]
    fn add_service_and_package() {
        let app = |v: &[&str]| match parse(&a(v)).unwrap() {
            Request::Add { rule } => rule.app,
            _ => unreachable!(),
        };
        assert_eq!(
            app(&["add", "--service", "Dnscache"]),
            AppId::Service("Dnscache".into())
        );
        assert_eq!(
            app(&["add", "--package", "Microsoft.WindowsStore_8wekyb3d8bbwe"]),
            AppId::Package("Microsoft.WindowsStore_8wekyb3d8bbwe".into())
        );
        // exactly one app, given once
        assert!(parse(&a(&["add", "--service", "x", "--exe", r"C:.exe"])).is_err());
        assert!(parse(&a(&["add", "--service", "x", "--service", "y"])).is_err());
        assert!(parse(&a(&["add", "--allow"])).is_err());
    }

    #[test]
    fn add_scope_errors() {
        let base = ["add", "--exe", r"C:\a.exe"];
        for extra in [
            vec!["--port", "80"],
            vec!["--proto", "icmp", "--port", "80"],
            vec!["--proto"],
            vec!["--proto", "tcp", "--port", "0"],
            vec!["--proto", "tcp", "--port", "9-5"],
            vec!["--addr", "10.0.0.0/33"],
            vec!["--addr", "example.com"],
            vec!["--addr", "1.1.1.9-1.1.1.1"],
            vec!["--local-port", "80"],
        ] {
            let mut v = base.to_vec();
            v.extend(extra.clone());
            assert!(scope_of(&v).is_err(), "{extra:?}");
        }
        let mut v = base.to_vec();
        v.extend(["--port", "80"]);
        assert_eq!(
            scope_of(&v).unwrap_err(),
            "a port needs protocol tcp or udp"
        );
    }

    #[test]
    fn scope_text_shapes() {
        assert_eq!(scope_text(&Scope::default()), "");
        let s = Scope {
            protocol: Protocol::Tcp,
            remote_port: Some((80, 80)),
            remote_addr: vec!["1.2.3.4".parse().unwrap(), "10.0.0.0/8".parse().unwrap()],
            local_port: Some((8000, 8100)),
            ..Scope::default()
        };
        assert_eq!(
            scope_text(&s),
            "tcp port 80 local-port 8000-8100 addr 1.2.3.4,10.0.0.0/8"
        );
    }

    #[test]
    fn list_shows_any_application_and_shortens_long_address_lists() {
        let entries: Vec<AddrSpec> = (1..=64)
            .map(|i| format!("11.0.0.{i}").parse().unwrap())
            .collect();
        let rules = netgate_core::blocklist::rules_for("bl.ads", &entries);
        let line = rule_line(&rules[0], Mode::BlockList, &[], &[]);
        assert!(
            line.contains(
                "block Both any application  scope: addr (64 entries) 11.0.0.1,11.0.0.2,11.0.0.3,...  group bl.ads"
            ),
            "{line}"
        );
        let short = Scope {
            local_addr: entries[..ADDRS_IN_FULL].to_vec(),
            ..Scope::default()
        };
        assert_eq!(
            scope_text(&short),
            "local-addr 11.0.0.1,11.0.0.2,11.0.0.3,11.0.0.4,11.0.0.5"
        );
    }

    #[test]
    fn blocklist_commands_go_through_parse() {
        assert_eq!(parse(&a(&["blocklist", "list"])), Ok(Request::List));
        assert!(parse(&a(&["blocklist"])).is_err());
        assert!(USAGE.contains("netgate blocklist update <name> <https-url | file>"));
    }

    #[test]
    fn stats_and_log_commands() {
        for (words, want) in [
            (&["stats"][..], Request::Stats),
            (&["stats", "clear"], Request::StatsClear),
            (&["log", "on"], Request::LogFile { on: true }),
            (&["log", "off"], Request::LogFile { on: false }),
            (&["log", "status"], Request::List),
        ] {
            assert_eq!(parse(&a(words)), Ok(want), "{words:?}");
        }
        for extra in [
            &["stats", "clear", "all"][..],
            &["log", "on", "now"],
            &["log", "off", "x"],
            &["log", "status", "x"],
        ] {
            assert!(
                matches!(parse(&a(extra)), Err(ref m) if m.starts_with("unexpected argument")),
                "{extra:?}"
            );
        }
        assert!(parse(&a(&["stats", "reset"]))
            .unwrap_err()
            .starts_with("unknown stats command"));
        assert!(parse(&a(&["log"])).is_err());
        assert!(parse(&a(&["log", "show"])).is_err());
        assert!(USAGE.contains("netgate stats clear") && USAGE.contains("OFF by default"));
    }

    #[test]
    fn stats_output() {
        let stat = |app: Option<&str>, remote: Option<&str>| AppStat {
            app: app.map(String::from),
            blocked: 12,
            by_netgate: 5,
            allowed: 3,
            first_seen: 1,
            last_seen: 2,
            last_remote: remote.map(|r| r.parse().unwrap()),
            last_remote_port: 443,
            last_protocol: 6,
        };
        let apps = [
            stat(Some("C:\\a\u{202e}.exe"), Some("1.2.3.4")),
            stat(None, None),
        ];
        let text = stats_text(100, &apps, 0, 0, 700);
        assert!(
            text.starts_with("counting since unix 100 (10 minute(s) ago)\n"),
            "{text}"
        );
        let line = text.lines().find(|l| l.contains("1.2.3.4")).unwrap();
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            ["12", "5", "3", "1.2.3.4:443", "tcp", r"C:\a\u{202e}.exe"]
        );
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("(no program named)"), "{text}");
        assert!(text.contains("Windows audits") && text.contains("no bytes"));
        assert!(!text.contains("faster than") && !text.contains("were dropped from"));

        let text = stats_text(100, &[], 7, 2, 50);
        assert!(text.contains("(0 minute(s) ago)"), "{text}");
        assert!(text.contains("no connections counted"));
        assert!(text.contains("7 event(s) came faster"));
        assert!(text.contains("2 program(s) were dropped from the counts"));
    }

    #[test]
    fn destinations() {
        let ip = |s: &str| Some(s.parse().unwrap());
        assert_eq!(destination_text(None, 443, 6), "-");
        assert_eq!(
            destination_text(ip("2001:db8::1"), 53, 17),
            "[2001:db8::1]:53 udp"
        );
        assert_eq!(destination_text(ip("1.2.3.4"), 0, 1), "1.2.3.4 icmp");
        assert_eq!(destination_text(ip("1.2.3.4"), 0, 47), "1.2.3.4 proto 47");
    }

    #[test]
    fn events_show_the_cause_of_a_drop() {
        let mut e = LoggedEvent {
            seq: 4,
            event: netgate_core::NetEvent {
                time: 7,
                kind: netgate_core::EventKind::Drop,
                app: Some("C:\\a\u{202e}.exe".into()),
                protocol: 6,
                remote: Some("1.2.3.4".parse().unwrap()),
                remote_port: 443,
                local_port: 50000,
                filter_id: None,
            },
            cause: None,
        };
        assert_eq!(
            event_line(&e),
            r"     4  Drop  7  proto 6  -> 1.2.3.4:443  C:\a\u{202e}.exe"
        );
        for (cause, shown) in [
            (Cause::NoRule, "(no rule)"),
            (Cause::Rule { id: 3 }, "(rule 3)"),
            (Cause::Other, "(not a current netgate filter)"),
        ] {
            e.cause = Some(cause);
            let line = event_line(&e);
            assert!(
                line.contains(&format!("1.2.3.4:443  {shown}  C:")),
                "{line}"
            );
        }
    }

    #[test]
    fn log_status_output() {
        let on = log_status_text(true);
        assert!(on.starts_with("log file: on\n"), "{on}");
        assert!(
            on.contains(r"%ProgramData%\netgate\logs\netgate.log  (5 MiB per file, 4 older files)"),
            "{on}"
        );
        let off = log_status_text(false);
        assert!(off.starts_with("log file: off"), "{off}");
        assert!(
            off.contains("when on, written to")
                && off.contains("blocked connections")
                && off.contains("allowed ones too")
        );
    }

    #[test]
    fn add_rejects_allow_and_block_together() {
        let r = parse(&[
            "add".into(),
            "--exe".into(),
            r"C:\a.exe".into(),
            "--allow".into(),
            "--block".into(),
        ]);
        assert!(r.is_err());
    }
}
