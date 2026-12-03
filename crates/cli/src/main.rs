//! `netgate` command line client. Talks to the elevated service over the local named pipe.
//!
//! netgate status | list | panic | events [after-seq]
//! netgate add (--exe <path> | --service <name> | --package <family>) [--allow] [--out|--in|--both] [--minutes N]
//!             [--proto tcp|udp|icmp] [--port N|A-B] [--addr A]... [--local-port N|A-B] [--local-addr A]...
//! netgate remove <id>
//! netgate pin <id> [sha256]    (trust what the rule's file contains now)
//! netgate mode block_list | allow_list --yes   (allow_list can cut the network off, see README)
//! netgate confirm                              (keep allow-list mode within 60 s)
//! netgate export [file] [--force]    (rules as JSON, to stdout when no file)
//! netgate import <file>              (all or nothing, duplicates skipped)
//! netgate apps [--ignored]           (programs without a rule that were noticed; not a complete list)
//! netgate apps on | off | clear      (noticing is off by default and never creates a rule)
//! netgate apps ignore <path> | unignore <path>

use netgate_core::client::call;
use netgate_core::discovery::SeenProgram;
use netgate_core::proto::{Request, Response, MAX_REQUEST};
use netgate_core::transfer::{export_rules, import_rules, MAX_BYTES};
use netgate_core::{
    AddrSpec, AppId, Config, Direction, Mode, PinKind, PinProblem, Protocol, Rule, RuleAction,
    Scope, PIN_LEN,
};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  netgate status | list | panic | events [after-seq]
  netgate add (--exe <path> | --service <name> | --package <family>) [--allow] [--out|--in|--both] [--minutes N]
              [--proto tcp|udp|icmp] [--port N|A-B] [--addr A]... [--local-port N|A-B] [--local-addr A]...
              (A = IP, CIDR block 10.0.0.0/8, or range 1.1.1.1-1.1.1.9; --addr and --local-addr may repeat)
              [--pin]  (--exe only: an allow rule then grants nothing once the file's content changes)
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
  netgate apps unignore <path>";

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
            let items: Vec<String> = list.iter().map(ToString::to_string).collect();
            parts.push(format!("{label} {}", items.join(",")));
        }
    }
    parts.join(" ")
}

/// One line of `list` output. An allow rule is marked inactive while the mode is block_list.
fn rule_line(r: &Rule, mode: Mode) -> String {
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
        AppId::Exe(p) => format!("exe {p}"),
        AppId::Package(n) => format!("package {n}"),
        AppId::Service(n) => format!("service {n}"),
    };
    let expires = r
        .expires_at
        .map_or("never".to_string(), |t| format!("unix {t}"));
    let pinned = r.pin.as_ref().map_or(String::new(), |p| {
        format!("  pinned {}", p.get(..12).unwrap_or(p))
    });
    format!(
        "{:>4}  {action} {:?} {app}{}{}{pinned}  expires {expires}{inactive}",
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

/// True for characters that could hide or reorder what a printed path really says: controls,
/// line separators, bidirectional marks and overrides, zero-width and other invisible characters.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// A path as it is safe to print: deceptive characters become `\u{..}`.
fn safe_path(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for c in p.chars() {
        if is_deceptive(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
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

fn parse(args: &[String]) -> Result<Request, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Words after a complete command are an error, not silently ignored (`netgate remove 3 4`).
    let most = match args.first().map(String::as_str) {
        Some("status" | "list" | "panic" | "confirm") => 1,
        Some("remove" | "events") => 2,
        Some("pin") => 3,
        Some("mode") if args.get(1).map(String::as_str) == Some("block_list") => 2,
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
            // The core wording for a port without a protocol, a port on icmp, a bad range.
            let mut probe = Rule {
                id: 0,
                app: AppId::Service("probe".into()),
                direction: dir,
                action,
                scope: scope.clone(),
                expires_at: None,
                pin: None,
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
                Ok(()) => println!("exported {} rule(s) to {f}", cfg.rules.len()),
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
            ..
        }) => {
            println!("mode: {mode:?}");
            for r in rules {
                println!("{}", rule_line(&r, mode));
                if let Some(l) = pin_problem_line(r.id, &pin_problems) {
                    println!("{l}");
                }
            }
            // The service says when the listed rules are not all enforced (start-up trouble).
            if let Some(w) = warning {
                eprintln!("WARNING: {w}");
            }
        }
        Ok(Response::Events { events }) => {
            for e in events {
                let x = e.event;
                println!(
                    "{:>6}  {:?}  {}  proto {}  -> {}:{}  {}",
                    e.seq,
                    x.kind,
                    x.time,
                    x.protocol,
                    x.remote.map_or("?".into(), |a| a.to_string()),
                    x.remote_port,
                    x.app.as_deref().unwrap_or("?")
                );
            }
        }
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
        };
        assert!(rule_line(&r, Mode::AllowList).contains("pinned 0123456789ab "));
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
        };
        assert!(rule_line(&r, Mode::BlockList).contains("inactive"));
        assert!(!rule_line(&r, Mode::AllowList).contains("inactive"));
        assert!(rule_line(&r, Mode::AllowList).contains("allow"));
        r.action = RuleAction::Block;
        assert!(!rule_line(&r, Mode::BlockList).contains("inactive"));
        assert!(rule_line(&r, Mode::BlockList).contains("block"));
        let line = rule_line(&r, Mode::BlockList);
        assert!(
            line.contains(r"exe C:\a.exe") && line.contains("expires never"),
            "{line}"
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
