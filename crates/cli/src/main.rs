//! `netgate` command line client. Talks to the elevated service over the local named pipe.
//!
//! netgate status | list | panic | events [after-seq]
//! netgate add --exe <path> [--out|--in|--both] [--minutes N]    (always a block rule for now)
//! netgate remove <id>
//! netgate mode block_list
//! netgate export [file] [--force]    (rules as JSON, to stdout when no file)
//! netgate import <file>              (all or nothing, duplicates skipped)

use netgate_core::client::call;
use netgate_core::proto::{Request, Response, MAX_LINE};
use netgate_core::transfer::{export_rules, import_rules, MAX_BYTES};
use netgate_core::{AppId, Config, Direction, Mode, Rule, RuleAction, Scope};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  netgate status | list | panic | events [after-seq]
  netgate add --exe <path> [--out|--in|--both] [--minutes N]
  netgate remove <id>
  netgate mode block_list
  netgate export [file] [--force]
  netgate import <file>";

fn parse(args: &[String]) -> Result<Request, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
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
        Some("mode") => match args.get(1).map(String::as_str) {
            Some("block_list") => Ok(Request::SetMode {
                mode: Mode::BlockList,
            }),
            Some("allow_list") => Ok(Request::SetMode {
                mode: Mode::AllowList,
            }),
            _ => Err("mode must be block_list or allow_list".into()),
        },
        Some("add") => {
            let (mut exe, mut dir, mut minutes) = (None, Direction::Outbound, None::<u64>);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--exe" => exe = Some(it.next().ok_or("--exe needs a path")?.clone()),
                    "--out" => dir = Direction::Outbound,
                    "--in" => dir = Direction::Inbound,
                    "--both" => dir = Direction::Both,
                    "--minutes" => {
                        let v = it.next().ok_or("--minutes needs a number")?;
                        minutes = Some(v.parse().map_err(|_| "--minutes must be a number")?);
                    }
                    other => return Err(format!("unknown option {other}")),
                }
            }
            let expires_at = match minutes {
                Some(m) => Some(Rule::expiry_after_minutes(now, m).ok_or("--minutes too large")?),
                None => None,
            };
            Ok(Request::Add {
                rule: Rule {
                    id: 0,
                    app: AppId::Exe(exe.ok_or("add needs --exe <path>")?),
                    direction: dir,
                    action: RuleAction::Block,
                    scope: Scope::default(),
                    expires_at,
                },
            })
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
    let text = export_rules(&cfg)
        + "
";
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
        Ok(j) if j.len() < MAX_LINE => req,
        Ok(_) => die(format!(
            "too many rules for one request (the pipe accepts at most {MAX_LINE} bytes); split the file"
        )),
        Err(e) => die(e),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
        Ok(Response::State { mode, rules }) => {
            println!("mode: {mode:?}");
            for r in rules {
                println!(
                    "{:>4}  {:?} {:?} {:?}  expires {:?}",
                    r.id, r.action, r.direction, r.app, r.expires_at
                );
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
