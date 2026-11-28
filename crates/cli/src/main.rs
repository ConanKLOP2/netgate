//! `netgate` command line client. Talks to the elevated service over the local named pipe.
//!
//! netgate status | list | panic | events [after-seq]
//! netgate add --exe <path> [--out|--in|--both] [--minutes N]    (always a block rule for now)
//! netgate remove <id>
//! netgate mode block_list

use netgate_core::proto::{read_line_limited, Request, Response, PIPE_NAME};
use netgate_core::{AppId, Direction, Mode, Rule, RuleAction, Scope};
use std::fs::OpenOptions;
use std::io::{BufReader, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  netgate status | list | panic | events [after-seq]
  netgate add --exe <path> [--out|--in|--both] [--minutes N]
  netgate remove <id>
  netgate mode block_list";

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

fn call(req: &Request) -> Result<Response, String> {
    let mut json = serde_json::to_string(req).map_err(|e| e.to_string())?;
    json.push('\n');
    let mut pipe = None;
    for _ in 0..20 {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(f) => {
                pipe = Some(f);
                break;
            }
            // 231 = ERROR_PIPE_BUSY: the single instance is serving someone else.
            Err(e) if e.raw_os_error() == Some(231) => {
                std::thread::sleep(Duration::from_millis(250))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err("service is not running (start netgate-service run, elevated)".into())
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err("access denied: run this from an elevated shell".into())
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let mut pipe = pipe.ok_or("service is busy, try again")?;
    pipe.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    let line = read_line_limited(&mut BufReader::new(&mut pipe))
        .map_err(|e| e.to_string())?
        .ok_or("service closed the connection")?;
    serde_json::from_str(&line).map_err(|e| format!("bad reply: {e}"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let req = match parse(&args) {
        Ok(r) => r,
        Err(m) => {
            eprintln!("{m}");
            std::process::exit(2);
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
