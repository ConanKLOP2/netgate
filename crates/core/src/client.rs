//! Blocking named-pipe client for the service (std only). Shared by the CLI and the UI.

use crate::proto::{read_line_max, Request, Response, MAX_REPLY, PIPE_NAME};
use std::fs::OpenOptions;
use std::io::{BufReader, Write};
use std::time::Duration;

/// Sends one request and waits for the single reply line. Errors are short human-readable strings.
pub fn call(req: &Request) -> Result<Response, String> {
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
    let line = read_line_max(&mut BufReader::new(&mut pipe), MAX_REPLY)
        .map_err(|e| e.to_string())?
        .ok_or("service closed the connection")?;
    serde_json::from_str(&line).map_err(|e| format!("bad reply: {e}"))
}
