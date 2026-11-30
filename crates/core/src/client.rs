//! Blocking named-pipe client for the service. Shared by the CLI and the UI.
//!
//! The pipe name can be taken by any local process while the service is not running, so on Windows
//! the client (1) opens it with an *identification* impersonation level, so a fake server can never
//! act with our (administrator) token, and (2) checks that the process serving the pipe is SYSTEM
//! or elevated before it sends anything (a standard user cannot be either).

use crate::proto::{read_line_max, Request, Response, MAX_REPLY, PIPE_NAME};
use std::fs::OpenOptions;
use std::io::{BufReader, Write};
use std::time::Duration;

/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: the server may only identify us.
#[cfg(windows)]
const SQOS_IDENTIFICATION: u32 = 0x0010_0000 | 0x0001_0000;

/// Whether the process serving the pipe is SYSTEM or runs elevated. `None` when that cannot be
/// determined: an unknown answer never blocks the client, because `panic` must always get through.
#[cfg(windows)]
fn server_is_trusted(pipe: &std::fs::File) -> Option<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenElevation, TokenUser, WinLocalSystemSid,
        TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pid = 0u32;
    // SAFETY: `pipe` is a valid open pipe handle for the duration of the call; `pid` is writable.
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }.ok()?;
    // SAFETY: plain call; the handle it returns is closed below.
    let process = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(p) => p,
        // The process that created the pipe no longer exists (a fake server can hand its pipe
        // handle to another process and exit): the pipe is not served by a netgate service.
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Some(false),
        // Access denied and the like: cannot tell, do not block (`panic` must get through).
        Err(_) => return None,
    };
    let mut token = HANDLE::default();
    // SAFETY: `process` is a valid handle; `token` is a writable out pointer.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    // SAFETY: `process` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(process) };
    opened.ok()?;

    let mut result = None;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION and its exact size is passed.
    let got = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    if got.is_ok() && elevation.TokenIsElevated != 0 {
        result = Some(true);
    } else if got.is_ok() {
        // Not elevated: still fine when it is the SYSTEM account (a service runs unelevated-flagged
        // tokens on some builds). Otherwise it is not the service.
        let mut buf = vec![0u8; 256];
        // SAFETY: `buf` is a writable buffer of the stated size.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                &mut len,
            )
        };
        if ok.is_ok() {
            // SAFETY: GetTokenInformation filled `buf` with a TOKEN_USER (aligned for it: the Vec
            // allocation is at least 8-byte aligned in practice, and we only read it unaligned).
            let user: TOKEN_USER = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
            // SAFETY: the SID pointer points into `buf`, which is alive.
            let system = unsafe { IsWellKnownSid(user.User.Sid, WinLocalSystemSid) }.as_bool();
            result = Some(system);
        }
    }
    // SAFETY: `token` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(token) };
    result
}

/// Sends one request and waits for the single reply line. Errors are short human-readable strings.
pub fn call(req: &Request) -> Result<Response, String> {
    let mut json = serde_json::to_string(req).map_err(|e| e.to_string())?;
    json.push('\n');
    let mut pipe = None;
    for _ in 0..40 {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.security_qos_flags(SQOS_IDENTIFICATION);
        }
        match opts.open(PIPE_NAME) {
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
    #[cfg(windows)]
    if server_is_trusted(&pipe) == Some(false) {
        return Err(
            "the process serving the netgate pipe is not SYSTEM or elevated: it is not the netgate service, refusing to talk to it"
                .into(),
        );
    }
    pipe.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    let line = read_line_max(&mut BufReader::new(&mut pipe), MAX_REPLY)
        .map_err(|e| e.to_string())?
        .ok_or("service closed the connection")?;
    serde_json::from_str(&line).map_err(|e| format!("bad reply: {e}"))
}
