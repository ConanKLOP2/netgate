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

/// There are no named pipes to impersonate elsewhere.
#[cfg(not(windows))]
fn server_is_trusted(_pipe: &std::fs::File) -> Option<bool> {
    None
}

/// Sends one request and waits for the single reply line. Errors are short human-readable strings.
pub fn call(req: &Request) -> Result<Response, String> {
    parse_reply(&call_line(req)?)
}

/// [`call`] without reading the reply: the raw line, for a caller that polls and can tell from it
/// that nothing changed. The server is checked and the length limited on every connection.
pub fn call_line(req: &Request) -> Result<String, String> {
    line_on(PIPE_NAME, req, server_is_trusted)
}

/// The reply in a line of [`call_line`].
pub fn parse_reply(line: &str) -> Result<Response, String> {
    serde_json::from_str(line).map_err(|e| format!("bad reply: {e}"))
}

/// [`call_line`] on the pipe `name`, judging its server with `trusted`. Separate so that tests can
/// use a private pipe.
fn line_on(
    name: &str,
    req: &Request,
    trusted: fn(&std::fs::File) -> Option<bool>,
) -> Result<String, String> {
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
        match opts.open(name) {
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
    if trusted(&pipe) == Some(false) {
        return Err(
            "the process serving the netgate pipe is not SYSTEM or elevated: it is not the netgate service, refusing to talk to it"
                .into(),
        );
    }
    pipe.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    let line = read_line_max(&mut BufReader::new(&mut pipe), MAX_REPLY)
        .map_err(|e| e.to_string())?
        .ok_or("service closed the connection")?;
    Ok(line)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::BufRead;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread::JoinHandle;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, RevertToSelf, SecurityIdentification, TokenElevation,
        TokenImpersonationLevel, SECURITY_IMPERSONATION_LEVEL, TOKEN_ELEVATION,
        TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
        PIPE_ACCESS_INBOUND,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    /// [`call`] on a private pipe.
    fn call_on(
        name: &str,
        req: &Request,
        trusted: fn(&File) -> Option<bool>,
    ) -> Result<Response, String> {
        parse_reply(&line_on(name, req, trusted)?)
    }

    /// A pipe name nobody else uses: never the one of the real service.
    fn private_name() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            r"\\.\pipe\netgate-unit-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// The single instance of a pipe of that name, owned by this process.
    fn create(name: &str, access: FILE_FLAGS_AND_ATTRIBUTES) -> File {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated and outlives the call; no security attributes.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                access | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!handle.is_invalid(), "{}", std::io::Error::last_os_error());
        // SAFETY: a fresh handle that nothing else owns; the `File` closes it.
        unsafe { File::from_raw_handle(handle.0) }
    }

    fn handle_of(f: &File) -> HANDLE {
        HANDLE(f.as_raw_handle())
    }

    fn accept(pipe: &File) {
        // SAFETY: `pipe` is an open pipe server handle opened for synchronous I/O.
        if let Err(e) = unsafe { ConnectNamedPipe(handle_of(pipe), None) } {
            // The client was quicker than us: it is there, or has already hung up.
            let quick = [ERROR_PIPE_CONNECTED, ERROR_NO_DATA].map(|w| w.to_hresult());
            assert!(quick.contains(&e.code()), "{e}");
        }
    }

    fn token_value<T: Default>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> T {
        let mut value = T::default();
        let mut len = 0u32;
        // SAFETY: the buffer is a `T`, the type `class` returns, and its exact size is passed.
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(std::ptr::from_mut(&mut value).cast()),
                size_of::<T>() as u32,
                &mut len,
            )
        }
        .unwrap();
        // SAFETY: the token was opened by the caller for this call and is closed exactly once.
        unsafe { CloseHandle(token) }.unwrap();
        value
    }

    /// How far the server may act as the client that is connected to `pipe`.
    fn client_level(pipe: &File) -> SECURITY_IMPERSONATION_LEVEL {
        // SAFETY: `pipe` is a connected server handle whose data has been read.
        unsafe { ImpersonateNamedPipeClient(handle_of(pipe)) }.unwrap();
        let mut token = HANDLE::default();
        // SAFETY: pseudo handle of this thread; `token` is a writable out pointer. Opened with the
        // process's own rights, as an identification token cannot be used to open itself.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
        // SAFETY: ends the impersonation started above on this thread.
        unsafe { RevertToSelf() }.unwrap();
        opened.unwrap();
        token_value(token, TokenImpersonationLevel)
    }

    fn we_are_elevated() -> bool {
        let mut token = HANDLE::default();
        // SAFETY: pseudo handle of this process; `token` is a writable out pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.unwrap();
        token_value::<TOKEN_ELEVATION>(token, TokenElevation).TokenIsElevated != 0
    }

    struct Seen {
        /// What the client sent; empty when it hung up without sending anything.
        request: String,
        level: Option<SECURITY_IMPERSONATION_LEVEL>,
    }

    /// Takes one client, reads one line and answers with `reply`.
    fn serve(pipe: File, reply: &'static str) -> JoinHandle<Seen> {
        std::thread::spawn(move || {
            accept(&pipe);
            let mut request = String::new();
            // A client that hangs up shows as an end of file or a broken pipe.
            let _ = BufReader::new(&pipe).read_line(&mut request);
            let level = (!request.is_empty()).then(|| client_level(&pipe));
            if level.is_some() {
                (&pipe).write_all(reply.as_bytes()).unwrap();
            }
            Seen { request, level }
        })
    }

    const PONG: &str = "{\"status\":\"ok\",\"message\":\"pong\"}\n";

    fn pong() -> String {
        serde_json::to_string(&Response::ok("pong")).unwrap() + "\n"
    }

    fn exchange(
        reply: &'static str,
        trusted: fn(&File) -> Option<bool>,
    ) -> (Result<Response, String>, Seen) {
        let name = private_name();
        let server = serve(create(&name, PIPE_ACCESS_DUPLEX), reply);
        let got = call_on(&name, &Request::List, trusted);
        (got, server.join().unwrap())
    }

    fn is_pong(got: &Result<Response, String>) -> bool {
        matches!(got, Ok(Response::Ok { message }) if message == "pong")
    }

    #[test]
    fn a_server_that_fails_the_check_is_sent_nothing() {
        let (got, seen) = exchange(PONG, |_| Some(false));
        let why = got.unwrap_err();
        assert!(why.contains("it is not the netgate service"), "{why}");
        assert_eq!(seen.request, "");
    }

    #[test]
    fn a_trusted_server_gets_the_request_and_may_only_identify_us() {
        assert_eq!(pong(), PONG, "the canned reply is what the service sends");
        let (got, seen) = exchange(PONG, |_| Some(true));
        assert!(is_pong(&got), "{got:?}");
        assert_eq!(
            seen.request,
            serde_json::to_string(&Request::List).unwrap() + "\n"
        );
        assert_eq!(seen.level, Some(SecurityIdentification));
    }

    #[test]
    fn the_raw_line_is_the_reply_and_the_server_is_checked_first() {
        let name = private_name();
        let server = serve(create(&name, PIPE_ACCESS_DUPLEX), PONG);
        let line = line_on(&name, &Request::List, |_| Some(true)).unwrap();
        assert_eq!(line.trim_end(), PONG.trim_end());
        assert!(is_pong(&parse_reply(&line)));
        server.join().unwrap();

        let name = private_name();
        let server = serve(create(&name, PIPE_ACCESS_DUPLEX), PONG);
        let why = line_on(&name, &Request::List, |_| Some(false)).unwrap_err();
        assert!(why.contains("it is not the netgate service"), "{why}");
        assert_eq!(server.join().unwrap().request, "");
    }

    #[test]
    fn an_unknown_answer_does_not_block_the_client() {
        // `panic` must always get through.
        let (got, _) = exchange(PONG, |_| None);
        assert!(is_pong(&got), "{got:?}");
    }

    #[test]
    fn the_real_check_trusts_exactly_an_elevated_server() {
        // Both outcomes are covered between an ordinary shell and CI, which runs elevated.
        let elevated = we_are_elevated();
        let name = private_name();
        let server = create(&name, PIPE_ACCESS_DUPLEX);
        let client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        assert_eq!(server_is_trusted(&client), Some(elevated));
        drop((client, server));

        let (got, seen) = exchange(PONG, server_is_trusted);
        if elevated {
            assert!(is_pong(&got), "{got:?}");
        } else {
            assert!(got.unwrap_err().contains("not SYSTEM or elevated"));
            assert_eq!(seen.request, "");
        }
    }

    #[test]
    fn what_is_no_pipe_gives_no_answer() {
        let file = tempfile::tempfile().unwrap();
        assert_eq!(server_is_trusted(&file), None);
    }

    #[test]
    fn a_missing_or_garbled_reply_is_an_error() {
        let (got, _) = exchange("", |_| Some(true));
        assert_eq!(got.unwrap_err(), "service closed the connection");
        let (got, _) = exchange("hello\n", |_| Some(true));
        let why = got.unwrap_err();
        assert!(why.starts_with("bad reply: "), "{why}");
    }

    #[test]
    fn a_pipe_that_does_not_exist_means_the_service_is_not_running() {
        let why = call_on(&private_name(), &Request::List, |_| Some(true)).unwrap_err();
        assert!(why.starts_with("service is not running"), "{why}");
    }

    #[test]
    fn a_pipe_we_may_not_open_asks_for_an_elevated_shell() {
        let name = private_name();
        // Clients of an inbound pipe may not read from it.
        let _server = create(&name, PIPE_ACCESS_INBOUND);
        let why = call_on(&name, &Request::List, |_| Some(true)).unwrap_err();
        assert_eq!(why, "access denied: run this from an elevated shell");
    }

    #[test]
    fn a_busy_pipe_is_waited_for() {
        let name = private_name();
        let pipe = create(&name, PIPE_ACCESS_DUPLEX);
        let other = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            drop(other);
            // SAFETY: `pipe` is an open pipe server handle.
            unsafe { DisconnectNamedPipe(handle_of(&pipe)) }.unwrap();
            serve(pipe, PONG).join().unwrap()
        });
        let got = call_on(&name, &Request::List, |_| Some(true));
        assert!(is_pong(&got), "{got:?}");
        server.join().unwrap();
    }

    #[test]
    fn a_pipe_that_stays_busy_is_given_up() {
        let name = private_name();
        let _server = create(&name, PIPE_ACCESS_DUPLEX);
        let _other = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        let why = call_on(&name, &Request::List, |_| Some(true)).unwrap_err();
        assert_eq!(why, "service is busy, try again");
    }
}
