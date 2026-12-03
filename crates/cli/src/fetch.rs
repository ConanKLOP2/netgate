//! Downloading a text over HTTPS with WinHTTP, and nothing else: no other scheme, no user info
//! in the URL, certificate validation left on, no redirect that leaves HTTPS, status 200 only,
//! time limits, a size limit and UTF-8 only. The server is untrusted.

use netgate_core::blocklist::MAX_LIST_BYTES;
use std::net::Ipv6Addr;

/// Longest URL accepted.
const MAX_URL: usize = 2048;

/// The parts of an accepted URL, as WinHTTP wants them.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpsUrl {
    /// Host name, IPv4 address or bracketed IPv6 address.
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`. A fragment is dropped.
    pub path: String,
}

/// Accepts `https://host[:port][/path][?query]` in ASCII, without user info.
pub fn parse_url(url: &str) -> Result<HttpsUrl, String> {
    if url.len() > MAX_URL {
        return Err(format!("the URL is longer than {MAX_URL} characters"));
    }
    if !url
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'<' | b'>' | b'\\'))
    {
        return Err("the URL has a space, a quote, a backslash or a non-ASCII character (percent-encode it; write international host names as punycode)".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("the URL must start with https://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("only https:// URLs are downloaded".into());
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err("a URL with a user name or password is refused".into());
    }
    let bad_host = || "the URL has no usable host name".to_string();
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (address, after) = inner.split_once(']').ok_or_else(bad_host)?;
        address.parse::<Ipv6Addr>().map_err(|_| bad_host())?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or_else(bad_host)?),
        };
        (format!("[{address}]"), port)
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (authority, None),
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err(bad_host());
        }
        (name.to_string(), port)
    };
    let port = match port {
        None => 443,
        Some(p) => Some(p)
            .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or("the port in the URL must be 1-65535")?,
    };
    let tail = tail.split('#').next().unwrap_or("");
    let path = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    Ok(HttpsUrl { host, port, path })
}

/// Collects a body from `next` (0 = end), never keeping more than a list may have.
fn read_body(mut next: impl FnMut(&mut [u8]) -> Result<usize, String>) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = next(&mut buf)?;
        if n == 0 {
            return Ok(body);
        }
        let chunk = buf.get(..n).ok_or("more bytes reported than asked for")?;
        if body.len().saturating_add(chunk.len()) > MAX_LIST_BYTES {
            return Err(format!("the list is larger than {MAX_LIST_BYTES} bytes"));
        }
        body.extend_from_slice(chunk);
    }
}

/// A body shorter or longer than announced is not the list: a cut-off list would drop entries.
fn check_length(got: usize, announced: Option<u32>) -> Result<(), String> {
    match announced {
        Some(n) if usize::try_from(n).ok() != Some(got) => Err(format!(
            "the server announced {n} bytes but sent {got}: download incomplete"
        )),
        _ => Ok(()),
    }
}

#[cfg(windows)]
mod winhttp {
    use super::{check_length, read_body, HttpsUrl, MAX_LIST_BYTES};
    use std::ffi::c_void;
    use std::time::{Duration, Instant};
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
        WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DISABLE_AUTHENTICATION,
        WINHTTP_DISABLE_COOKIES, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE,
        WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP, WINHTTP_QUERY_CONTENT_LENGTH,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    const RESOLVE_MS: i32 = 10_000;
    const CONNECT_MS: i32 = 10_000;
    const SEND_MS: i32 = 15_000;
    const RECEIVE_MS: i32 = 15_000;
    /// A server that trickles its answer is given up after this long.
    const TOTAL: Duration = Duration::from_secs(120);
    const MAX_REDIRECTS: u32 = 5;

    /// A WinHTTP session, connection or request handle.
    struct Handle(*mut c_void);

    impl Handle {
        fn new(raw: *mut c_void, what: &str) -> Result<Self, String> {
            if raw.is_null() {
                Err(describe(what, &windows::core::Error::from_thread()))
            } else {
                Ok(Self(raw))
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is non-null, came from a WinHTTP open call and is closed once.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }

    /// The system has no message text for most WinHTTP errors.
    fn describe(what: &str, e: &windows::core::Error) -> String {
        let code = e.code().0 & 0xFFFF;
        let why = match code {
            12002 => "timed out",
            12007 => "the host name cannot be resolved",
            12029 => "cannot connect to the server",
            12030 => "the connection was broken",
            12152 => "the server sent an invalid answer",
            12156 => "a redirect was refused or failed",
            12157 => "the secure channel could not be set up",
            12175 => "the secure connection failed (is the certificate valid?)",
            _ => return format!("{what}: {e}"),
        };
        format!("{what}: {why} (WinHTTP error {code})")
    }

    fn set_u32(handle: &Handle, option: u32, value: u32) -> Result<(), String> {
        // SAFETY: `handle` is a live WinHTTP handle and the buffer is the 4 bytes of a DWORD,
        // which is what the options set here take.
        unsafe { WinHttpSetOption(Some(handle.0), option, Some(&value.to_ne_bytes())) }
            .map_err(|e| describe("WinHttpSetOption", &e))
    }

    /// A numeric response header; `None` when it is absent or no 32-bit number.
    fn number_header(request: &Handle, which: u32) -> Option<u32> {
        let mut value = 0u32;
        let mut len = 4u32;
        // SAFETY: `request` has received its response; the buffer is a writable u32 whose size
        // is in `len`; no header name and no index are used.
        unsafe {
            WinHttpQueryHeaders(
                request.0,
                which | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(std::ptr::from_mut(&mut value).cast()),
                &mut len,
                std::ptr::null_mut(),
            )
        }
        .ok()
        .map(|()| value)
    }

    pub fn get(url: &HttpsUrl) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        // SAFETY: the strings are NUL-terminated literals or null (no named proxy).
        let session = unsafe {
            WinHttpOpen(
                w!("netgate"),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        let session = Handle::new(session, "WinHttpOpen")?;
        // SAFETY: `session` is a live session handle.
        unsafe { WinHttpSetTimeouts(session.0, RESOLVE_MS, CONNECT_MS, SEND_MS, RECEIVE_MS) }
            .map_err(|e| describe("WinHttpSetTimeouts", &e))?;
        let host = HSTRING::from(url.host.as_str());
        // SAFETY: `session` is live; `host` is a NUL-terminated string that outlives the call.
        let connection = unsafe { WinHttpConnect(session.0, &host, url.port, 0) };
        let connection = Handle::new(connection, "WinHttpConnect")?;
        let path = HSTRING::from(url.path.as_str());
        // SAFETY: `connection` is live; the strings outlive the call; null means the default
        // version, no referrer and no list of accepted types.
        let request = unsafe {
            WinHttpOpenRequest(
                connection.0,
                w!("GET"),
                &path,
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        let request = Handle::new(request, "WinHttpOpenRequest")?;
        // No security flag is ever set: the certificate is validated by default.
        set_u32(
            &request,
            WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
        )?;
        set_u32(
            &request,
            WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
            MAX_REDIRECTS,
        )?;
        // We may run elevated: never offer the user's credentials or keep cookies.
        set_u32(
            &request,
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES,
        )?;
        // SAFETY: `request` is live; there are no extra headers and no body.
        unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }
            .map_err(|e| describe("sending the request", &e))?;
        // SAFETY: the request was sent; the reserved pointer must be null.
        unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }
            .map_err(|e| describe("receiving the answer", &e))?;
        match number_header(&request, WINHTTP_QUERY_STATUS_CODE) {
            Some(200) => {}
            Some(n) => return Err(format!("the server answered with status {n}, not 200")),
            None => return Err("the server sent no status".into()),
        }
        let announced = number_header(&request, WINHTTP_QUERY_CONTENT_LENGTH);
        if announced.is_some_and(|n| usize::try_from(n).map_or(true, |n| n > MAX_LIST_BYTES)) {
            return Err(format!("the list is larger than {MAX_LIST_BYTES} bytes"));
        }
        let body = read_body(|buf| {
            if started.elapsed() > TOTAL {
                return Err(format!("not downloaded within {} s", TOTAL.as_secs()));
            }
            let size = u32::try_from(buf.len()).map_err(|e| e.to_string())?;
            let mut read = 0u32;
            // SAFETY: `buf` is writable for `size` bytes and `read` is a valid out pointer; the
            // handle is synchronous, so both are done with when the call returns.
            unsafe { WinHttpReadData(request.0, buf.as_mut_ptr().cast(), size, &mut read) }
                .map_err(|e| describe("reading the answer", &e))?;
            usize::try_from(read).map_err(|e| e.to_string())
        })?;
        check_length(body.len(), announced)?;
        Ok(body)
    }
}

#[cfg(not(windows))]
mod winhttp {
    pub fn get(_: &super::HttpsUrl) -> Result<Vec<u8>, String> {
        Err("downloading needs Windows".into())
    }
}

/// Longest wait for a whole download. A synchronous read returns only when its buffer is full or
/// the answer ends, so a server that trickles could outlast every per-step timeout.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// Runs `work` on a thread of its own and gives up after `limit`; the command then ends, and the
/// abandoned thread with it.
fn within<T: Send + 'static>(
    limit: std::time::Duration,
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(limit).unwrap_or_else(|_| {
        Err(format!(
            "the download took longer than {} s",
            limit.as_secs()
        ))
    })
}

/// The text at an `https://` URL.
pub fn download(url: &str) -> Result<String, String> {
    let url = parse_url(url)?;
    let body = within(DEADLINE, move || winhttp::get(&url))?;
    String::from_utf8(body).map_err(|_| "the downloaded list is not UTF-8 text".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(host: &str, port: u16, path: &str) -> HttpsUrl {
        HttpsUrl {
            host: host.into(),
            port,
            path: path.into(),
        }
    }

    #[test]
    fn a_download_that_never_ends_is_given_up() {
        let (_keep, wait) = std::sync::mpsc::channel::<()>();
        let r: Result<(), String> = within(std::time::Duration::from_millis(50), move || {
            let _ = wait.recv();
            Ok(())
        });
        assert!(r.unwrap_err().contains("longer than"));
    }

    #[test]
    fn accepted_urls() {
        for (text, want) in [
            ("https://example.com", url("example.com", 443, "/")),
            ("HTTPS://example.com/", url("example.com", 443, "/")),
            (
                "https://lists.example.com:8443/a/b.txt?x=1&y=%20#top",
                url("lists.example.com", 8443, "/a/b.txt?x=1&y=%20"),
            ),
            ("https://example.com?x=@", url("example.com", 443, "/?x=@")),
            ("https://example.com#f", url("example.com", 443, "/")),
            ("https://192.0.2.1/l", url("192.0.2.1", 443, "/l")),
            (
                "https://[2001:db8::1]:444/l",
                url("[2001:db8::1]", 444, "/l"),
            ),
            ("https://[::1]", url("[::1]", 443, "/")),
        ] {
            assert_eq!(parse_url(text), Ok(want), "{text}");
        }
    }

    #[test]
    fn refused_urls() {
        for text in [
            "",
            "example.com",
            "http://example.com/",
            "ftp://example.com/",
            "file:///C:/list.txt",
            "https:/example.com",
            "https://",
            "https:///path",
            "https://:443/",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://@example.com/",
            "https://example.com:/",
            "https://example.com:0/",
            "https://example.com:65536/",
            "https://example.com:+1/",
            "https://example.com:1:2/",
            "https://exa mple.com/",
            "https://example.com/a b",
            "https://example.com/\r\nHost:x",
            "https://example.com/\"",
            "https://example.com\\@evil.example/",
            "https://ex%41mple.com/",
            "https://b\u{fc}cher.example/",
            "https://[::1/",
            "https://[nothing]/",
            "https://[::1]x/",
        ] {
            assert!(parse_url(text).is_err(), "{text:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL));
        assert!(parse_url(&long).is_err());
    }

    /// Feeds `data` in pieces of at most `step` bytes.
    fn pieces(data: &[u8], step: usize) -> Result<Vec<u8>, String> {
        let mut at = 0;
        read_body(|buf| {
            let n = step.min(buf.len()).min(data.len() - at);
            buf[..n].copy_from_slice(&data[at..at + n]);
            at += n;
            Ok(n)
        })
    }

    #[test]
    fn the_body_stops_at_the_list_limit() {
        assert_eq!(pieces(b"1.2.3.4\n", 3).unwrap(), b"1.2.3.4\n");
        let full = vec![b'a'; MAX_LIST_BYTES];
        assert_eq!(pieces(&full, usize::MAX).unwrap().len(), MAX_LIST_BYTES);
        let over = vec![b'a'; MAX_LIST_BYTES + 1];
        assert!(pieces(&over, 1000).unwrap_err().contains("larger than"));
        // A source without an end is given up at the limit.
        assert!(read_body(|buf| Ok(buf.len())).is_err());
        assert!(read_body(|buf| Ok(buf.len() + 1)).is_err());
        assert_eq!(read_body(|_| Err("broken".into())), Err("broken".into()));
    }

    #[test]
    fn a_cut_off_body_is_refused() {
        assert!(check_length(5, None).is_ok());
        assert!(check_length(5, Some(5)).is_ok());
        assert!(check_length(4, Some(5)).is_err());
        assert!(check_length(6, Some(5)).is_err());
    }

    /// Loopback only. The server speaks no TLS: every call up to the handshake must work and
    /// the download must then fail.
    #[cfg(windows)]
    #[test]
    fn a_server_without_tls_is_an_error() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // Not joined: it waits in `accept` for as long as the test process lives.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let _ = s.read(&mut [0u8; 512]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n1.2.3.4\n");
            }
        });
        let err = download(&format!("https://127.0.0.1:{port}/list")).unwrap_err();
        assert!(
            err.starts_with("sending the request") || err.starts_with("receiving the answer"),
            "{err}"
        );
    }
}
