//! Which programs have TCP connections or listeners right now (`GetExtendedTcpTable`). Needs no
//! privileges and changes nothing.
//!
//! This is a sample of one moment: a connection that opens and closes between two readings is
//! not seen, UDP is not read, and a process whose path cannot be asked for is left out.

use crate::WfpError;
use netgate_core::Sighting;
use std::collections::{BTreeSet, HashMap};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Largest table read (about 150,000 IPv6 rows); a larger one is an error, not an allocation.
const MAX_TABLE_BYTES: u32 = 8 * 1024 * 1024;
/// The table can grow between asking for its size and reading it.
const ATTEMPTS: usize = 8;
/// Longest image path asked for, in UTF-16 units (the Windows limit).
const MAX_PATH_UNITS: usize = 32 * 1024;
/// The idle process and `System`: neither has a program file a rule could name.
const SKIPPED_PIDS: [u32; 2] = [0, 4];

/// One row of the TCP tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRow {
    /// `MIB_TCP_STATE_*` value.
    pub state: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub pid: u32,
}

/// What a row says about its process, if it says anything: connected (or connecting) to another
/// machine, or listening where another machine could reach it.
pub fn classify(row: &TcpRow) -> Option<Sighting> {
    if SKIPPED_PIDS.contains(&row.pid) {
        return None;
    }
    let is = |s: i32| u32::try_from(s).is_ok_and(|s| s == row.state);
    // `to_canonical`: a dual-mode socket reports 127.0.0.1 as `::ffff:127.0.0.1`.
    if is(MIB_TCP_STATE_ESTAB.0) || is(MIB_TCP_STATE_SYN_SENT.0) {
        let remote = row.remote.ip().to_canonical();
        (!remote.is_loopback() && !remote.is_unspecified()).then_some(Sighting::Connected)
    } else if is(MIB_TCP_STATE_LISTEN.0) {
        (!row.local.ip().to_canonical().is_loopback()).then_some(Sighting::Listening)
    } else {
        None
    }
}

/// The table of one address family, in a buffer aligned for its rows. Returns the buffer and how
/// many of its bytes the system filled at most.
fn read_table(family: u16) -> Result<(Vec<u32>, usize), WfpError> {
    let fail = |code| WfpError::Win32 {
        op: "GetExtendedTcpTable",
        code,
    };
    let mut buf: Vec<u32> = Vec::new();
    let mut size = 0u32;
    for _ in 0..ATTEMPTS {
        let ptr = (!buf.is_empty()).then(|| buf.as_mut_ptr().cast());
        // SAFETY: `ptr` is either absent with `size` 0, or points at `buf`, which holds at least
        // `size` bytes; `size` is a valid in/out pointer.
        let rc = unsafe {
            GetExtendedTcpTable(
                ptr,
                &mut size,
                false,
                u32::from(family),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == NO_ERROR.0 && !buf.is_empty() {
            let len = buf.len().saturating_mul(size_of::<u32>());
            return Ok((buf, len));
        }
        if rc != NO_ERROR.0 && rc != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(fail(rc));
        }
        // Some room to spare for connections opened until the next call.
        let want = size.saturating_add(size / 4).saturating_add(1024);
        if size > MAX_TABLE_BYTES {
            return Err(fail(ERROR_INSUFFICIENT_BUFFER.0));
        }
        size = want.min(MAX_TABLE_BYTES);
        let words = usize::try_from(size.div_ceil(4)).map_err(|_| fail(rc))?;
        buf = vec![0u32; words];
        size = u32::try_from(words.saturating_mul(4)).map_err(|_| fail(rc))?;
    }
    Err(fail(ERROR_INSUFFICIENT_BUFFER.0))
}

/// The rows of a table: a `u32` count followed, at `offset`, by that many `R`. The count is never
/// believed beyond what fits in the `len` bytes of `buf`.
fn rows_of<R: Copy>(buf: &[u32], len: usize, offset: usize) -> Vec<R> {
    let len = len.min(std::mem::size_of_val(buf));
    let Some(room) = len.checked_sub(offset) else {
        return Vec::new();
    };
    let count = buf.first().copied().unwrap_or(0);
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(room / size_of::<R>().max(1));
    let base = buf.as_ptr().cast::<u8>();
    (0..count)
        .map(|i| {
            // SAFETY: `offset + (i + 1) * size_of::<R>() <= len`, which is inside `buf`; `R` is
            // only instantiated with the plain-integer row structs, valid for any bytes, and the
            // read does not assume alignment.
            unsafe { std::ptr::read_unaligned(base.add(offset + i * size_of::<R>()).cast::<R>()) }
        })
        .collect()
}

/// A port as the tables store it: network byte order in the low 16 bits.
fn port(raw: u32) -> u16 {
    let [a, b, _, _] = raw.to_le_bytes();
    u16::from_be_bytes([a, b])
}

fn row_v4(r: &MIB_TCPROW_OWNER_PID) -> TcpRow {
    // Addresses are in network byte order: the bytes in memory are the octets.
    let addr =
        |a: u32, p: u32| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a.to_ne_bytes())), port(p));
    TcpRow {
        state: r.dwState,
        local: addr(r.dwLocalAddr, r.dwLocalPort),
        remote: addr(r.dwRemoteAddr, r.dwRemotePort),
        pid: r.dwOwningPid,
    }
}

fn row_v6(r: &MIB_TCP6ROW_OWNER_PID) -> TcpRow {
    let addr = |a: [u8; 16], p: u32| SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port(p));
    TcpRow {
        state: r.dwState,
        local: addr(r.ucLocalAddr, r.dwLocalPort),
        remote: addr(r.ucRemoteAddr, r.dwRemotePort),
        pid: r.dwOwningPid,
    }
}

fn table_v4() -> Result<Vec<TcpRow>, WfpError> {
    let (buf, len) = read_table(AF_INET.0)?;
    let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    Ok(rows_of::<MIB_TCPROW_OWNER_PID>(&buf, len, offset)
        .iter()
        .map(row_v4)
        .collect())
}

fn table_v6() -> Result<Vec<TcpRow>, WfpError> {
    let (buf, len) = read_table(AF_INET6.0)?;
    let offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    Ok(rows_of::<MIB_TCP6ROW_OWNER_PID>(&buf, len, offset)
        .iter()
        .map(row_v6)
        .collect())
}

/// Every row of the IPv4 and IPv6 TCP tables. One family that cannot be read is left out; the
/// call fails only when neither can.
pub fn tcp_rows() -> Result<Vec<TcpRow>, WfpError> {
    match (table_v4(), table_v6()) {
        (Ok(mut a), Ok(b)) => {
            a.extend(b);
            Ok(a)
        }
        (Ok(a), Err(_)) => Ok(a),
        (Err(_), Ok(b)) => Ok(b),
        (Err(e), Err(_)) => Err(e),
    }
}

/// The program file of a running process. `None` when it has ended or may not be asked.
pub fn process_path(pid: u32) -> Option<String> {
    process_path_in(pid, &mut vec![0u16; MAX_PATH_UNITS])
}

/// [`process_path`] with a buffer of the caller's, so one reading of the tables needs only one.
/// What an earlier call left in it is never read.
fn process_path_in(pid: u32, buf: &mut [u16]) -> Option<String> {
    // SAFETY: plain call; a failure is reported, a success gives a handle closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // In: the room in the buffer. Out: the length of this path.
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `process` is open; `buf` holds `len` UTF-16 units and both outlive the call.
    let asked = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    // SAFETY: `process` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(process) };
    asked.ok()?;
    let units = buf.get(..usize::try_from(len).ok()?)?;
    // Strict: a lossy conversion would name another file.
    String::from_utf16(units).ok().filter(|p| !p.is_empty())
}

/// The distinct `(program, sighting)` pairs of `rows`, asking `resolve` once per process.
fn sightings(
    rows: &[TcpRow],
    mut resolve: impl FnMut(u32) -> Option<String>,
) -> Vec<(String, Sighting)> {
    let mut paths: HashMap<u32, Option<String>> = HashMap::new();
    // The flag is "listening"; `Sighting` itself has no order or hash.
    let mut found: BTreeSet<(String, bool)> = BTreeSet::new();
    for row in rows {
        let Some(how) = classify(row) else {
            continue;
        };
        let path = paths.entry(row.pid).or_insert_with(|| resolve(row.pid));
        if let Some(path) = path {
            found.insert((path.clone(), how == Sighting::Listening));
        }
    }
    found
        .into_iter()
        .map(|(path, listening)| {
            let how = if listening {
                Sighting::Listening
            } else {
                Sighting::Connected
            };
            (path, how)
        })
        .collect()
}

/// Programs that are connected to another machine, or listening for one, right now; each pair
/// once.
pub fn current() -> Result<Vec<(String, Sighting)>, WfpError> {
    let mut buf = vec![0u16; MAX_PATH_UNITS];
    Ok(sightings(&tcp_rows()?, |pid| {
        process_path_in(pid, &mut buf)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn state(s: i32) -> u32 {
        u32::try_from(s).unwrap()
    }

    fn row(s: i32, local: &str, remote: &str, pid: u32) -> TcpRow {
        TcpRow {
            state: state(s),
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            pid,
        }
    }

    #[test]
    fn connected_rows_need_a_remote_machine() {
        let estab = MIB_TCP_STATE_ESTAB.0;
        let syn = MIB_TCP_STATE_SYN_SENT.0;
        for (s, remote) in [
            (estab, "93.184.216.34:443"),
            (syn, "10.0.0.2:80"),
            (estab, "[2001:db8::1]:443"),
            (syn, "[::ffff:10.0.0.2]:80"),
        ] {
            let r = row(s, "10.0.0.1:50000", remote, 100);
            assert_eq!(classify(&r), Some(Sighting::Connected), "{r:?}");
        }
        for remote in [
            "127.0.0.1:80",
            "127.8.8.8:80",
            "0.0.0.0:0",
            "[::1]:80",
            "[::]:0",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:0.0.0.0]:0",
        ] {
            let r = row(estab, "10.0.0.1:50000", remote, 100);
            assert_eq!(classify(&r), None, "{r:?}");
        }
    }

    #[test]
    fn listeners_count_unless_only_this_machine_can_reach_them() {
        let listen = MIB_TCP_STATE_LISTEN.0;
        for local in ["0.0.0.0:80", "10.0.0.1:80", "[::]:80", "[fe80::1]:80"] {
            let r = row(listen, local, "0.0.0.0:0", 100);
            assert_eq!(classify(&r), Some(Sighting::Listening), "{r:?}");
        }
        for local in ["127.0.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80"] {
            let r = row(listen, local, "0.0.0.0:0", 100);
            assert_eq!(classify(&r), None, "{r:?}");
        }
    }

    #[test]
    fn other_states_and_system_processes_are_skipped() {
        // Closed, SYN received, FIN wait, time wait, delete TCB.
        for s in [1, 4, 6, 11, 12] {
            let r = row(s, "10.0.0.1:1", "10.0.0.2:2", 100);
            assert_eq!(classify(&r), None, "{r:?}");
        }
        for pid in SKIPPED_PIDS {
            let r = row(MIB_TCP_STATE_ESTAB.0, "10.0.0.1:1", "10.0.0.2:2", pid);
            assert_eq!(classify(&r), None, "{r:?}");
            let r = row(MIB_TCP_STATE_LISTEN.0, "0.0.0.0:445", "0.0.0.0:0", pid);
            assert_eq!(classify(&r), None, "{r:?}");
        }
    }

    #[test]
    fn each_process_is_asked_once_and_pairs_are_not_repeated() {
        let estab = MIB_TCP_STATE_ESTAB.0;
        let listen = MIB_TCP_STATE_LISTEN.0;
        let rows = [
            row(estab, "10.0.0.1:1", "10.0.0.2:2", 10),
            row(estab, "10.0.0.1:3", "10.0.0.2:4", 10),
            row(listen, "0.0.0.0:80", "0.0.0.0:0", 10),
            // Another process of the same program.
            row(estab, "10.0.0.1:5", "10.0.0.2:6", 11),
            // A process that cannot be asked.
            row(estab, "10.0.0.1:7", "10.0.0.2:8", 12),
            row(estab, "10.0.0.1:9", "10.0.0.2:9", 12),
            // Nothing to report: never asked.
            row(estab, "127.0.0.1:1", "127.0.0.1:2", 13),
        ];
        let mut asked = Vec::new();
        let found = sightings(&rows, |pid| {
            asked.push(pid);
            (pid != 12).then(|| r"C:\a.exe".to_string())
        });
        assert_eq!(asked, vec![10, 11, 12]);
        assert_eq!(
            found,
            vec![
                (r"C:\a.exe".to_string(), Sighting::Connected),
                (r"C:\a.exe".to_string(), Sighting::Listening),
            ]
        );
    }

    #[test]
    fn a_reused_buffer_does_not_leak_an_earlier_longer_path() {
        let me = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_string_lossy();
        // As if a much longer path had been read into it before.
        let mut buf = vec![u16::from(b'x'); MAX_PATH_UNITS];
        for _ in 0..2 {
            let path = process_path_in(me, &mut buf).unwrap();
            assert!(path.eq_ignore_ascii_case(&exe), "{path} / {exe}");
        }
    }

    #[test]
    fn ports_are_network_order_and_a_wrong_count_reads_nothing_outside() {
        assert_eq!(port(u32::from(443u16.to_be())), 443);
        let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        // Claims four billion rows; room for exactly one (a count and six words).
        let buf = [u32::MAX, 5, 0, 0, 0, 0, 77];
        let len = std::mem::size_of_val(&buf);
        let rows = rows_of::<MIB_TCPROW_OWNER_PID>(&buf, len, offset);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].dwState, rows[0].dwOwningPid), (5, 77));
        assert!(rows_of::<MIB_TCPROW_OWNER_PID>(&buf, 2, offset).is_empty());
        assert!(rows_of::<MIB_TCPROW_OWNER_PID>(&[], 100, offset).is_empty());
    }

    #[test]
    fn live_loopback_sockets_are_in_the_tables_with_our_program() {
        // 127.0.0.1 only: any other address would raise a Windows Firewall dialog.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        assert_eq!(client.local_addr().unwrap(), peer);
        let me = std::process::id();
        let rows = tcp_rows().unwrap();
        let find = |s: i32, local: SocketAddr, remote: Option<SocketAddr>| {
            rows.iter().find(|r| {
                r.pid == me
                    && r.state == state(s)
                    && r.local == local
                    && remote.is_none_or(|a| r.remote == a)
            })
        };
        // The remote end of a listening row means nothing.
        let listening = find(MIB_TCP_STATE_LISTEN.0, server, None).expect("listener");
        let out = find(MIB_TCP_STATE_ESTAB.0, peer, Some(server)).expect("client");
        let accepted = find(MIB_TCP_STATE_ESTAB.0, server, Some(peer)).expect("accepted");
        // Loopback only: none of them is something to report.
        for r in [listening, out, accepted] {
            assert_eq!(classify(r), None, "{r:?}");
        }
        let path = process_path(me).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(
            path.eq_ignore_ascii_case(&exe.to_string_lossy()),
            "{path} / {}",
            exe.display()
        );
        assert!(current().is_ok());
    }
}
