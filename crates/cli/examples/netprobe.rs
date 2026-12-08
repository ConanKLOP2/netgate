//! Test helper for `scripts/e2e.ps1`: a loopback echo server and TCP/UDP/ICMP clients whose exit
//! code says what happened. Standard library only (one `ws2_32` call for the raw ICMP socket). The
//! E2E runs one copy as the server and applies netgate rules to other private copies of the same
//! executable.
//!
//!   netprobe serve <loopback-ip>[,<ip>...] <port>...   TCP and UDP echo on every address and port
//!   netprobe tcp <ip> <port>                           connect, send, expect the same bytes back
//!   netprobe udp <ip> <port> [<local-ip>]              send a datagram (from that address), same
//!   netprobe icmp <ip>                                 one echo request over a raw socket (needs
//!                                                      an elevated process)
//!   netprobe hold tcp|udp <ip> <port> <seconds>        keep ONE connection, a round every 500 ms,
//!                                                      one line each: "<unix ms> <code>"
//!
//! Exit codes: 0 echo received, 2 usage, 3 denied by the local system (what a WFP block of an
//! outgoing TCP connection gives), 4 no answer in time (a blocked UDP datagram can look like
//! this, like an unanswered one), 5 any other failure.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OK: u8 = 0;
const USAGE: u8 = 2;
const DENIED: u8 = 3;
const TIMEOUT: u8 = 4;
const FAILED: u8 = 5;

const MESSAGE: &[u8] = b"netprobe";
const CONNECT_LIMIT: Duration = Duration::from_secs(3);
const REPLY_LIMIT: Duration = Duration::from_secs(1);
/// Datagrams sent before a UDP client gives up.
const UDP_TRIES: u32 = 3;
/// A server left behind by an aborted test ends by itself. Longer than the time limit of the E2E step
/// in CI (20 minutes), so that it never ends under a running test.
const SERVER_LIFE: Duration = Duration::from_secs(25 * 60);
/// How long the server keeps a connection that has already echoed once and then says nothing.
const HELD_IDLE: Duration = Duration::from_secs(30);
/// Pause between two rounds of `hold`.
const HOLD_EVERY: Duration = Duration::from_millis(500);
/// Longest `hold`.
const HOLD_MOST: u64 = 60;
/// `WSAEACCES`.
const WSAEACCES: i32 = 10013;

const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;
/// IP protocol number of ICMPv6.
const ICMPV6: u8 = 58;

fn code_of(e: &io::Error) -> u8 {
    if e.raw_os_error() == Some(WSAEACCES) || e.kind() == io::ErrorKind::PermissionDenied {
        DENIED
    } else if matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        TIMEOUT
    } else {
        FAILED
    }
}

fn tcp_open(to: SocketAddr) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&to, CONNECT_LIMIT)?;
    s.set_read_timeout(Some(CONNECT_LIMIT))?;
    s.set_write_timeout(Some(CONNECT_LIMIT))?;
    Ok(s)
}

fn tcp_round(s: &mut TcpStream) -> io::Result<()> {
    s.write_all(MESSAGE)?;
    let mut back = [0u8; MESSAGE.len()];
    s.read_exact(&mut back)?;
    same(&back)
}

fn tcp_client(to: SocketAddr) -> io::Result<()> {
    tcp_round(&mut tcp_open(to)?)
}

/// A connected UDP socket, bound to `from` when given.
fn udp_open(to: SocketAddr, from: Option<IpAddr>) -> io::Result<UdpSocket> {
    let any: IpAddr = match to {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let s = UdpSocket::bind((from.unwrap_or(any), 0))?;
    s.connect(to)?;
    s.set_read_timeout(Some(REPLY_LIMIT))?;
    Ok(s)
}

fn udp_round(s: &UdpSocket) -> io::Result<()> {
    s.send(MESSAGE)?;
    let mut back = [0u8; 64];
    let n = s.recv(&mut back)?;
    same(&back[..n])
}

fn udp_client(to: SocketAddr, from: Option<IpAddr>) -> io::Result<()> {
    let s = udp_open(to, from)?;
    let mut last = io::Error::from(io::ErrorKind::TimedOut);
    for _ in 0..UDP_TRIES {
        match udp_round(&s) {
            Err(e) if code_of(&e) == TIMEOUT => last = e,
            other => return other,
        }
    }
    Err(last)
}

fn same(back: &[u8]) -> io::Result<()> {
    if back == MESSAGE {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, "wrong echo"))
    }
}

/// Rounds on one connection until `life` is over, never connecting again: what happens to an open
/// connection when a rule appears. Every round is reported to `say` with its exit code.
fn hold(
    tcp: bool,
    to: SocketAddr,
    life: Duration,
    mut say: impl FnMut(u128, u8),
) -> io::Result<()> {
    let mut round: Box<dyn FnMut() -> io::Result<()>> = if tcp {
        let mut s = tcp_open(to)?;
        s.set_read_timeout(Some(REPLY_LIMIT))?;
        s.set_write_timeout(Some(REPLY_LIMIT))?;
        Box::new(move || tcp_round(&mut s))
    } else {
        let s = udp_open(to, None)?;
        Box::new(move || udp_round(&s))
    };
    let start = Instant::now();
    while start.elapsed() < life {
        let code = round().map_or_else(|e| code_of(&e), |()| OK);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        say(now, code);
        thread::sleep(HOLD_EVERY);
    }
    Ok(())
}

/// The Internet checksum (RFC 1071).
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The loop left at most 16 bits.
    !(sum as u16)
}

/// An echo request with its checksum still zero.
fn echo_request(kind: u8, id: u16) -> Vec<u8> {
    let mut p = vec![kind, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(MESSAGE);
    p
}

fn put_checksum(packet: &mut [u8], value: u16) {
    packet[2..4].copy_from_slice(&value.to_be_bytes());
}

/// The ICMPv6 checksum covers a pseudo header with both addresses (RFC 8200, 8.1).
fn checksum_v6(from: Ipv6Addr, to: Ipv6Addr, packet: &[u8]) -> u16 {
    let mut all = Vec::with_capacity(40 + packet.len());
    all.extend_from_slice(&from.octets());
    all.extend_from_slice(&to.octets());
    all.extend_from_slice(
        &u32::try_from(packet.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    all.extend_from_slice(&[0, 0, 0, ICMPV6]);
    all.extend_from_slice(packet);
    checksum(&all)
}

/// Whether what a raw socket received is the reply to our request. An IPv4 raw socket delivers the
/// IP header too, an IPv6 one does not.
fn is_reply(received: &[u8], v6: bool, id: u16) -> bool {
    let (start, kind) = if v6 {
        (0, ECHO_REPLY_V6)
    } else {
        let words = received.first().map_or(0, |b| usize::from(b & 0x0f));
        (words * 4, ECHO_REPLY_V4)
    };
    received
        .get(start..)
        .is_some_and(|p| p.len() >= 8 && p[0] == kind && p[4..6] == id.to_be_bytes())
}

/// A raw ICMP (or ICMPv6) socket. Sending and receiving datagrams on it works through the
/// `UdpSocket` methods, which are plain `sendto` and `recvfrom`.
#[cfg(windows)]
fn raw_socket(v6: bool) -> io::Result<UdpSocket> {
    use std::os::windows::io::{FromRawSocket, RawSocket};

    #[link(name = "ws2_32")]
    extern "system" {
        fn socket(family: i32, kind: i32, protocol: i32) -> usize;
    }
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_RAW: i32 = 3;
    const INVALID_SOCKET: usize = usize::MAX;

    // The standard library starts Winsock when it makes its first socket.
    drop(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?);
    let (family, protocol) = if v6 {
        (AF_INET6, i32::from(ICMPV6))
    } else {
        (AF_INET, 1)
    };
    // SAFETY: `socket` takes three integers and no pointers; Winsock has been started above.
    let s = unsafe { socket(family, SOCK_RAW, protocol) };
    if s == INVALID_SOCKET {
        // WSAGetLastError and GetLastError read the same per-thread value.
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `s` is a socket that was just opened and that nothing else owns or closes.
    Ok(unsafe { UdpSocket::from_raw_socket(s as RawSocket) })
}

#[cfg(not(windows))]
fn raw_socket(_v6: bool) -> io::Result<UdpSocket> {
    Err(io::ErrorKind::Unsupported.into())
}

/// One echo request and its reply.
fn icmp_client(ip: IpAddr) -> io::Result<()> {
    let socket = raw_socket(ip.is_ipv6())?;
    socket.set_read_timeout(Some(REPLY_LIMIT))?;
    let id = (std::process::id() & 0xffff) as u16;
    let packet = match ip {
        IpAddr::V4(_) => {
            let mut p = echo_request(ECHO_REQUEST_V4, id);
            let sum = checksum(&p);
            put_checksum(&mut p, sum);
            p
        }
        IpAddr::V6(to) => {
            // The source address the route would use; connecting a UDP socket sends nothing.
            let route = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
            route.connect((to, 9))?;
            let IpAddr::V6(from) = route.local_addr()?.ip() else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            let mut p = echo_request(ECHO_REQUEST_V6, id);
            let sum = checksum_v6(from, to, &p);
            put_checksum(&mut p, sum);
            p
        }
    };
    socket.send_to(&packet, (ip, 0))?;
    // A raw socket also sees other ICMP traffic, our own request on loopback included.
    let deadline = Instant::now() + CONNECT_LIMIT;
    let mut back = [0u8; 1500];
    while Instant::now() < deadline {
        let (n, from) = socket.recv_from(&mut back)?;
        if from.ip() == ip && is_reply(&back[..n], ip.is_ipv6(), id) {
            return Ok(());
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn echo_tcp(listener: TcpListener) {
    for s in listener.incoming() {
        // A client that was cut off must not end the server.
        let Ok(mut s) = s else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        thread::spawn(move || -> io::Result<()> {
            s.set_read_timeout(Some(CONNECT_LIMIT))?;
            s.set_write_timeout(Some(CONNECT_LIMIT))?;
            let mut buf = [0u8; MESSAGE.len()];
            // Until the client closes: `hold` keeps using its connection.
            loop {
                s.read_exact(&mut buf)?;
                s.write_all(&buf)?;
                s.set_read_timeout(Some(HELD_IDLE))?;
            }
        });
    }
}

fn echo_udp(socket: UdpSocket) {
    let mut buf = [0u8; 64];
    loop {
        match socket.recv_from(&mut buf) {
            // A reply that cannot be sent is the client's loss.
            Ok((n, from)) => {
                let _ = socket.send_to(&buf[..n], from);
            }
            // Windows reports an earlier unreachable reply here; keep serving.
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Binds every port first, so that a port that cannot be had fails the whole server.
fn start_servers(ips: &[IpAddr], ports: &[u16]) -> io::Result<Vec<SocketAddr>> {
    let mut bound = Vec::new();
    for &ip in ips {
        for &port in ports {
            let tcp = TcpListener::bind((ip, port))?;
            // With port 0 (tests) UDP takes the number TCP was given.
            let at = tcp.local_addr()?;
            let udp = UdpSocket::bind(at)?;
            bound.push((tcp, udp, at));
        }
    }
    Ok(bound
        .into_iter()
        .map(|(tcp, udp, at)| {
            thread::spawn(move || echo_tcp(tcp));
            thread::spawn(move || echo_udp(udp));
            at
        })
        .collect())
}

/// An address and a port a client may be pointed at.
fn target(ip: &str, port: &str) -> Option<SocketAddr> {
    let port = port.parse::<u16>().ok().filter(|&p| p != 0)?;
    Some(SocketAddr::new(ip.parse().ok()?, port))
}

fn serve(ips: &str, ports: &[&str]) -> u8 {
    let Ok(ips) = ips
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<IpAddr>, _>>()
    else {
        return usage();
    };
    let Ok(ports) = ports
        .iter()
        .map(|p| p.parse())
        .collect::<Result<Vec<u16>, _>>()
    else {
        return usage();
    };
    // Never a server other machines could reach.
    if !ips.iter().all(IpAddr::is_loopback) || ports.is_empty() || ports.contains(&0) {
        return usage();
    }
    match start_servers(&ips, &ports) {
        Ok(_) => {
            thread::sleep(SERVER_LIFE);
            OK
        }
        Err(e) => report(&e),
    }
}

fn run(args: &[String]) -> u8 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words[..] {
        ["serve", ips, ref ports @ ..] => return serve(ips, ports),
        ["tcp", ip, port] => match target(ip, port) {
            Some(to) => tcp_client(to),
            None => return usage(),
        },
        ["udp", ip, port] => match target(ip, port) {
            Some(to) => udp_client(to, None),
            None => return usage(),
        },
        ["udp", ip, port, from] => match (target(ip, port), from.parse::<IpAddr>()) {
            (Some(to), Ok(from)) if from.is_ipv4() == to.is_ipv4() => udp_client(to, Some(from)),
            _ => return usage(),
        },
        ["icmp", ip] => match ip.parse() {
            Ok(ip) => icmp_client(ip),
            Err(_) => return usage(),
        },
        ["hold", kind @ ("tcp" | "udp"), ip, port, seconds] => {
            let life = seconds
                .parse::<u64>()
                .ok()
                .filter(|s| (1..=HOLD_MOST).contains(s));
            match (target(ip, port), life) {
                (Some(to), Some(life)) => {
                    hold(kind == "tcp", to, Duration::from_secs(life), |at, code| {
                        println!("{at} {code}")
                    })
                }
                _ => return usage(),
            }
        }
        _ => return usage(),
    };
    match done {
        Ok(()) => {
            println!("ok");
            OK
        }
        Err(e) => report(&e),
    }
}

fn report(e: &io::Error) -> u8 {
    println!("{e}");
    code_of(e)
}

fn usage() -> u8 {
    eprintln!(
        "usage: netprobe serve <loopback-ip>[,<ip>...] <port>... | netprobe tcp <ip> <port> | \
         netprobe udp <ip> <port> [<local-ip>] | netprobe icmp <ip> | \
         netprobe hold tcp|udp <ip> <port> <seconds>"
    );
    USAGE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

// Run with `cargo test -p netgate --example netprobe` (the e2e workflow does).
#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn server(ip: &str) -> SocketAddr {
        start_servers(&[ip.parse().unwrap()], &[0]).unwrap()[0]
    }

    #[test]
    fn echo_over_loopback_on_both_families() {
        for ip in ["127.0.0.1", "::1"] {
            let port = server(ip).port().to_string();
            assert_eq!(run(&args(&["tcp", ip, &port])), OK, "tcp {ip}");
            assert_eq!(run(&args(&["udp", ip, &port])), OK, "udp {ip}");
        }
    }

    #[test]
    fn several_loopback_addresses_and_a_chosen_source_address() {
        for ip in ["127.0.0.2", "127.0.1.254"] {
            let port = server(ip).port().to_string();
            assert_eq!(run(&args(&["tcp", ip, &port])), OK, "tcp {ip}");
        }
        let port = server("127.0.0.1").port().to_string();
        let from = ["udp", "127.0.0.1", &port, "127.0.0.9"];
        assert_eq!(run(&args(&from)), OK);
        // A source address that is not ours: the option is really used for the bind.
        let from = ["udp", "127.0.0.1", &port, "192.0.2.77"];
        assert_eq!(run(&args(&from)), FAILED);
    }

    #[test]
    fn nobody_listening_is_not_success() {
        // Bound and released: nothing answers there any more.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
            .to_string();
        for mode in ["tcp", "udp"] {
            let code = run(&args(&[mode, "127.0.0.1", &port]));
            assert!(code == TIMEOUT || code == FAILED, "{mode}: {code}");
        }
    }

    #[test]
    fn a_held_connection_keeps_answering() {
        let at = server("127.0.0.1");
        for tcp in [true, false] {
            let mut codes = Vec::new();
            hold(tcp, at, Duration::from_millis(1200), |_, c| codes.push(c)).unwrap();
            assert!(codes.len() >= 2, "tcp {tcp}: {codes:?}");
            assert!(codes.iter().all(|&c| c == OK), "tcp {tcp}: {codes:?}");
        }
    }

    #[test]
    fn a_held_connection_to_nobody_does_not_report_success() {
        let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut codes = Vec::new();
        let done = hold(false, at, Duration::from_millis(100), |_, c| codes.push(c));
        assert!(done.is_err() || codes.iter().all(|&c| c != OK), "{codes:?}");
    }

    #[test]
    fn bad_arguments_and_a_public_server_are_refused() {
        for bad in [
            &[][..],
            &["tcp"],
            &["tcp", "127.0.0.1"],
            &["tcp", "localhost", "80"],
            &["tcp", "127.0.0.1", "0"],
            &["tcp", "127.0.0.1", "80", "81"],
            &["udp", "127.0.0.1", "80", "::1"],
            &["udp", "127.0.0.1", "80", "here"],
            &["icmp"],
            &["icmp", "localhost"],
            &["icmp", "127.0.0.1", "80"],
            &["hold", "icmp", "127.0.0.1", "80", "1"],
            &["hold", "tcp", "127.0.0.1", "80", "0"],
            &["hold", "tcp", "127.0.0.1", "80", "61"],
            &["serve", "0.0.0.0", "40000"],
            &["serve", "127.0.0.1,10.0.0.1", "40000"],
            &["serve", "127.0.0.1,", "40000"],
            &["serve", "127.0.0.1"],
            &["ping", "127.0.0.1", "80"],
        ] {
            assert_eq!(run(&args(bad)), USAGE, "{bad:?}");
        }
    }

    #[test]
    fn errors_map_to_codes() {
        assert_eq!(code_of(&io::Error::from_raw_os_error(WSAEACCES)), DENIED);
        assert_eq!(code_of(&io::ErrorKind::TimedOut.into()), TIMEOUT);
        assert_eq!(code_of(&io::ErrorKind::ConnectionRefused.into()), FAILED);
    }

    #[test]
    fn icmp_checksums() {
        // The example of RFC 1071.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), 0x220d);
        assert_eq!(checksum(&[0xff]), 0x00ff);
        // A packet carrying its own checksum sums to zero.
        let mut p = echo_request(ECHO_REQUEST_V4, 0x1234);
        let sum = checksum(&p);
        put_checksum(&mut p, sum);
        assert_eq!(checksum(&p), 0);
        let lo = Ipv6Addr::LOCALHOST;
        let mut p = echo_request(ECHO_REQUEST_V6, 0x1234);
        let sum = checksum_v6(lo, lo, &p);
        put_checksum(&mut p, sum);
        assert_eq!(checksum_v6(lo, lo, &p), 0);
    }

    #[test]
    fn only_our_echo_reply_counts() {
        let mut v6 = echo_request(ECHO_REPLY_V6, 7);
        assert!(is_reply(&v6, true, 7));
        assert!(!is_reply(&v6, true, 8));
        v6[0] = ECHO_REQUEST_V6;
        assert!(!is_reply(&v6, true, 7), "our own request on loopback");
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        v4.extend(echo_request(ECHO_REPLY_V4, 7));
        assert!(is_reply(&v4, false, 7));
        v4[20] = ECHO_REQUEST_V4;
        assert!(!is_reply(&v4, false, 7));
        assert!(!is_reply(&[], false, 7));
        assert!(!is_reply(&[0x4f, 0, 0], false, 7));
    }

    /// Elevated (the CI runner) the reply arrives; without elevation Windows refuses the socket.
    #[cfg(windows)]
    #[test]
    fn a_raw_echo_request_runs() {
        for ip in ["127.0.0.1", "::1"] {
            let code = run(&args(&["icmp", ip]));
            assert!([OK, DENIED, TIMEOUT].contains(&code), "{ip}: {code}");
        }
    }
}
