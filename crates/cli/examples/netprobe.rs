//! Test helper for `scripts/e2e.ps1`: a loopback echo server and TCP/UDP clients whose exit code
//! says what happened. Standard library only. The E2E runs one copy as the server and applies
//! netgate rules to other private copies of the same executable.
//!
//!   netprobe serve <loopback-ip> <port>...   TCP and UDP echo on every port
//!   netprobe tcp <ip> <port>                 connect, send, expect the same bytes back
//!   netprobe udp <ip> <port>                 send a datagram, expect the same bytes back
//!
//! Exit codes: 0 echo received, 2 usage, 3 denied by the local system (what a WFP block of an
//! outgoing TCP connection gives), 4 no answer in time (a blocked UDP datagram can look like
//! this, like an unanswered one), 5 any other failure.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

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
/// A server left behind by an aborted test ends by itself.
const SERVER_LIFE: Duration = Duration::from_secs(15 * 60);
/// `WSAEACCES`.
const WSAEACCES: i32 = 10013;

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

fn tcp_client(to: SocketAddr) -> io::Result<()> {
    let mut s = TcpStream::connect_timeout(&to, CONNECT_LIMIT)?;
    s.set_read_timeout(Some(CONNECT_LIMIT))?;
    s.set_write_timeout(Some(CONNECT_LIMIT))?;
    s.write_all(MESSAGE)?;
    let mut back = [0u8; MESSAGE.len()];
    s.read_exact(&mut back)?;
    same(&back)
}

fn udp_client(to: SocketAddr) -> io::Result<()> {
    let any: IpAddr = match to {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let s = UdpSocket::bind((any, 0))?;
    s.connect(to)?;
    s.set_read_timeout(Some(REPLY_LIMIT))?;
    let mut back = [0u8; 64];
    let mut last = io::Error::from(io::ErrorKind::TimedOut);
    for _ in 0..UDP_TRIES {
        s.send(MESSAGE)?;
        match s.recv(&mut back) {
            Ok(n) => return same(&back[..n]),
            Err(e) if code_of(&e) == TIMEOUT => last = e,
            Err(e) => return Err(e),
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
            s.read_exact(&mut buf)?;
            s.write_all(&buf)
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
fn start_servers(ip: IpAddr, ports: &[u16]) -> io::Result<Vec<SocketAddr>> {
    let mut bound = Vec::new();
    for &port in ports {
        let tcp = TcpListener::bind((ip, port))?;
        // With port 0 (tests) UDP takes the number TCP was given.
        let at = tcp.local_addr()?;
        let udp = UdpSocket::bind(at)?;
        bound.push((tcp, udp, at));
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

fn run(args: &[String]) -> u8 {
    let Some((mode, rest)) = args.split_first() else {
        return usage();
    };
    let Some((ip, ports)) = rest.split_first() else {
        return usage();
    };
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return usage();
    };
    let Ok(ports) = ports
        .iter()
        .map(|p| p.parse::<u16>())
        .collect::<Result<Vec<_>, _>>()
    else {
        return usage();
    };
    if ports.is_empty() || ports.contains(&0) {
        return usage();
    }
    let client: fn(SocketAddr) -> io::Result<()> = match mode.as_str() {
        // Never a server other machines could reach.
        "serve" if ip.is_loopback() => {
            return match start_servers(ip, &ports) {
                Ok(_) => {
                    thread::sleep(SERVER_LIFE);
                    OK
                }
                Err(e) => report(&e),
            };
        }
        "tcp" if ports.len() == 1 => tcp_client,
        "udp" if ports.len() == 1 => udp_client,
        _ => return usage(),
    };
    match client(SocketAddr::new(ip, ports[0])) {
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
    eprintln!("usage: netprobe serve <loopback-ip> <port>... | netprobe tcp|udp <ip> <port>");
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

    #[test]
    fn echo_over_loopback_on_both_families() {
        for ip in ["127.0.0.1", "::1"] {
            let at = start_servers(ip.parse().unwrap(), &[0]).unwrap()[0];
            let port = at.port().to_string();
            assert_eq!(run(&args(&["tcp", ip, &port])), OK, "tcp {ip}");
            assert_eq!(run(&args(&["udp", ip, &port])), OK, "udp {ip}");
        }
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
    fn bad_arguments_and_a_public_server_are_refused() {
        for bad in [
            &[][..],
            &["tcp"],
            &["tcp", "127.0.0.1"],
            &["tcp", "localhost", "80"],
            &["tcp", "127.0.0.1", "0"],
            &["tcp", "127.0.0.1", "80", "81"],
            &["serve", "0.0.0.0", "40000"],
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
}
