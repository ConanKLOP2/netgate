//! Elevated netgate service. M3: runs as an elevated console process (`netgate-service run`);
//! installation as a real Windows service comes in M5.
//!
//! Safety: filters live in a *dynamic* WFP session, so they vanish if this process dies or is
//! closed. The pipe only accepts SYSTEM and Administrators and rejects remote clients.
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod secure_dir;

#[cfg(windows)]
fn main() {
    if std::env::args().nth(1).as_deref() != Some("run") {
        eprintln!("usage: netgate-service run   (elevated)");
        std::process::exit(2);
    }
    if let Err(e) = app::run() {
        eprintln!("netgate-service: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("netgate-service only runs on Windows");
    std::process::exit(2);
}
