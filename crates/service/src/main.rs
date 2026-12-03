//! Elevated netgate service: a console process (`run`) or a Windows service (`register`, then
//! started by the service control manager with `service`).
//!
//! Safety: filters live in a *dynamic* WFP session, so they vanish if this process dies or is
//! closed. The pipe only accepts SYSTEM and Administrators and rejects remote clients.
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod secure_dir;
#[cfg(windows)]
mod winservice;

#[cfg(windows)]
const USAGE: &str = "usage (elevated):
  netgate-service run                 serve in this console
  netgate-service register            register the Windows service (starts on demand)
  netgate-service autostart on|off    start it with Windows, or only on demand
  netgate-service unregister          stop and remove the Windows service";

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["run"] => app::run(|_| {}),
        // Only the service control manager uses this one.
        ["service"] => winservice::dispatch(),
        ["register"] => winservice::register(),
        ["unregister"] => winservice::unregister(),
        ["autostart", "on"] => winservice::autostart(true),
        ["autostart", "off"] => winservice::autostart(false),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("netgate-service: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("netgate-service only runs on Windows");
    std::process::exit(2);
}
