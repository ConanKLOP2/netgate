//! Manual M2 experiment: block ONE executable outbound for N seconds with a dynamic session.
//!
//! Usage (elevated): `cargo run -p netgate-wfp --example temp_block -- <exe path> [seconds<=300]`
//! Everything disappears when this process ends (timer, Ctrl-C, crash, closing the window).
#[cfg(windows)]
fn main() {
    use netgate_core::Scope;
    use netgate_wfp::{Dir, Engine};
    use std::time::Duration;

    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: temp_block <exe path> [seconds<=300]");
        std::process::exit(2);
    };
    let secs: u64 = args
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30)
        .clamp(1, 300);

    let run = || -> Result<(), netgate_wfp::WfpError> {
        let engine = Engine::open_dynamic()?;
        engine.ensure_provider()?;
        let ids = engine.block_exe(&path, Dir::Outbound, &Scope::default())?;
        println!("blocked {path} outbound with filters {ids:?} for {secs}s");
        for f in engine.list_filters()? {
            println!("  our filter {}: {}", f.id, f.name);
        }
        std::thread::sleep(Duration::from_secs(secs));
        println!("timer done, removing");
        Ok(())
    };
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {}
