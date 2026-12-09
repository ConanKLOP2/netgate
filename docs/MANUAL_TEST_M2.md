# Manual test M2 (needs the user's explicit OK in chat first)

Touches the real Windows Filtering Platform of this machine. Do not run without confirmation.

## Safety
- Uses a **dynamic** session: all filters, our sublayer and provider vanish when the process ends (timer, Ctrl-C,
  closing the window, crash). Nothing persists across reboot either way.
- Blocks exactly **one** exe, outbound only, at most 300 seconds. Pick a harmless app (e.g. a spare browser), never
  `svchost.exe`, `System`, or the terminal you are running this in.
- If anything looks wrong: close the console window; the filters are gone at once. (`Engine::remove_all` is the
  panic button: it deletes every filter, the sublayer and the provider of netgate; `netgate panic` calls it through the service since M3.)

## Steps (elevated PowerShell)
1. `cargo run -p netgate-wfp --example temp_block -- "C:\Path\To\App.exe" 60`
2. While it runs, the app must fail to connect; other apps must keep working.
3. After the timer the app connects again. Expect `timer done, removing`.

## Not covered yet
Persistent filters (not used: the project only uses dynamic sessions). Net events, fixed permits and inbound/scoped
rules came later and are exercised by `scripts/e2e.ps1` and the service tests.
