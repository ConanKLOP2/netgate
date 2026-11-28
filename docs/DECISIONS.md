# Decisions (newest last)

## D1 (2026-11-28): WFP over Windows Firewall COM
What: enforce with WFP, own provider + sublayer. Why: clean ownership, non-persistent filters, net events.
Reverse: swap the `wfp` crate for a COM-backed implementation behind the same trait; `core` is unaffected.
Status: approved by the user on 2026-11-28.

## D2 (2026-11-28): Toolchain pinned by `rust-toolchain.toml` (stable + rustfmt + clippy)
Why: this machine has no rustup default, and CI uses the same file.

## D3 (2026-11-28): M3 service, pipe and CLI scope
What: `netgate-service run` (elevated console process, not yet an SCM service) owns one WFP *dynamic* session; the CLI talks
to it over `\.\pipe\netgate` (one JSON line per request, 64 KiB cap, `FILE_FLAG_FIRST_PIPE_INSTANCE`, remote clients
rejected, DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` = SYSTEM and Administrators only). Config lives in
`%ProgramData%\netgate\config.json`.
Refused on purpose until safe: allow rules, allow-list mode (needs fixed DHCP/DNS/loopback permits and a confirmation flow
first), package/service rules, protocol/port/address scopes. Panic also clears the stored rules.
Known gaps: a dynamic session means filters vanish when the service stops (safe, but protection ends with it; M5 decides on
persistent filters); the `%ProgramData%\netgate` folder uses inherited ACLs, M5's installer must tighten it to
SYSTEM/Administrators; the expiry timer checks every 5 s.
Reverse: delete `crates/service`, `crates/cli` and `core::proto`; `core` model and `wfp` stay valid.

## D5 (2026-11-28): M5 install and autostart
What: PowerShell `scripts/install.ps1` and `uninstall.ps1` (both `-WhatIf`-capable, refuse without elevation). Autostart is a
scheduled task running `netgate-service.exe run` at boot as SYSTEM, opt-in (`-Autostart`), not a Windows service.
Why: the service is an ordinary console-style process; a scheduled task needs no SCM entry point code, is easy to remove
and keeps the "new behaviour is an option with a safe default" rule. Uninstall deletes only a folder named `netgate`,
stops only processes running from it, and keeps the rules unless `-RemoveConfig`.
Fixes D3's open point: the config folder is now SYSTEM/Administrators only.
Not done: signed installer, PATH entry, SCM service. Reverse: delete `scripts/`, run uninstall first.
