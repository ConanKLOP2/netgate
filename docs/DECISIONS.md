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

## D4 (2026-11-28): M4 desktop UI with egui/eframe, no tray yet
What: `crates/ui` (`netgate-ui`) is an egui/eframe app. Pure logic (seen-app aggregation, log filter, bounded log buffer,
remaining-time and row formatting, rule building) lives in `model.rs` without egui types and is unit tested; drawing is thin.
All pipe calls run on one worker thread (std::thread + mpsc): `Events{after}` about every second, `List` every 3 s; the
UI thread never touches the pipe. The pipe client moved to `netgate_core::client::call` (std only), shared with the CLI.
Why egui: one pure-Rust dependency tree, no WebView or extra toolchain, immediate mode fits polled state.
Skipped on purpose: tray icon (`tray-icon` needs its own menu-event pump next to winit and a hide-to-tray window policy;
fragile on Windows and not worth the risk now), local time (log shows UTC), persisting UI settings.
Limits: only block rules exist in the service, so "Ứng dụng mới" lists apps seen in events that have no rule, it does not
gate connections; the log holds at most 2000 rows; the UI needs the same elevation as the CLI to open the pipe; it was
built and unit tested but never run against the real service in this session.
Reverse: delete `crates/ui`; `core::client` stays useful for the CLI.

## D5 (2026-11-28): M5 install and autostart
What: PowerShell `scripts/install.ps1` and `uninstall.ps1` (both `-WhatIf`-capable, refuse without elevation). Autostart is a
scheduled task running `netgate-service.exe run` at boot as SYSTEM, opt-in (`-Autostart`), not a Windows service.
Why: the service is an ordinary console-style process; a scheduled task needs no SCM entry point code, is easy to remove
and keeps the "new behaviour is an option with a safe default" rule. Uninstall deletes only a folder named `netgate`,
stops only processes running from it, and keeps the rules unless `-RemoveConfig`.
Fixes D3's open point: the config folder is now SYSTEM/Administrators only.
Not done: signed installer, PATH entry, SCM service. Reverse: delete `scripts/`, run uninstall first.

## D6 (2026-11-28): UI shows local time; tray icon still skipped
What: the connection log shows local `HH:MM:SS`. `model::format_time(unix, utc_offset_secs)` and
`model::offset_from_bias` are pure and unit tested; the offset comes from `GetTimeZoneInformation` (Bias plus the
standard or daylight bias that currently applies), 0 if the call fails or on non-Windows. It is read when a batch of events
arrives and applied to that batch (only matters for a DST switch while the UI is open).
Tray: not added. `tray-icon` menu events would need handlers waking eframe, and eframe/winit does not reliably run `update`
for a hidden window, so "Hiện cửa sổ" could not be guaranteed to bring the window back; hide-to-tray with a window that may
never return is worse than no tray. It could not be run or seen here (build/test only), so no half-working code was added.
Revisit with a tray hosted in its own thread/message loop or an eframe version that keeps updating hidden windows.
Reverse: revert the PR; D4 behaviour (UTC log) returns.

## D7 (2026-11-29): UI languages (en, vi), settings file, layout polish
What: `crates/ui/src/i18n.rs` holds one string table (`strings!` macro: key, English, Vietnamese) with `Lang`, `Key`, `tr`,
`tr_fmt`; no egui types. Language setting is Auto / English / Tiếng Việt from a menu in the top bar. Auto reads the Windows
display language with `GetUserDefaultUILanguage` (not the regional format); LANGID primary 0x2A gives Vietnamese, anything
else or any failure gives English (`lang_from_langid` is pure and tested). Known service messages (`rule N added`, `no rule with
id N`, the refusal texts) are translated by `i18n::localize_service`; unknown ones are shown raw. The left panel's maximum width
is capped so the central area keeps about 360 px, and the top bar lays PANIC out first so the status text can never cover it. The choice is stored in `%APPDATA%\netgate\ui.json` (`settings.rs`, temp file + rename
like `core::config`); a missing or corrupt file means Auto, a failed save is ignored (D4's "persisting UI settings" skip is lifted
for this one setting). Known English errors from `netgate_core::client` are matched by `i18n::known_error` and shown translated;
unknown ones show the raw text behind a localized "Error" prefix. Core and service strings are unchanged.
Layout: bigger text (body 15 px), framed sections, add-rule form and "new apps" in a left column, rules/log in the main area,
status dot plus one line in the top bar, direction defaults to Out. Worker, polling and model logic are unchanged.
Adding a language: one `Lang` variant plus one column in the table.
Limits: layout was built and tested but not seen on screen in this session. Reverse: revert the PR.

## D8 (2026-11-29): Import and export of the rule list
What: `netgate_core::transfer` (std + serde_json, pure). `export_rules(&Config)` writes pretty JSON
`{ "format": "netgate-rules", "version": 1, "rules": [...] }` with no ids, mode or `next_id`; expiry timestamps are exported
as is. `import_rules(text, now)` accepts at most 1 MiB and 5000 rules, rejects unknown format/version, runs `Rule::validate` on
every rule (paths normalised), ignores ids in the file, rejects duplicates inside the file (same app+direction+action+scope,
compared case-insensitively) and drops rules already expired at `now`. One bad rule rejects the whole file with its index.
Service: `Request::Import { rules }` goes through the same `add_rule` path as `Request::Add` (unsupported refused, enforcer
failure rolls back). Rules that already exist are skipped; the reply is `imported N, skipped M (duplicates), refused 0`. The
import is all-or-nothing: the first refused or failed rule unblocks and removes the ones applied in this request, restores
`next_id` and returns an Error naming that rule (so K is always 0 on success). No `Request::Export`: the CLI uses `List`.
CLI: `netgate export [file] [--force]` (stdout when no file; never overwrites without `--force`) and `netgate import <file>`
(reads at most 1 MiB, validates locally first, then sends one request).
Limits: the pipe line cap is 64 KiB (`MAX_LINE`), so one import carries only a few hundred rules; the CLI says so and the file
must be split. Imported rules are only as enforceable as `Add` ones (block + exe + no scope today); a file with allow rules is
refused as a whole. Case-insensitive duplicate matching may skip a rule that differs only by case. No UI yet.
Reverse: revert the PR; `core` model and config are untouched.

## D9 (2026-11-29): Enforce rule scopes for exe block rules
What: `core::rule::scope_conditions(&Scope, Family) -> Option<Vec<ScopeCondition>>` is the pure decision (no Windows): protocol
tcp/udp gives IP protocol 6/17, `remote_port` gives one port (lo == hi) or an inclusive range, `remote_addr` gives an address
condition. A remote address of the other IP family returns `None`, so that layer gets no filter at all (an IPv4 address adds
filters only on the V4 layers, IPv6 only on the V6 layers); without an address both families are filtered as before.
`wfp::Engine::block_exe(path, dir, &Scope)` adds `FWPM_CONDITION_IP_PROTOCOL` (UINT8), `FWPM_CONDITION_IP_REMOTE_PORT` (UINT16
with MATCH_EQUAL, or a `FWP_RANGE0` with MATCH_RANGE) and `FWPM_CONDITION_IP_REMOTE_ADDRESS` (IPv4 UINT32 host order, IPv6 a
16 byte array) next to the existing app id condition, still in one transaction. `proto::unsupported` no longer refuses scopes
(allow rules and non-exe apps are still refused). CLI: `netgate add --proto tcp|udp --port N|A-B --addr IP`; `list` shows the scope.
Not covered: local port or address, CIDR ranges, address lists, ICMP (no ICMP type/code), a port range without a protocol,
UI controls for scopes. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as IPv6: the rule lands on the V6 layers only
and does not match a plain IPv4 connection; give the IPv4 form instead. Rules are duplicates only when the whole scope is equal.
Limits: the WFP conditions were built and linted but NOT verified against a real WFP engine in this session; run the extra steps
in `docs/MANUAL_TEST_M3.md` before relying on them. A scoped rule whose family never matches (impossible today) adds no filter.
Reverse: revert the PR; stored rules with a scope would then be refused again by `unsupported`.
