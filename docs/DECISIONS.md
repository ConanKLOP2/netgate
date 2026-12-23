# Decisions (newest last)

## D1 - WFP over Windows Firewall COM (2026-11-28)
What: enforce with WFP, own provider + sublayer. Why: clean ownership, non-persistent filters, net events.
Reverse: swap the `wfp` crate for a COM-backed implementation behind the same trait; `core` is unaffected.
Status: approved by the user on 2026-11-28.

## D2 - Toolchain pinned by `rust-toolchain.toml` (stable + rustfmt + clippy) (2026-11-28)
Why: this machine has no rustup default, and CI uses the same file.

## D3 - M3 service, pipe and CLI scope (2026-11-28)
What: `netgate-service run` (elevated console process, not yet an SCM service) owns one WFP *dynamic* session; the CLI talks
to it over `\.\pipe\netgate` (one JSON line per request, 64 KiB cap, `FILE_FLAG_FIRST_PIPE_INSTANCE`, remote clients
rejected, DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` = SYSTEM and Administrators only). Config lives in
`%ProgramData%\netgate\config.json`.
Refused on purpose until safe: allow rules, allow-list mode (needs fixed DHCP/DNS/loopback permits and a confirmation flow
first), package/service rules, protocol/port/address scopes. Panic also clears the stored rules.
Known gaps: a dynamic session means filters vanish when the service stops (safe, but protection ends with it; M5 decides on
persistent filters); the `%ProgramData%\netgate` folder uses inherited ACLs, M5's installer must tighten it to
SYSTEM/Administrators; the expiry timer checks every 5 s (every 1 s since D10).
Reverse: delete `crates/service`, `crates/cli` and `core::proto`; `core` model and `wfp` stay valid.

## D4 - M4 desktop UI with egui/eframe, no tray yet (2026-11-28)
What: `crates/ui` (`netgate-ui`) is an egui/eframe app. Pure logic (seen-app aggregation, log filter, bounded log buffer,
remaining-time and row formatting, rule building) lives in `model.rs` without egui types and is unit tested; drawing is thin.
All pipe calls run on one worker thread (std::thread + mpsc): `Events{after}` about every second, `List` every 3 s; the
UI thread never touches the pipe. The pipe client moved to `netgate_core::client::call` (std only), shared with the CLI.
Why egui: one pure-Rust dependency tree, no WebView or extra toolchain, immediate mode fits polled state.
Skipped on purpose (the tray icon came later as an optional setting, D43): tray icon (`tray-icon` needs its own menu-event pump next to winit and a hide-to-tray window policy;
fragile on Windows and not worth the risk now), local time (log shows UTC), persisting UI settings.
Limits: only block rules exist in the service, so "Ứng dụng mới" lists apps seen in events that have no rule, it does not
gate connections; the log holds at most 2000 rows; the UI needs the same elevation as the CLI to open the pipe; it was
built and unit tested but never run against the real service in this session.
Reverse: delete `crates/ui`; `core::client` stays useful for the CLI.

## D5 - M5 install and autostart (2026-11-28)
What: PowerShell `scripts/install.ps1` and `uninstall.ps1` (both `-WhatIf`-capable, refuse without elevation). Autostart is a
scheduled task running `netgate-service.exe run` at boot as SYSTEM, opt-in (`-Autostart`), not a Windows service.
Why: the service is an ordinary console-style process; a scheduled task needs no SCM entry point code, is easy to remove
and keeps the "new behaviour is an option with a safe default" rule. Uninstall deletes only a folder named `netgate`,
stops only processes running from it, and keeps the rules unless `-RemoveConfig`.
Fixes D3's open point: the config folder is now SYSTEM/Administrators only.
Not done: signed installer, PATH entry, SCM service. Reverse: delete `scripts/`, run uninstall first.

## D6 - UI shows local time; tray icon still skipped (2026-11-28)
What: the connection log shows local `HH:MM:SS`. `model::format_time(unix, utc_offset_secs)` and
`model::offset_from_bias` are pure and unit tested; the offset comes from `GetTimeZoneInformation` (Bias plus the
standard or daylight bias that currently applies), 0 if the call fails or on non-Windows. It is read when a batch of events
arrives and applied to that batch (only matters for a DST switch while the UI is open).
Tray: not added (superseded by D43: the icon exists as an optional setting, off by default). `tray-icon` menu events would need handlers waking eframe, and eframe/winit does not reliably run `update`
for a hidden window, so "Hiện cửa sổ" could not be guaranteed to bring the window back; hide-to-tray with a window that may
never return is worse than no tray. It could not be run or seen here (build/test only), so no half-working code was added.
Revisit with a tray hosted in its own thread/message loop or an eframe version that keeps updating hidden windows.
Reverse: revert the PR; D4 behaviour (UTC log) returns.

## D7 - UI languages (en, vi), settings file, layout polish (2026-11-29)
What: `crates/ui/src/i18n.rs` holds one string table (`strings!` macro: key, English, Vietnamese) with `Lang`, `Key`, `tr`,
`tr_fmt`; no egui types. Language setting is Auto / English / Tiếng Việt from a menu in the top bar. Auto reads the Windows
display language with `GetUserDefaultUILanguage` (not the regional format); LANGID primary 0x2A gives Vietnamese, anything
else or any failure gives English (`lang_from_langid` is pure and tested). Known service messages (`rule N added`, `no rule with
id N`, the refusal texts) are translated by `i18n::localize_service`; unknown ones are shown raw. The left panel's maximum width
is capped so the central area keeps about 480 px (360 px at first, changed in D22), and the top bar lays PANIC out first so the status text can never cover it. The choice is stored in `%APPDATA%\netgate\ui.json` (`settings.rs`, temp file + rename
like `core::config`); a missing or corrupt file means Auto, a failed save is ignored (D4's "persisting UI settings" skip is lifted
for this one setting). Known English errors from `netgate_core::client` are matched by `i18n::known_error` and shown translated;
unknown ones show the raw text behind a localized "Error" prefix. Core and service strings are unchanged.
Layout: bigger text (body 15 px), framed sections, add-rule form and "new apps" in a left column, rules/log in the main area,
status dot plus one line in the top bar, direction defaults to Out. Worker, polling and model logic are unchanged.
Adding a language: one `Lang` variant plus one column in the table.
Limits: layout was built and tested but not seen on screen in this session. Reverse: revert the PR.

## D8 - Import and export of the rule list (2026-11-29)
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

## D9 - Enforce rule scopes for exe block rules (2026-11-29)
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

## D10 - Allow-list mode (block by default) with a dead-man switch (2026-11-29)
What: implements `docs/ALLOWLIST_DESIGN.md` as approved (DNS port 53 for every app in v1, 60 second window, never on at boot
by default). **The WFP part has never run on a real machine; only build, clippy and the pure unit tests ran.**
- `core::Config.allow_list_at_start` (serde default false, `CONFIG_VERSION` stays 1, old files load). `Controller::startup`
  falls back to block-list with a warning unless the flag is set; with the flag it enters allow-list without a timer, only after
  `enter_allow_list` succeeded (else block-list plus warning).
- Protocol: `SetMode{mode, confirm}` (`confirm` defaults to false) and `ConfirmMode`. `SetMode{allow_list, confirm:false}` is
  refused with an explanation. With `confirm:true` the controller calls `Enforcer::enter_allow_list`; on error it stays in
  block-list; on success the mode is AllowList and a deadline `now + ALLOW_LIST_CONFIRM_SECS (60)` starts. `ConfirmMode`
  before the deadline keeps the mode; `tick(now)` (the service ticks every 1 s, `handle` ticks first) calls `leave_allow_list`
  once `now >= deadline` and retries every tick if that fails (the mode stays AllowList, `Status` shows a WARNING). Enabling
  twice, confirming twice, confirming after expiry are errors. `SetMode{block_list}` and `Panic` leave allow-list and clear
  the timer; if leaving fails the mode and timer stay so nothing is half-way. `Status` shows the seconds left.
- `Controller::config_to_save()` writes mode BlockList while a confirmation is pending, so a crash or reboot before
  confirming can never come back in allow-list mode, even with `allow_list_at_start`. The service saves through it.
- Allow rules (exe only, scopes as D9) are accepted. In block-list they are stored and have no effect (`netgate list` marks
  them inactive). `Enforcer` gained `allow`, `enter_allow_list(&[Rule])`, `leave_allow_list`; `unblock(id)` removes either
  kind. In allow-list, add/remove of an allow rule applies/removes its filter at once.
- wfp: `Engine::enter_allow_list(&[(path, Dir, Scope)])` adds block-all (4 ALE layers, no conditions, BLOCK), every entry of
  `core::fixed_permits()` (pure data, unit tested: loopback x4 via `FWPM_CONDITION_FLAGS`/`IS_LOOPBACK` ALL_SET, DHCPv4 UDP
  out remote 67 at CONNECT_V4 and local 68 at RECV_ACCEPT_V4, DHCPv6 UDP out remote 547 at CONNECT_V6 and local 546 at
  RECV_ACCEPT_V6, DNS UDP+TCP remote 53 at CONNECT_V4/V6, ICMPv6 proto 58 at CONNECT_V6/RECV_ACCEPT_V6) and the allow rules,
  in ONE transaction (`Txn` guard aborts on any early return). It also calls `ensure_provider` first (panic deletes provider
  and sublayer). It refuses to run if the permit list were empty.
- Weights (explicit `FWP_UINT8`, all in our sublayer; a higher range always beats a lower one):

  | Constant | Value | Used for |
  |---|---|---|
  | `WEIGHT_BLOCK_ALL` | 1 | block-all of allow-list mode |
  | `WEIGHT_ALLOW_RULE` | 2 | user allow rules |
  | `WEIGHT_BLOCK_RULE` | 3 | user block rules, **now also in block-list mode** (previously no explicit weight) |
  | `WEIGHT_FIXED_PERMIT` | 4 | loopback, DHCP, DNS, ICMPv6 |

  Consequence: a user block rule cannot block loopback/DHCP/DNS/ICMPv6 of that app while allow-list mode is on (permits win).
  Outside allow-list mode no permit exists, so block rules behave as before apart from the explicit weight.
- Pointer lifetimes in wfp: all in `add_filter` (the only `FwpmFilterAdd0` call) and callers. Name, provider key and the
  condition slice are locals/params of `add_filter`. App-id blobs are RAII (`AppIdBlob`, freed on drop) and in
  `enter_allow_list` held in a Vec declared before the `Txn`, so they outlive the transaction. Range and IPv6 address values
  live in per-layer locals of `add_exe_filters`, declared before `conds` and never moved. Permit conditions store values inline.
- Service: ids per rule id plus `set_ids` for block-all/permits and `allow_rule_ids`; `leave_allow_list` deletes exactly the
  recorded ids (a missing filter counts as deleted, failures stay recorded for the retry). No name-prefix provider-wide
  enumeration fallback was added: it would risk touching more than the recorded set; `panic` and the dynamic session are the
  fallbacks.
- CLI: `netgate mode allow_list --yes` (without it: warning, exit 2, service not contacted), `netgate mode block_list`,
  `netgate confirm`, `netgate add --allow` (also `--block`), `list` shows allow/block and marks inactive allow rules.
Deviations from the design doc: `Enforcer::enter_allow_list` takes the stored allow rules as a parameter (the enforcer does
not know the rules otherwise); the "refuse to enable with zero fixed permits" check lives in `Engine::enter_allow_list` (the
controller has no view of the permits); `config_to_save` (never persist an unconfirmed allow-list) is an addition.
Not verified: every WFP call of this feature (the permits really letting DHCP/DNS/IPv6 through, weight ordering, whether UDP
replies need more permits, Windows Firewall blocks which still win across sublayers), the 1 s tick under load, and the UI (not
touched: it still shows the old "unsupported" strings and has no countdown dialog).
Reverse: revert the PR.

### D10 addendum: fixes after the adversarial review of PR 15
- `panic` forgets recorded filter ids only after the provider-wide removal succeeded; `remove_all` keeps deleting after a failure and reports the first error, so block-all is never left behind because an unrelated delete failed.
- `leave_allow_list` deletes the block-all filters FIRST and alone; if one cannot be deleted it stops with everything else still installed (stricter but consistent, retried every second). Once block-all is gone the call succeeds and leftover permits and allow-rule filters stay recorded for a best-effort retry (also retried by the next `enter_allow_list`).
- A failed `panic` on a confirmed allow-list makes the tick retry leaving every second (expired deadline), and a partly failed panic clears the stale "could not leave" warning.
- An expired temporary rule whose filter could not be removed is kept (and retried) instead of being purged and orphaned; `unblock` keeps failed ids.
- The service clock is wall time at start plus monotonic elapsed time, so a clock step cannot stretch the 60 s confirmation window.
- `block_exe`/`allow_exe` call `ensure_provider` first, so rules still work after a `panic` deleted the sublayer.
- `netgate add` refuses `--allow` together with `--block`.
- Known and accepted: fixed permits (weight 4) sit above user block rules (weight 3), so a block rule cannot stop that app's loopback, DNS (port 53) or ICMPv6 while allow-list is on; the ICMPv6 permit has no ICMP-type condition (broader than neighbour discovery alone). Narrowing it needs a real-machine test of which ICMPv6 types the ALE layers see.
- Round 2 of the review (all fixed): `allow_rules(now)` never grants an expired rule that is only kept because its filter delete failed; import duplicate detection ignores such dying rules; `status` and a repeated enable say "reverting" instead of pointing at `netgate confirm` once the deadline has passed; the service appends (never overwrites) filter ids of an allow rule and retries leftover allow-rule filters on the next enter.

## D11 - E2E script and two bugs it found
- `scripts/e2e.ps1` (elevated, local-only: blocks a private copy of curl.exe against a 127.0.0.1 server, dynamic WFP session; allow-list phase only with `-IncludeAllowList`). Report: `target/e2e/report.txt`.
- Fix: the service pipe server now uses `sync_all` (FlushFileBuffers) before `DisconnectNamedPipe`; `File::flush` is a no-op and the client lost the reply.
- Fix: `list_filters` enumerates without a template (provider key without layer key is rejected) and filters by our provider key in code, so other providers' filters are never listed or removed.
- Not verified: the E2E run itself needs the user to start it from an elevated shell.
Reverse: revert the PR.

## D12 - UI for allow-list mode
- `Response::State` gained `pending_secs: Option<u64>` (`#[serde(default)]`, so old clients still parse it); the UI counts down locally between 3 s polls, the service stays the authority.
- UI: Mode panel (enter via warning dialog with an "I understand" checkbox, then a Keep button with countdown; leave button), rule form can add Allow rules, service messages for enter/confirm are translated.
- Not verified: the UI against a real service in allow-list mode (needs the E2E/manual run), visual layout.

## D13 - IPC limits (Codex review findings 2 and 6)
- Reply size: the client accepts a reply line up to `MAX_REPLY` (4 MiB) while requests stay at 64 KiB (`MAX_LINE`); 500 events could pass 64 KiB. The worst case List (5000 rules) and Events (500) fit; the service still replaces anything above the limit by a short error.
- Stuck client: each connection has a 5 s deadline. A watchdog thread calls `CancelIoEx` on the pipe repeatedly after it, so a client that never sends a newline, never reads the reply or never closes cannot block `panic` for others. `FlushFileBuffers` (not cancellable in a known way) was replaced by "write the reply, then read until the client closes its end", which keeps the reply from being discarded by `DisconnectNamedPipe`.
- Not verified on a real service: the E2E has a new stuck-client check; needs an elevated run.
Reverse: revert the PR.

## D14 - removal order fixes (Codex review findings 1, 3, 4, 5)
- `panic` (`Engine::remove_all`): block filters (block-all, block rules) are deleted first and all attempted; permits and allow rules are deleted only if every block filter is gone, so a failed delete can no longer leave block-all standing without its DNS/DHCP/loopback permits. Filters report their explicit weight (`FilterInfo::weight`) for this.
- `Remove`: the filter is deleted FIRST; on failure the rule stays listed and the error says "NOT removed" (retry works). Previously the rule left the config and the live filter became untracked.
- `Import` rollback: a rule whose filter cannot be deleted stays listed and the config is saved; the error says the rollback is incomplete. Ids are reused only when every rollback succeeded.
- `enter_allow_list` refuses when leftover permits or allow-rule filters of an earlier session could not be deleted, instead of installing block-all under them.
- Not verified on real WFP (delete failures cannot be provoked in the E2E).
Reverse: revert the PR.

## D15 - fixes from the second review round (subagent, Claude)
- Pipe server: a failed `ConnectNamedPipe` now disconnects and sleeps 50 ms (an ERROR_NO_DATA pipe no longer makes the service spin and never serve `panic` again).
- Deadlines are per phase: 2 s to receive the request line, 5 s to take the reply; handling a request is never cancelled (a slow `import` still gets its reply). One mutex guards the phase and the `CancelIoEx` call, so a cancel can never reach the next client.
- Client retries a busy pipe for ~10 s (was ~5 s), longer than a stuck client can hold it, so `panic` does not fail with "service is busy".
- `panic` ordering classifies filters by action type (permit or not) instead of the weight echoed by the engine, and a filter that vanished since the enumeration counts as removed.
- Not done, left for the user to decide: restrictive ACL on the config directory, request limit vs import limit (64 KiB vs 5000 rules), `deny_unknown_fields` on rules, UI restart/busy handling, `events` returning the oldest 500, corrupt-config startup, `~` in path components.
- Not verified on a real service.
Reverse: revert the PR.

## D16 - private data folder and strict rule parsing
- `%ProgramData%\netgate` is created with a protected DACL (SYSTEM and Administrators full control, inherited by `config.json`). An existing folder is adopted only when SYSTEM or Administrators own it (otherwise the service refuses to start and tells the user to delete it), then the same DACL is applied. Reason: whoever can edit `config.json` can enable allow-list at start or change rules, and a standard user could pre-create the folder or a temp file.
- `Rule` and `Scope` use `deny_unknown_fields`: a typo such as `scop` or `remote_prt` is now an error instead of a silently wider rule (applies to the pipe, import files and `config.json`). `Config` itself stays lenient: a misspelt `allow_list_at_start` falls back to the safe default, and failing to start would leave the machine unprotected.
- E2E checks the folder ACL with `icacls`. Not verified: an attacker-pre-created folder (refusal path) and a non-elevated run.
Reverse: revert the PR.

## D17 - leftovers of the second review
- Requests may be up to `MAX_REQUEST` (4 MiB, the service reads with it) so an import of the maximum 5000 rules passes the pipe; `MAX_LINE` (64 KiB) remains only for `read_line_limited`. The CLI import check uses `MAX_REQUEST`.
- `events` without a cursor (`after == 0`) returns the NEWEST 500 events, later calls page forward.
- A config that cannot be loaded is renamed to `config.json.bad` and the service starts with the default config and a warning (running unprotected is worse than losing the rules). Rules that were stored but not enforced at start are reported by `status` ("WARNING: N stored rule(s) were NOT enforced").
- Path validation refuses only 8.3-shaped components (`PROGRA~1`, `PROGRA~1.EXE`), not every `~`; real short names are still caught by the canonical-path comparison where the path is resolved.
- Not done here: UI restart/busy handling (combined with the UI/UX review).
Reverse: revert the PR.

## D18 - UI safety and connection handling (from docs/UI_UX_REVIEW.md)
- `Response::State` carries `instance` (service start time, `#[serde(default)]`); the worker resets its event cursor and the log when it changes, so a restart between two polls no longer hides the new service's events.
- A busy service ("service is busy", "closed the connection") is transient: no Disconnected flash, no log wipe. A real disconnect clears mode, rules and the countdown (stale values are never shown as live), shows a wrapped banner with the start instructions, and disables the mode panel, the add form and PANIC.
- PANIC asks for confirmation (it deletes every rule; the dialog states how many; Enter confirms, Esc cancels). Remove needs a second click within 4 s. Buttons wait while a command is in flight (no duplicate commands) and a "Working..." line shows. Esc closes the allow-list dialog. Enter submits the add form; the form is cleared only when the service accepted the rule. Notices fade after 10 s. Adding an Allow rule in block-list mode warns that it does nothing yet.
- Not done from the review: log-to-rule action, virtualised tables, colours and contrast, accessibility names, untranslated service messages, countdown clock drift.
- Verified only by unit tests and a 6 s smoke start; not looked at on screen.
Reverse: revert the PR.

## D19 - log rows become rules (UI)
- Each log row has an Action cell: a Block button (outbound, permanent, same as the new-apps list) or "has a rule" when the exe already has one; rows without a known app have neither. Right-click on the app cell: use in the add-rule form, copy path, allow (outbound). Allow only takes effect in allow-list mode (the add form warns about it; the menu item does not).
- Not verified on screen; only unit test for `ruled_exes` and a 6 s smoke start.
Reverse: revert the PR.

## D20 - UI tables and colours
- Rules and Log tables are virtualised (`ScrollArea::show_rows`, fixed row height) with fixed-width columns; the app and remote columns truncate (full text on hover), so Expires, Action and Remove stay on screen with long paths and thousands of rows. No new dependency (no `egui_extras`).
- The log app cell uses `Sense::click`, otherwise the right-click menu added in D19 would not react to clicks.
- Colours: text colours depend on the theme (`red(ui)`, `green(ui)`), filled buttons use darker fills with white text.
- Not verified on screen (needs a running service for filled tables); unit tests and a 6 s smoke start only.
Reverse: revert the PR.

## D21 - fixes found by running the real UI against a real service
- A release build of `netgate-ui` opened a console window next to the UI (missing `windows_subsystem = "windows"`); it is now a GUI program in release builds (debug builds keep the console for logs).
- Table cells are left-aligned with fixed widths (`sized`) and narrower columns: with the 380 px left panel the log table was wider than the central panel and the Action column ("has a rule") was cut off.
- Observed in the real run (elevated service, private config, one private curl copy, dynamic WFP session): connected state, rules table with truncated long paths, log rows with real drop events (also other apps' drops, shown as `?`), the right-click menu, the PANIC dialog ("DELETES all 3 rule(s)"), the disconnected banner with locked controls. Net events are NOT reported for loopback (127.0.0.1) traffic but are for the machine's LAN address, which explains the empty `events` in the first E2E.
- Not verified on screen: the log table after the layout fix, the allow-list dialog and countdown. UI automation limit: posted window messages (PostMessage) are accepted by a non-elevated egui window but were ignored by the elevated one, and real input would take over the user's mouse, so the clicking part of the run was not repeated.
Reverse: revert the PR.

## D22 - headless UI tests and snapshots
- `crates/ui` has `egui_kittest` (dev-dependency, `wgpu` feature) tests in `render_tests` (main.rs): they draw every screen (rules, log, PANIC and allow-list dialogs, pending allow-list, disconnected; English and Vietnamese; 1100x700 and the minimum 820x480) with fake state and a detached worker, and assert that no button or text field sticks out sideways. No window, service, mouse, focus or admin rights; they run in `cargo test` on CI (CPU only).
- PNG snapshots: `NETGATE_UI_SNAPSHOTS=<dir> cargo test -p netgate-ui render_tests -- --test-threads=1` writes one PNG per screen (needs a GPU adapter; several wgpu devices in parallel crash, hence one thread). The harness has no system fallback font and fails on a character that no loaded font has (egui's fonts and Segoe UI). The arrow of the language menu is therefore U+25BC, which Segoe UI has: the earlier U+25BE is in none of the loaded proportional fonts and made the app search the system fonts at start.
- Bugs found with it and fixed: the log table's Action button stuck out at 820 px (columns now share the remaining width and the left panel gives way in a small window); table headers did not line up with their rows (each cell now reserves its full width); Vietnamese "Hành động" and "Hết hạn" columns pushed their neighbours (wider columns, truncating labels).
- Trade-off: at the minimum window width the app column of the rules table is short (full path on hover).
Reverse: revert the PR.

## D23 - third review round (Codex + subagents): installer, pipe client, config trust, docs
- Installer: re-running upgrades in place (stops the task and netgate processes from the install folder first); the ACL of the program and data folders is REPLACED (not just added to) and children are reset to inherit; an existing folder must be owned by SYSTEM/Administrators and not be a link; `InstallDir` must end in `netgate`; the autostart task runs on battery and is not stopped when unplugged (otherwise unplugging a laptop silently removed every filter), logs to `%ProgramData%\netgate\service.log`, and a Start menu shortcut starts the UI elevated. `-WhatIf` no longer prints success messages.
- Uninstaller: deletes only a folder with the `.netgate-install` marker, compares paths literally (no wildcard `-like`), waits for the processes, removes the shortcut.
- Pipe client: opens with identification-level impersonation and, before sending, checks that the process serving the pipe is SYSTEM or elevated (fail-open when it cannot be determined, so `panic` always gets through). A local user could otherwise pre-create `\.\pipe\netgate` while the service is down and spoof replies or capture an administrator token.
- Config folder: a link or foreign-owned `%ProgramData%\netgate` is moved aside (`netgate.untrusted.<time>`) and a new private folder created instead of being adopted; a `config.json` owned by an untrusted account is not loaded; only parse/version/rule errors move the config aside (`config.json.bad.<time>`, never overwriting), a transient read error is retried and the file left in place.
- Event app paths are capped at 520 characters at ingestion.
- Reviewed and NOT changed: Codex finding that `panic` runs `leave_allow_list` first (block-all goes first, so no lockout; a leftover user block rule only blocks its own app), expiry on the monotonic clock (D10), long requests holding the controller lock (an import of thousands of rules can delay `panic`; known), `svchost.exe` block rules cutting DNS in block-list mode (user's choice; fixed permits exist only in allow-list mode), inbound `--port` meaning the peer's port (documented).
- Not verified: `scripts/install-test.ps1` (elevated, private folders, no scheduled task) has not been run yet; the new pipe-client server check needs one `scripts/e2e.ps1` run.
- Docs brought up to date: README (status, UI section, tests section, import limit), INSTALL (release zip, upgrade, elevation, log), DESIGN, BRIEF, ALLOWLIST_DESIGN, MANUAL_TEST_M2/M3.
Reverse: revert the PR.

## D24 - UI and import leftovers of the third review
- `Response::State` carries `warning` (`#[serde(default)]`): stored rules not enforced at start, an allow-list revert in progress or failing. The UI shows it as a persistent line under the top bar (before, a service that failed to enforce rules still looked "Connected" with "Active rules").
- A failed result (PANIC, refused change) stays on screen until the next result replaces it; only success messages fade after 10 s.
- The allow-list countdown is counted with the monotonic clock from the seconds the service reported, so a wall-clock step cannot make it rise or jump.
- More service messages are translated (nothing to confirm, expired confirmation, rule not removed, PANIC failed, import refused, could not leave allow-list); the text after a colon stays as the service wrote it. The "new apps" hint no longer says allow-list mode is unsupported.
- Text fields are linked to their labels for screen readers (`labelled_by`).
- Import: a rule is a duplicate only if an existing one lasts at least as long (a permanent rule imported next to a temporary one of the same app is kept).
- Not done: names for the Remove/Block buttons per row, a warning when the window is closed during the countdown, the layout shift of the notice line, a stale allow rule making `enter_allow_list` fail (fails safe and says so), partly failed `panic` leaving rules listed.
Reverse: revert the PR.

## D25 - install-test.ps1 helper name
- The first real run of `scripts/install-test.ps1` failed because its report helper was called `R`, an alias of `Invoke-History` in PowerShell (aliases win over functions). Renamed to `Rep`. Lesson: never name script helpers with 1-2 letters (`R`, `L`, `Lp` hit aliases or look like them).
Reverse: revert the PR.

## D26 - first real runs of the third-round fixes (reports read from the machine)
- `scripts/install-test.ps1`: 18 of 19 checks passed (WhatIf changes nothing, refusals, binaries and marker, ACL replaced including a stray Users:Modify entry, inherited ACL on the binary, run-as-admin shortcut, upgrade over a running service, junction as config folder refused, uninstall refuses an unmarked folder, WhatIf and real uninstall). The one failure was a test bug: the assertion "no Users in the data folder ACL" also matched the path `C:\Users\...` printed by `icacls`; the path is now removed from the text first. Not run: the scheduled task (`-Autostart`) and its log.
- `scripts/e2e.ps1 -IncludeAllowList`: 34 of 35 passed, including the new pipe-client server check (the CLI works against the service), a stuck client not blocking others, the whole allow-list phase and the expiry test run in parallel with the other tests. The one failure was the same `C:\Users\...` regex mistake.
- Correction to D21: net events WERE reported for loopback traffic (drops for 127.0.0.1 appeared in this run). The empty `events` of the first run was a timing effect (events are delivered in batches); the README and MANUAL_TEST_M3 no longer claim that Windows skips loopback.
Reverse: revert the PR.

## D27 - slower polling while the UI is minimised (request from the diskwatch session)
- Asked: one persistent pipe connection in the worker. NOT done, on purpose: the service has ONE pipe instance (`CreateNamedPipeW` with 1 instance) and drops a client that sends nothing for 2 s (D15). A kept-open UI connection would be cut after 2 s, or, if it kept talking, would hold the only instance so `netgate panic` from the CLI gets "service is busy". Serving several clients at once needs a multi-instance server with a thread per client, a new security-critical design that must not be a side effect of a polling tweak.
- Cost of the current design: about 1.3 local connections per second, each a few hundred microseconds plus the server check (`GetNamedPipeServerProcessId`, token query). It is a deliberate trade for the emergency path; the check still runs on every connection, so a fake server is detected at every request, not just at connect time.
- Done instead: while the window is minimised the worker polls the list every 15 s and events every 5 s (3 s and 1 s otherwise); the pace is read once per second, so restoring the window pulls the next poll in at once (`worker::polls`, `clamp_next`, `App::set_idle`). Events lose nothing: the service keeps the last 2000. (The once-a-second check was replaced by a nudge in D63.)
- Tests: pace values, the clamp, the flag reaching the worker; mutation-checked by hand (equal paces, no clamp, flag never set: each made exactly one test fail).
- Not verified on a real minimised window (needs the egui `minimized` viewport flag to be reported on minimise; the unit tests cover the logic only). Server push of events was not attempted for the same single-instance reason.
Reverse: revert the PR.

## D28 - fourth review round, part 1 (installer, pipe client, CI and release, public files)
- `install.ps1`: an upgrade restarts the autostart task if it was running, with or without `-Autostart` (before, upgrading without the flag left the machine unprotected until the next boot); `icacls /reset` no longer follows links (`/L`).
- Pipe client: a pipe whose creating process no longer exists (`OpenProcess` fails with "invalid parameter") is now refused; access-denied and other unknowns still fail open so `panic` always gets through. A fake server can hand its pipe to another process and exit.
- Config folder moved aside as `netgate.untrusted.<secs>.<nanos>.<pid>` (not guessable).
- `canonicalize` of a rule path runs on a helper thread with a 5 s limit (a drive letter mapped to a dead share stalled the service while it held the controller lock).
- CI and release: `--locked` builds, exact toolchain in `rust-toolchain.toml` (1.99.1; bump it on purpose), actions pinned to commit SHAs, a release tag must point at a commit on master, the build job is read-only and a separate job (tags only) holds `contents: write`, a `cargo audit` job (`rustsec/audit-check`; unmaintained-crate warnings do not fail), and `THIRD_PARTY_LICENSES.txt` (name, version, SPDX licence, source of every crate) goes into the release zip. The licence texts themselves are NOT bundled yet (identifiers and sources only).
- `cargo audit` today: 0 vulnerabilities, 4 unmaintained warnings (ttf-parser via egui fonts; zbus/zvariant are Linux-only).
- SECURITY.md: supported versions added and a note that private reporting must be enabled in the repository settings (it is OFF now; a repository admin has to switch it on). A local path of another project was removed from BRIEF.md and DESIGN.md.
- Not verified: the new release workflow has never run (needs a tag); the audit job and the licence step run for the first time in CI.
Reverse: revert the PR.

## D29 - fourth review round, part 2 (core and CLI)
- `Add` of a rule whose end time is already past is refused ("rule has already expired") instead of answering "added" and removing it at the next tick.
- `State.warning` also reports: the last PANIC did not finish (some listed rules may have lost their filters; cleared by a PANIC that succeeds) and an allow-list mode that was asked for at start but could not be entered (a stale allow rule whose exe is gone makes `enter_allow_list` fail safely; before, only the service console said so).
- CLI: arguments are read lossily (`args_os`), so a non-Unicode argument no longer panics; words after a complete command (`netgate remove 3 4`, `netgate status x`) are an error.
- Reviewed and left: the controller mutex under a slow import (the single pipe instance is the real bottleneck; the canonicalize stall is now bounded, D28).
Reverse: revert the PR.

## D30 - fourth review round, part 3 (UI)
- Events are fetched in up to four pages per poll while a page is full (500): a burst or the slow pace of a minimised window no longer pushes events out of the service's 2000-event log. This corrects D27, which claimed that slower polling "loses nothing" (it could, for more than 2000 events between two polls).
- The per-row buttons have accessible names that include the row ("Remove 3 C:\...", "Block C:\..."), so a screen reader can tell them apart.
- Closing the window while allow-list mode waits for confirmation asks first ("Keep the window open" / "Close anyway"): the service still reverts by itself and the user would lose the Keep button; the text names `netgate confirm` as the way to keep it without the UI.
- Tests: page logic, row names and the close question; each mutation-checked by hand (page of exactly 500 not counted, name removed, dialog never shown: each made exactly one test fail).
- Not verified on a real window: the close request flow (needs a real close click while a countdown runs).
Reverse: revert the PR.

## D31 - Review round 5 (small fixes)

Three read-only reviewers (core, wfp, service/ui/cli) found no serious bug; the points below were checked in the code and fixed.
- The controller lock is taken poison-tolerant in the tick thread and in `dispatch`: a panic in one tick must not make `panic` and the allow-list auto-revert unreachable.
- DOS device names (`NUL.exe`, `COM1.exe`, `aux.x.exe`) are refused as exe paths.
- `remote_addr` `::ffff:a.b.c.d` is stored as the IPv4 address it names (as a V6 condition it matched nothing).
- The log shows IPv6 remotes as `[addr]:port`.
- The path-resolves-elsewhere check folds Unicode case, as NTFS does.
- Looked at and left alone: save failure after an applied change still reports an error (the message says "applied"); stale allow rule makes allow-list entry fail (fails closed, user removes the rule); the "new apps" panel stops learning at 500 apps; one invalid rule quarantines the whole config (D17); events flags for port/protocol.
Reverse: revert the PR.

## D32 - Codex review of rounds 4 and 5

Codex reviewed the four round 4/5 commits; the first (installer/CI) had no findings. The rest were checked and fixed:
- D31's Unicode case fold is reverted to ASCII: `to_lowercase` makes `K.exe` (U+212A) equal `k.exe`, which Windows keeps apart, so a link could pass the "resolves elsewhere" check. A rare non-ASCII case mismatch is refused instead.
- The start-up allow-list warning is cleared when allow-list mode is entered later.
- The CLI refuses non-Unicode arguments (exit 2) instead of using a lossy copy that could name another file.
- The Remove button's accessible name says "Sure?" while armed.
- The close question is also raised from `App::logic`, which is the only code that runs for a minimised window; the window is restored so the question is visible. Not tried on a real window.
Not mutation-checked: the new start-up warning test was not run against the old code.
Reverse: revert the PR.

## D33 - Remaining small review points

- The "new apps" panel evicts the app seen longest ago when full (500), unless the new event is older than all of them; a long session keeps learning.
- Net events: protocol and ports are taken only when WFP says they were set (else 0).
- `netgate list` prints `exe C:\a.exe` and `expires never` / `unix <secs>` instead of Debug text; `mode allow_list --yes x` says "unexpected argument: x".
- The D32 start-up warning test was mutation-checked (clearing removed: test fails).
- Still deliberately unchanged: a save failure after an applied change reports an error that says "applied"; a stale allow rule makes entering allow-list fail (fails closed; the rule list and filter ids are zipped one to one, skipping a rule would need a larger change); one invalid rule quarantines the whole config (D17); `Config.rules` has no serde default (a truncated file is quarantined, D17).
Reverse: revert the PR.

## D34 - Codex area review of proto.rs and app.rs

Five findings, checked in the code and fixed:
- `Import` skips a rule that is already over (as `Add` refuses it): it would hold a live filter, even a permit, until the next tick.
- A failed PANIC in allow-list mode now asks for a save: `pending_until` changes what `config_to_save` writes (block_list), and without the save a restart before the revert succeeded brought allow-list mode back as if confirmed.
- `Status` also reports a failed PANIC (`List` already did).
- The pipe's "wait until the client closes" loop stops after the write deadline: a client that keeps sending made every read complete at once, so the watchdog's cancel never caught one. Needs an admin client, so a hygiene fix.
- The config owner check is part of the read retry: a check that could not be made is not a pass; after four tries the file is left in place (copy saved) and the safe default is used. Not mutation-checked (needs a failing owner query).
Mutation-checked: the import skip and the save-on-failed-panic (each made its tests fail).
Reverse: revert the PR.

## D35 - Codex area review of wfp/src/lib.rs and ui/src/main.rs

`wfp/src/lib.rs`: no finding. `ui/src/main.rs`: four findings, checked in the code and fixed:
- A minimised window runs only `App::logic`, so the worker channel was never drained and the idle flag never set there. `logic` now sets the flag and drains.
- After `Done` the buttons came back before the refreshed state arrived, so a second click could repeat an Add (Add does not de-duplicate) or a Confirm. They stay off until the next state (at most `SETTLE_SECS` = 3 s).
- Row and list buttons (log Block/Allow, new-apps Block, rule Remove) are off while the link is down: their data is stale then, and the rule list is empty, so an Add could duplicate a rule the service has.
- Closing right after sending the allow-list enable command (countdown not known yet) is asked about; the dialog then says 60 s.
Mutation-checked: removing the settle rule and the "enabling" clause each made one test fail. Not tried on a real window: the minimised path.
Reverse: revert the PR.

## D36 - Codex area review of core io, service, ui worker, scripts (round 6)

Codex reviewed four areas; every finding was re-checked in the code by a second agent trying to refute it. Fixed:
- `rule_key` used Unicode `to_lowercase`: a Kelvin-sign path collided with `k` and the import skipped or rejected it. ASCII only now (same reason as D32).
- `export_rules` wrote a temporary and a permanent rule of one key, which `import_rules` refuses as a duplicate; it now writes the longest-lasting one only, and fails (`TooLarge`/`TooManyRules`) when the file could not be imported again. The CLI prints the error.
- `Config::save` reused a fixed `config.json.tmp` with `File::create` (follows links). It deletes a stale one first and opens with `create_new`. `ui.json` saves use a unique temp name per save.
- An administrator-owned `config.json` that kept an explicit ACL entry passed the owner check. The service now resets the file's DACL to SYSTEM + Administrators (`lock_file`) after the check.
- `netgate list` now prints the service `warning` (stderr).
- `install.ps1`: the folder is locked before the binaries are copied; refuses SourceDir and InstallDir that contain each other, and `% ^ & !` in InstallDir (cmd expands them in the task action); only touches the `netgate-service` task when its action names this InstallDir (so `install-test.ps1` cannot stop a real one); `uninstall.ps1` likewise. `install-test.ps1` and `e2e.ps1` exit 1 on a failed check; `e2e.ps1` refuses to run next to a real service and only panics/stops its own.
Deliberately unchanged: `instance` has one-second resolution (a restart within the same second as the first poll is not realistic); ancestors of a custom InstallDir are not walked (default `%ProgramFiles%` is trusted; a custom one is the administrator's choice); no read timeout in `client::call` (a hung service cannot be panicked anyway); no cap on rules added one by one (admin-only pipe, WFP limits first).
Tests: Kelvin key, longest-rule export round trip, export size/count refusal, stale temp file replaced. Not run: `lock_file` and the script changes on a real elevated machine.
Reverse: revert the PR.

## D37 - Round 7, step 1: service and package rules, full scope

Asked for by the user ("làm hết", after a review of simplewall, Fort Firewall, Portmaster, OpenSnitch): the 11 proposals are done in order, one PR per group. This is group 1 (proposals 1 and 2).
- `AppId::Service` and `AppId::Package` are enforced now (`unsupported()` is kept as an always-empty hook). The wfp layer has `Target` (exe/service/package) and builds the condition per kind: exe `ALE_APP_ID`; service `ALE_USER_ID` with a self-relative security descriptor whose DACL grants `FWP_ACTRL_MATCH_FILTER` (SDDL right `CC`) to the service SID; package `ALE_PACKAGE_ID` with the SID from `DeriveAppContainerSidFromAppContainerName`. The facts about which condition a service or package needs come from reading simplewall's `wfp.c` (GPL-3.0; ideas only, no code copied). The service SID is derived in code (SHA-1 of the upper-cased name, UTF-16LE) and the test compares it with `sc.exe showsid Dnscache`.
- `Scope` now has `remote_addr: Vec<AddrSpec>` (one address, CIDR block `10.0.0.0/8`, range `a-b`; text form in JSON and CLI), `local_addr`, `local_port` and `Protocol::Icmp` (1 on IPv4 layers, 58 on IPv6). Entries of a list are alternatives (WFP ORs conditions on one field), everything else is ANDed; at most 64 entries; repeats collapse; a mapped IPv6 address becomes the IPv4 it names; a block's host bits are cleared. Old files (`null` or one string in `remote_addr`) still load.
- A layer whose family has no entry of a non-empty list gets no filter (as before for a single address).
- Ports with ICMP are refused. Filter storage for pointer-valued conditions is reserved before the first push so a pointer never dangles (comment in `add_app_filters`).
Not verified: real WFP behaviour of the new conditions (service, package, CIDR, ranges, local side, ICMP). It needs an elevated run on a real machine with the user's confirmation (AGENTS.md); `scripts/e2e.ps1` gets these cases in the last group.
Reverse: revert the PR; old config files stay readable.

## D38 - Round 7, step 2: pinned program content (SHA-256)

Proposal 3 (a rule by path can be escaped by renaming or replacing the exe).
- `Rule.pin` (exe rules only, 64 hex digits, left out of JSON when unset so older versions still read unpinned files). New requests `add_pinned` and `pin {id, expect}`: separate commands so an older service refuses them instead of silently adding an unpinned rule. `pin` with `expect` only trusts the content the user was shown.
- WFP selects by path, so a pin cannot make a filter follow a file. Semantics: an allow rule grants nothing unless the file has the pinned content (fail closed for changed, missing, unreadable, unchecked); block filters always stay and the rule is reported. A path-escaped block rule (rename) is not preventable this way and is documented as such.
- The service reads files with Windows CNG SHA-256, under the same path rules as WFP rules (no links, no network paths), with a share mode that never blocks an updater. Holding the file open to prevent replacement was rejected: it would break application updates.
- Files are never read while the controller is held, and never without a time limit (15 s for the periodic check, 8 s while a request waits, which is less than a client retries the busy pipe): any owner of a file can take an oplock that holds back every open, and the single pipe instance serves `panic`. While a given-up read of a path has not come back no new one is started. Only `add_pinned` and `pin` wait for a read during a request.
- Start-up and entering allow-list mode give no pinned rule a permit from an earlier reading; `add` with a pin and `import` have none. All are granted by the periodic check, which such requests wake. Until then the rule is listed as `unchecked`.
- The periodic check hashes every pinned file anew in each round and pauses max(5 s, 4 x the time its successful reads took). A fingerprint cache was built first and removed: a standard user can set every timestamp including the NTFS change time back (verified in review), and fingerprint and content came from two opens.
- A periodic result for a rule that has since been read for a request (also a refused `pin`) or had its verdict cleared is dropped (a generation per rule).
- Left open: someone who can write the program's folder and swaps files in time with the checks can keep a permit. A pin guards against replacement, not against an attacker racing the reader.
- Verdicts are not persisted. A permit that cannot be withdrawn is reported (`still_allowed`) and retried.
- Limits: 256 pinned rules, 512 MiB per file. The pin is part of the duplicate key of import/export.
- Not done: Authenticode signer matching (an update would then keep working); not verified: behaviour with real WFP, including whether withdrawing a permit ends connections that are already open.
Reverse: revert the PR; config files that contain a pin must have the `pin` fields removed first.

## D39 - Round 7, step 3: programs without a rule

Proposal 4 (new-app approval). Designed from three agent reports (event facts, safety, workflow).
- Off by default; one switch (`apps_track`). The service only records: no code path in `discovery` adds a rule or a filter, and deciding is an ordinary `add`/`add_pinned`. Auto-allowing what was seen during a learning session was rejected (it would allow whatever ran meanwhile, malware included).
- Sources: the network events already received (in practice drops: the engine options that would deliver allow events are machine-wide and survive reboots, so they are not touched), and a 3 s sample of the TCP tables (`GetExtendedTcpTable`, no privileges needed, nothing changed). UDP, short connections and loopback are not seen; the text never claims the list is complete.
- Only paths a rule can name are kept (`validate_exe_path`), keyed ASCII case-insensitively. Bounds: 500 programs, 32 per folder, 256 ignored, 1 MiB file. Eviction is by oldest sighting, and only of something not seen for 60 s (all times are the service's clock); otherwise the newcomer is left out; programs that have a rule are not recorded; a user who starts programs from many folders can still push real ones out (reported as `evicted`).
- Paths with invisible or reordering characters are spelled out wherever the UI shows them and cannot be allowed from the list.
- Own file `apps.json` (config format and `Rule` unchanged), same trust check and DACL as the config, written by the timer thread only: at once for the user's changes, otherwise at most once a minute. No addresses are stored.
- Not done here: a timed trial of allow-list mode, bulk approval, a check list of essential Windows services, direction of drops, telling netgate's drops from another filter's, UDP. Not verified: a real service run.
Reverse: revert the PR; delete `apps.json`.

## D40 - Round 7, step 4a: rule groups and weekly schedules

Proposal 5.
- `Rule.group` (ASCII name, 64) and `Rule.schedule` (day mask, start/end minute, UTC offset), both left out of JSON when unset; an older service refuses a rule that carries them (`deny_unknown_fields`). `Config.disabled_groups` (64) switches groups off; a switch without rules is dropped.
- The offset is fixed in the schedule: standard users may change the Windows time zone, not the clock. Daylight saving is not followed. Schedules are judged by the wall clock; expiry and the confirm timer keep the monotonic-based clock.
- One mechanism (`gate`) for rules whose filters come and go (scheduled, grouped, pinned allow): wanted state from expiry, schedule, group, mode and pin verdict; the controller records what is installed, removes before it installs, keeps and reports failures. Deletions are retried every second, installations with a growing pause (up to 60 s) and at most three failures per round; `panic` installs nothing first. A delete that failed part way (remove, group remove, import rollback) marks the rule for rebuilding. A rule stored while switched off has its target checked. Nothing is installed while an unfinished panic waits, and no permit while allow-list mode is reverting.
- The group and schedule are part of the duplicate key of import/export; the on/off switch of a group is not exported.
- Not verified: real WFP behaviour, including whether open connections end when a block window starts.
Reverse: revert the PR; remove `group`, `schedule` and `disabled_groups` from the config first.

## D41 - Round 7, step 4b: address blocklists

Proposal 6.
- `AppId::Any`: a rule for every application, allowed only to block, only with remote addresses, and only addresses `blocklist::refused` accepts (no private, loopback, link-local, multicast or reserved space; nothing wider than IPv4 /8 or IPv6 /16). The wfp layer refuses it again and adds a filter only on a layer that got an address condition: a filter without application and address would block everything.
- A list is a group `bl.<name>` of such rules (64 addresses of one family each), so switching off, removing, export and persistence come from the rule machinery. `group_replace` adds the new rules before removing the old ones and rolls back on failure; it refuses a group that holds other rules, and a total above a quarter of IPv4 or an eighth of `2000::/3`. On the outbound layers these filters never cover remote port 53 (the fixed permits exist only in allow-list mode); inbound they cover every port, and DNS over HTTPS or TLS to a listed resolver is blocked. All rules together name at most 20000 addresses, so that the rule list fits a reply; blocklists are left out of export (this replaces 'export comes from the rule machinery' above).
- The download is done by the CLI run by the administrator, never by the elevated service: WinHTTP, HTTPS only, system certificate validation, no redirect to plain HTTP, size cap. The list is shown (digest, added, removed) before it is applied, and applying requires the shown SHA-256. List signatures are not checked; nothing updates by itself.
- Domain lists are not supported (WFP filters addresses).
- Not verified: real WFP filters without an application condition, and a download from a real HTTPS server.
Reverse: revert the PR; remove rules with `"kind": "any"` from the config first.

## D42 - Round 7, step 5a: statistics and log file

Proposals 7 (log file) and 8.
- The controller looks at new WFP events before anything changes filters and attributes each drop by run-time filter id: block-all of allow-list mode (`no_rule`), a netgate rule, or other. An event whose filter is already gone counts as other.
- Statistics are in memory only, per program path, at most 300 (the one seen longest ago makes room), with counts of what was missed or dropped. No byte counts: that needs ETW or TCP statistics, not WFP events.
- The log file is off by default (it records destinations of drops, and of allows where audited). `logs\` under the private data folder; JSON lines; repeats within a write are counted; at most 4000 waiting connection lines plus 200 for changes (the service's own revert and rule expiry included); 5 MiB per file, 4 older files; a file held open makes rotation fail without costing older files. Only the timer thread writes, outside the controller lock; lines that cannot be written are dropped. Switching it on or off is itself logged. Anyone's program can flood it, so it is not an audit record.
- Not verified: that the filter id of a real drop event matches the id returned when the filter was added (the documented behaviour).
Reverse: revert the PR; remove `log_to_file` from the config and delete the `logs` folder.

## D43 - Round 7, step 5b: notification area icon and blocked-program notices

Proposal 7.
- Both are UI settings, off by default. The window is hidden only while Windows shows the icon; a refused icon is retried and brings the window back. The thread ends by a flag, not by a message that can be crowded out; a close request to its window from outside is ignored. The icon lives on its own thread with a hidden top-level window (`Shell_NotifyIconW`, no new dependency). Minimising hides the window while the icon exists; closing still exits.
- The UI is elevated, so the callback message and `TaskbarCreated` are allowed through the integrity filter. Any program of the user can post them; they can only show the window or menu, or open the dialog about the last reported program.
- Only drops with cause `no_rule` (allow-list block-all) are reported: a block rule is working as asked. Fresh events only (60 s); once per program per 10 minutes and once per 15 s overall, because any program causes drops (which also means one program with many paths can crowd out others).
- A balloon cannot carry buttons reliably, so allowing is two steps: the click opens a dialog that stays about that program, and "allow outbound for 10 minutes" is a rule with an expiry. Not offered for `svchost.exe`, deceptive paths, programs with a pinned rule (a plain allow would get around the pin) or an unscoped outbound allow rule in force, or outside allow-list mode. Inbound drops are not distinguished (events carry no direction); the rule is outbound only.
- Checked on a real window with posted messages, unelevated, without a service: hide, restore, balloon-click dialog, exit while hidden. Not verified: a real balloon from a real drop, and the elevated case.
Reverse: revert the PR; `tray` and `notify` in `ui.json` are then ignored.

## D44 - Round 7, step 6a: optional password lock of the UI

- Off by default, and a deterrent against someone using an open window, not a security boundary: any administrator can use `netgate.exe` or delete `<ProgramData>\netgate\ui-lock.json` (the setup dialog says so).
- The folder is found with `SHGetKnownFolderPath` (a user can override the environment variable) and never created by the UI. A first password is accepted only while the service link is up: the service creates and protects the folder, and before it has run a standard user could own it. The UI itself only refuses a folder that is missing or a link; it does not check the owner.
- Record: PBKDF2-HMAC-SHA256 (CNG), 600000 iterations, 16-byte random salt, no new crate; 10000 to 5000000 iterations are accepted, the file at most 4 KiB, written by rename. At start a missing or access-denied file means no lock; any other read failure or bad content locks with no password accepted until the file is deleted.
- A running window re-reads the record every few seconds, when locking, when it comes back from hidden or minimised, before each command and on unlock, set and remove. A new or changed password locks, a deleted file unlocks, and a record already held is kept while the file cannot be read or understood. "Check again" only re-reads and counts no wrong password.
- Enforcement is at the single choke point `App::send`: while locked only PANIC, the recovery path, passes. Viewing stays possible; the icon and notices can be switched off, not on. A locked window cannot press Keep, so an unconfirmed allow-list mode reverts by itself.
- Locks at start, on "Lock now", after 5 minutes without input events and when minimised or hidden; armed buttons, change dialogs and typed passwords are dropped (wiping them is best effort). Wrong passwords wait 1, 2, 4, 8, 16, then 30 s, in memory only.
- The first row of the top bar has a fixed height: a centred layout there made the panel grow with every frame while any line stood below it.
- Checked by unit and headless UI tests with private temp folders. Not verified: a real window (minimise, tray, 5 idle minutes, typing with an input method), the elevated UI with the real ProgramData folder, a real access-denied file, and the time 600000 iterations take on the UI thread.
Reverse: revert the PR; delete `ui-lock.json` from an elevated shell.

## D45 - Round 7, step 6b: Windows service, MSI and signing

Proposal 10.
- `netgate-service` is now also a Windows service (`register`, `unregister`, `autostart on|off`, `service` for the service control manager). A newly registered service starts on demand only; registering again keeps the chosen start type and starts an automatic one. `register` refuses a program outside `%ProgramFiles%` (it runs as LocalSystem), quotes the command line, depends on BFE and restarts three times after a crash. Stopping ends the process, so the dynamic session drops every filter; before that the controller lock is taken for good, so nothing is half saved. Errors go to `service.log` in the data folder (1 MiB, one older file).
- The MSI (WiX 5.0.2, per machine, `%ProgramFiles%\netgate` only) calls `register`/`unregister` itself instead of using the service tables, because those would reset the start type on every upgrade. Uninstall keeps `%ProgramData%\netgate`. A service started by hand stays stopped after an upgrade. A running UI or CLI holds its file and makes Windows Installer ask for a restart.
- The Start menu shortcut passes `--elevate`: the UI starts itself again with "runas" and Windows asks.
- Signing is a hook (`scripts/sign.ps1`, secrets `SIGNING_PFX_BASE64`/`SIGNING_PFX_PASSWORD`, tags only). No certificate exists, so releases are unsigned until the owner adds one; key stores that cannot export a PFX need another signing step.
- The CI job `msi` builds the installer and installs, runs, upgrades and removes it on the throwaway runner, and signs with a throwaway certificate. Not verified: a real certificate with timestamping, the UAC prompt of the shortcut, and behaviour at a real boot.
- A panic in any thread of the service ends the process (a service without its serving thread would look healthy while `panic` could not reach it), so the filters go and the failure actions restart it; printing never panics. A removal that Windows Installer rolls back registers the service again with its automatic start (`restore`). The C runtime is linked statically (`.cargo/config.toml`): a clean Windows has no redistributable.
Reverse: uninstall the MSI (or `netgate-service unregister`), revert the PR.

## D46 - Round 7, step 6c: end-to-end checks on the CI runner

Proposal 11.
- The workflow `e2e` runs `scripts/e2e.ps1 -IncludeAllowList -Internet` elevated on `windows-latest` for every pull request: real service, real dynamic WFP filters, on a machine that is thrown away. The developer's machine is not used for this.
- `netprobe` (an example of the CLI crate, std only) is the TCP/UDP server and client; rules only ever apply to private copies. Every "blocked" check has a control that succeeds while the rule is in force.
- First run: 209 checks passed. Verified there: outbound UDP and TCP over IPv4 and `::1`, address and protocol scopes, remote port ranges, inbound rules with local port, rule groups, a pinned block rule whose file changes, outbound HTTPS blocked, drop attribution to the rule id or `(no rule)` in events (this answers the open point of D42), the allow-list denial and its automatic revert.
- Limits: Windows Server, not a client edition; loopback apart from one outbound connection. Not verified: the fixed DHCP, DNS and ICMPv6 permits, another machine as peer, ICMP, ranges and CIDR, service and package rules, blocklists, schedules, whether open connections are cut, and everything that needs a person at an elevated window or a real reboot.
- In the allow-list phase the runner's own agent gets an allow rule in the test's private config (`-KeepAllowed`): without it a run was cancelled during the minute of silence of the automatic revert. The same phase checks that an allow rule lets the curl copy reach github.com while the system curl cannot.
Reverse: delete the workflow and the example; revert `scripts/e2e.ps1`.

## D47 - Dead code and comment clean-up

- Removed, because nothing called them: `Engine::open_standard`, `Engine::allow_exe`, `Engine::remove_filter`, `EventLog::clear`, six unused re-exports of `netgate-core`, and `proto::read_line_limited` with `MAX_LINE` (only a test used them; earlier entries that mention these names are history). No behaviour change.
- Kept although unreachable or test-only: the `unsupported()` hook in `proto` (refuses a future rule kind that is modelled before it is enforced), the translations of service messages no current service sends (`ErrAllowRules`, `ErrOnlyExe`, `ErrScopes`, `ErrAllowListMode`), `AddrSpec::contains`, and the defensive checks in `netgate-wfp`.
Reverse: revert the PR.

## D48 - Tests for the mutation survivors, the pipe client and the fixed permits

- Unit tests for what `cargo mutants` left alive in `netgate-core` (mainly `gate`).
- `client::call` is now `call_on(PIPE_NAME, request, server_is_trusted)`, so that tests can talk to a private pipe and inject the verdict; no behaviour change. The real check is tested against a pipe of the test process: refused from an ordinary shell, accepted on the elevated CI runner, so CI never sees it refuse a real server.
- The e2e checks the fixed DNS, DHCP-request and ICMPv6 permits while the confirmation is pending. A blocked UDP datagram looks like an unanswered one to `netprobe`, so the proof is in `netgate events`: the same copy towards a port without a permit is dropped `(no rule)`, nothing to the permitted port is. DNS and DHCPv4 pass this way, ICMPv6 by `ping ff02::1` while ICMPv4 cannot be sent; DNS and DHCPv6 over IPv6 are reported as NOT TESTABLE because the runner has no IPv6 route. Inbound DHCP stays unverified.
Reverse: revert the PR.

## D49 - Review of rounds D47 and D48; install scripts run in CI

- `install.ps1` copies each binary to a new file and then replaces the old one, so a `SourceDir` that is the install folder under another name (junction, UNC, `subst`) cannot delete it. `SourceDir` is also normalised, and the ACL call works under PowerShell 7.
- `scripts/install-test.ps1` (elevated, private folders, no autostart) now runs in the `msi` job under both PowerShell editions. Its `-RemoveConfig` check could not fail before.
- Documents that still called verified things unverified were corrected; two tests cover the error messages of paths and rules.
Reverse: revert the PR.

## D50 - Second clean-up pass

A second scan of the whole repository after D47-D49. No intended behaviour change.
- Removed: the UI translations of the replies to `GroupReplace` and `Import` (only the CLI sends these requests, so the UI never receives those texts; this reverses that part of D24) and the download time limit inside the WinHTTP read loop, which the equal overall `DEADLINE` already covers.
- Merged copied code: rule removal in the controller, permit removal, security descriptors and moving a bad file aside in the service, the two delete loops of `remove_all`, the atomic file write of the UI settings and the password file, and smaller repeats in the CLI and UI.
- Corrected stale comments. One edge case differs: when the settings' temp file cannot be created, a file that already has that name is no longer deleted.
Reverse: revert the PR.

## D51 - CI actions and a yanked crate

- `actions/checkout`, `upload-artifact` and `download-artifact` moved to their current major versions (Node.js 24), still pinned to commit SHAs.
- The audit job runs `cargo audit` (pinned `cargo-audit` 0.23.0) itself instead of `rustsec/audit-check`, whose last release targets Node.js 20; the job needs no `checks: write` any more. This replaces the action named in D28.
- `pin-project-lite` 0.2.18 (yanked) updated to 0.2.19. The unmaintained-crate warnings stay: they come from egui and from Linux-only dependencies.
Reverse: revert the PR.

## D52 - One local check script

- `scripts/check.ps1` runs what CI's `check` and `audit` jobs run (fmt, clippy, tests, script checks, licence list, `cargo audit` when installed); it builds and tests only, installs nothing itself and runs no e2e or install script. CI keeps its own steps, so a step added there must be added here too.
- No skill or subagent was added: `AGENTS.md` already holds the rules and nothing else repeats enough to need one. Merged branches are better handled by GitHub's "delete head branches" setting (off; the owner's choice) than by a script.
Reverse: delete the script and its README line.

## D53 - Small UI review leftovers

- While the service link is down, the mode panel, the new-apps list and an empty log say "Not connected" instead of "Connecting", "No apps" or "No events". Log rows already received stay visible.
- The program field takes the focus again after a successful add; the log filter has an accessible name; disabled Block buttons are reported as disabled to accessibility.
- `docs/UI_UX_REVIEW.md` now carries a status table.
- Checked by headless UI tests only, not on a real window.
Reverse: revert the PR.

## D54 - UI layout checks against the visible area

- The layout check of `render_tests` compares every button, text field, check box, radio button, combo box and spin button with the clip area of its panel or scroll area and with the scroll bars, not only with the window width; controls of dialogs must also be wholly visible vertically.
- `scenes` lists the screens and dialogs; they are checked in both languages at 820x480, 960x600, 1100x700 and 1920x1080, and at the smallest and default size also in the light theme and at scale 1.5. A very full window (2000 log rows, 500 programs, 400 rules, huge counts) has its own test.
- Found and fixed: with ids of six digits the Remove button of the rules table reached under the scroll bar. The id column now grows with the longest id.
- Segoe UI is read once per process (`install_fonts` read the file for every test context).
- Not covered: labels and column texts that are truncated pass (seen in the pictures at the smallest window: application paths cut to a few letters, large counts in the statistics cut off; both need a design choice), scale factors other than 1 and 1.5, the real window with system fonts, the tray icon and notifications.
Reverse: revert the PR.

## D55 - Faster CI

Measured on the run of PR 62: `check` 204 s (71 s of it restoring a 1.6 GB cache), `msi` 212 s, `audit` 194 s (187 s compiling `cargo-audit`, a cost added by D51), `e2e` 578 s (335 s of it the end-to-end test). The Actions cache held 13 GB against GitHub's 10 GB limit, because every pull request saved its own copy.
- A change of documentation only (`*.md`, `docs/`, issue templates; not `docs/INSTALL.md`, which the installer packs) skips `check`, `msi`, `audit` and `e2e`. `.github/needs-build.sh` decides; when it cannot tell, everything runs. Skipped jobs count as not failed.
- Caches are saved from `master` only; pull requests restore them.
- `cargo-audit` is kept in the cache instead of being compiled in every run.
- CI builds without dev debug info.
- A new push to a pull request cancels its older run.
- Not changed: what the end-to-end test and the installer tests cover.
Reverse: revert the PR.

## D56 - End-to-end checks for the features that only had unit tests

- `e2e.ps1` now checks with real WFP filters: address CIDRs, ranges and lists, `--local-addr`, ICMP, `--service` and `--package` rules, blocklists, schedules and the withdrawal of a pinned allow rule.
- Parts that affect every program or create system objects are off by default and passed only by CI: `-IncludeBlocklist`, `-IncludeServiceAndPackage`, `-IncludeConfirmedAllowList`.
- Observed and recorded, not judged: adding a block rule cut open loopback TCP and UDP connections; an ICMP rule on a copy of `ping.exe` produced no drop; a `--service` rule for a service with SID type `NONE` is accepted and blocks nothing.
- Open, found by reading the code and not exercised: a rule with an IPv4 `--addr` and an IPv6 `--local-addr` (or the reverse) is accepted and creates no filter.
- No product behaviour changes here.
- `serde_json` updated to 1.0.157 (RUSTSEC-2026-0649, 0650, 0659).
Reverse: revert the PR.

## D57 - Rules that could never match are refused by `add`

- A `--service` rule is refused when there is no service of that name, when it is a per-user service (template or session copy), or when the service has SID type `NONE` and does not log on as `NT SERVICE\<name>`: its token never holds the SID the filter selects. When the service manager cannot be asked, the rule is accepted.
- Per-user services were checked by reading the tokens of the 11 session copies running on a Windows 11 machine: all ran as the user with no service SID, although most templates have SID type `UNRESTRICTED` or `RESTRICTED`. Not tried with real filters.
- A rule whose remote addresses are all of one IP version and whose local addresses are all of the other is refused.
- `add` refuses both, for block and allow rules. `import` keeps such rules and warns: an export of an older config must stay restorable, and a service may be installed after the restore. They are not part of `Rule::validate`, and stored rules are not judged again: a config written by an older version loads unchanged, and removing or changing the service later does not remove its rule.
- Not an option: such a rule had no effect at all, while the program reported it as added.
Reverse: revert the PR.

## D58 - Agent rules brought up to date
- `AGENTS.md` now also covers: the whole layout (`crates/ui`, `packaging/`, `scripts/`), `scripts/check.ps1` and `--locked` in the build commands, test isolation, secrets, commits, the Vietnamese PR body with **Đã kiểm chứng** / **Chưa kiểm chứng**, worktrees, cleaning up after a merge, the CI jobs and the decision log format. It follows a draft of common agent rules, adjusted to what this repository really does (for example: no check is required by branch protection).
- The long description of what the UI layout tests cover moved to `docs/UI_TESTING.md`; `AGENTS.md` keeps the rules.
- One heading format in this log: `## D<number> - title` (the date of D1 to D10 moved to the end of the title); `###` only for an addendum.
- `.github/pull_request_template.md` has the same Vietnamese sections as the rule.
Reverse: revert the PR.

## D59 - Required checks so that auto-merge works
- GitHub arms auto-merge only when something blocks the merge. The repository ruleset `master-checks` (default branch, no bypass, no required review since there is one owner, branch need not be up to date) requires the checks `ci-ok` and `e2e-ok`.
- Gate jobs rather than the real jobs: a cancelled run can leave `check`, `msi`, `audit` or `e2e` "skipped", which GitHub counts as passed. The gates run always and accept "skipped" only when `changes` succeeded and said documentation only.
- Side effect: pushing straight to `master` is rejected, which the rules already forbid.
Reverse: delete the ruleset in Settings > Rules, then revert the PR.

## D60 - The service rests while nothing depends on time

- The timer ran every second for ever. `Controller::needs_timer` now says whether a round is needed: an unconfirmed allow-list mode or an unfinished panic, the log file on or lines waiting, tracking on or an unsaved program list, a failed change of filters, any rule with an end or a schedule, any rule whose filters are not what they should be. While it is true the pace is 1 s as before; otherwise the timer waits up to 30 s.
- It is woken after a request (whatever the reply: a `remove` or `panic` that failed reports no change and is still retried, D40), after a pin result, and by the network event sink when 500 events have not been looked at (the event log holds 2000). The sink only adds to an atomic and does a `try_send`: it never waits. Two rounds are at least 1 s apart.
- The wait is never worked out from a deadline: a suspend would stretch it and a permit would outlive its end. A rule with an end or a schedule keeps the 1 s pace from the start, however far off it is.
- The channel is emptied and the event counter set back before the state is looked at, so a wake that comes during a round is kept for the next one.
- A pin result now observes the network events before it changes filters: the timer may not have looked for 30 s, and a drop must be attributed to the filters that were in force (D42).
- The app sampler blocks while tracking is off. The pin watch pauses 5 minutes while no rule is pinned (not for ever, so that no missed wake leaves a pin unwatched). Which requests wake it is an exhaustive `match` in core (`may_leave_pins_unread`); `add_pinned` and `pin` were missing before.
- Cost: without a client, and with the log and tracking off, times in the statistics can be up to 30 s late.
Reverse: revert the commits; or let `needs_timer` return true for the timer alone.

## D61 - Pinned programs are read less often in block-list mode

- No permit exists in block-list mode, so a reading only serves the "program changed" warning. The pause there is max(20 s, 20 x reading time) instead of max(5 s, 4 x): hashing takes at most about 5% of one processor instead of 20%.
- Allow-list mode keeps the pace of D38 for every pin, also of block rules and of rules switched off by a schedule or group: a schedule switches a rule on from the timer, without a request, and it is granted by its last verdict.
- Safe because entering allow-list mode forgets every verdict and wakes the watch (D38); both must stay.
- Cost: the warning can come about 20 s after the change, later for very large files. A cache of fingerprints stays rejected (D38).
Reverse: revert the commit "Read pinned programs less often in block-list mode".

### Addendum to D39 - how often `apps.json` is written

- A program that came or went is still written within 60 s and what the user asked for at once. While only counts and times change the file is written every 600 s instead of every 60 s (each write is flushed to disk).
- Any write that fails is tried again after 60 s (after 5 s when it carried something the user asked for), also when it carried only counts.
- Cost: a stop or crash of the service can lose about the last 10 minutes of counts (longer only while writes keep failing). No flush at stop: it would race with the timer thread on the same temporary file.

### Addendum to D38 - a stuck path lookup is not started twice
What: `canonicalize_within` remembers, per path, the lookups it gave up on. While one has not returned, the same path is refused at once ("an earlier lookup of this path has not returned"), without a new thread. Lookups that are merely running concurrently are not affected, and the 5 s limit is unchanged. A lookup that ends in a panic counts as returned, so it never leaves its path refused.
Why: pin reads (every round) and filter install retries each started another thread on a path that never answers, so blocked threads accumulated.
Trade-off: if a lookup never returns, that path stays refused until the service restarts.
How to reverse: drop the `OVERDUE` check in `answer_within` (crates/wfp/src/lib.rs).

## D62 - The UI draws with DX12 only, and falls back once to the old setup
- eframe's default starts Vulkan, DX12 and OpenGL on every GPU, prefers the fast GPU and takes large allocator blocks: about 380 MB private bytes for a small window that stays open all day. `gpu::options` uses DX12 only, the low-power GPU, `MemoryHints::MemoryUsage` and one frame of latency: 171-173 MB (measured twice with the same script on a private desktop, no service). The private working set of the visible window went up, from about 95 to 122 MB; minimised it went down from about 245 to 122 MB.
- PANIC lives in this window. If the start fails before the app exists, `gpu::run` starts once more with the old setup (all backends, fast GPU, whatever the environment says). A failure after that point is passed on as before.
- A panic counts as a failure too: wgpu panics when a swap chain or a pipeline cannot be made. winit resets its event loop before it passes the panic on, so the retry runs in the same process. This needs unwinding: do not set `panic = "abort"` in the release profile.
- The light setup refuses a software adapter. DX12 always offers Windows' software renderer (WARP), so on a GPU without DX12 (wgpu leaves out Intel Haswell, for example) it would start without an error and draw on the CPU, although OpenGL or Vulkan has the GPU. The broad setup still accepts software, so a VM without a GPU ends there as before, with the old memory use.
- Tried on a real window: `WGPU_BACKEND=metal`, all adapters reported as software, a panic while the device is made, and a real wgpu panic from `Surface::configure`. The window came up through the fallback every time (at least 3 starts each).
- `WGPU_BACKEND` and `WGPU_POWER_PREF` still work. With a backend chosen by the user the power preference stays egui-wgpu's own (low power together with the Vulkan driver of an Intel GPU crashed a trial build), and software adapters are allowed.
- The eframe features are unchanged: leaving Vulkan and OpenGL out of the build saves 1.9 MB on disk and would remove the fallback. `opengl32.dll` is therefore still loaded as an import of the exe, but no OpenGL or Vulkan driver is.
- Not covered by the fallback: a driver that kills the process or hangs, and a failure once the app exists. Not verified: RDP, a VM without a GPU, a real GPU without DX12, a two-GPU laptop on battery.
- Reverse: drop `wgpu_options` in `main`.

## D63 - The worker speaks only when something changed
- The worker keeps a hash of the last raw reply to `List`, `Apps` and `Stats` (`client::call_line`) and neither parses nor sends a reply that is the same; an unchanged link state is not sent again either. The hash is keyed at random per process, so nobody can craft a rule list that looks unchanged. The server check and `MAX_REPLY` still apply to every connection.
- `State` and `Apps` are a pair: when one changed both are sent, `Apps` first, because the UI removes programs with a rule from its own copy when a state arrives.
- Everything is sent again after a command (the buttons wait for the next state, however many "busy" answers come first), after a dead link or an error answer, and after a restart of the service.
- `Cmd::Nudge` tells the worker that the window went out of sight or came back, or that the statistics opened or closed. It makes no pipe call and gets no `Done`. This replaces "the pace is read once per second" in D27: the worker now sleeps until its next poll. `logic` and `draw` must compute the same idle flag, or every pass would send nudges.
- A window out of sight does not ask for `Apps`; when it returns, list, programs and events are asked for at once.
- While the window is shown, event polls slow down from 1 s to 2 s after 5 empty ones and to 3 s after 15; an event, a command, a reconnect or the return of the window brings back 1 s. Cost: a log row or a block notification can be up to 3 s late on a quiet machine. In a burst right after a quiet time the UI misses the oldest events when more than 2000 (the service's log) come within 3 s; before it was within 1 s.
- Until the first event the pace stays 1 s: without a cursor the service returns only its newest 500 events, so a rare poll could skip the older ones of a burst for good.
- The worker wakes the UI with a 30 ms delay, so the messages of one poll share a pass. The 1 s / 5 s timer in `draw` stays (password file D44, countdown, notices).
- Reverse: make `Poller::poll_list` treat every reply as changed; set `polls` back to a fixed second.

## D64 - Release profile: thin LTO and one codegen unit

- `[profile.release]` sets `codegen-units = 1` and `lto = "thin"`. The three programs shrink by 3-6% (measured before the UI changes of D62/D63 were in the branch); speed was not measured.
- Unwinding stays on: `wfp`, the tray and the fallback of D62 rely on `catch_unwind`, so no `panic = "abort"`. No `strip`: no measured gain, and it makes a crash harder to analyse.
Reverse: delete the profile section in `Cargo.toml`.
