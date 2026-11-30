# Brief for the first session (Vietnamese answers, English code and commits)

## Goal
A Windows tool in Rust that decides which applications on this PC may reach the internet, and manages inbound and outbound traffic of the machine.

## Technical approach to evaluate first (write `docs/DESIGN.md`, then ask the user only what you cannot decide)
1. Windows Filtering Platform (WFP, `windows` crate, `Win32::NetworkManagement::WindowsFilteringPlatform`): filters by `FWPM_CONDITION_ALE_APP_ID` (file path) at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` (outbound) and `ALE_AUTH_RECV_ACCEPT_V4/V6` (inbound), with our own `FWPM_PROVIDER` and `FWPM_SUBLAYER`.
2. Windows Firewall COM API (`INetFwPolicy2`, `INetFwRule`): easier but mixes with the user's own rules.
3. Reference tools for ideas only (never copy code, check licences): simplewall (GPL-3.0), Portmaster, OpenSnitch, TinyWall, Fort Firewall.
Propose one path with reasons and risks.

## Product model
App list (exe path, UWP package family name, Windows service SID); per app allow/block, per direction, optionally per protocol, port or address; temporary rules (once, N minutes); default mode allow-list or block-list; detect new apps and ask the user (net events via `FwpmNetEventSubscribe` or WFP audit events); filterable connection log; import and export.

## Safety first (admin rights, can cut the machine off the network)
Never lock the user out: always permit DHCP, system DNS, loopback and the tool's own recovery path by fixed rules; a panic button that removes every filter of ours; use non-persistent filters for experiments; every rule belongs to our own provider so removal never touches others' rules; confirmation before enabling block-by-default; clear elevation check; canonicalise every user-given path (no `..`, links, 8.3 names, UNC); never use a shell. Document honestly that path-based filters can be bypassed by renaming or replacing the exe.

## Suggested architecture
Cargo workspace: `core` (rule model, validation, atomic JSON config; no Windows dependency, unit-testable), `wfp` (thin unsafe layer, SAFETY comments), `service` (elevated), `cli` (`netgate list/add/remove/mode/panic`), tray UI later (Tauri or egui). CLI and UI talk to the service over a local named pipe with a restrictive DACL, never a TCP port.

## Working rules (copy conventions from C:\MyProjects\mydm\AGENTS.md; read-only there)
`AGENTS.md` and `CLAUDE.md` first; default rustfmt and `clippy -D warnings`; one branch and PR per group, merge automatically when CI is green on the exact head; every new behaviour is an option with a safe default; untrusted numbers use `checked_*`/`try_from`; decisions in `docs/DECISIONS.md`. Do NOT change the real WFP filters or Windows Firewall of the user's machine without their explicit confirmation in chat; first experiments use temporary filters, our own provider and an auto-removal timer. No GitHub repo yet: propose a name and ask before creating or pushing anything.

## Milestones
M0 design, skeleton and CI (windows-latest). M1 `core` with tests. M2 `wfp`: list our filters, add and remove a temporary filter for one exe, read net events (manual test with safety notes). M3 service, named pipe and CLI. M4 UI (egui; the tray icon was skipped, D6) and the "new app wants the internet" prompt (a list of apps seen; WFP cannot hold the first connection, D4). M5 installer, autostart, clean uninstall.
Done when: design approved by the user, skeleton builds, CI green, M1 finished with tests.
