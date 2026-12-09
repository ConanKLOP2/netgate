# netgate design (approved; later decisions are in DECISIONS.md)

## Recommendation
Use the **Windows Filtering Platform (WFP) directly** (`windows` crate, `Win32::NetworkManagement::WindowsFilteringPlatform`),
with our own `FWPM_PROVIDER` and `FWPM_SUBLAYER`. Do not use the Windows Firewall COM API as the enforcement path.

## Options compared
| | WFP (chosen) | Firewall COM (`INetFwPolicy2`) |
|---|---|---|
| Ownership | Everything hangs off our provider GUID: list/remove never touches others' rules | Rules share the user's own rule list; ours are only tagged by name/group |
| Layers | `ALE_AUTH_CONNECT_V4/V6` (out), `ALE_AUTH_RECV_ACCEPT_V4/V6` (in) | Same engine underneath, less control |
| Temporary/non-persistent | filters without `FWPM_FILTER_FLAG_PERSISTENT` are removed at reboot; session-owned dynamic filters vanish when our handle closes (ideal for experiments) | Always persistent |
| Net events | `FwpmNetEventSubscribe` (drops/allows) for "new app wants the internet" | Only via the audit log |
| App identity | `FWPM_CONDITION_ALE_APP_ID` (from `FwpmGetAppIdFromFileName`), package SID, service SID | Path or package family name |
| Cost | Unsafe FFI, more code, needs admin | Simpler API |

## Risks and mitigations
- **Lock-out**: in block-list mode nothing is blocked by default. In allow-list mode the fixed permits (weight 4, above block-all and
  above user rules, own sublayer: loopback, DHCPv4/v6, DNS port 53, ICMPv6) are installed in the same transaction as block-all
  (see ALLOWLIST_DESIGN.md); `netgate panic` deletes every object of our provider; block-by-default needs explicit confirmation.
- **Filter arbitration**: a WFP permit does not override another sublayer's block (block wins across sublayers). Our sublayer
  weight is chosen so that our permits are evaluated first, but a Windows Firewall block can still win. Documented limitation.
- **Path-based identity can be bypassed** by renaming or replacing the exe; document honestly, an exe rule can be pinned to a SHA-256 (D38).
- **Elevation**: WFP management needs admin. The pipe DACL admits only SYSTEM and Administrators, so a non-elevated CLI or UI gets "access denied" and says to run from an elevated shell (there is no separate token check in the CLI).
- **Paths**: canonicalised (no `..`, links, 8.3 names, UNC) before they become a condition; never a shell.

## Architecture
Workspace: `core` (rule model, validation, atomic JSON config, no Windows dependency), `wfp` (thin unsafe layer),
`service` (elevated), `cli` (`netgate list/add/remove/mode/panic`). The UI is egui; the tray icon is optional (D43).
CLI and UI talk to the service over a local named pipe with a restrictive DACL, never a TCP port.

## Reference tools (ideas only, never copy code)
simplewall (GPL-3.0), Portmaster, OpenSnitch, TinyWall, Fort Firewall. Licences checked before any idea is adopted;
no code is copied.

## Open questions for the user (since answered, see DECISIONS.md)
1. Approve WFP as the enforcement path?
2. GitHub repository name (proposal: `netgate`, private) and whether to create it and push.
3. Tray UI toolkit for M4: egui (single exe, lighter) vs Tauri. Proposal: egui (chosen, D4).
