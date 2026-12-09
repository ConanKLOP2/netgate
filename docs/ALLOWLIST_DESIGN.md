# Allow-list mode (block by default): design, implemented (see D10)

Status: **implemented** (D10 in DECISIONS.md). `scripts/e2e.ps1 -IncludeAllowList` ran on a real machine (D26) and runs on the CI runner, where it also checks a denial towards another host, an allow rule reaching the internet, the DNS and DHCPv4-request permits over IPv4 and ICMPv6 (D46, D48). **Unverified:** inbound DHCP, DNS and DHCPv6 over IPv6, a Windows client edition (`MANUAL_TEST_ALLOWLIST.md`).
The user approved the proposals below (DNS port 53 for every app in v1, 60 second window, never on at boot by default).
This is the one feature that can cut the machine off the network, so the safety
mechanisms below are part of the feature, not extras.

## What it does
Block-list mode (today): everything is allowed except apps with a block rule.
Allow-list mode: everything is blocked except fixed essentials and apps with an **allow** rule. It is also what makes the
"new app wants the internet" prompt possible: a blocked first connection shows up as a drop event, the user allows the app,
the app retries and works. WFP never lets us hold a connection while asking, so the first attempt of a new app fails.

## Filters it installs (all in our provider and sublayer, dynamic session)
1. **Block-all** at the four ALE layers (`CONNECT_V4/V6`, `RECV_ACCEPT_V4/V6`), no conditions, lowest weight in our sublayer.
2. **Fixed permits**, higher weight than block-all, no app condition:
   - loopback (`FWP_CONDITION_FLAG_IS_LOOPBACK`) at all four layers (our own pipe is local IPC and does not need it, but
     every local service does);
   - DHCPv4 (UDP remote 67 / local 68, outbound; the reply at RECV_ACCEPT local port 68) and DHCPv6 (UDP 546/547);
   - DNS: UDP and TCP remote port 53, outbound, any app (v1 decision, D10; a `Dnscache`-service-SID-only permit would be
     stricter but was not built);
   - ICMPv6 (neighbour discovery and router advertisements; without it IPv6 breaks even for allowed apps);
3. **User allow rules** (exe, service or package, with the scopes of D9 and D37) above the block-all. Block rules stay and sit above allow rules for the
   same app, so an explicit block wins.

Weights are explicit, never "empty": block-all 1, user allow 2, user block 3, fixed permits 4 (documented in code next to the
constants). Within one sublayer the highest weight that matches decides. Across sublayers WFP lets any block win, so a Windows
Firewall block can still override our permits (already a documented limitation).

## Safety mechanisms (all required before it can be enabled)
1. **Confirmation with a dead-man switch.** Enabling is a two-step request: `SetMode{allow_list, confirm:false}` is refused
   with an explanatory message; with `confirm:true` the service installs the filters and starts a **60 second** revert timer.
   The CLI/UI must then send `ConfirmMode` before it fires, otherwise the service removes the allow-list filters and returns
   to block-list. If the CLI/UI cannot reach the service (network cut, pipe is local so this only happens when the service
   died), the dynamic session already removed every filter.
2. **Dynamic session.** Stopping or killing the service removes every filter at once: closing its window is a guaranteed exit.
3. **Never on at boot by default.** The config remembers the mode, but the service starts in block-list unless
   `allow_list_at_start` is set (default false). Otherwise a bad rule set would lock the user out at every boot before any
   chance to confirm. Autostart (D5) therefore never turns the network off by itself.
4. **Panic** removes everything, including block-all, and sets block-list.
5. **No lock-out of recovery:** loopback and DHCP/DNS permits are installed in the same transaction as block-all; if any of
   them fails to install, nothing is installed (one transaction, all or nothing).
6. **The wfp layer (`Engine::enter_allow_list`) refuses to enable it when the fixed-permit list is empty** (the controller cannot see the permits; D10 deviation).

## Protocol and code changes (for the implementation PR)
- `Request::SetMode { mode, confirm }` and `Request::ConfirmMode`; `Response::State` gained `pending_secs` (D12).
- `Controller`: pending-confirmation state with a deadline, `tick` reverts on expiry; transitions are pure and unit-tested
  (enable -> confirm, enable -> timeout, enable -> panic, enable twice, confirm without pending, stop while pending).
- `Enforcer` gains `enter_allow_list()` and `leave_allow_list()`; the WFP implementation adds/removes the block-all and
  fixed-permit filters in one transaction and keeps their ids.
- `unsupported()` accepts allow rules, but an allow rule in block-list mode is stored and has no effect
  (documented in `list` output).
- CLI `netgate mode allow_list --yes`, `netgate confirm`; the UI shows a Keep button with a countdown (D12).

## Questions put to the user (all three approved, D10)
1. OK with DNS permitted for every app (port 53) instead of only the DNS client service? (Proposal: yes for v1.)
2. OK that the first connection of a new app always fails in this mode? (WFP cannot hold it.)
3. 60 second confirmation window: enough?

## Manual test plan (now in MANUAL_TEST_ALLOWLIST.md; run on a VM or with a second way in, e.g. a phone hotspot)
1. Enable without confirming: after 60 s the network must return by itself.
2. Enable and confirm: allowed app works, another app does not, DHCP renew and DNS lookups still work, IPv6 ping to the router works.
3. Kill the service window: everything returns immediately.
4. Add and remove an allow rule while enabled.
