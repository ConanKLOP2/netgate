# Manual test: allow-list mode (needs the user's explicit OK in chat first)

**This mode can cut the machine off the network.** `scripts/e2e.ps1 -IncludeAllowList` covers entering, leaving, the
automatic revert and some fixed permits (D26, D46, D48); DHCP renewal and replies, IPv6 with a real router and a
Windows client edition still need these manual steps.
Run it on a VM, or on a machine with a second way in (for example a phone hotspot or a second network adapter), and have
a console open that does not need the network.

## How to recover (any one is enough)
1. Close the service window (Ctrl-C): the WFP session is dynamic, every filter vanishes at once.
2. `netgate panic` (needs the local pipe only, not the network).
3. Reboot: nothing is persistent, and the service never starts in allow-list mode unless `allow_list_at_start` is set
   in `%ProgramData%\netgate\config.json` (leave it false for these tests).
4. Do nothing: an unconfirmed allow-list mode reverts after 60 seconds.

## Steps (elevated shells)
Setup: Shell A `cargo run -p netgate-service -- run`. Shell B for `netgate`. Pick one harmless exe (for example a browser)
as the allowed app, and note a second app that must stay blocked.

1. **Refusal without --yes**: `netgate mode allow_list` prints the warning and exits with code 2 (the service sees nothing).
2. **Timeout revert**: `netgate mode allow_list --yes`, do NOT confirm. The network is cut for up to 60 s, then returns by
   itself. `netgate status` shows the pending countdown while waiting and `mode BlockList` afterwards.
3. **Enable and confirm**: `netgate add --exe "<allowed app>" --allow`, then `netgate mode allow_list --yes`, then
   `netgate confirm` within 60 s. Check:
   - the allowed app reaches the internet, the other app does not (its first connection fails, by design);
   - DNS lookups work (`nslookup example.com` or `Resolve-DnsName example.com`);
   - DHCP renew works (`ipconfig /renew`);
   - IPv6 neighbour discovery works (`ping -6 <router link-local address>%<interface>` if IPv6 is available);
   - loopback works (a local server on 127.0.0.1 is reachable).
4. **Kill the service window** (Ctrl-C in shell A): everything returns immediately. Restart the service: it comes up in
   `BlockList` and `netgate list` still shows the stored rules.
5. **Add and remove an allow rule while enabled**: enable and confirm again, then
   `netgate add --exe "<second app>" --allow` (it starts working at once), then `netgate remove <id>` (it stops again).
   `netgate list` shows `allow`/`block`; in block_list mode allow rules are marked inactive.
6. **Panic**: while enabled (confirmed or pending) run `netgate panic`: network back, rules cleared, mode BlockList.
7. **Confirm edge cases**: `netgate confirm` with nothing pending reports "nothing to confirm"; `netgate mode allow_list --yes`
   twice is refused the second time.
8. **Block rule vs allow rule**: with both an allow and a block rule for the same app, the app must stay blocked.

Report anything that differs. Likely trouble spots: DHCP reply permit (local port 68 at RECV_ACCEPT), UDP DNS replies,
IPv6 ICMP, and Windows Firewall blocks (they still win across sublayers).
