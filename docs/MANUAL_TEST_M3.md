# Manual test M3 (needs the user's explicit OK in chat first; elevated shells only)

Same safety as `MANUAL_TEST_M2.md`: dynamic session, closing the service window removes every filter at once.

Steps 2-4 and the scopes of step 7 (TCP and port, address, port range, UDP, IPv6 loopback) are automated by
`scripts/e2e.ps1` (private copies and local servers, D46). Another machine as peer and step 5 (non-elevated shell)
remain manual. **Net events arrive in batches and can
be late**: after a blocked attempt wait a few seconds before `netgate events` (drops for 127.0.0.1 and for the LAN
address both showed up in the E2E runs; see D26).

1. Shell A (elevated): `cargo run -p netgate-service -- run`
2. Shell B (elevated): `cargo run -p netgate -- status`, then
   `cargo run -p netgate -- add --exe "C:\Path\To\Harmless.exe" --minutes 2`, then `list`.
3. The app must lose network; other apps must not. After 2 minutes the rule disappears by itself (`list`).
4. `cargo run -p netgate -- add --exe ...` again, then `cargo run -p netgate -- panic`: rules and filters are gone.
5. From a NON-elevated shell: `netgate status` must say access denied.
6. `netgate mode allow_list` (without `--yes`) must print a warning and exit 2 without contacting the service. The real
   allow-list test is in `MANUAL_TEST_ALLOWLIST.md`.
7. Scopes (each rule: add, check the behaviour, then `remove <id>` or `panic`):
   - `--proto tcp`: TCP of the app is blocked, its UDP (for example DNS or QUIC) still works.
   - `--proto tcp --port 443`: only connections to port 443 fail, other ports still work.
   - `--proto tcp --port 8000-8100`: ports inside the range fail, ports just outside (7999, 8101) work.
   - `--addr <an IPv4 of a site>`: only that address fails; an IPv6 address `--addr <IPv6>` leaves IPv4 traffic alone.
   - `netgate list` shows `scope: ...` for each rule; `--port 80` without `--proto`, `--port 0` and `--port 9-5` are refused.
   - `netgate export` then `import` keeps the scope.
