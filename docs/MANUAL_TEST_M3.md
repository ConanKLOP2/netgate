# Manual test M3 (needs the user's explicit OK in chat first; elevated shells only)

Same safety as `MANUAL_TEST_M2.md`: dynamic session, closing the service window removes every filter at once.

1. Shell A (elevated): `cargo run -p netgate-service -- run`
2. Shell B (elevated): `cargo run -p netgate -- status`, then
   `cargo run -p netgate -- add --exe "C:\Path\To\Harmless.exe" --minutes 2`, then `list`.
3. The app must lose network; other apps must not. After 2 minutes the rule disappears by itself (`list`).
4. `cargo run -p netgate -- add --exe ...` again, then `cargo run -p netgate -- panic`: rules and filters are gone.
5. From a NON-elevated shell: `netgate status` must say access denied.
6. `netgate mode allow_list` must be refused.
