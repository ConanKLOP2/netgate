# Rules for netgate (Windows per-app firewall in Rust)

Language: chat answers and user-facing text are Vietnamese; code, comments, commit messages and these files are English.
See `docs/BRIEF.md` (goal, milestones), `docs/DESIGN.md`, `docs/DECISIONS.md` (log non-obvious decisions, newest last).

## Layout
`crates/core` (pure model/validation/config), `crates/wfp` (thin unsafe layer), `crates/service` (elevated), `crates/cli` (`netgate`).

## Build and test (repo root)
- `cargo fmt --all` before every commit (CI: `--check`); default rustfmt, no config.
- `cargo clippy --workspace --all-targets -- -D warnings`; a new `#[allow]` needs a one-line reason.
- `cargo test --workspace`

## Safety rules
- **Never change real WFP filters or Windows Firewall on this machine without explicit confirmation in chat.**
  Experiments use non-persistent/dynamic filters, our own provider and an auto-removal timer.
- Never lock the user out: fixed permits for DHCP, system DNS, loopback, our recovery path; `panic` removes all our filters.
- Every filter belongs to our provider; removal never touches others' objects.
- Every `unsafe` block has a `SAFETY:` comment (lint enforced). Untrusted numbers use `checked_*`/`try_from`.
- Canonicalise user paths (no `..`, links, 8.3, UNC); never use a shell. IPC is a named pipe with a restrictive DACL, never TCP.
- Every new behaviour is an option with a safe default.

## Scripts and test helpers (lessons from real failures)
- **PowerShell: an alias beats a function with the same name.** `R` is `Invoke-History`, `Lp` is `Out-Printer`, and
  two-letter names such as `Ng` are the same trap. Name script helpers with 3+ characters and a verb or prefix (`Rep`,
  `Log-Line`, `Invoke-Ng`). `scripts/check-scripts.ps1` (also run in CI) fails on short names, names that clash with an
  alias or command, syntax errors, and a variable followed by a colon inside double quotes (write `"${var}:"`). Run it
  after touching any `scripts\*.ps1`.
- A script that was never run is unverified: run it (`-WhatIf` first, private folders, no scheduled task or real install
  touched) before saying it works. `scripts/e2e.ps1` and `scripts/install-test.ps1` are the models.
- Never drive a UI with the user's real mouse, keyboard or focus (`SetCursorPos`, `SendKeys`, `mouse_event`). Post window
  messages and capture with `PrintWindow`, or better render headless (`render_tests`, D22). An elevated app needs an
  elevated driver, and the user approves the UAC prompt; never approve it for them.
- Text produced through shell heredocs or inline Python mangles backslashes (a backslash-a becomes a BEL character,
  a backslash-x starts an escape, `$name` is eaten by bash). Write edit scripts to a file with the Write tool (or use the
  Edit tool) instead of an inline heredoc, use raw strings for Windows paths in Rust tests (`r"C:\x.exe"`), and check
  generated text for control characters.
- A UI change is not done until its screens were rendered and someone opened the pictures
  (`NETGATE_UI_SNAPSHOTS=<dir> cargo test -p netgate-ui render_tests -- --test-threads=1`). A new screen,
  dialog or state goes into `scenes` in `render_tests`. A UI review report names the scenes, sizes and modes
  it did not check.
- UI layout tests (`render_tests`, D54):
  - Every display mode has a scene in `scenes` (screen, tab, dialog, lock state, theme, scale).
    Today: themes dark and light, scales 1 and 1.5; light and 1.5 only at 820x480 and 1100x700,
    not combined. Tray icon, notifications and the real window are not covered.
  - Check several widths. Today: 820x480, 960x600, 1100x700, 1920x1080 (dark, scale 1).
  - Check geometry, not presence: a control found in the tree is not proof it can be seen.
    `layout_faults` checks buttons, text fields, check boxes, radio buttons and combo boxes against
    the window, their clip area and the scroll bars, and dialog controls vertically too.
    Labels and column texts that are truncated pass; look at the pictures for those.
  - Test with bad data (long paths, look-alike characters, full lists, huge numbers) in every UI
    language. Today: the scenes run in English and Vietnamese; the very full window
    (`worst_case`) only at 820x480 and 1100x700, dark, scale 1.

## Git
Branch + PR per group, no stacked PRs.
- **Auto merge (the user's standing rule, 2026-11-28):** the lead session merges every PR it opens, including docs-only
  ones, by itself once CI is green on the exact head sha (`gh pr merge --match-head-commit <sha>`). Never end a turn
  asking "merge now?". Never merge with red or pending CI.
- **Auto fix (same rule):** when CI fails, a merge conflict appears or a review comment arrives on a PR we opened, fix it
  on the same branch without asking (merge `origin/master` into the branch, never rebase or force-push), push, and re-check CI.
- Repo: https://github.com/ConanKLOP2/netgate (public, default branch `master`). Do not publish secrets or personal data.
