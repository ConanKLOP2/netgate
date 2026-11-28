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

## Git
Branch + PR per group, no stacked PRs, merge when CI is green on the exact head. No GitHub repo yet: propose a name and
ask before creating or pushing anything.
