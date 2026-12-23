# Rules for netgate (Windows per-app firewall in Rust)

Language: chat answers, PR bodies, README and UI text are Vietnamese; code, comments, commit messages and these agent files are English.
`CLAUDE.md` only points here (plus the language rule): keep each rule here, once. Keep this file short: long tables, dated notes
and status logs go to `docs/` and are linked. Do not commit agent-generated report or status files.
See `docs/BRIEF.md` (goal, milestones), `docs/DESIGN.md`, `docs/DECISIONS.md` (log non-obvious decisions, newest last).

## Layout
`crates/core` (pure model/validation/config), `crates/wfp` (thin unsafe layer), `crates/service` (elevated), `crates/cli` (`netgate`),
`crates/ui` (`netgate-ui`, egui desktop app; headless tests in `render_tests`, see `docs/UI_TESTING.md`), `packaging/` (WiX installer),
`scripts/` (PowerShell: install, e2e, checks).

## Build and test (repo root)
- Before a PR run `scripts/check.ps1 -Jobs 4`: it runs what CI's `check` and `audit` jobs run, with CI's flags. `cargo-audit` is skipped when not installed.
- The commands inside it: `cargo fmt --all` (CI: `--check`; default rustfmt, no config), `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked`. Warnings are errors; a new `#[allow]` needs a one-line reason. If CI changes a step, change `check.ps1` too.
- The toolchain is pinned by `rust-toolchain.toml`; rustup installs it on first use.
- Be a good neighbour: other sessions and a CI runner share this PC. Bound commands with timeouts, use `-j 4` or less, run the tests of the touched
  crate first and the full suite once before the PR, at most two heavy builds at once, stop only processes you started. After the same failure twice, change the approach.

## Safety rules
- **Never change real WFP filters or Windows Firewall on this machine without explicit confirmation in chat.**
  Experiments use non-persistent/dynamic filters, our own provider and an auto-removal timer.
- Never lock the user out: fixed permits for DHCP, system DNS, loopback, our recovery path; `panic` removes all our filters.
- Every filter belongs to our provider; removal never touches others' objects.
- Every `unsafe` block has a `SAFETY:` comment (lint enforced). Untrusted numbers use `checked_*`/`try_from`.
- Canonicalise user paths (no `..`, links, 8.3, UNC); never use a shell. IPC is a named pipe with a restrictive DACL, never TCP.
- Every new behaviour is an option with a safe default.
- Never commit or print secrets (tokens, signing certificate or password, cookies), personal data or real logs, in files, PRs or chat.
  Ask before deleting or overwriting user data, changing repository or branch-protection settings, publishing or deploying.

## Tests and checks
- Tests never touch real machine state: no real WFP filters, firewall, registry, `%ProgramData%`, scheduled task or service. They use folders under
  `std::env::temp_dir()` (for example `lock::TestDir`, which removes itself), environment overrides and fakes. The only run with real WFP filters is
  `scripts/e2e.ps1`: it runs on the throwaway CI runner (E2E workflow); on this PC only with explicit confirmation in chat.
- No fixed-sleep asserts. Leave no scratch or extra `target` folders behind: scratch files live outside the repo and are removed in the same turn.
- Do not report done on an unverified claim: rebuild and rerun the checks on the final head, say what was NOT verified (PR section below),
  and treat a red test that passes on rerun as a bug until reproduced.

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
  generated text for control characters. Never read-modify-write non-ASCII (Vietnamese) files with `Get-Content`/`Set-Content`;
  keep CRLF files CRLF. Windows PowerShell 5.1 has no `&&`.

## UI changes
- A UI change is not done until its screens were rendered and someone opened the pictures
  (`NETGATE_UI_SNAPSHOTS=<dir> cargo test -p netgate-ui render_tests -- --test-threads=1`). A new screen,
  dialog or state goes into `scenes` in `render_tests`. A UI review report names the scenes, sizes and modes it did not check.
- Every display mode has a scene; check several widths, the light theme and scale 1.5; assert geometry (inside the visible area, not under a
  scroll bar), not the presence of a label; use bad data (long paths, full lists, huge numbers) in every UI language.
  What the tests cover today, and what they do not, is in `docs/UI_TESTING.md`; keep that file true.

## Git and PRs
- Never commit on `master`. One branch and one PR per task, no stacked PRs. Parallel sessions use separate worktrees
  (`git worktree add .claude/worktrees/<name> -b <branch> origin/master`; the folder is gitignored). No bare `git stash`.
- Merge `origin/master` into the branch; never rebase published history, force-push, `git reset --hard` shared work or skip hooks (`--no-verify`).
  Never change the git identity without asking.
- Commits: short imperative English subject, `git commit -F <file>` for several lines, end with the attribution line the session gives. Stage only the
  files of the task (no `git add -A`).
- PR body is Vietnamese: **Thay đổi**, **Đã kiểm chứng** (commands run and their results), **Chưa kiểm chứng** (what was not run or seen, for example
  a real machine, the real window, the first run after a CI change). End with the attribution line. `.github/pull_request_template.md` has the headings.
- Change README and `docs/` in the same PR as the behaviour.
- Log each non-obvious decision (what, why, how to reverse) in `docs/DECISIONS.md`: `## D<number> - title`, newest last, `###` only for an addendum to
  one decision. On an id collision between branches renumber to the next free id. When the user must decide: the situation, 2-4 options with pros and
  cons, one recommendation, what happens next; record the outcome there.
- **Auto merge (the user's standing rule, 2026-11-28):** the lead session merges every PR it opens, including docs-only
  ones, by itself once CI is green on the exact head sha (`gh pr merge --match-head-commit <sha>`; right after opening
  the PR `gh pr merge --auto --merge --match-head-commit <sha>` lets GitHub merge it when the required checks pass). Never end a turn
  asking "merge now?". Never merge with red or pending CI. Subagents prepare PRs and never merge. If a permission prompt blocks
  a merge or a delete, stop and give the exact command; do not work around it.
- **Auto fix (same rule):** when CI fails, a merge conflict appears or a review comment arrives on a PR we opened, fix it
  on the same branch without asking (merge `origin/master` into the branch, never rebase or force-push), push, and re-check CI.
  Fix a red CI at its cause: never weaken a test or a lint, never disable or skip a check.
- After the PR shows MERGED, delete its local and remote branch, remove its worktree and the `target` folder in it.
- Repo: https://github.com/ConanKLOP2/netgate (public, default branch `master`). Do not publish secrets or personal data.

## CI (`.github/workflows`)
- Jobs: `check`, `msi`, `audit` (ci.yml) and `e2e` (e2e.yml), all behind a `changes` job (`.github/needs-build.sh`): a change of documentation only skips
  the heavy jobs at the job level (D55), so the run still reports and a skipped job is not red. There is no workflow-level `paths` filter.
  The ruleset `master-checks` requires `ci-ok` and `e2e-ok` on `master` (D59): each fails unless the jobs of its workflow passed, or were
  skipped for a documentation-only change. A new job must be added to the `needs` of its gate. Changing the ruleset is the owner's call.
- A newer push to a PR cancels its older run; runs on `master` are kept and, with tag runs of `release.yml`, are the only ones that save caches. `release.yml` (tag `v*` or manual) builds, tests and publishes the release; it is not part of PR checks. Actions are pinned by commit sha;
  jobs run on GitHub-hosted runners.

## Clean up every process a test or script starts

- Whatever a test or script starts (headless browser, dev server, helper) is stopped on every path: pass, fail, timeout, Ctrl+C, and a hard kill of the runner (a detached watcher or a job object).
- Do not trust the spawned PID. Edge and Chrome relaunch themselves and the first process exits at once, so a tree kill of that PID finds nothing. Give each launch a unique `--user-data-dir`, stop every process whose command line holds that name, then delete the profile.
- After a test run, check that nothing it started is left (search command lines for the run's temp prefix) and report leftovers. Stop only processes you started.
