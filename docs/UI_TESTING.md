# UI layout tests (`render_tests` in `crates/ui/src/main.rs`)

The rules are in `AGENTS.md` (UI changes); the choices behind them are D22 and D54. This file says what the tests cover **today**.
Keep it true when the tests change.

## Run

```powershell
cargo test -p netgate-ui                      # layout assertions only
$env:NETGATE_UI_SNAPSHOTS = "$PWD\snaps"; cargo test -p netgate-ui render_tests -- --test-threads=1   # also writes PNGs
```

Pictures need a GPU adapter and one test thread; the harness has no system fallback font: a character that is neither in egui's fonts nor in Segoe UI fails the test.
Open the pictures: the layout check does not see truncated text.

## What is covered

- **Scenes:** `scenes` lists the screens and dialogs (tabs, PANIC, allow-list, close, pending allow-list, disconnected, groups and pins, schedule,
  programs, blocklists, blocked-program dialog, lock screen and lock dialog). A new screen, dialog or state goes there.
- **Display modes:** dark and light theme, scale 1 and 1.5. Light and 1.5 only at 820x480 and 1100x700, not combined. Not covered: the tray icon,
  notifications and the real window with system fonts.
- **Widths:** 820x480 (the minimum), 960x600, 1100x700 and 1920x1080, in dark theme at scale 1.
- **Geometry:** `layout_faults` compares buttons, text fields, check boxes, radio buttons, combo boxes and spin buttons with the window, their clip area and
  the scroll bars; controls of dialogs must also be wholly visible vertically. Labels and column texts that are truncated pass.
- **Data:** the scenes run in English and Vietnamese. The very full window (`worst_case`: 2000 log rows, 500 programs, 400 rules, huge counts)
  runs only at 820x480 and 1100x700, dark, scale 1. Look-alike characters are covered in separate tests.

Not covered either: the graphics setup of the real window (`gpu.rs`). The render tests make their own wgpu device; only the choice of setup and of the
adapter, and the single retry after an error or a panic, have unit tests.

## Known gaps (need a design choice)

At the smallest window application paths are cut to a few letters, large counts in the statistics are cut off, and a pin warning is cut mid-sentence.
