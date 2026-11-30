# Install and uninstall (M5)

All commands in an **elevated** PowerShell. Both scripts support `-WhatIf` (preview, changes nothing).

## From the release zip

The zip holds `netgate.exe`, `netgate-service.exe`, `netgate-ui.exe`, `scripts\` and this file at its root:

```powershell
.\scripts\install.ps1 -SourceDir . -WhatIf     # see every step first
.\scripts\install.ps1 -SourceDir .             # copy to %ProgramFiles%\netgate, lock folders
.\scripts\install.ps1 -SourceDir . -Autostart  # also run the service at boot (scheduled task, SYSTEM)
.\scripts\uninstall.ps1                        # stop, remove task and files, keep rules
.\scripts\uninstall.ps1 -RemoveConfig
```

## From source

```powershell
cargo build --release
.\scripts\install.ps1 -WhatIf
.\scripts\install.ps1 [-Autostart]
```

`-SourceDir` defaults to `..\target\release`; `-InstallDir` defaults to `%ProgramFiles%\netgate` and its last folder
must be named `netgate` (the uninstaller refuses anything else).

## What the installer does

- Stops what runs from the install folder first (the autostart task and any `netgate*` process), so running it again
  **upgrades in place**; the task is started again if it was running.
- Copies `netgate.exe`, `netgate-service.exe` (and `netgate-ui.exe` if present) and writes a marker file
  (`.netgate-install`) that the uninstaller requires before it deletes the folder.
- **Replaces** the ACL of the program folder (SYSTEM and Administrators full, Users read and execute) and of
  `%ProgramData%\netgate` (SYSTEM and Administrators only: tamper protection for the rules). An existing folder is
  used only if SYSTEM or Administrators own it and it is not a link; otherwise the script stops with a message.
- Creates a Start menu shortcut **netgate** for the UI that always asks for administrator rights.
- With `-Autostart`: registers task `netgate-service` (at boot, SYSTEM, highest privilege, restarts up to 3 times, runs
  on battery and is not stopped when unplugged). Its output goes to `%ProgramData%\netgate\service.log`; check the task
  with `Get-ScheduledTaskInfo netgate-service`.

**Every client needs elevation.** The service pipe admits only SYSTEM and Administrators, so `netgate.exe` must run in
an elevated shell and `netgate-ui.exe` must be started elevated (the Start menu shortcut does that). A non-elevated
client reports "access denied".

Autostart is **off by default**. Start by hand with `netgate-service.exe run` (elevated). Filters live in a dynamic WFP
session, so stopping the service or rebooting without autostart removes every filter: the machine returns to normal.

## What the uninstaller does

Stops and removes the task, stops netgate processes that run from the install folder (literal path comparison),
removes the shortcut and the install folder (only if it carries the marker), and keeps `%ProgramData%\netgate` unless
`-RemoveConfig` is given.

Not done: a signed installer exe (SmartScreen will warn on unsigned binaries), adding `netgate.exe` to PATH, a real
Windows service (SCM) instead of the scheduled task. See D5 in `DECISIONS.md`.

The scripts are tested end to end (private folders, no scheduled task) by running them elevated; see D23.
