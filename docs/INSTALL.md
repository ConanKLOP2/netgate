# Install and uninstall (M5)

All commands in an **elevated** PowerShell. Both scripts support `-WhatIf` (preview, changes nothing).

```powershell
cargo build --release
.\scripts\install.ps1 -WhatIf        # see every step first
.\scripts\install.ps1                # copy to %ProgramFiles%\netgate, lock folders
.\scripts\install.ps1 -Autostart     # also run the service at boot (scheduled task, SYSTEM)
.\scripts\uninstall.ps1              # stop, remove task and files, keep rules
.\scripts\uninstall.ps1 -RemoveConfig
```

What the installer does: copies `netgate.exe`, `netgate-service.exe` (and `netgate-ui.exe` if built); sets the program
folder to SYSTEM/Administrators full and Users read-only; creates `%ProgramData%\netgate` readable and writable by
SYSTEM and Administrators only (tamper protection for the rules); with `-Autostart` registers task `netgate-service`
(at boot, SYSTEM, highest privilege, restart up to 3 times).

Autostart is **off by default**. Start by hand with `netgate-service.exe run` (elevated). Filters live in a dynamic WFP
session, so stopping the service or rebooting without autostart removes every filter: the machine returns to normal.

Not done: a signed installer exe (SmartScreen will warn on unsigned binaries), adding `netgate.exe` to PATH, a real
Windows service (SCM) instead of the scheduled task. See D5 in `DECISIONS.md`.
