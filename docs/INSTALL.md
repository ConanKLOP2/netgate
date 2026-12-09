# Install and uninstall

## MSI installer

Run `netgate-<version>-windows-x64.msi` (it asks for administrator rights), or quietly from an elevated shell:

```powershell
msiexec /i netgate-<version>-windows-x64.msi /qn
```

- Installs to `%ProgramFiles%\netgate` and registers the Windows service **netgate**. Nothing is started and nothing
  starts with Windows until you choose it:

```powershell
Start-Service netgate
& "$env:ProgramFiles\netgate\netgate-service.exe" autostart on
```

- The Start menu shortcut **netgate** opens the UI and asks for administrator rights.
- Installing a newer MSI upgrades in place: the service is stopped (its filters go), the start type is kept, and a
  service that starts with Windows is started again. A service you had started by hand stays stopped.
  Close `netgate-ui.exe` and any `netgate.exe` first: a running one holds its file and Windows Installer asks for a restart (D45).
- Uninstalling stops and removes the service and the program files. Rules and logs stay in `%ProgramData%\netgate`.
- Do not mix it with `install.ps1`: run `uninstall.ps1` first if you used the scripts.
- The MSI is signed only when the release was built with a certificate (see "Signing").

## Signing

`scripts\sign.ps1` signs files with a PFX. The release workflow signs the programs and the MSI on a version tag when the
repository has the secrets `SIGNING_PFX_BASE64` (the PFX, base64) and `SIGNING_PFX_PASSWORD`. netgate ships no
certificate. Publicly trusted code signing certificates are now usually kept in a hardware or cloud key store and cannot
be exported to a PFX; such a store needs its own signing step in place of this one.

## Install scripts (without the MSI)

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

The scripts use a scheduled task; the MSI registers a real Windows service. Neither adds `netgate.exe` to PATH. See D5
and D45 in `DECISIONS.md`.

The scripts are tested end to end (private folders, no scheduled task) by running them elevated; see D23.
