<#
.SYNOPSIS
  Install netgate (copy files, lock down folders, optional autostart). Needs an elevated shell.
.DESCRIPTION
  Safe by default: nothing starts automatically unless -Autostart is given. Use -WhatIf to see every
  step without changing anything. Filters live in a dynamic WFP session, so stopping the service
  removes them; uninstall.ps1 undoes everything this script does.

  Running it again upgrades in place: the autostart task and any netgate process that runs from the
  install folder are stopped first, and the task is started again afterwards if it was running.

  Folders: the install folder (default %ProgramFiles%\netgate) and %ProgramData%\netgate must be new
  or owned by SYSTEM/Administrators and must not be links; their ACL is REPLACED (SYSTEM and
  Administrators full control; Users read-only on the program folder, nothing on the data folder).
.PARAMETER SourceDir
  Folder with netgate.exe and netgate-service.exe (and netgate-ui.exe). Default: ..\target\release
  (a build from source). From the release zip use:  .\scripts\install.ps1 -SourceDir .
.EXAMPLE
  cargo build --release; .\scripts\install.ps1 -WhatIf
  .\scripts\install.ps1 -Autostart
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SourceDir = '',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'netgate'),
    [switch]$Autostart
)

$ErrorActionPreference = 'Stop'
$TaskName = 'netgate-service'
$Marker = '.netgate-install'
# SYSTEM, Administrators, TrustedInstaller
$TrustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# An existing folder is only used when a trusted account owns it and it is not a link: the owner of a
# folder can always change its ACL again, and a junction would redirect the ACL change elsewhere.
function Assert-TrustedFolder([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Path is a link; refusing to use it." }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($TrustedOwners -notcontains $owner) {
        throw "$Path exists but is owned by $owner (not SYSTEM/Administrators). Delete it as administrator and run again."
    }
}

# The autostart task of THIS install only: its action must name the install folder. A task of that name
# that points somewhere else (another install, another tool) is not ours to stop, restart or replace.
function Get-OurTask([string]$Dir) {
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { return $null }
    foreach ($a in $t.Actions) {
        if (("$($a.Execute) $($a.Arguments)").IndexOf($Dir, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $t }
    }
    return $null
}

# True when the two folders are the same or one contains the other. Both get a trailing backslash so the
# prefix check compares whole path segments: 'netgate-src' is not inside 'netgate'.
# Tested by install-path-test.ps1.
function Test-FolderOverlap([string]$First, [string]$Second) {
    $a = $First.TrimEnd('\') + '\'
    $b = $Second.TrimEnd('\') + '\'
    return $a.StartsWith($b, [StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($a, [StringComparison]::OrdinalIgnoreCase)
}

# Replace the whole DACL (not just add entries): protected, only the listed rules.
function Set-StrictAcl([string]$Path, [bool]$UsersRead) {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, $full, $inherit, $none, $allow)))
    }
    if ($UsersRead) {
        $id = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, $rx, $inherit, $none, $allow)))
    }
    $item = Get-Item -LiteralPath $Path -Force
    # PowerShell 7 (.NET) has no instance method for this.
    if ($PSVersionTable.PSEdition -eq 'Core') { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $sec) }
    else { $item.SetAccessControl($sec) }
    # Children that already existed may carry their own explicit entries: make them inherit again.
    & icacls "$Path\*" /reset /T /L /C /Q 2>&1 | Out-Null
}

if (-not (Test-Admin)) {
    throw 'Run this script from an elevated PowerShell (Run as administrator).'
}

if (-not $SourceDir) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $SourceDir = Join-Path $here '..\target\release'
}
if (-not (Test-Path -LiteralPath $SourceDir)) {
    throw "SourceDir not found: $SourceDir. From source run 'cargo build --release' first; from the release zip use -SourceDir ."
}
# ProviderPath drops a 'FileSystem::' prefix; GetFullPath expands 8.3 names under Windows PowerShell.
$SourceDir = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $SourceDir).ProviderPath)
$required = @('netgate.exe', 'netgate-service.exe')
foreach ($f in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $f))) {
        throw "Missing $f in $SourceDir. From source run 'cargo build --release' first; from the release zip use -SourceDir ."
    }
}
$optional = @('netgate-ui.exe') | Where-Object { Test-Path -LiteralPath (Join-Path $SourceDir $_) }

# A fixed, absolute local path whose last part is 'netgate' (uninstall.ps1 refuses anything else).
if ($InstallDir -notmatch '^[A-Za-z]:\\') { throw "InstallDir must be a local absolute path: $InstallDir" }
if ($InstallDir -match '\.\.') { throw "InstallDir must not contain '..': $InstallDir" }
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
# cmd.exe (the task action runs through it) would expand %NAME% in the path and run something else.
if ($InstallDir -match '[%^&!]') { throw "InstallDir must not contain % ^ & ! : $InstallDir" }
if ((Split-Path -Leaf $InstallDir) -ne 'netgate') { throw "The last folder of InstallDir must be named 'netgate': $InstallDir" }
# Installing a folder onto itself is a mistake; the copy below also survives an alias this check misses.
if (Test-FolderOverlap $SourceDir $InstallDir) {
    throw "SourceDir and InstallDir must be different folders that do not contain each other: $SourceDir, $InstallDir"
}
$dataDir = Join-Path $env:ProgramData 'netgate'
$logFile = Join-Path $dataDir 'service.log'

Assert-TrustedFolder $InstallDir
Assert-TrustedFolder $dataDir

# Upgrade: stop what runs from the install folder first, so no binary is locked half way through.
$taskWasRunning = $false
$task = Get-OurTask $InstallDir
if ($task) {
    $taskWasRunning = ($task.State -eq 'Running')
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop scheduled task before upgrading')) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
}
foreach ($name in 'netgate-service', 'netgate-ui', 'netgate') {
    Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($InstallDir + '\', [StringComparison]::OrdinalIgnoreCase)
    } | ForEach-Object {
        if ($PSCmdlet.ShouldProcess("$($_.Name) (pid $($_.Id))", 'Stop process before upgrading')) {
            Stop-Process -Id $_.Id -Force
            [void]$_.WaitForExit(10000)
        }
    }
}

if ($PSCmdlet.ShouldProcess($InstallDir, 'Create folder and copy binaries')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    # Lock the folder first: the binaries are copied into an already protected folder (they inherit
    # its ACL), so no user can swap one between the copy and the ACL change.
    Set-StrictAcl $InstallDir $true
    foreach ($f in ($required + $optional)) {
        $dest = Join-Path $InstallDir $f
        # Copy to a new file, then replace: Copy-Item -Force would keep the ACL of an existing file, and
        # deleting first would lose the binary if SourceDir were this folder under another name.
        $new = "$dest.new"
        if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Force }
        Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination $new
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force }
        Move-Item -LiteralPath $new -Destination $dest
    }
    Set-Content -LiteralPath (Join-Path $InstallDir $Marker) -Value 'installed by netgate install.ps1' -Encoding ascii
}

# Program folder: SYSTEM and Administrators full control, Users read and execute only.
if ($PSCmdlet.ShouldProcess($InstallDir, 'Replace ACL (SYSTEM/Administrators full, Users read)')) {
    Set-StrictAcl $InstallDir $true
}

# Config folder: only SYSTEM and Administrators may read or write rules.
if ($PSCmdlet.ShouldProcess($dataDir, 'Create config folder with restricted ACL')) {
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
    Set-StrictAcl $dataDir $false
}

# Start menu shortcut for the UI that always asks for elevation (the pipe only admits administrators).
$lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\netgate.lnk'
if ($optional -contains 'netgate-ui.exe') {
    if ($PSCmdlet.ShouldProcess($lnk, 'Create Start menu shortcut (run as administrator)')) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $lnk) | Out-Null
        $ws = New-Object -ComObject WScript.Shell
        $s = $ws.CreateShortcut($lnk)
        $s.TargetPath = Join-Path $InstallDir 'netgate-ui.exe'
        $s.WorkingDirectory = $InstallDir
        $s.Description = 'netgate (needs administrator rights)'
        $s.Save()
        $bytes = [IO.File]::ReadAllBytes($lnk)
        $bytes[0x15] = $bytes[0x15] -bor 0x20   # SLDF_RUNAS_USER: "Run as administrator"
        [IO.File]::WriteAllBytes($lnk, $bytes)
    }
}

if ($Autostart) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task: run service at boot as SYSTEM')) {
        $exe = Join-Path $InstallDir 'netgate-service.exe'
        # Through cmd so the service's warnings and errors land in service.log (nobody sees a console at boot).
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" `
            -Argument "/c `"`"$exe`" run >> `"$logFile`" 2>&1`"" -WorkingDirectory $InstallDir
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        # Laptops: by default the task would not start on battery and would be killed when unplugged,
        # which silently removes every filter (they live in the service's dynamic session).
        $settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
            -Settings $settings -Force | Out-Null
    }
}

# An upgrade stopped the running task (and with it every filter): start it again even without -Autostart.
if ($taskWasRunning -and -not $WhatIfPreference) {
    Start-ScheduledTask -TaskName $TaskName
}

if ($WhatIfPreference) {
    Write-Host 'WhatIf: nothing was changed.'
    return
}
if ($Autostart) {
    Write-Host "Autostart registered (task '$TaskName'; log: $logFile)."
    if ($taskWasRunning) { Write-Host 'The task was running before the upgrade and has been started again.' }
    else { Write-Host "It starts at the next boot; start it now with: Start-ScheduledTask $TaskName" }
    Write-Host "Check it with: Get-ScheduledTaskInfo $TaskName"
}
elseif ($taskWasRunning) {
    Write-Host "The existing autostart task was running; it was stopped for the upgrade and has been started again."
}
else {
    Write-Host 'Autostart NOT enabled (pass -Autostart to enable). Start by hand: netgate-service.exe run (elevated).'
}
Write-Host 'Every client (netgate.exe, netgate-ui.exe) needs an ELEVATED process: use an elevated shell, or the Start menu shortcut "netgate".'
Write-Host "Installed to $InstallDir"
