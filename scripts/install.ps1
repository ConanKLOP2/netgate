<#
.SYNOPSIS
  Install netgate (copy files, lock down folders, optional autostart). Needs an elevated shell.
.DESCRIPTION
  Safe by default: nothing starts automatically unless -Autostart is given. Use -WhatIf to see every
  step without changing anything. Filters live in a dynamic WFP session, so stopping the service
  removes them; uninstall.ps1 undoes everything this script does.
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

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    throw 'Run this script from an elevated PowerShell (Run as administrator).'
}

if (-not $SourceDir) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $SourceDir = Join-Path $here '..\target\release'
}
$SourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
$required = @('netgate.exe', 'netgate-service.exe')
foreach ($f in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $f))) {
        throw "Missing $f in $SourceDir. Run 'cargo build --release' first."
    }
}
$optional = @('netgate-ui.exe') | Where-Object { Test-Path -LiteralPath (Join-Path $SourceDir $_) }

# Refuse odd install locations: a fixed, absolute local path only.
if ($InstallDir -notmatch '^[A-Za-z]:\\') { throw "InstallDir must be a local absolute path: $InstallDir" }
if ($InstallDir -match '\.\.') { throw "InstallDir must not contain '..': $InstallDir" }

if ($PSCmdlet.ShouldProcess($InstallDir, 'Create folder and copy binaries')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    foreach ($f in ($required + $optional)) {
        Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination $InstallDir -Force
    }
}

# Program folder: SYSTEM and Administrators full control, Users read and execute only.
if ($PSCmdlet.ShouldProcess($InstallDir, 'Restrict ACL (SYSTEM/Administrators full, Users read)')) {
    & icacls $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'icacls failed on the install folder' }
}

# Config folder: only SYSTEM and Administrators may read or write rules.
$dataDir = Join-Path $env:ProgramData 'netgate'
if ($PSCmdlet.ShouldProcess($dataDir, 'Create config folder with restricted ACL')) {
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
    & icacls $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'icacls failed on the config folder' }
}

if ($Autostart) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task: run service at boot as SYSTEM')) {
        $exe = Join-Path $InstallDir 'netgate-service.exe'
        $action = New-ScheduledTaskAction -Execute $exe -Argument 'run'
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
            -Settings $settings -Force | Out-Null
        Write-Host "Autostart registered (task '$TaskName'). It starts at the next boot; start it now with: Start-ScheduledTask $TaskName"
    }
}
else {
    Write-Host 'Autostart NOT enabled (pass -Autostart to enable). Start by hand: netgate-service.exe run (elevated).'
}
Write-Host "Installed to $InstallDir"
