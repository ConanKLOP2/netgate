<#
.SYNOPSIS
  Remove netgate completely. Needs an elevated shell. Use -WhatIf to preview.
.DESCRIPTION
  Order matters: stop the autostart task and the service first (its dynamic WFP session then removes
  every filter), then delete the task and the files. The config folder (your rules) is kept unless
  -RemoveConfig is given.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'netgate'),
    [switch]$RemoveConfig
)

$ErrorActionPreference = 'Stop'
$TaskName = 'netgate-service'

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { throw 'Run this script from an elevated PowerShell (Run as administrator).' }
if ($InstallDir -notmatch '^[A-Za-z]:\\' -or $InstallDir -match '\.\.') {
    throw "InstallDir must be a local absolute path without '..': $InstallDir"
}
# Never delete anything but a folder that really is ours.
if ((Split-Path -Leaf $InstallDir) -ne 'netgate') { throw "Refusing to remove a folder not named 'netgate': $InstallDir" }

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and unregister scheduled task')) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

# Stop only processes that run from OUR install folder.
$svcPath = Join-Path $InstallDir 'netgate-service.exe'
foreach ($name in 'netgate-service', 'netgate-ui') {
    Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and ($_.Path -like (Join-Path $InstallDir '*'))
    } | ForEach-Object {
        if ($PSCmdlet.ShouldProcess("$($_.Name) (pid $($_.Id))", 'Stop process')) {
            Stop-Process -Id $_.Id -Force
        }
    }
}

if (Test-Path -LiteralPath $InstallDir) {
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Delete install folder')) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
    }
}

$dataDir = Join-Path $env:ProgramData 'netgate'
if ($RemoveConfig -and (Test-Path -LiteralPath $dataDir)) {
    if ($PSCmdlet.ShouldProcess($dataDir, 'Delete config folder (your rules)')) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force
    }
}
elseif (Test-Path -LiteralPath $dataDir) {
    Write-Host "Config kept in $dataDir (pass -RemoveConfig to delete it)."
}
Write-Host 'netgate removed. Its WFP filters were in a dynamic session and are gone with the service.'
