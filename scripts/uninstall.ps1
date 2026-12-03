<#
.SYNOPSIS
  Remove netgate completely. Needs an elevated shell. Use -WhatIf to preview.
.DESCRIPTION
  Order matters: stop the autostart task and the service first (its dynamic WFP session then removes
  every filter), then delete the task and the files. The config folder (your rules, and the log file if you turned it on) is kept unless
  -RemoveConfig is given. Only a folder that install.ps1 marked as ours is deleted.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'netgate'),
    [switch]$RemoveConfig
)

$ErrorActionPreference = 'Stop'
$TaskName = 'netgate-service'
$Marker = '.netgate-install'

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { throw 'Run this script from an elevated PowerShell (Run as administrator).' }
if ($InstallDir -notmatch '^[A-Za-z]:\\' -or $InstallDir -match '\.\.') {
    throw "InstallDir must be a local absolute path without '..': $InstallDir"
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
# Never delete anything but a folder that really is ours: named 'netgate' AND carrying install.ps1's marker.
if ((Split-Path -Leaf $InstallDir) -ne 'netgate') { throw "Refusing to remove a folder not named 'netgate': $InstallDir" }
$haveDir = Test-Path -LiteralPath $InstallDir
if ($haveDir -and -not (Test-Path -LiteralPath (Join-Path $InstallDir $Marker))) {
    throw "Refusing to remove ${InstallDir}: it has no $Marker file, so install.ps1 did not create it."
}

# Only the task whose action names THIS install folder (another one of that name is not ours).
$task = $null
$t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($t) {
    foreach ($a in $t.Actions) {
        if (("$($a.Execute) $($a.Arguments)").IndexOf($InstallDir, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $task = $t }
    }
}
if ($task) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and unregister scheduled task')) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

# Stop only processes that run from OUR install folder (literal path comparison: no wildcards).
foreach ($name in 'netgate-service', 'netgate-ui', 'netgate') {
    Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($InstallDir + '\', [StringComparison]::OrdinalIgnoreCase)
    } | ForEach-Object {
        if ($PSCmdlet.ShouldProcess("$($_.Name) (pid $($_.Id))", 'Stop process')) {
            Stop-Process -Id $_.Id -Force
            if (-not $_.WaitForExit(10000)) { throw "$($_.Name) (pid $($_.Id)) did not exit; not deleting its files." }
        }
    }
}

$lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\netgate.lnk'
if (Test-Path -LiteralPath $lnk) {
    if ($PSCmdlet.ShouldProcess($lnk, 'Delete Start menu shortcut')) { Remove-Item -LiteralPath $lnk -Force }
}

if ($haveDir) {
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

if ($WhatIfPreference) {
    Write-Host 'WhatIf: nothing was changed.'
    return
}
if (-not $RemoveConfig -and (Test-Path -LiteralPath $dataDir)) {
    Write-Host "Config, the list of noticed programs and any log files (they hold network addresses) kept in $dataDir (pass -RemoveConfig to delete them)."
}
Write-Host 'netgate removed. Its WFP filters were in a dynamic session and are gone with the service.'
