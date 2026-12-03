<#
.SYNOPSIS
  Build the netgate MSI from already built binaries. Changes nothing on the machine.
.DESCRIPTION
  Needs the WiX 5 command line tool:  dotnet tool install --global wix --version 5.0.2
.PARAMETER Version
  major.minor.patch (what Windows Installer compares for upgrades).
.EXAMPLE
  cargo build --release
  python scripts\third_party_licenses.py > THIRD_PARTY_LICENSES.txt
  .\scripts\build-msi.ps1 -Version 0.0.1 -Licenses THIRD_PARTY_LICENSES.txt -Out netgate.msi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Licenses,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$BinDir = ''
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..')).Path
if (-not $BinDir) { $BinDir = Join-Path $root 'target\release' }
if ($Version -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,5})$' -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535) {
    throw "Version must be major.minor.patch (at most 255.255.65535): $Version"
}
$BinDir = (Resolve-Path -LiteralPath $BinDir).Path
$Licenses = (Resolve-Path -LiteralPath $Licenses).Path
foreach ($f in 'netgate.exe', 'netgate-service.exe', 'netgate-ui.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $BinDir $f))) { throw "Missing $f in $BinDir (cargo build --release first)." }
}
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    throw 'The WiX tool is missing: dotnet tool install --global wix --version 5.0.2'
}
$source = Join-Path $root 'packaging\netgate.wxs'
& wix build $source -arch x64 -d "Version=$Version" -d "BinDir=$BinDir" -d "Root=$root" -d "Licenses=$Licenses" -o $Out
if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)" }
Write-Host "Built $Out (version $Version)"
