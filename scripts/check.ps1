<#
.SYNOPSIS
  Runs on this machine what the `check` and `audit` jobs of CI run, before a commit or a pull request.
.DESCRIPTION
  Builds and tests only: no elevation, no install, and neither e2e.ps1 nor any install script is run.
  Every step runs even after an earlier one failed; the exit code is 1 if any step failed.
  cargo audit is skipped (and said so) when it is not installed; this script installs nothing itself, but
  rustup fetches the toolchain pinned in rust-toolchain.toml if it is missing.
.PARAMETER Jobs
  Parallel cargo jobs. 0 (default) leaves it to cargo; lower it when other builds share the machine.
#>
param(
    [ValidateRange(0, 256)]
    [int]$Jobs = 0
)
# Not 'Stop': Windows PowerShell would turn cargo's progress on a redirected stderr into a failure.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$jobArgs = @()
if ($Jobs -gt 0) { $jobArgs = @('-j', "$Jobs") }
$results = New-Object System.Collections.Generic.List[string]
$script:failed = 0

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    Write-Host "== $Name"
    $global:LASTEXITCODE = 0
    $ok = $false
    try {
        & $Body
        $ok = ($global:LASTEXITCODE -eq 0)
    }
    catch {
        Write-Host $_
    }
    if ($ok) { $results.Add("ok      $Name") }
    else { $results.Add("FAILED  $Name"); $script:failed++ }
}

Push-Location -LiteralPath $root
try {
    Invoke-Step 'format' { cargo fmt --all -- --check }
    Invoke-Step 'clippy' { cargo clippy --workspace --all-targets --locked @jobArgs -- -D warnings }
    Invoke-Step 'tests' { cargo test --workspace --locked @jobArgs }
    Invoke-Step 'PowerShell scripts' { & (Join-Path $root 'scripts\check-scripts.ps1') }
    Invoke-Step 'install folder check' { & (Join-Path $root 'scripts\install-path-test.ps1') }
    Invoke-Step 'third-party licence list' { python scripts/third_party_licenses.py | Out-Null }
    if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
        Invoke-Step 'dependency audit' { cargo audit }
    }
    else {
        $results.Add('skipped dependency audit (cargo-audit is not installed)')
    }
}
finally {
    Pop-Location
}

Write-Host ''
foreach ($line in $results) { Write-Host $line }
if ($script:failed) { exit 1 }
exit 0
