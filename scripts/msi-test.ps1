<#
.SYNOPSIS
  Install, run, upgrade and remove the netgate MSI on a THROWAWAY machine (the CI runner).
.DESCRIPTION
  This installs a real service and starts it, which adds real (dynamic) WFP filters. It refuses to
  run outside GitHub Actions unless -OnThisMachine is given, and refuses a machine that already
  has netgate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$UpgradeMsi,
    [switch]$OnThisMachine
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and -not $OnThisMachine) {
    throw 'This test installs and starts a real service. It runs in CI; pass -OnThisMachine on a disposable machine only.'
}
$dir = Join-Path $env:ProgramFiles 'netgate'
$data = Join-Path $env:ProgramData 'netgate'
if ((Get-Service -Name netgate -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $dir)) {
    throw 'netgate is already on this machine; not touching it.'
}
$Msi = (Resolve-Path -LiteralPath $Msi).Path
$UpgradeMsi = (Resolve-Path -LiteralPath $UpgradeMsi).Path
$script:fail = 0
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS  $name" } else { $script:fail++; Write-Host "FAIL  $name  [$detail]" }
}
function Invoke-Msi([string]$verb, [string]$package, [string]$tag) {
    $log = Join-Path $env:TEMP "netgate-msi-$tag.log"
    $p = Start-Process -FilePath msiexec.exe -ArgumentList $verb, "`"$package`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) { Get-Content -LiteralPath $log -Tail 80 | ForEach-Object { Write-Host $_ } }
    return $p.ExitCode
}
function Get-Netgate { Get-CimInstance Win32_Service -Filter "Name='netgate'" }
function Test-Status {
    $o = & (Join-Path $dir 'netgate.exe') status 2>&1 | Out-String
    return [pscustomobject]@{ Ok = ($LASTEXITCODE -eq 0); Out = $o.Trim() }
}
function Wait-Status {
    for ($i = 0; $i -lt 30; $i++) {
        $s = Test-Status
        if ($s.Ok) { return $s }
        Start-Sleep -Milliseconds 500
    }
    return $s
}

try {
    $code = Invoke-Msi '/i' $Msi 'install'
    Check 'install succeeds' ($code -eq 0) "exit $code"
    foreach ($f in 'netgate.exe', 'netgate-service.exe', 'netgate-ui.exe', 'LICENSE', 'THIRD_PARTY_LICENSES.txt', 'INSTALL.md') {
        Check "installed $f" (Test-Path -LiteralPath (Join-Path $dir $f))
    }
    $s = Get-Netgate
    Check 'the service is registered' ($null -ne $s)
    Check 'it starts on demand only' ($s.StartMode -eq 'Manual') $s.StartMode
    Check 'it was not started' ($s.State -eq 'Stopped') $s.State
    Check 'its command line is quoted' ($s.PathName -eq "`"$dir\netgate-service.exe`" service") $s.PathName
    Check 'it runs as LocalSystem' ($s.StartName -eq 'LocalSystem') $s.StartName
    Check 'Start menu shortcut' (Test-Path -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\netgate.lnk'))

    Start-Service -Name netgate
    $st = Wait-Status
    Check 'the started service answers' $st.Ok $st.Out
    $acl = (& icacls $data | Out-String).Replace($data, '')
    Check 'the data folder is for SYSTEM and Administrators only' ($acl -match 'SYSTEM' -and $acl -notmatch 'Users|Everyone|Authenticated') $acl
    Check 'it writes service.log' (Test-Path -LiteralPath (Join-Path $data 'service.log'))
    Stop-Service -Name netgate
    Check 'it stops' ((Get-Netgate).State -eq 'Stopped')
    Start-Sleep -Seconds 2
    Check 'no process stays' ($null -eq (Get-Process -Name netgate-service -ErrorAction SilentlyContinue))
    Check 'nothing answers once stopped' (-not (Test-Status).Ok)

    & (Join-Path $dir 'netgate-service.exe') autostart on
    Check 'autostart on' ($LASTEXITCODE -eq 0 -and (Get-Netgate).StartMode -eq 'Auto') (Get-Netgate).StartMode
    Start-Service -Name netgate
    [void](Wait-Status)
    $add = & (Join-Path $dir 'netgate.exe') add --exe (Join-Path $env:SystemRoot 'System32\curl.exe') --out 2>&1 | Out-String
    Check 'a rule can be added' ($LASTEXITCODE -eq 0) $add

    $code = Invoke-Msi '/i' $UpgradeMsi 'upgrade'
    Check 'upgrade over a running service succeeds' ($code -eq 0) "exit $code"
    $s = Get-Netgate
    Check 'the upgrade keeps the automatic start' ($s.StartMode -eq 'Auto') $s.StartMode
    $st = Wait-Status
    Check 'and the service runs again' $st.Ok $st.Out
    $list = & (Join-Path $dir 'netgate.exe') list 2>&1 | Out-String
    Check 'the rule survived the upgrade' ($list -match 'curl\.exe') $list

    $code = Invoke-Msi '/x' $UpgradeMsi 'uninstall'
    Check 'uninstall of a running service succeeds' ($code -eq 0) "exit $code"
    Start-Sleep -Seconds 2
    Check 'the service is gone' ($null -eq (Get-Service -Name netgate -ErrorAction SilentlyContinue))
    Check 'no process stays after uninstall' ($null -eq (Get-Process -Name netgate-service -ErrorAction SilentlyContinue))
    Check 'the program folder is gone' (-not (Test-Path -LiteralPath $dir))
    Check 'the rules are kept' (Test-Path -LiteralPath (Join-Path $data 'config.json'))
}
catch {
    $script:fail++
    Write-Host ('FAIL  script error: ' + $_.Exception.Message)
}
finally {
    if (Test-Path -LiteralPath (Join-Path $data 'service.log')) {
        Write-Host '--- service.log ---'
        Get-Content -LiteralPath (Join-Path $data 'service.log') -Tail 40 | ForEach-Object { Write-Host $_ }
    }
}
Write-Host "failed checks: $script:fail"
if ($script:fail -gt 0) { exit 1 }
