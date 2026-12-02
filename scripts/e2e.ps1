<#
.SYNOPSIS
  End-to-end test of netgate on THIS machine. Needs an elevated PowerShell. Writes a report file.
.DESCRIPTION
  Safe by construction:
    * it blocks only a private COPY of curl.exe (path under %TEMP%\netgate-e2e), never another app;
    * every request goes to a tiny HTTP server on 127.0.0.1, so no internet is needed;
    * the service runs in a dynamic WFP session: stopping it (done in 'finally') removes every filter;
    * the allow-list phase can cut the machine's network for a few seconds, so it only runs with
      -IncludeAllowList.
  The report is written to <repo>\target\e2e\report.txt.
#>
[CmdletBinding()]
param(
    [string]$BinDir = '',
    [switch]$IncludeAllowList
)
$ErrorActionPreference = 'Continue'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $BinDir) { $BinDir = Join-Path $here '..\target\release' }
$BinDir = (Resolve-Path -LiteralPath $BinDir).Path
$repo = (Resolve-Path (Join-Path $here '..')).Path
$outDir = Join-Path $repo 'target\e2e'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$report = Join-Path $outDir 'report.txt'
Set-Content -LiteralPath $report -Value ("netgate E2E " + (Get-Date -Format 's')) -Encoding ascii

$script:pass = 0
$script:fail = 0
function Log([string]$m) { Add-Content -LiteralPath $report -Value $m -Encoding ascii; Write-Host $m }
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Log "PASS  $name" } else { $script:fail++; Log "FAIL  $name  [$detail]" }
}
function Info([string]$m) { Log "INFO  $m" }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Log 'ABORT not elevated (run as administrator)'; exit 3 }

$ng = Join-Path $BinDir 'netgate.exe'
$svc = Join-Path $BinDir 'netgate-service.exe'
foreach ($f in $ng, $svc) { if (-not (Test-Path -LiteralPath $f)) { Log "ABORT missing $f"; exit 3 } }
if (Get-Process -Name 'netgate-service' -ErrorAction SilentlyContinue) {
    Log 'ABORT a netgate-service is already running; stop it first'; exit 3
}

function Invoke-Ng([string[]]$a) {
    $o = & $ng @a 2>&1 | Out-String
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $o.Trim() }
}

$work = Join-Path $env:TEMP 'netgate-e2e'
$copy = Join-Path $work 'ngtest-curl.exe'
# Second copy for the slow expiry test, so it can run while other tests use $copy.
$copy2 = Join-Path $work 'ngtest-curl2.exe'
$port = Get-Random -Minimum 20000 -Maximum 40000
$url = "http://127.0.0.1:$port/"
$svcProc = $null
$server = $null

function Try-Curl([string]$exe, [string]$u) {
    $o = & $exe -s -o NUL -w '%{http_code}' --max-time 4 $u 2>$null
    return ($o -eq '200')
}

try {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\curl.exe') -Destination $copy -Force
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\curl.exe') -Destination $copy2 -Force
    Info "test exe copy: $copy ; server: $url"

    # Local HTTP server (separate process, so it is not the process under test).
    $server = Start-Job -ArgumentList $port -ScriptBlock {
        param($p)
        $l = New-Object System.Net.HttpListener
        $l.Prefixes.Add("http://127.0.0.1:$p/")
        $l.Start()
        while ($true) {
            $c = $l.GetContext()
            $b = [Text.Encoding]::ASCII.GetBytes('ok')
            $c.Response.OutputStream.Write($b, 0, $b.Length)
            $c.Response.Close()
        }
    }
    Start-Sleep -Seconds 2
    Check 'baseline: copy reaches local server' (Try-Curl $copy $url)
    Check 'baseline: system curl reaches local server' (Try-Curl (Join-Path $env:SystemRoot 'System32\curl.exe') $url)

    # --- service ---
    # Private config folder for the service (it reads its config from the ProgramData folder):
    # the E2E never reads, writes or depends on the real rules of this machine.
    $dataDir = Join-Path $work 'programdata'
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
    $oldPD = $env:ProgramData
    $env:ProgramData = $dataDir
    # A service that already answers is a real one (its rules are not ours to test or to panic).
    if ((Invoke-Ng @('status')).Code -eq 0) { throw 'a netgate service is already running on this machine; stop it first (the E2E needs the pipe to itself).' }
    try { $svcProc = Start-Process -FilePath $svc -ArgumentList 'run' -WindowStyle Hidden -PassThru }
    finally { $env:ProgramData = $oldPD }
    $up = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        if ($svcProc.HasExited) { break }
        $s = Invoke-Ng @('status')
        if ($s.Code -eq 0) { $up = $true; break }
    }
    Check 'service starts and answers on the pipe' $up ((Invoke-Ng @('status')).Out)
    if (-not $up) { throw 'service did not start' }
    Info ("status: " + (Invoke-Ng @('status')).Out)

    # --- the data folder must be restricted to SYSTEM and Administrators ---
    $aclPath = Join-Path $dataDir 'netgate'
    # Drop the folder path from the output: it contains "Users" (C:\Users\...) and must not match.
    $acl = (& icacls $aclPath 2>&1 | Out-String).Replace($aclPath, '')
    Check 'data folder is created with an ACL' ($acl -match 'SYSTEM' -and $acl -match 'Administrators') $acl
    Check 'data folder grants nothing to Users/Everyone/Authenticated Users' (-not ($acl -match 'Users|Everyone|Authenticated')) $acl

    # --- export / import ---
    $r = Invoke-Ng @('add', '--exe', $copy, '--out')
    $exp = Join-Path $work 'rules.json'
    Remove-Item -LiteralPath $exp -ErrorAction SilentlyContinue
    $e = Invoke-Ng @('export', $exp)
    Check 'export writes a file' ($e.Code -eq 0 -and (Test-Path -LiteralPath $exp)) $e.Out
    $p = Invoke-Ng @('panic')
    Check 'panic succeeds' ($p.Code -eq 0) $p.Out
    Start-Sleep -Milliseconds 500
    Check 'after panic the copy reaches the server' (Try-Curl $copy $url)
    Check 'after panic the list is empty' (-not ((Invoke-Ng @('list')).Out -match 'ngtest-curl'))
    $i = Invoke-Ng @('import', $exp)
    Check 'import restores the rule' ($i.Code -eq 0) $i.Out
    Start-Sleep -Milliseconds 500
    Check 'imported rule blocks again' (-not (Try-Curl $copy $url))
    [void](Invoke-Ng @('panic'))

    # --- temporary rule: started right after the panic tests (panic deletes every rule), checked
    # at the very end, so its 60 s run while all the other tests execute ---
    $tmpAdded = $false
    $r = Invoke-Ng @('add', '--exe', $copy2, '--out', '--minutes', '1')
    Check 'add 1-minute temporary rule' ($r.Code -eq 0) $r.Out
    $tmpAdded = ($r.Code -eq 0)
    Start-Sleep -Milliseconds 500
    Check 'temporary rule blocks now' (-not (Try-Curl $copy2 $url))
    $tmpStart = [Diagnostics.Stopwatch]::StartNew()

    # --- plain block rule ---
    $r = Invoke-Ng @('add', '--exe', $copy, '--out')
    Check 'add block rule (outbound)' ($r.Code -eq 0 -and $r.Out -match 'added') $r.Out
    $id = if ($r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
    Start-Sleep -Milliseconds 500
    Check 'blocked copy can NOT reach the server' (-not (Try-Curl $copy $url))
    Check 'other process (system curl) still reaches the server' (Try-Curl (Join-Path $env:SystemRoot 'System32\curl.exe') $url)
    $l = Invoke-Ng @('list')
    Check 'list shows the rule' ($l.Out -match [regex]::Escape('ngtest-curl.exe')) $l.Out
    $ev = Invoke-Ng @('events')
    Info ("events after a blocked attempt: " + $ev.Out.Replace("`n", ' | '))

    $r = Invoke-Ng @('remove', $id)
    Check 'remove rule' ($r.Code -eq 0) $r.Out
    Start-Sleep -Milliseconds 500
    Check 'after remove the copy reaches the server again' (Try-Curl $copy $url)

    # --- scopes ---
    $r = Invoke-Ng @('add', '--exe', $copy, '--out', '--proto', 'tcp', '--port', "$port")
    Check 'add scoped rule (tcp + the right port)' ($r.Code -eq 0) $r.Out
    $id = if ($r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
    Start-Sleep -Milliseconds 500
    Check 'scoped rule blocks the matching port' (-not (Try-Curl $copy $url))
    [void](Invoke-Ng @('remove', $id))
    $other = $port + 1
    $r = Invoke-Ng @('add', '--exe', $copy, '--out', '--proto', 'tcp', '--port', "$other")
    Check 'add scoped rule (another port)' ($r.Code -eq 0) $r.Out
    $id = if ($r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
    Start-Sleep -Milliseconds 500
    Check 'scoped rule for another port does NOT block this port' (Try-Curl $copy $url)
    [void](Invoke-Ng @('remove', $id))
    $r = Invoke-Ng @('add', '--exe', $copy, '--out', '--addr', '127.0.0.1')
    Check 'add scoped rule (address 127.0.0.1)' ($r.Code -eq 0) $r.Out
    $id = if ($r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
    Start-Sleep -Milliseconds 500
    Check 'address scope blocks 127.0.0.1' (-not (Try-Curl $copy $url))
    [void](Invoke-Ng @('remove', $id))

    # --- a stuck client must not block the service (it is dropped after ~5 s) ---
    $hung = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'netgate', [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $hung.Connect(3000)   # connects and then sends nothing
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $s = Invoke-Ng @('status')   # waits (pipe busy) until the service drops the stuck client
        Check 'stuck client does not block other clients for long' ($s.Code -eq 0 -and $sw.Elapsed.TotalSeconds -lt 15) ("code {0} after {1:N1} s: {2}" -f $s.Code, $sw.Elapsed.TotalSeconds, $s.Out)
    }
    catch { Check 'stuck client test could run' $false $_.Exception.Message }
    finally { $hung.Dispose() }

    # --- refusals ---
    $m = Invoke-Ng @('mode', 'allow_list')
    Check 'allow_list without --yes is refused locally (exit 2)' ($m.Code -eq 2) $m.Out

    # --- allow-list (opt-in: can cut the network for a few seconds) ---
    if ($IncludeAllowList) {
        Info 'ALLOW-LIST PHASE: the network may drop for a few seconds'
        $a = Invoke-Ng @('mode', 'allow_list', '--yes')
        Check 'enter allow-list mode' ($a.Code -eq 0) $a.Out
        Start-Sleep -Milliseconds 800
        Check 'allow-list: loopback still works for the not-allowed copy (fixed permit)' (Try-Curl $copy $url)
        $st = Invoke-Ng @('status')
        Check 'status shows a pending confirmation' ($st.Out -match 'confirmation pending') $st.Out
        $b = Invoke-Ng @('mode', 'block_list')
        Check 'leave allow-list (block_list)' ($b.Code -eq 0) $b.Out
        Start-Sleep -Milliseconds 500
        # Auto-revert: enter again and do NOT confirm; the service must revert within ~65 s.
        $a = Invoke-Ng @('mode', 'allow_list', '--yes')
        Check 're-enter allow-list for the auto-revert test' ($a.Code -eq 0) $a.Out
        Info 'not confirming: waiting 66 s for the automatic revert...'
        Start-Sleep -Seconds 66
        $st = Invoke-Ng @('status')
        Check 'unconfirmed allow-list reverted to BlockList by itself' ($st.Out -match 'BlockList') $st.Out
    }
    else {
        Info 'allow-list phase skipped (pass -IncludeAllowList to run it)'
    }

    # --- temporary rule must have expired by itself (waits only for what is left of ~70 s) ---
    if ($tmpAdded) {
        $left = 70 - [int]$tmpStart.Elapsed.TotalSeconds
        if ($left -gt 0) { Info "waiting $left s more for the temporary rule to expire..."; Start-Sleep -Seconds $left }
        Check 'temporary rule expired by itself and traffic flows again' (Try-Curl $copy2 $url)
        Check 'expired rule is gone from the list' (-not ((Invoke-Ng @('list')).Out -match 'ngtest-curl2'))
    }
}
catch {
    $script:fail++
    Log ("FAIL  script error: " + $_.Exception.Message)
}
finally {
    # Always leave the machine clean: panic, stop the service (its dynamic session drops every filter).
    # Only our own service: never panic or kill one that was running before the test.
    if ($svcProc -and -not $svcProc.HasExited) {
        try { [void](Invoke-Ng @('panic')) } catch { }
        Stop-Process -Id $svcProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($server) { Stop-Job $server -ErrorAction SilentlyContinue; Remove-Job $server -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Log "CLEANUP done (service stopped, test folder removed)"
    Log ("E2E RESULT: PASS {0}  FAIL {1}" -f $script:pass, $script:fail)
}
if ($script:fail -gt 0) { exit 1 }
