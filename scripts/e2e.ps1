<#
.SYNOPSIS
  End-to-end test of netgate on THIS machine. Needs an elevated PowerShell. Writes a report file.
.DESCRIPTION
  Safe by construction:
    * it makes rules only for private COPIES of curl.exe and of the netprobe test helper (paths under
      %TEMP%\netgate-e2e). The one exception: each program named in -KeepAllowed gets an allow rule,
      kept in this test's private config;
    * requests go to tiny echo/HTTP servers on 127.0.0.1 and ::1, so no internet is needed. Two
      exceptions: -Internet adds outbound checks against https://github.com (curl copy, with the
      system curl as control), and -IncludeAllowList tries connections to 192.0.2.1 (a documentation
      address nobody has);
    * the service runs in a dynamic WFP session: stopping it (done in 'finally') removes every filter;
    * the allow-list phase can cut the machine's network for up to about a minute, so it only runs with
      -IncludeAllowList. -KeepAllowed names programs that get an allow rule (in this test's private
      config; each must be an .exe) for that phase, so that they keep their connection: CI passes the
      runner's own agent.
      With -Internet the phase also checks that an allow rule for the curl copy lets it reach
      github.com while the system curl cannot. The fixed DNS, DHCP-request and ICMPv6 permits are
      checked with attempts towards documentation addresses (and ff02::1 for ping); what this
      machine cannot show is reported as NOT TESTABLE.
  If the window is closed or the script is killed half way, 'finally' does not run: end the leftover
  netgate-service.exe by hand (its filters go with it) before the next run.
  Build first:  cargo build --release --workspace ; cargo build --release -p netgate --example netprobe
  The report is written to <repo>\target\e2e\report.txt.
#>
[CmdletBinding()]
param(
    [string]$BinDir = '',
    [switch]$IncludeAllowList,
    [string[]]$KeepAllowed = @(),
    [switch]$Internet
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
$probeBuilt = Join-Path $BinDir 'examples\netprobe.exe'
$port = Get-Random -Minimum 20000 -Maximum 40000
$url = "http://127.0.0.1:$port/"
$svcProc = $null
$server = $null
$script:helpers = New-Object System.Collections.ArrayList

# The temp folder may be given in 8.3 form (C:\Users\RUNNER~1\... on hosted runners), which netgate
# refuses in a rule: use the long name.
function Get-LongPath([string]$path) {
    if ($path -notmatch '~') { return $path }
    $sig = '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathNameW(string s, System.Text.StringBuilder b, uint n);'
    $type = Add-Type -MemberDefinition $sig -Name 'LongPath' -Namespace 'NetgateE2E' -PassThru
    $buf = New-Object System.Text.StringBuilder 1024
    $n = $type::GetLongPathNameW($path, $buf, 1024)
    if ($n -gt 0 -and $n -lt 1024) { return $buf.ToString() }
    return $path
}

function Try-Curl([string]$exe, [string]$u, [int]$seconds = 4) {
    $o = & $exe -s -o NUL -w '%{http_code}' --max-time $seconds $u 2>$null
    return ($o -eq '200')
}

# --- netprobe: exit 0 = echo received, 3 = denied locally, 4 = no answer, 5 = other failure ---
function Invoke-Probe([string]$exe, [string]$kind, [string]$ip, [int]$toPort) {
    $global:LASTEXITCODE = -1
    try { $o = & $exe $kind $ip $toPort 2>&1 | Out-String }
    catch { return [pscustomobject]@{ Code = -1; Out = $_.Exception.Message } }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $o.Trim() }
}
function Assert-Reach([string]$name, [string]$exe, [string]$kind, [string]$ip, [int]$toPort) {
    $r = Invoke-Probe $exe $kind $ip $toPort
    Check $name ($r.Code -eq 0) ("$kind $ip $toPort exit {0}: {1}" -f $r.Code, $r.Out)
}
# Outbound: the ruled copy is denied or gets no answer, AND the copy without rules reaches the very
# same server while the rule is in force (so a dead server cannot pass for a block).
function Assert-Blocked([string]$name, [string]$exe, [string]$kind, [string]$ip, [int]$toPort) {
    $r = Invoke-Probe $exe $kind $ip $toPort
    Check $name ($r.Code -eq 3 -or $r.Code -eq 4) ("$kind $ip $toPort exit {0}: {1}" -f $r.Code, $r.Out)
    Assert-Reach "$name - control: the unruled copy reaches that server" $script:srvExe $kind $ip $toPort
}
# Inbound: the unruled client cannot reach the listening copy, that copy is still running, AND the same
# client reaches the unruled server on the same address.
function Assert-Unreached([string]$name, $listener, [string]$kind, [string]$ip, [int]$toPort) {
    $r = Invoke-Probe $script:srvExe $kind $ip $toPort
    $ok = ($r.Code -eq 3 -or $r.Code -eq 4 -or $r.Code -eq 5) -and -not $listener.HasExited
    Check $name $ok ("$kind $ip $toPort exit {0}, listener exited {1}: {2}" -f $r.Code, $listener.HasExited, $r.Out)
    Assert-Reach "$name - control: the same client reaches the unruled server" $script:srvExe $kind $ip $script:base
}

# --- fixed permits of allow-list mode, towards addresses nobody has ---
# A blocked UDP datagram looks like an unanswered one to netprobe, so the proof is in the events:
# the control (the same copy, a port without a permit) is dropped for want of a rule, the permitted
# port is not. Over IPv6 a machine without a route fails before WFP sees the attempt (exit 5).
function Assert-Permitted([string]$name, [string]$exe, [string]$kind, [string]$ip, [int]$toPort, [bool]$mustWork) {
    $proto = if ($kind -eq 'udp') { 17 } else { 6 }
    $mark = Start-Watch
    $r = Invoke-Probe $exe $kind $ip $toPort
    # Tried second: once its drop has arrived, a drop of the first attempt would have too.
    $c = Invoke-Probe $exe $kind $ip 9
    if (-not $mustWork -and $c.Code -ne 3 -and $c.Code -ne 4) {
        Info ("NOT TESTABLE here: $name (the control $kind $ip 9 never gets out: exit {0}: {1})" -f $c.Code, $c.Out)
        return
    }
    Assert-Attributed "$name - control ($kind to $ip port 9)" $mark $exe $proto $ip 9 'no rule'
    Check $name ($r.Code -eq 4 -or $r.Code -eq 5) ("$kind $ip $toPort exit {0}: {1}" -f $r.Code, $r.Out)
    $file = [regex]::Escape('netgate-e2e\' + (Split-Path -Leaf $exe))
    $re = "\sDrop\s.*-> $([regex]::Escape($ip)):$toPort\s.*$file\s*$"
    $drops = @(Get-EventLines $mark | Where-Object { $_ -match $re })
    Check "events: $name - nothing to port $toPort was dropped" (-not $drops.Count) ($drops -join ' | ')
}
# One echo request. Sent = it left this machine (answered or not); a blocked or unroutable one did not.
function Invoke-Ping([string]$ip) {
    $o = (& (Join-Path $env:SystemRoot 'System32\ping.exe') -n 1 -w 1000 $ip 2>&1 | Out-String)
    $sent = ($o -match 'Reply from|Request timed out') -and -not ($o -match 'General failure|transmit failed')
    return [pscustomobject]@{ Sent = $sent; Out = (($o -split "`r?`n" | Where-Object { $_.Trim() }) -join ' | ') }
}

function Start-Echo([string]$exe, [string]$ip, [int[]]$ports) {
    $a = @('serve', $ip) + @($ports | ForEach-Object { "$_" })
    $proc = Start-Process -FilePath $exe -ArgumentList $a -WindowStyle Hidden -PassThru
    [void]$script:helpers.Add($proc)
    return $proc
}
function Test-Echo([string]$ip, [int[]]$ports) {
    foreach ($one in $ports) {
        foreach ($kind in 'tcp', 'udp') {
            if ((Invoke-Probe $script:srvExe $kind $ip $one).Code -ne 0) { return $false }
        }
    }
    return $true
}
function Stop-Echo {
    foreach ($proc in $script:helpers) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        [void]$proc.WaitForExit(3000)
    }
    $script:helpers.Clear()
}

function Add-NgRule([string]$name, [string[]]$a) {
    $r = Invoke-Ng (@('add') + $a)
    $id = if ($r.Code -eq 0 -and $r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
    Check "add rule: $name" ($id -ne '0') $r.Out
    Start-Sleep -Milliseconds 500
    return $id
}
function Remove-NgRule([string]$id) {
    $r = Invoke-Ng @('remove', $id)
    Check "remove rule $id" ($r.Code -eq 0) $r.Out
    Start-Sleep -Milliseconds 500
}

# --- who dropped it: 'netgate events' and 'netgate stats' ---
function Get-EventLines([long]$after) {
    $all = @()
    for ($i = 0; $i -lt 10; $i++) {
        $r = Invoke-Ng @('events', "$after")
        if ($r.Code -ne 0) { break }
        $lines = @($r.Out -split "`r?`n" | Where-Object { $_ -match '^\s*\d+\s' })
        if (-not $lines.Count) { break }
        $all += $lines
        $after = [long](($lines[-1].Trim() -split '\s+')[0])
        if ($lines.Count -lt 500) { break }
    }
    return $all
}
# Call before an attempt: clears the statistics and returns the number of the newest event so far.
function Start-Watch {
    [void](Invoke-Ng @('stats', 'clear'))
    $l = @(Get-EventLines 0)
    if ($l.Count) { return [long](($l[-1].Trim() -split '\s+')[0]) }
    return [long]0
}
# A Drop event newer than $mark for this copy, with this protocol number, peer ('' = any address,
# 0 = any port) and cause ('rule N' or 'no rule').
function Assert-Attributed([string]$name, [long]$mark, [string]$exe, [int]$proto, [string]$ip, [int]$toPort, [string]$cause) {
    $file = [regex]::Escape('netgate-e2e\' + (Split-Path -Leaf $exe))
    $ipRe = if ($ip) { [regex]::Escape($ip) } else { '\S+' }
    $portRe = if ($toPort) { "$toPort" } else { '\d+' }
    $re = "^\s*\d+\s+Drop\s+\d+\s+proto $proto\s+-> ${ipRe}:$portRe\s+\($cause\)\s+.*$file\s*$"
    $seen = @()
    $hit = $null
    for ($i = 0; $i -lt 16 -and -not $hit; $i++) {
        $seen = @(Get-EventLines $mark | Where-Object { $_ -match "$file\s*$" })
        $hit = $seen | Where-Object { $_ -match $re } | Select-Object -First 1
        if (-not $hit) { Start-Sleep -Milliseconds 500 }
    }
    Check "events: $name is attributed to ($cause)" ([bool]$hit) ('drops of this copy since the attempt: ' + (($seen | Select-Object -Last 5) -join ' | '))
    if ($hit) { Info $hit.Trim() }
}
# 'stats' names no rule; its "by netgate" column says a netgate filter dropped the program's traffic.
function Assert-Counted([string]$name, [string]$exe) {
    $file = [regex]::Escape('netgate-e2e\' + (Split-Path -Leaf $exe))
    $s = Invoke-Ng @('stats')
    $line = $s.Out -split "`r?`n" | Where-Object { $_ -match "$file\s*$" } | Select-Object -First 1
    $ok = [bool]($line -and $line -match '^\s*\d+\s+(\d+)\s+\d+\s' -and [long]$Matches[1] -ge 1)
    Check "stats: $name is counted as blocked by netgate" $ok $s.Out
}

try {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $work = Get-LongPath $work
    $copy = Join-Path $work 'ngtest-curl.exe'
    # Second copy for the slow expiry test, so it can run while other tests use $copy.
    $copy2 = Join-Path $work 'ngtest-curl2.exe'
    # netprobe copies: the server (and unruled control client), the outbound target of rules, the
    # listening target of inbound rules and the pinned one.
    $script:srvExe = Join-Path $work 'netprobe-srv.exe'
    $probe = Join-Path $work 'ngtest-probe.exe'
    $listen = Join-Path $work 'ngtest-listen.exe'
    $pinned = Join-Path $work 'ngtest-pin.exe'
    $haveProbe = Test-Path -LiteralPath $probeBuilt
    Check 'netprobe helper is built (cargo build --release -p netgate --example netprobe)' $haveProbe $probeBuilt
    if ($haveProbe) {
        foreach ($t in $script:srvExe, $probe, $listen, $pinned) { Copy-Item -LiteralPath $probeBuilt -Destination $t -Force }
    }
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
    [void](Invoke-Ng @('add', '--exe', $copy, '--out'))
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
    Info ("last events after a blocked attempt: " + (($ev.Out -split "`r?`n" | Select-Object -Last 5) -join ' | '))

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

    # --- netprobe sections: UDP, IPv6, scopes, inbound, groups, pins ---
    $ready = $false
    if ($haveProbe) {
        # Random ports can fall into a range Windows has reserved: try other ones then.
        for ($n = 0; $n -lt 5 -and -not $ready; $n++) {
            Stop-Echo
            $script:base = Get-Random -Minimum 41000 -Maximum 47000
            $inA = $base + 10
            $inB = $base + 11
            $in6 = $base + 12
            [void](Start-Echo $script:srvExe '127.0.0.1' @($base, ($base + 1), ($base + 2), ($base + 3), ($base + 4)))
            [void](Start-Echo $script:srvExe '::1' @($base))
            $lis4 = Start-Echo $listen '127.0.0.1' @($inA, $inB)
            $lis6 = Start-Echo $listen '::1' @($in6)
            Start-Sleep -Milliseconds 800
            $ready = (Test-Echo '127.0.0.1' @($base, ($base + 1), ($base + 2), ($base + 3), ($base + 4), $inA, $inB)) -and (Test-Echo '::1' @($base, $in6))
        }
        Check 'baseline: echo servers answer TCP and UDP on 127.0.0.1 and ::1 (including the listening copy)' $ready "last base port $base"
    }
    if ($ready) {
        Info "netprobe servers: ports $base-$($base + 4) (127.0.0.1), $base (::1); listening copy: $inA, $inB (127.0.0.1), $in6 (::1)"
        $lo4 = '127.0.0.1'
        $lo6 = '::1'
        foreach ($kind in 'tcp', 'udp') {
            foreach ($ip in $lo4, $lo6) {
                Assert-Reach "baseline: probe copy reaches the server ($kind $ip)" $probe $kind $ip $base
                Assert-Reach "baseline: listening copy reaches the server ($kind $ip)" $listen $kind $ip $base
            }
        }

        # --- outbound block, IPv4 and IPv6, TCP and UDP, with attribution ---
        $id = Add-NgRule 'outbound block of the probe copy' @('--exe', $probe, '--out')
        $mark = Start-Watch
        Assert-Blocked 'outbound rule blocks UDP over IPv4' $probe 'udp' $lo4 $base
        Assert-Blocked 'outbound rule blocks TCP over IPv4' $probe 'tcp' $lo4 $base
        Assert-Blocked 'outbound rule blocks UDP over IPv6 (::1)' $probe 'udp' $lo6 $base
        Assert-Blocked 'outbound rule blocks TCP over IPv6 (::1)' $probe 'tcp' $lo6 $base
        Assert-Attributed 'blocked UDP over IPv4' $mark $probe 17 $lo4 $base "rule $id"
        Assert-Attributed 'blocked TCP over IPv4' $mark $probe 6 $lo4 $base "rule $id"
        Assert-Attributed 'blocked UDP over IPv6' $mark $probe 17 $lo6 $base "rule $id"
        Assert-Attributed 'blocked TCP over IPv6' $mark $probe 6 $lo6 $base "rule $id"
        Assert-Counted 'the blocked probe copy' $probe
        Remove-NgRule $id
        foreach ($kind in 'tcp', 'udp') {
            foreach ($ip in $lo4, $lo6) { Assert-Reach "after remove: probe copy reaches the server again ($kind $ip)" $probe $kind $ip $base }
        }

        # --- an address of one family leaves the other family alone ---
        foreach ($pair in @(@($lo6, $lo4), @($lo4, $lo6))) {
            $hit = $pair[0]
            $miss = $pair[1]
            $id = Add-NgRule "outbound block of address $hit" @('--exe', $probe, '--out', '--addr', $hit)
            foreach ($kind in 'tcp', 'udp') {
                Assert-Blocked "address scope $hit blocks $kind to $hit" $probe $kind $hit $base
                Assert-Reach "address scope $hit leaves $kind to $miss alone" $probe $kind $miss $base
            }
            Remove-NgRule $id
        }

        # --- protocol scope ---
        foreach ($pair in @(@('udp', 'tcp'), @('tcp', 'udp'))) {
            $hit = $pair[0]
            $miss = $pair[1]
            $id = Add-NgRule "outbound block of $hit only" @('--exe', $probe, '--out', '--proto', $hit)
            foreach ($ip in $lo4, $lo6) {
                Assert-Blocked "$hit rule blocks $hit ($ip)" $probe $hit $ip $base
                Assert-Reach "$hit rule leaves $miss alone ($ip)" $probe $miss $ip $base
            }
            Remove-NgRule $id
            Assert-Reach "after remove: $hit works again" $probe $hit $lo4 $base
        }

        # --- remote port range, both ends included ---
        foreach ($kind in 'tcp', 'udp') {
            $range = "$($base + 1)-$($base + 3)"
            foreach ($off in 0, 1, 2, 3, 4) { Assert-Reach "baseline: $kind port base+$off reachable before the range rule" $probe $kind $lo4 ($base + $off) }
            $id = Add-NgRule "outbound $kind block of remote ports $range" @('--exe', $probe, '--out', '--proto', $kind, '--port', $range)
            foreach ($off in 1, 2, 3) { Assert-Blocked "$kind port range blocks base+$off (inside $range)" $probe $kind $lo4 ($base + $off) }
            foreach ($off in 0, 4) { Assert-Reach "$kind port range leaves base+$off alone (outside $range)" $probe $kind $lo4 ($base + $off) }
            Remove-NgRule $id
            Assert-Reach "after remove: $kind port inside the old range reachable" $probe $kind $lo4 ($base + 2)
        }

        # --- inbound block of a listening copy ---
        $id = Add-NgRule 'inbound block of the listening copy' @('--exe', $listen, '--in')
        $mark = Start-Watch
        Assert-Unreached 'inbound rule blocks TCP to the listening copy (127.0.0.1)' $lis4 'tcp' $lo4 $inA
        Assert-Unreached 'inbound rule blocks UDP to the listening copy (127.0.0.1)' $lis4 'udp' $lo4 $inA
        Assert-Unreached 'inbound rule blocks TCP to the listening copy (::1)' $lis6 'tcp' $lo6 $in6
        Assert-Unreached 'inbound rule blocks UDP to the listening copy (::1)' $lis6 'udp' $lo6 $in6
        Assert-Attributed 'inbound TCP to the listening copy' $mark $listen 6 $lo4 0 "rule $id"
        Assert-Attributed 'inbound UDP to the listening copy' $mark $listen 17 $lo4 0 "rule $id"
        Assert-Counted 'the listening copy' $listen
        foreach ($kind in 'tcp', 'udp') { Assert-Reach "inbound rule leaves the copy's outbound $kind alone" $listen $kind $lo4 $base }
        Remove-NgRule $id
        foreach ($kind in 'tcp', 'udp') {
            Assert-Reach "after remove: listening copy reachable ($kind 127.0.0.1)" $script:srvExe $kind $lo4 $inA
            Assert-Reach "after remove: listening copy reachable ($kind ::1)" $script:srvExe $kind $lo6 $in6
        }
        $id = Add-NgRule 'outbound block of the listening copy' @('--exe', $listen, '--out')
        Assert-Blocked 'outbound rule on the listening copy blocks what it connects to' $listen 'tcp' $lo4 $base
        Assert-Reach 'outbound rule leaves inbound TCP to that copy alone' $script:srvExe 'tcp' $lo4 $inA
        Remove-NgRule $id

        # --- inbound with a local port (the port the copy listens on) ---
        foreach ($pair in @(@('tcp', 'udp'), @('udp', 'tcp'))) {
            $hit = $pair[0]
            $miss = $pair[1]
            $id = Add-NgRule "inbound $hit block of local port $inA" @('--exe', $listen, '--in', '--proto', $hit, '--local-port', "$inA")
            Assert-Unreached "local-port rule blocks inbound $hit on that port" $lis4 $hit $lo4 $inA
            Assert-Reach "local-port rule leaves inbound $hit on another port alone" $script:srvExe $hit $lo4 $inB
            Assert-Reach "local-port rule for $hit leaves inbound $miss on that port alone" $script:srvExe $miss $lo4 $inA
            Remove-NgRule $id
            Assert-Reach "after remove: inbound $hit on that port works again" $script:srvExe $hit $lo4 $inA
        }

        # --- rule group off and on ---
        $id = Add-NgRule 'outbound block in group e2egroup' @('--exe', $probe, '--out', '--group', 'e2egroup')
        Assert-Blocked 'grouped rule blocks' $probe 'tcp' $lo4 $base
        $g = Invoke-Ng @('group', 'off', 'e2egroup')
        Check 'group off succeeds' ($g.Code -eq 0) $g.Out
        Start-Sleep -Milliseconds 500
        Assert-Reach 'group off: the copy reaches the server (TCP)' $probe 'tcp' $lo4 $base
        Assert-Reach 'group off: the copy reaches the server (UDP)' $probe 'udp' $lo4 $base
        $l = Invoke-Ng @('list')
        Check 'list says the rule is off because of its group' ($l.Out -match 'off now: its group is switched off') $l.Out
        $g = Invoke-Ng @('group', 'on', 'e2egroup')
        Check 'group on succeeds' ($g.Code -eq 0) $g.Out
        Start-Sleep -Milliseconds 500
        $mark = Start-Watch
        Assert-Blocked 'group on: blocked again (TCP)' $probe 'tcp' $lo4 $base
        Assert-Blocked 'group on: blocked again (UDP)' $probe 'udp' $lo4 $base
        Assert-Attributed 'the re-installed grouped rule' $mark $probe 6 $lo4 $base "rule $id"
        $g = Invoke-Ng @('group', 'remove', 'e2egroup', '--yes')
        Check 'group remove succeeds' ($g.Code -eq 0) $g.Out
        Start-Sleep -Milliseconds 500
        Assert-Reach 'after group remove the copy reaches the server' $probe 'tcp' $lo4 $base

        # --- pinned block rule, then the file changes ---
        Assert-Reach 'baseline: copy to be pinned reaches the server' $pinned 'tcp' $lo4 $base
        $before = (Get-FileHash -LiteralPath $pinned -Algorithm SHA256).Hash.ToLowerInvariant()
        $r = Invoke-Ng @('add', '--exe', $pinned, '--out', '--pin')
        $id = if ($r.Code -eq 0 -and $r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
        Check 'add pinned block rule, pinned to the digest of the file' ($id -ne '0' -and $r.Out -match "pinned to $before") $r.Out
        Start-Sleep -Milliseconds 500
        Assert-Blocked 'pinned block rule blocks' $pinned 'tcp' $lo4 $base
        $l = Invoke-Ng @('list')
        Check 'list reports no change before the file is touched' (-not ($l.Out -match 'the program CHANGED')) $l.Out
        # Bytes after the end of an executable change its digest and leave it runnable.
        $stream = [IO.File]::Open($pinned, [IO.FileMode]::Append)
        try { $stream.Write([byte[]](1, 2, 3, 4), 0, 4) } finally { $stream.Dispose() }
        $after = (Get-FileHash -LiteralPath $pinned -Algorithm SHA256).Hash.ToLowerInvariant()
        Check 'the pinned file really has other content now' ($after -ne $before) $after
        $said = $false
        for ($i = 0; $i -lt 30 -and -not $said; $i++) {
            Start-Sleep -Seconds 1
            $l = Invoke-Ng @('list')
            $said = $l.Out -match "the program CHANGED, it is now $after"
        }
        Check 'list reports that the pinned program changed, with the new digest' $said $l.Out
        $mark = Start-Watch
        Assert-Blocked 'pinned block rule still blocks the changed file' $pinned 'tcp' $lo4 $base
        Assert-Attributed 'the changed pinned program' $mark $pinned 6 $lo4 $base "rule $id"
        $r = Invoke-Ng @('pin', $id, $after)
        Check 'pin accepts the new content' ($r.Code -eq 0) $r.Out
        # Longer than a round of the pin watch: a pin that did not stick would be reported again.
        Start-Sleep -Seconds 8
        $l = Invoke-Ng @('list')
        Check 'after pin the change is no longer reported' ($l.Code -eq 0 -and -not ($l.Out -match 'the program CHANGED')) $l.Out
        Remove-NgRule $id
        Assert-Reach 'after remove: the changed copy runs and reaches the server' $pinned 'tcp' $lo4 $base
    }

    # --- a real non-loopback destination (opt-in) ---
    if ($Internet) {
        $site = 'https://github.com'
        $sysCurl = Join-Path $env:SystemRoot 'System32\curl.exe'
        Check 'internet baseline: curl copy reaches https://github.com' (Try-Curl $copy $site 20)
        $id = Add-NgRule 'outbound block of the curl copy (internet)' @('--exe', $copy, '--out')
        $mark = Start-Watch
        Check 'internet: blocked curl copy can NOT reach https://github.com' (-not (Try-Curl $copy $site 20))
        Check 'internet control: system curl still reaches https://github.com' (Try-Curl $sysCurl $site 20)
        Assert-Attributed 'the blocked connection to port 443' $mark $copy 6 '' 443 "rule $id"
        Assert-Counted 'the blocked curl copy' $copy
        Remove-NgRule $id
        Check 'internet: after remove the curl copy reaches https://github.com again' (Try-Curl $copy $site 20)
    }
    else {
        Info 'internet check skipped (pass -Internet to run it)'
    }

    # --- refusals ---
    $m = Invoke-Ng @('mode', 'allow_list')
    Check 'allow_list without --yes is refused locally (exit 2)' ($m.Code -eq 2) $m.Out

    # --- allow-list (opt-in: can cut the network for up to about a minute) ---
    if ($IncludeAllowList) {
        # Loopback is a fixed permit in allow-list mode, so "no rule" can only be seen towards another
        # machine. 192.0.2.1 never answers: what tells a block apart is "denied at once" (exit 3).
        $far = '192.0.2.1'
        if ($haveProbe) {
            $r = Invoke-Probe $probe 'tcp' $far 9
            Check 'block-list control: a connection to 192.0.2.1 is not denied locally' ($r.Code -eq 4 -or $r.Code -eq 5) ("exit {0}: {1}" -f $r.Code, $r.Out)
        }
        $allowIds = @()
        $allowed = @($KeepAllowed | Where-Object { $_ })
        if ($Internet) { $allowed += $copy }
        foreach ($exe in $allowed) {
            $allowIds += Add-NgRule "allow for $(Split-Path -Leaf $exe)" @('--exe', $exe, '--out', '--allow')
        }
        Info 'ALLOW-LIST PHASE: the network may drop for up to about a minute'
        $a = Invoke-Ng @('mode', 'allow_list', '--yes')
        Check 'enter allow-list mode' ($a.Code -eq 0) $a.Out
        Start-Sleep -Milliseconds 800
        Check 'allow-list: loopback still works for the not-allowed copy (fixed permit)' (Try-Curl $copy $url)
        $st = Invoke-Ng @('status')
        Check 'status shows a pending confirmation' ($st.Out -match 'confirmation pending') $st.Out
        if ($haveProbe) {
            $mark = Start-Watch
            $r = Invoke-Probe $probe 'tcp' $far 9
            Check 'allow-list: a connection of a copy without an allow rule is denied' ($r.Code -eq 3) ("exit {0}: {1}" -f $r.Code, $r.Out)
            Assert-Attributed 'the connection dropped for want of a rule' $mark $probe 6 $far 9 'no rule'
            Assert-Counted 'the copy without a rule' $probe
        }
        else { Check 'allow-list attribution could run (netprobe helper)' $false $probeBuilt }
        if ($Internet) {
            $site = 'https://github.com'
            Check 'allow-list: the curl copy with an allow rule reaches https://github.com' (Try-Curl $copy $site 15)
            Check 'allow-list control: the system curl, without a rule, can NOT reach https://github.com' (-not (Try-Curl (Join-Path $env:SystemRoot 'System32\curl.exe') $site 8))
        }
        $b = Invoke-Ng @('mode', 'block_list')
        Check 'leave allow-list (block_list)' ($b.Code -eq 0) $b.Out
        Start-Sleep -Milliseconds 500
        # The mode alone proves nothing: the filters must be gone (loopback would pass either way).
        if ($haveProbe) {
            $r = Invoke-Probe $probe 'tcp' $far 9
            Check 'after leaving allow-list a connection to 192.0.2.1 is not denied locally' ($r.Code -eq 4 -or $r.Code -eq 5) ("exit {0}: {1}" -f $r.Code, $r.Out)
        }
        # What ping can send before block-all: the later comparison needs it.
        $icmp4 = (Invoke-Ping $far).Sent
        $icmp6 = @('2001:db8::1', 'ff02::1') | Where-Object { (Invoke-Ping $_).Sent } | Select-Object -First 1
        # Auto-revert: enter again and do NOT confirm; the service must revert within ~65 s.
        $a = Invoke-Ng @('mode', 'allow_list', '--yes')
        Check 're-enter allow-list for the auto-revert test' ($a.Code -eq 0) $a.Out
        $revert = [Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds 800
        # The fixed permits, checked while the confirmation is still pending. Inbound DHCP needs
        # another machine and is not checked.
        if ($haveProbe) {
            Assert-Permitted 'allow-list: DNS over UDP/IPv4 is permitted' $probe 'udp' $far 53 $true
            Assert-Permitted 'allow-list: DNS over TCP/IPv4 is permitted' $probe 'tcp' $far 53 $true
            Assert-Permitted 'allow-list: DHCPv4 requests (UDP to port 67) are permitted' $probe 'udp' $far 67 $true
            $far6 = '2001:db8::1'
            Assert-Permitted 'allow-list: DNS over UDP/IPv6 is permitted' $probe 'udp' $far6 53 $false
            Assert-Permitted 'allow-list: DNS over TCP/IPv6 is permitted' $probe 'tcp' $far6 53 $false
            Assert-Permitted 'allow-list: DHCPv6 requests (UDP to port 547) are permitted' $probe 'udp' $far6 547 $false
        }
        $p4 = Invoke-Ping $far
        if ($icmp4 -and -not $p4.Sent -and $icmp6) {
            $p6 = Invoke-Ping $icmp6
            Check "allow-list: ICMPv6 echo to $icmp6 is permitted while ICMPv4 is not" $p6.Sent $p6.Out
        }
        else { Info ("NOT TESTABLE here: ICMPv6 permit (ICMPv4 sent before: $icmp4, ICMPv4 in allow-list: {0}, ICMPv6 target: '$icmp6')" -f $p4.Out) }
        $st = Invoke-Ng @('status')
        Check 'the fixed permits were checked while allow-list mode was still on' ($st.Out -match 'confirmation pending') $st.Out
        Info 'not confirming: waiting for the automatic revert...'
        $left = 66 - [int]$revert.Elapsed.TotalSeconds
        if ($left -gt 0) { Start-Sleep -Seconds $left }
        $st = Invoke-Ng @('status')
        Check 'unconfirmed allow-list reverted to BlockList by itself' ($st.Out -match 'BlockList') $st.Out
        if ($haveProbe) {
            $r = Invoke-Probe $probe 'tcp' $far 9
            Check 'after the automatic revert a connection to 192.0.2.1 is not denied locally' ($r.Code -eq 4 -or $r.Code -eq 5) ("exit {0}: {1}" -f $r.Code, $r.Out)
        }
        foreach ($id in $allowIds) { Remove-NgRule $id }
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
    Stop-Echo
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Log "CLEANUP done (service stopped, test folder removed)"
    Log ("E2E RESULT: PASS {0}  FAIL {1}" -f $script:pass, $script:fail)
}
if ($script:fail -gt 0) { exit 1 }
# Explicit: the last native command (often a blocked probe) must not become the script's exit code.
exit 0
