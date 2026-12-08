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
      machine cannot show is reported as NOT TESTABLE. Nothing is confirmed in this phase, so the
      service returns to block_list by itself even when the script is gone;
    * -IncludeConfirmedAllowList (off by default; needs -IncludeAllowList; meant for a throwaway
      machine such as the CI runner) adds a CONFIRMED allow-list part (one to two minutes) for allow
      rules with a scope, a schedule or a pin. Only this script returns the machine to block_list:
      if it is killed or hangs there, the network stays limited until you run
      'netgate mode block_list' or end netgate-service.exe;
    * -IncludeBlocklist (off by default) loads address lists, which block for EVERY application on
      this machine while they are tested: documentation addresses, and with -Internet also 1.1.1.1
      and 1.0.0.1;
    * -IncludeServiceAndPackage (off by default; meant for a throwaway machine such as the CI
      runner) CHANGES THE SYSTEM: it creates the services ngtest-e2e-a, -b and -c, two AppContainer
      profiles, their loopback exemptions and the folder netgate-e2e under Program Files (what the
      services run as LocalSystem: only administrators may write there), and removes them in
      'finally'. Names that exist already are left alone and the checks are reported as NOT TESTABLE.
  Checks towards other machines use documentation addresses (192.0.2.x, 198.51.100.x), which nobody
  answers: 'refused here' (exit 3) is told apart from 'left this machine, no answer' (exit 4).
  If the window is closed or the script is killed half way, 'finally' does not run: end the leftover
  netgate-service.exe by hand (its filters go with it) before the next run.
  After such a run with -IncludeServiceAndPackage also remove by hand, in an elevated PowerShell:
    sc.exe delete ngtest-e2e-a          (and -b, -c)
    CheckNetIsolation.exe LoopbackExempt -d -n=netgate-e2e-pkg-a          (and -b)
    $t = Add-Type -Name Pkg -Namespace Ng -PassThru -MemberDefinition '[DllImport("userenv.dll", CharSet = CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);'
    $t::DeleteAppContainerProfile('netgate-e2e-pkg-a')          (and -b)
    Remove-Item -Recurse "$env:ProgramFiles\netgate-e2e"
  Build first:  cargo build --release --workspace ; cargo build --release -p netgate --example netprobe
  The report is written to <repo>\target\e2e\report.txt.
#>
[CmdletBinding()]
param(
    [string]$BinDir = '',
    [switch]$IncludeAllowList,
    [switch]$IncludeConfirmedAllowList,
    [string[]]$KeepAllowed = @(),
    [switch]$Internet,
    [switch]$IncludeBlocklist,
    [switch]$IncludeServiceAndPackage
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
if ($IncludeConfirmedAllowList -and -not $IncludeAllowList) { Log 'ABORT -IncludeConfirmedAllowList needs -IncludeAllowList'; exit 3 }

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
# What -IncludeServiceAndPackage created, so that 'finally' removes exactly that.
$script:services = New-Object System.Collections.ArrayList
$script:profiles = New-Object System.Collections.ArrayList
$script:svcDirMade = ''
# What the test services run and write. LocalSystem executes it, so it must not lie under %TEMP%:
# a folder under Program Files inherits "only administrators write", and cannot be renamed away.
$programs = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$svcDir = Join-Path $programs 'netgate-e2e'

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
function Invoke-Ping([string]$ip, [string]$exe = (Join-Path $env:SystemRoot 'System32\ping.exe')) {
    $o = (& $exe -n 1 -w 1000 $ip 2>&1 | Out-String)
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

# --- many probes at once ---
# Want: 'ok' (0, echo received), 'blocked' (3 or 4: a server listens there, so it did not get
# through), 'unreached' (3, 4 or 5, for inbound), 'denied' (3: refused by this machine), 'out' (4 or
# 5: nobody answered and this machine did not refuse; only meaningful for TCP).
function Test-Want([int]$code, [string]$want) {
    switch ($want) {
        'ok' { return $code -eq 0 }
        'blocked' { return $code -eq 3 -or $code -eq 4 }
        'unreached' { return $code -eq 3 -or $code -eq 4 -or $code -eq 5 }
        'denied' { return $code -eq 3 }
        'out' { return $code -eq 4 -or $code -eq 5 }
    }
    return $false
}
function Get-Cases([string]$exe, [string]$kind, [string[]]$ips, [int]$toPort, [string]$want, [string]$from = '') {
    foreach ($ip in $ips) {
        [pscustomobject]@{ Exe = $exe; Kind = $kind; Ip = $ip; Port = $toPort; Want = $want; From = $from }
    }
}
# All cases are started together, so that the 3 s waits of unanswered ones overlap.
function Assert-Probes([string]$name, [object[]]$cases) {
    $procs = @(foreach ($c in $cases) {
            $a = @($c.Kind, $c.Ip, "$($c.Port)")
            if ($c.From) { $a += $c.From }
            $proc = Start-Process -FilePath $c.Exe -ArgumentList $a -WindowStyle Hidden -PassThru
            # Without the handle taken now, the exit code of a process that already ended can be lost.
            if ($proc) { $null = $proc.Handle }
            [pscustomobject]@{ Case = $c; Proc = $proc }
        })
    foreach ($one in $procs) {
        $c = $one.Case
        $code = -1
        if ($one.Proc -and $one.Proc.WaitForExit(15000)) { $code = $one.Proc.ExitCode }
        elseif ($one.Proc) { Stop-Process -Id $one.Proc.Id -Force -ErrorAction SilentlyContinue }
        $from = if ($c.From) { " from $($c.From)" } else { '' }
        $label = "$name - $(Split-Path -Leaf $c.Exe) $($c.Kind) $($c.Ip):$($c.Port)$from is $($c.Want)"
        Check $label (Test-Want $code $c.Want) "exit $code"
    }
}
function Invoke-Icmp([string]$exe, [string]$ip) {
    $global:LASTEXITCODE = -1
    try { $o = & $exe icmp $ip 2>&1 | Out-String }
    catch { return [pscustomobject]@{ Code = -1; Out = $_.Exception.Message } }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $o.Trim() }
}
# No drop of this copy towards that port. Only after a LATER drop has been seen (Assert-Attributed):
# events arrive in order (D26), so a drop of the earlier attempt would be there too. Port 0 = any.
function Assert-NotDropped([string]$name, [long]$mark, [string]$exe, [string]$ip, [int]$toPort) {
    $file = [regex]::Escape('netgate-e2e\' + (Split-Path -Leaf $exe))
    $portRe = if ($toPort) { "$toPort" } else { '\d+' }
    $re = "\sDrop\s.*-> $([regex]::Escape($ip)):$portRe\s.*$file\s*$"
    $drops = @(Get-EventLines $mark | Where-Object { $_ -match $re })
    Check "events: $name - nothing to ${ip}:$toPort was dropped" (-not $drops.Count) ($drops -join ' | ')
}

# --- blocklists ---
function Add-NgList([string]$list, [string]$path) {
    $view = Invoke-Ng @('blocklist', 'update', $list, $path)
    $sha = if ($view.Out -match 'SHA-256: ([0-9a-f]{64})') { $Matches[1] } else { '0' * 64 }
    $r = Invoke-Ng @('blocklist', 'update', $list, $path, '--sha256', $sha, '--yes')
    Start-Sleep -Milliseconds 500
    return [pscustomobject]@{ View = $view; Apply = $r; Sha = $sha }
}
# The id of the (first) rule of a blocklist, '0' when 'list' shows none.
function Get-ListRuleId([string]$list) {
    $o = (Invoke-Ng @('list')).Out
    if ($o -match "(?m)^\s*(\d+)\s+block Both any application\s.*group bl\.$list\s") { return $Matches[1] }
    return '0'
}

# --- pins ---
function Wait-NgList([string]$pattern, [switch]$Gone, [int]$seconds = 30) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $l = Invoke-Ng @('list')
        if ($l.Code -eq 0 -and (($l.Out -match $pattern) -ne [bool]$Gone)) { return $true }
        if ($sw.Elapsed.TotalSeconds -ge $seconds) { Info "list after $seconds s: $($l.Out)"; return $false }
        Start-Sleep -Milliseconds 500
    }
}
# Cuts the program to $keep bytes and, with -Grow, appends four: another digest, still runnable.
# Retried, because a scanner may still hold the file right after it ran.
function Set-ProgramContent([string]$path, [long]$keep, [switch]$Grow) {
    for ($i = 0; ; $i++) {
        try {
            $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite)
            try {
                $stream.SetLength($keep)
                if ($Grow) { [void]$stream.Seek(0, [IO.SeekOrigin]::End); $stream.Write([byte[]](1, 2, 3, 4), 0, 4) }
            }
            finally { $stream.Dispose() }
            break
        }
        catch {
            if ($i -ge 10) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# --- test services and packages (-IncludeServiceAndPackage) ---
# A "service" here is cmd.exe running a script of ours. It never answers the service manager, so
# 'sc start' reports an error; only the result file counts.
function New-TestService([string]$name, [string]$sidType) {
    $file = Join-Path $svcDir "$name.cmd"
    Set-Content -LiteralPath $file -Value '@exit /b 0' -Encoding ascii
    $run = "$env:SystemRoot\System32\cmd.exe /d /c `"$file`""
    New-Service -Name $name -StartupType Manual -BinaryPathName $run -ErrorAction Stop | Out-Null
    [void]$script:services.Add($name)
    if ($sidType) {
        $o = & "$env:SystemRoot\System32\sc.exe" sidtype $name $sidType | Out-String
        Check "service $name gets SID type $sidType" ($LASTEXITCODE -eq 0) $o
    }
}
# The script of one run: each probe's exit code on its own line.
# The redirection comes first on a line: 'echo 3> file' would redirect handle 3.
function Get-ServiceScript([string]$name, [string]$exe, [string[]]$probes) {
    $lines = @('@echo off', "type nul > `"$svcDir\$name.tmp`"")
    foreach ($p in $probes) {
        $lines += "`"$exe`" $p"
        $lines += ">>`"$svcDir\$name.tmp`" echo %errorlevel%"
    }
    $lines += "move /y `"$svcDir\$name.tmp`" `"$svcDir\$name.code`" >nul"
    return $lines
}
# What the service manager has configured; whether the SID takes effect shows in what a rule blocks.
function Get-ServiceSidType([string]$name) {
    if ((& "$env:SystemRoot\System32\sc.exe" qsidtype $name | Out-String) -match 'SERVICE_SID_TYPE\s*:\s*(\w+)') { return $Matches[1] }
    return ''
}
# Each probe is "kind ip port". Returns the exit codes, nothing when the service never finished.
function Invoke-InService([string]$name, [string[]]$probes) {
    $result = Join-Path $svcDir "$name.code"
    Remove-Item -LiteralPath $result -ErrorAction SilentlyContinue
    Set-Content -LiteralPath (Join-Path $svcDir "$name.cmd") -Value (Get-ServiceScript $name $svcProbe $probes) -Encoding ascii
    $start = Start-Process -FilePath "$env:SystemRoot\System32\sc.exe" -ArgumentList 'start', $name -WindowStyle Hidden -PassThru
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $result) -and $sw.Elapsed.TotalSeconds -lt 45) { Start-Sleep -Milliseconds 200 }
    # The next start needs a stopped service.
    while ((Get-Service -Name $name).Status -ne 'Stopped' -and $sw.Elapsed.TotalSeconds -lt 90) { Start-Sleep -Milliseconds 200 }
    [void]$start.WaitForExit(35000)
    if (-not (Test-Path -LiteralPath $result)) { Info "service $name wrote no result within 45 s"; return }
    Get-Content -LiteralPath $result | ForEach-Object { [int]$_.Trim() }
}
function Invoke-InPackage([string]$name, [string[]]$probes) {
    foreach ($p in $probes) {
        try { [NetgateE2E.AppContainer]::Run($name, "`"$pkgProbe`" $p") }
        catch { Info "could not run in package ${name}: $($_.Exception.Message)"; -1 }
    }
}
function Assert-Codes([string]$name, [object[]]$codes, [string[]]$wants) {
    $ok = $codes.Count -eq $wants.Count
    for ($i = 0; $ok -and $i -lt $wants.Count; $i++) { $ok = Test-Want $codes[$i] $wants[$i] }
    Check $name $ok ("exit codes '{0}', wanted '{1}'" -f ($codes -join ' '), ($wants -join ' '))
}
# A block rule for service or package A, not for B. $run executes probes inside the named one.
function Assert-TargetRule([string]$what, [string]$nameA, [string]$nameB, [string]$exe, [scriptblock]$run) {
    $probes = "tcp 127.0.0.1 $base", "udp 127.0.0.1 $base", "tcp ::1 $base", "udp ::1 $base"
    $all = 'ok', 'ok', 'ok', 'ok'
    Assert-Codes "baseline: $what A reaches the server (TCP, UDP, IPv4, ::1)" @(& $run $nameA $probes) $all
    Assert-Codes "baseline: $what B reaches the server" @(& $run $nameB $probes[0]) 'ok'
    $id = Add-NgRule "outbound block of $what A" @("--$what", $nameA, '--out')
    $l = Invoke-Ng @('list')
    Check "list shows the $what rule" ($l.Out -match [regex]::Escape("$what $nameA")) $l.Out
    $mark = Start-Watch
    Assert-Codes "$what rule blocks A (TCP, UDP, IPv4, ::1)" @(& $run $nameA $probes) 'denied', 'blocked', 'denied', 'blocked'
    Assert-Codes "$what rule - control: B, same program, still reaches the server" @(& $run $nameB $probes[0]) 'ok'
    Assert-Reach "$what rule - control: the same program run directly reaches the server" $exe 'tcp' '127.0.0.1' $base
    # The cause must be our rule: 'not a current netgate filter' would be Windows itself.
    foreach ($ip in '127.0.0.1', '::1') {
        Assert-Attributed "$what rule, TCP to $ip" $mark $exe 6 $ip $base "rule $id"
        Assert-Attributed "$what rule, UDP to $ip" $mark $exe 17 $ip $base "rule $id"
    }
    Assert-Counted "the program of the blocked $what" $exe
    Remove-NgRule $id
    Assert-Codes "after remove: $what A reaches the server again" @(& $run $nameA $probes) $all
}
function Remove-TestObjects {
    foreach ($name in $script:services) {
        $o = & "$env:SystemRoot\System32\sc.exe" delete $name | Out-String
        Check "cleanup: test service $name deleted" ($LASTEXITCODE -eq 0) $o
    }
    $script:services.Clear()
    if ($script:svcDirMade) {
        # A service process may still be ending and hold its program.
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $script:svcDirMade); $i++) {
            Remove-Item -LiteralPath $script:svcDirMade -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $script:svcDirMade) { Start-Sleep -Milliseconds 500 }
        }
        Check "cleanup: $($script:svcDirMade) removed" (-not (Test-Path -LiteralPath $script:svcDirMade))
        $script:svcDirMade = ''
    }
    foreach ($name in $script:profiles) {
        [void](& "$env:SystemRoot\System32\CheckNetIsolation.exe" LoopbackExempt -d "-n=$name" | Out-String)
        $hr = [NetgateE2E.AppContainer]::Delete($name)
        Check "cleanup: AppContainer profile $name deleted" ($hr -eq 0) ('HRESULT 0x{0:X8}' -f $hr)
    }
    $script:profiles.Clear()
}
# Runs a command line inside the AppContainer of a name: netgate derives the package SID from the
# name alone, so such a process carries exactly the SID of a --package rule.
$appContainerSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace NetgateE2E {
    public static class AppContainer {
        [StructLayout(LayoutKind.Sequential)]
        struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        struct SecurityCapabilities { public IntPtr AppContainerSid; public IntPtr Capabilities; public uint Count; public uint Reserved; }
        [StructLayout(LayoutKind.Sequential)]
        struct StartupInfo {
            public int cb; public IntPtr reserved, desktop, title;
            public int x, y, xSize, ySize, xChars, yChars, fill, flags;
            public short showWindow, reserved2Size; public IntPtr reserved2, stdIn, stdOut, stdErr;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct StartupInfoEx { public StartupInfo Info; public IntPtr Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        struct ProcessInformation { public IntPtr Process, Thread; public int ProcessId, ThreadId; }

        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr capabilities, int count, out IntPtr sid);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        static extern int DeleteAppContainerProfile(string name);
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
        [DllImport("advapi32.dll")]
        static extern IntPtr FreeSid(IntPtr sid);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool ConvertStringSidToSidW(string text, out IntPtr sid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr token, int kind, out int value, int length, out int needed);
        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")]
        static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateProcessW(string application, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes,
            bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfoEx startup, out ProcessInformation process);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeProcess(IntPtr process, out uint code);
        [DllImport("kernel32.dll")]
        static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        const uint CreateSuspended = 0x4, ExtendedStartupInfo = 0x80000, CreateNoWindow = 0x08000000;
        const int SecurityCapabilitiesAttribute = 0x20009;
        const int TokenIsAppContainer = 29;

        static Exception Failed(string what) {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, what + " failed with " + code);
        }

        // HRESULT; 0x800700B7 = a profile of that name exists already.
        public static int Create(string name) {
            IntPtr sid;
            int hr = CreateAppContainerProfile(name, name, "netgate end-to-end test", IntPtr.Zero, 0, out sid);
            if (hr == 0) FreeSid(sid);
            return hr;
        }

        public static int Delete(string name) { return DeleteAppContainerProfile(name); }

        public static int Run(string name, string commandLine) {
            IntPtr package = IntPtr.Zero, capabilities = IntPtr.Zero, security = IntPtr.Zero, list = IntPtr.Zero;
            // internetClient and privateNetworkClientServer
            string[] wanted = { "S-1-15-3-1", "S-1-15-3-3" };
            IntPtr[] sids = new IntPtr[wanted.Length];
            bool listReady = false;
            ProcessInformation made = new ProcessInformation();
            try {
                int hr = DeriveAppContainerSidFromAppContainerName(name, out package);
                if (hr != 0) throw new Win32Exception(hr, "DeriveAppContainerSidFromAppContainerName failed");
                int step = Marshal.SizeOf(typeof(SidAndAttributes));
                capabilities = Marshal.AllocHGlobal(step * wanted.Length);
                for (int i = 0; i < wanted.Length; i++) {
                    if (!ConvertStringSidToSidW(wanted[i], out sids[i])) throw Failed("ConvertStringSidToSid");
                    SidAndAttributes entry = new SidAndAttributes { Sid = sids[i], Attributes = 4 /* enabled */ };
                    Marshal.StructureToPtr(entry, IntPtr.Add(capabilities, i * step), false);
                }
                SecurityCapabilities value = new SecurityCapabilities { AppContainerSid = package, Capabilities = capabilities, Count = (uint)wanted.Length };
                security = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
                Marshal.StructureToPtr(value, security, false);
                IntPtr size = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                list = Marshal.AllocHGlobal(size);
                if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) throw Failed("InitializeProcThreadAttributeList");
                listReady = true;
                if (!UpdateProcThreadAttribute(list, 0, (IntPtr)SecurityCapabilitiesAttribute, security,
                        (IntPtr)Marshal.SizeOf(typeof(SecurityCapabilities)), IntPtr.Zero, IntPtr.Zero))
                    throw Failed("UpdateProcThreadAttribute");
                StartupInfoEx startup = new StartupInfoEx();
                startup.Info.cb = Marshal.SizeOf(typeof(StartupInfoEx));
                startup.Attributes = list;
                if (!CreateProcessW(null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false,
                        CreateSuspended | ExtendedStartupInfo | CreateNoWindow, IntPtr.Zero, Environment.SystemDirectory, ref startup, out made))
                    throw Failed("CreateProcess");
                IntPtr token;
                if (!OpenProcessToken(made.Process, 0x8 /* query */, out token)) throw Failed("OpenProcessToken");
                int contained, needed;
                bool asked = GetTokenInformation(token, TokenIsAppContainer, out contained, 4, out needed);
                CloseHandle(token);
                if (!asked || contained != 1) throw new InvalidOperationException("the process is not in an AppContainer");
                if (ResumeThread(made.Thread) == uint.MaxValue) throw Failed("ResumeThread");
                if (WaitForSingleObject(made.Process, 15000) != 0) throw new TimeoutException("the process did not end within 15 s");
                uint code;
                if (!GetExitCodeProcess(made.Process, out code)) throw Failed("GetExitCodeProcess");
                return unchecked((int)code);
            }
            finally {
                if (made.Process != IntPtr.Zero) {
                    // Harmless when it has ended; otherwise no suspended or hung process stays behind.
                    TerminateProcess(made.Process, 1);
                    CloseHandle(made.Thread);
                    CloseHandle(made.Process);
                }
                if (listReady) DeleteProcThreadAttributeList(list);
                if (list != IntPtr.Zero) Marshal.FreeHGlobal(list);
                if (security != IntPtr.Zero) Marshal.FreeHGlobal(security);
                if (capabilities != IntPtr.Zero) Marshal.FreeHGlobal(capabilities);
                foreach (IntPtr sid in sids) { if (sid != IntPtr.Zero) LocalFree(sid); }
                if (package != IntPtr.Zero) FreeSid(package);
            }
        }
    }
}
'@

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
        # Further private copies: two for schedules, two for scheduled allow rules, a pinned allow
        # rule and its unpinned control, the program run by the test services and the packages.
        $schedEnds = Join-Path $work 'ngtest-sched-end.exe'
        $schedBegins = Join-Path $work 'ngtest-sched-begin.exe'
        $dayIn = Join-Path $work 'ngtest-day-in.exe'
        $dayOut = Join-Path $work 'ngtest-day-out.exe'
        $allowPin = Join-Path $work 'ngtest-allowpin.exe'
        $allowCtl = Join-Path $work 'ngtest-allowctl.exe'
        # Copied into its folder only when the test services are created.
        $svcProbe = Join-Path $svcDir 'ngtest-svcprobe.exe'
        $allowSrc = Join-Path $work 'ngtest-allowsrc.exe'
        $pkgProbe = Join-Path $work 'ngtest-pkgprobe.exe'
        foreach ($t in $schedEnds, $schedBegins, $dayIn, $dayOut, $allowPin, $allowCtl, $allowSrc, $pkgProbe) {
            Copy-Item -LiteralPath $probeBuilt -Destination $t -Force
        }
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
    $farRoute = $false
    # The IPv4 address of the network card of the default route, once found.
    $own = ''
    $moreIps = '127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.5', '127.0.0.7', '127.0.0.8', '127.0.0.11', '127.0.0.12',
        '127.0.0.253', '127.0.0.254', '127.0.1.1', '127.0.1.3', '127.0.1.254', '127.0.2.1'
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
            # All of 127.0.0.0/8 is loopback and needs no address to be added.
            [void](Start-Echo $script:srvExe ($moreIps -join ',') @($base))
            $lis23 = Start-Echo $listen '127.0.0.2,127.0.0.3' @($inA)
            Start-Sleep -Milliseconds 800
            $ready = (Test-Echo '127.0.0.1' @($base, ($base + 1), ($base + 2), ($base + 3), ($base + 4), $inA, $inB)) -and (Test-Echo '::1' @($base, $in6))
            foreach ($ip in $moreIps) { $ready = $ready -and (Test-Echo $ip @($base)) }
            foreach ($ip in '127.0.0.2', '127.0.0.3') { $ready = $ready -and (Test-Echo $ip @($inA)) }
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

        # Whether a connection towards another machine leaves this one (needs a default route).
        $far = '192.0.2.1'
        $r = Invoke-Probe $probe 'tcp' $far 9
        $farRoute = ($r.Code -eq 4)
        if ($r.Code -eq 5) { Info "NOT TESTABLE here: checks towards other machines (no route to ${far}: $($r.Out))" }
        else { Check "baseline: a connection to $far leaves this machine unanswered" $farRoute "exit $($r.Code): $($r.Out)" }

        # --- schedules: a window that closes and one that opens at the same minute ---
        # Added now, checked before that minute here and after it at the end of this block, so that
        # the other checks fill the wait. Windows over midnight are valid, so no special case.
        $edge = [DateTime]::UtcNow
        $edge = $edge.Date.AddMinutes([math]::Floor($edge.TimeOfDay.TotalMinutes) + 1)
        if (($edge - [DateTime]::UtcNow).TotalSeconds -lt 25) { $edge = $edge.AddMinutes(1) }
        $hm = { param($t, [switch]$End) $s = '{0:00}:{1:00}' -f $t.Hour, $t.Minute; if ($End -and $s -eq '00:00') { '24:00' } else { $s } }
        $endsHours = "$(& $hm $edge.AddMinutes(-30))-$(& $hm $edge -End)"
        $beginsHours = "$(& $hm $edge)-$(& $hm $edge.AddMinutes(60) -End)"
        foreach ($t in $schedEnds, $schedBegins) { Assert-Reach "baseline: $(Split-Path -Leaf $t) reaches the server" $t 'tcp' '127.0.0.1' $base }
        $endsId = Add-NgRule "block with the window $endsHours UTC" @('--exe', $schedEnds, '--out', '--hours', $endsHours, '--utc-offset', '+00:00')
        $beginsId = Add-NgRule "block with the window $beginsHours UTC" @('--exe', $schedBegins, '--out', '--hours', $beginsHours, '--utc-offset', '+00:00')
        $l = Invoke-Ng @('list')
        Check 'list shows the schedule of a rule' ($l.Out -match [regex]::Escape("schedule all $endsHours UTC+00:00")) $l.Out
        Check 'list marks the rule whose window is not open yet' ($l.Out -match 'ngtest-sched-begin\.exe.*off now: outside its schedule') $l.Out
        $st = Invoke-Ng @('status')
        Check 'status says a rule is switched off now' ($st.Out -match 'switched off now by their schedule') $st.Out
        Assert-Blocked 'schedule: the rule inside its window blocks' $schedEnds 'tcp' '127.0.0.1' $base
        Assert-Reach 'schedule: the rule before its window has no effect' $schedBegins 'tcp' '127.0.0.1' $base
        Check 'the checks before the window edge were done before it' ([DateTime]::UtcNow -lt $edge) "edge $($edge.ToString('s'))"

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

        # --- address blocks, ranges and lists on loopback ---
        foreach ($ip in $moreIps) { Assert-Reach "baseline: probe copy reaches $ip" $probe 'tcp' $ip $base }
        $scopes = @(
            @{ Addr = @('127.0.0.8/30'); In = '127.0.0.8', '127.0.0.11'; Out = '127.0.0.7', '127.0.0.12', '127.0.0.1' },
            # Host bits are cleared.
            @{ Addr = @('127.0.1.77/24'); Shown = '127.0.1.0/24'; In = '127.0.1.1', '127.0.1.254'; Out = '127.0.0.254', '127.0.2.1' },
            @{ Addr = @('127.0.0.2/32'); In = @('127.0.0.2'); Out = @('127.0.0.3') },
            @{ Addr = @('0.0.0.0/0'); In = @('127.0.0.1'); Out = @('::1') },
            @{ Addr = @('127.0.0.2-127.0.0.4'); In = '127.0.0.2', '127.0.0.3', '127.0.0.4'; Out = '127.0.0.1', '127.0.0.5' },
            # Over an octet boundary: catches a wrong byte order.
            @{ Addr = @('127.0.0.254-127.0.1.1'); In = '127.0.0.254', '127.0.1.1'; Out = '127.0.0.253', '127.0.1.3' },
            # Entries of one list are alternatives.
            @{ Addr = '127.0.0.2', '127.0.0.8/30', '127.0.1.1-127.0.1.3', '::1'; In = '127.0.0.2', '127.0.0.11', '127.0.1.3', '::1'; Out = '127.0.0.1', '127.0.0.3', '127.0.1.254' },
            # IPv6: there is only ::1 to connect to, so the blocks and ranges are moved around it.
            @{ Addr = @('::/127'); In = @('::1'); Out = @('127.0.0.1') },
            @{ Addr = @('::1-::9'); In = @('::1'); Out = @('127.0.0.1') },
            @{ Addr = @('::-::1'); In = @('::1'); Out = @('127.0.0.1') },
            @{ Addr = @('::2-::9'); In = @(); Out = '::1', '127.0.0.1' },
            @{ Addr = @('2001:db8::/32'); In = @(); Out = '::1', '127.0.0.1' }
        )
        foreach ($s in $scopes) {
            $label = $s.Addr -join ' '
            $a = @('--exe', $probe, '--out')
            foreach ($one in $s.Addr) { $a += '--addr', $one }
            $id = Add-NgRule "outbound block of --addr $label" $a
            if ($s.Shown) {
                $l = Invoke-Ng @('list')
                Check "list shows $($s.Addr) as $($s.Shown)" ($l.Out -match [regex]::Escape("addr $($s.Shown)")) $l.Out
            }
            $mark = Start-Watch
            $cases = @(Get-Cases $probe 'tcp' $s.Out $base 'ok')
            if ($s.In.Count) {
                $cases += @(Get-Cases $probe 'tcp' $s.In $base 'blocked')
                $cases += @(Get-Cases $probe 'udp' $s.In[0] $base 'blocked')
                $cases += @(Get-Cases $script:srvExe 'tcp' $s.In $base 'ok')
            }
            Assert-Probes "--addr $label" $cases
            if ($s.In.Count) {
                Assert-Attributed "--addr $label, lower end" $mark $probe 6 $s.In[0] $base "rule $id"
                if ($s.In.Count -gt 1) { Assert-Attributed "--addr $label, upper end" $mark $probe 6 $s.In[-1] $base "rule $id" }
            }
            Remove-NgRule $id
        }
        Assert-Probes 'after the address rules were removed' @(Get-Cases $probe 'tcp' '127.0.0.2', '127.0.0.8', '127.0.1.1', '::1' $base 'ok')

        # --- inbound: --local-addr (where the copy listens) and --addr (who connects) ---
        $inbound = @(
            @{ Scope = '--local-addr', '127.0.0.2'; In = @('127.0.0.2'); Out = '127.0.0.3', '127.0.0.1' },
            @{ Scope = '--local-addr', '127.0.0.2/31'; In = '127.0.0.2', '127.0.0.3'; Out = @('127.0.0.1') },
            @{ Scope = '--local-addr', '127.0.0.3-127.0.0.5'; In = @('127.0.0.3'); Out = '127.0.0.2', '127.0.0.1' }
        )
        foreach ($s in $inbound) {
            $label = $s.Scope -join ' '
            $id = Add-NgRule "inbound block with $label" (@('--exe', $listen, '--in') + $s.Scope)
            $mark = Start-Watch
            $cases = @(Get-Cases $script:srvExe 'tcp' $s.In $inA 'unreached') + @(Get-Cases $script:srvExe 'udp' $s.In[0] $inA 'unreached')
            $cases += @(Get-Cases $script:srvExe 'tcp' $s.Out $inA 'ok') + @(Get-Cases $listen 'tcp' '127.0.0.1' $base 'ok')
            Assert-Probes "inbound $label" $cases
            Check "inbound ${label}: the listening copy is still running" (-not $lis23.HasExited -and -not $lis4.HasExited)
            Assert-Attributed "inbound $label" $mark $listen 6 '' 0 "rule $id"
            Remove-NgRule $id
        }
        # The client's own address is 127.0.0.1 unless it binds another one.
        $id = Add-NgRule 'inbound block of peers 127.0.0.0/30' @('--exe', $listen, '--in', '--addr', '127.0.0.0/30')
        $mark = Start-Watch
        Assert-Probes 'inbound --addr 127.0.0.0/30' (@(Get-Cases $script:srvExe 'tcp' '127.0.0.1' $inA 'unreached') + @(Get-Cases $script:srvExe 'udp' '127.0.0.1' $inA 'ok' '127.0.0.7'))
        Assert-Attributed 'inbound --addr' $mark $listen 6 '127.0.0.1' 0 "rule $id"
        Remove-NgRule $id
        $id = Add-NgRule 'inbound block of peers 192.0.2.0/24' @('--exe', $listen, '--in', '--addr', '192.0.2.0/24')
        Assert-Probes 'inbound --addr of other peers' @(Get-Cases $script:srvExe 'tcp' '127.0.0.1' $inA 'ok')
        Remove-NgRule $id
        $id = Add-NgRule 'inbound block with --local-addr ::1' @('--exe', $listen, '--in', '--local-addr', '::1')
        $mark = Start-Watch
        Assert-Probes 'inbound --local-addr ::1' (@(Get-Cases $script:srvExe 'tcp' '::1' $in6 'unreached') + @(Get-Cases $script:srvExe 'tcp' '127.0.0.1' $inA 'ok'))
        Check 'inbound --local-addr ::1: the listening copy is still running' (-not $lis6.HasExited)
        Assert-Attributed 'inbound --local-addr ::1' $mark $listen 6 '::1' 0 "rule $id"
        Remove-NgRule $id
        Assert-Reach 'after remove: listening copy reachable on ::1' $script:srvExe 'tcp' '::1' $in6

        # --- outbound --local-addr: the source address ---
        $sources = {
            param($first, $second)
            @(Get-Cases $probe 'udp' '127.0.0.1' $base $first '127.0.0.9') + @(Get-Cases $probe 'udp' '127.0.0.1' $base $second '127.0.0.12')
        }
        Assert-Probes 'baseline: sends from other loopback source addresses' @(& $sources 'ok' 'ok')
        $id = Add-NgRule 'outbound block of source 127.0.0.8/30' @('--exe', $probe, '--out', '--local-addr', '127.0.0.8/30')
        $mark = Start-Watch
        Assert-Probes 'outbound --local-addr 127.0.0.8/30' @(& $sources 'blocked' 'ok')
        Assert-Attributed 'outbound --local-addr' $mark $probe 17 '127.0.0.1' $base "rule $id"
        Remove-NgRule $id

        # --- towards other machines: blocks and ranges, and the address of the network card ---
        if ($farRoute) {
            $id = Add-NgRule 'outbound block of 192.0.2.0/24' @('--exe', $probe, '--out', '--addr', '192.0.2.0/24')
            $mark = Start-Watch
            $cases = @(Get-Cases $probe 'tcp' '192.0.2.1', '192.0.2.254' 9 'denied') + @(Get-Cases $probe 'udp' '192.0.2.1' 9 'blocked')
            $cases += @(Get-Cases $probe 'tcp' '198.51.100.1' 9 'out') + @(Get-Cases $script:srvExe 'tcp' $far 9 'out') + @(Get-Cases $probe 'tcp' '127.0.0.1' $base 'ok')
            Assert-Probes '--addr 192.0.2.0/24 on the network' $cases
            Assert-Attributed 'TCP inside the far block' $mark $probe 6 '192.0.2.254' 9 "rule $id"
            Assert-Attributed 'UDP inside the far block' $mark $probe 17 $far 9 "rule $id"
            Remove-NgRule $id
            $id = Add-NgRule 'outbound block of 198.51.100.10-20' @('--exe', $probe, '--out', '--addr', '198.51.100.10-198.51.100.20')
            Assert-Probes '--addr range on the network' (@(Get-Cases $probe 'tcp' '198.51.100.10', '198.51.100.20' 9 'denied') + @(Get-Cases $probe 'tcp' '198.51.100.9', '198.51.100.21' 9 'out'))
            Remove-NgRule $id

            $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
            $nic = $null
            if ($route) { $nic = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if ($nic) {
                $own = $nic.IPAddress
                $cards = @(
                    @{ Scope = '--local-addr', $own; In = @($far); Out = @() },
                    @{ Scope = '--local-addr', "$own/$($nic.PrefixLength)"; In = @($far); Out = @() },
                    @{ Scope = '--local-addr', '192.0.2.77'; In = @(); Out = @($far) },
                    # Remote and local address must BOTH match.
                    @{ Scope = '--addr', '192.0.2.0/24', '--local-addr', $own; In = @($far); Out = @('198.51.100.1') },
                    @{ Scope = '--addr', '192.0.2.0/24', '--local-addr', '127.0.0.0/8'; In = @(); Out = @($far) }
                )
                foreach ($s in $cards) {
                    $label = $s.Scope -join ' '
                    $id = Add-NgRule "outbound block with $label" (@('--exe', $probe, '--out') + $s.Scope)
                    $mark = Start-Watch
                    $cases = @(Get-Cases $probe 'tcp' '127.0.0.1' $base 'ok')
                    if ($s.In.Count) { $cases += @(Get-Cases $probe 'tcp' $s.In 9 'denied') }
                    if ($s.Out.Count) { $cases += @(Get-Cases $probe 'tcp' $s.Out 9 'out') }
                    Assert-Probes "card address, $label" $cases
                    if ($s.In.Count) { Assert-Attributed "card address, $label" $mark $probe 6 $far 9 "rule $id" }
                    Remove-NgRule $id
                }
            }
            else { Info 'NOT TESTABLE here: --local-addr of the network card (no default route with an IPv4 address)' }
        }

        # --- ICMP, sent over a raw socket by the probe copy ---
        # Sent = exit 0 (answered) or 4 (no reply seen). The proof of a block is the drop event.
        $before4 = Invoke-Icmp $probe '127.0.0.1'
        Check 'baseline: a raw ICMP echo to 127.0.0.1 can be sent' ($before4.Code -eq 0 -or $before4.Code -eq 4) "exit $($before4.Code): $($before4.Out)"
        Info "baseline raw ICMP echo to 127.0.0.1: exit $($before4.Code) (0 = reply received)"
        $before6 = Invoke-Icmp $probe '::1'
        $beforeFar = Invoke-Icmp $probe $far
        $id = Add-NgRule 'outbound ICMP block of the probe copy' @('--exe', $probe, '--out', '--proto', 'icmp')
        $l = Invoke-Ng @('list')
        Check 'list shows the icmp scope' ($l.Out -match 'scope: icmp') $l.Out
        Assert-Reach 'icmp rule leaves TCP alone' $probe 'tcp' '127.0.0.1' $base
        Assert-Reach 'icmp rule leaves UDP alone' $probe 'udp' '127.0.0.1' $base
        $mark = Start-Watch
        if ($farRoute -and $beforeFar.Code -eq 4) {
            $c = Invoke-Icmp $script:srvExe $far
            Check "icmp rule - control: the unruled copy still sends ICMP to $far" ($c.Code -eq 4) "exit $($c.Code): $($c.Out)"
            $r = Invoke-Icmp $probe $far
            Info "icmp under the rule, to ${far}: exit $($r.Code) $($r.Out)"
            Assert-Attributed "ICMPv4 echo to $far" $mark $probe 1 $far 0 "rule $id"
            Assert-NotDropped 'the unruled copy' $mark $script:srvExe $far 0
        }
        else { Info "NOT TESTABLE here: the ICMPv4 block (ICMP to $far before the rule: exit $($beforeFar.Code): $($beforeFar.Out))" }
        $r = Invoke-Icmp $probe '127.0.0.1'
        Info "icmp under the rule, to 127.0.0.1: exit $($r.Code) $($r.Out)"
        if ($before6.Code -eq 0 -or $before6.Code -eq 4) {
            $r = Invoke-Icmp $probe '::1'
            Info "icmp under the rule, to ::1: exit $($r.Code) $($r.Out)"
            Assert-Attributed 'ICMPv6 echo to ::1' $mark $probe 58 '::1' 0 "rule $id"
        }
        else { Info "NOT TESTABLE here: the ICMPv6 block (echo to ::1 before the rule: exit $($before6.Code): $($before6.Out))" }
        Remove-NgRule $id
        $id = Add-NgRule 'outbound TCP block of the probe copy (ICMP control)' @('--exe', $probe, '--out', '--proto', 'tcp')
        $mark = Start-Watch
        $r = Invoke-Icmp $probe '127.0.0.1'
        Check 'a tcp rule leaves ICMP alone' ($r.Code -eq $before4.Code) "exit $($r.Code), before the rule $($before4.Code): $($r.Out)"
        # An exit code of 4 (no reply seen) looks the same blocked or not: the proof is that no ICMP
        # drop appears, sent also where the icmp rule above is shown to produce one.
        $echoes = @()
        if ($farRoute -and $beforeFar.Code -eq 4) { $echoes += $far }
        if ($before6.Code -eq 0 -or $before6.Code -eq 4) { $echoes += '::1' }
        foreach ($ip in $echoes) {
            $x = Invoke-Icmp $probe $ip
            Info "icmp under the tcp rule, to ${ip}: exit $($x.Code) $($x.Out)"
        }
        # Dropped last: once this TCP drop has arrived, a drop of an echo would have too.
        Assert-Blocked 'the tcp rule of the ICMP control is in force' $probe 'tcp' '127.0.0.1' $base
        Assert-Attributed 'TCP under the tcp rule of the ICMP control' $mark $probe 6 '127.0.0.1' $base "rule $id"
        if ($echoes.Count -or $before4.Code -eq 0) {
            $file = [regex]::Escape('netgate-e2e\' + (Split-Path -Leaf $probe))
            $drops = @(Get-EventLines $mark | Where-Object { $_ -match '\sDrop\s+\d+\s+proto (1|58)\s' -and $_ -match "$file\s*$" })
            Check 'events: a tcp rule drops no ICMP of the probe copy' (-not $drops.Count) ($drops -join ' | ')
        }
        else { Info 'NOT TESTABLE here: that a tcp rule leaves ICMP alone (no echo whose block would be seen)' }
        Remove-NgRule $id

        # --- ping.exe sends through the system's ICMP service: record who netgate sees (no verdict) ---
        if ($farRoute) {
            $pingCopy = Join-Path $work 'ngtest-ping.exe'
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $pingCopy -Force
            $mui = Join-Path $env:SystemRoot 'System32\en-US\ping.exe.mui'
            if (Test-Path -LiteralPath $mui) {
                New-Item -ItemType Directory -Force -Path (Join-Path $work 'en-US') | Out-Null
                Copy-Item -LiteralPath $mui -Destination (Join-Path $work 'en-US\ngtest-ping.exe.mui') -Force
            }
            $p = Invoke-Ping $far $pingCopy
            if ($p.Sent) {
                $id = Add-NgRule 'outbound ICMP block of a copy of ping.exe' @('--exe', $pingCopy, '--out', '--proto', 'icmp')
                $mark = Start-Watch
                $p = Invoke-Ping $far $pingCopy
                Start-Sleep -Seconds 3
                $drops = @(Get-EventLines $mark | Where-Object { $_ -match 'proto 1\s' })
                Info "OBSERVED ping.exe under an icmp rule (rule $id): sent=$($p.Sent) [$($p.Out)] drops: $($drops -join ' | ')"
                Remove-NgRule $id
            }
            else { Info "NOT TESTABLE here: ping.exe under an icmp rule (the copy does not send before the rule: $($p.Out))" }
        }

        # --- refused options change nothing ---
        # Without what time changes by itself: the 1-minute rule expiring and the schedule marks.
        $stable = {
            $o = (Invoke-Ng @('list')).Out -split "`r?`n" | Where-Object { $_ -notmatch 'ngtest-curl2' }
            ($o -replace '\s*\(off now[^)]*\)', '') -join "`n"
        }
        $listBefore = & $stable
        foreach ($bad in @(
                @{ Args = '--proto', 'icmp', '--port', '80'; Why = 'icmp has no ports' },
                @{ Args = '--addr', '10.0.0.9-10.0.0.1'; Why = 'starts after it ends' },
                @{ Args = '--addr', '10.0.0.1-::1'; Why = 'same family' },
                @{ Args = '--local-addr', '1.2.3.4/33'; Why = 'prefix length is too large' },
                @{ Args = '--addr', '192.0.2.1', '--local-addr', '::1'; Why = 'different IP versions' },
                @{ Args = '--addr', '2001:db8::1', '--local-addr', '127.0.0.1'; Why = 'different IP versions' })) {
            $r = Invoke-Ng (@('add', '--exe', $probe, '--out') + $bad.Args)
            Check "add refuses $($bad.Args -join ' ')" ($r.Code -ne 0 -and $r.Out -match $bad.Why) "code $($r.Code): $($r.Out)"
        }
        $listAfter = & $stable
        Check 'refused additions left the rules as they were' ($listBefore -match 'ngtest-sched' -and $listAfter -eq $listBefore) "before: $listBefore | after: $listAfter"

        # --- schedules: days, offset, a window over midnight, together with a group ---
        # An offset that makes it about noon there: no day or window edge is near while this runs.
        $utc = [DateTime]::UtcNow
        $shift = 12 - $utc.Hour
        $zone = { param($h) '{0}{1:00}:00' -f $(if ($h -lt 0) { '-' } else { '+' }), [math]::Abs($h) }
        $noon = & $zone $shift
        $other = & $zone $(if ($shift - 6 -ge -14) { $shift - 6 } else { $shift + 6 })
        $today = $utc.AddHours($shift).DayOfWeek.ToString().Substring(0, 3).ToLowerInvariant()
        $tomorrow = $utc.AddHours($shift).AddDays(1).DayOfWeek.ToString().Substring(0, 3).ToLowerInvariant()
        $windows = @(
            @{ Args = '--days', $today, '--utc-offset', $noon; On = $true },
            @{ Args = '--days', $tomorrow, '--utc-offset', $noon; On = $false },
            @{ Args = '--hours', '11:00-14:00', '--utc-offset', $noon; On = $true },
            @{ Args = '--hours', '11:00-14:00', '--utc-offset', $other; On = $false },
            # Over midnight: noon is in the "morning after" part.
            @{ Args = '--hours', '15:00-14:00', '--utc-offset', $noon; On = $true }
        )
        foreach ($w in $windows) {
            $label = $w.Args -join ' '
            $id = Add-NgRule "outbound block with $label" (@('--exe', $probe, '--out') + $w.Args)
            if ($w.On) {
                $mark = Start-Watch
                Assert-Blocked "schedule $label is in force" $probe 'tcp' '127.0.0.1' $base
                Assert-Attributed "schedule $label" $mark $probe 6 '127.0.0.1' $base "rule $id"
            }
            else {
                Assert-Reach "schedule $label is not in force" $probe 'tcp' '127.0.0.1' $base
                $l = Invoke-Ng @('list')
                Check "list marks the rule with $label as off" ($l.Out -match 'ngtest-probe\.exe.*off now: outside its schedule') $l.Out
            }
            Remove-NgRule $id
        }
        $id = Add-NgRule 'scheduled block in group e2esched' @('--exe', $probe, '--out', '--hours', '11:00-14:00', '--utc-offset', $noon, '--group', 'e2esched')
        [void](Invoke-Ng @('group', 'off', 'e2esched'))
        Start-Sleep -Milliseconds 500
        Assert-Reach 'schedule inside its window, group off: no effect' $probe 'tcp' '127.0.0.1' $base
        [void](Invoke-Ng @('group', 'on', 'e2esched'))
        Start-Sleep -Milliseconds 500
        Assert-Blocked 'schedule inside its window, group on: blocks' $probe 'tcp' '127.0.0.1' $base
        Remove-NgRule $id

        # --- a connection that is open when a block rule arrives ---
        # What happens to it is not promised anywhere: it is recorded, not judged.
        $holders = @(foreach ($kind in 'tcp', 'udp') {
                foreach ($exe in $probe, $script:srvExe) {
                    $out = Join-Path $work "hold-$kind-$(Split-Path -Leaf $exe).txt"
                    $proc = Start-Process -FilePath $exe -ArgumentList 'hold', $kind, '127.0.0.1', "$base", '9' -WindowStyle Hidden -RedirectStandardOutput $out -PassThru
                    [void]$script:helpers.Add($proc)
                    [pscustomobject]@{ Kind = $kind; Exe = $exe; Out = $out; Proc = $proc }
                }
            })
        Start-Sleep -Milliseconds 2500
        $ruleAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $id = Add-NgRule 'outbound block while a connection is open' @('--exe', $probe, '--out')
        $liveAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        Assert-Blocked 'while connections are held, a NEW one is blocked' $probe 'tcp' '127.0.0.1' $base
        foreach ($h in $holders) {
            # Ended ones leave the list: 'finally' must not stop a process id that was used again.
            if ($h.Proc.WaitForExit(20000)) { [void]$script:helpers.Remove($h.Proc) }
            $rounds = @(Get-Content -LiteralPath $h.Out -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\d+ \d+$' } |
                    ForEach-Object { $x = $_ -split ' '; [pscustomobject]@{ At = [long]$x[0]; Code = [int]$x[1] } })
            $early = @($rounds | Where-Object { $_.At -lt $ruleAt -and $_.Code -eq 0 })
            $late = @($rounds | Where-Object { $_.At -gt $liveAt })
            $lateOk = @($late | Where-Object { $_.Code -eq 0 })
            $who = "$($h.Kind) held by $(Split-Path -Leaf $h.Exe)"
            Check "control: $who answered before the rule" ($early.Count -ge 2) "$($rounds.Count) rounds"
            if ($h.Exe -eq $probe) {
                $verdict = if ($lateOk.Count) { 'SURVIVES' } else { 'CUT' }
                Info "OBSERVED open connection, $who, loopback: $verdict ($($lateOk.Count) of $($late.Count) rounds answered after the rule; codes $(($late | ForEach-Object { $_.Code }) -join ''))"
            }
            else { Check "control: $who keeps answering after the rule" ($lateOk.Count -ge 2) "$($lateOk.Count) of $($late.Count)" }
        }
        Remove-NgRule $id

        # --- services and packages (opt-in: they are created on this machine) ---
        if ($IncludeServiceAndPackage) {
            $svcReady = $false
            try {
                $names = 'ngtest-e2e-a', 'ngtest-e2e-b', 'ngtest-e2e-c'
                if (@(Get-Service -Name $names -ErrorAction SilentlyContinue).Count) {
                    Info "NOT TESTABLE here: --service rules (a service named $($names -join ' or ') exists already; it is left alone)"
                }
                elseif (Test-Path -LiteralPath $svcDir) { Info "NOT TESTABLE here: --service rules ($svcDir exists already; it is left alone)" }
                elseif ($svcDir -match '[^\x20-\x7e]') { Info "NOT TESTABLE here: --service rules (the service folder is not plain ASCII: $svcDir)" }
                else {
                    New-Item -ItemType Directory -Path $svcDir -ErrorAction Stop | Out-Null
                    $script:svcDirMade = $svcDir
                    Copy-Item -LiteralPath $probeBuilt -Destination $svcProbe -ErrorAction Stop
                    New-TestService 'ngtest-e2e-a' 'unrestricted'
                    New-TestService 'ngtest-e2e-b' 'unrestricted'
                    # The default: no service SID in its token.
                    New-TestService 'ngtest-e2e-c' ''
                    Assert-Codes 'baseline: a test service runs the probe' @(Invoke-InService 'ngtest-e2e-a' "tcp 127.0.0.1 $base") 'ok'
                    $type = Get-ServiceSidType 'ngtest-e2e-a'
                    Check 'service A has an unrestricted service SID' ($type -eq 'UNRESTRICTED') "SID type '$type'"
                    $svcReady = $true
                    Assert-TargetRule 'service' 'ngtest-e2e-a' 'ngtest-e2e-b' $svcProbe { param($n, $p) Invoke-InService $n $p }
                    $r = Invoke-Ng @('add', '--service', 'ngtest-e2e-a', '--out', '--pin')
                    Check 'a pin on a service rule is refused' ($r.Code -ne 0) $r.Out

                    # A service without a SID: no rule could match it, so none is accepted.
                    Assert-Codes 'baseline: service C (no service SID) reaches the server' @(Invoke-InService 'ngtest-e2e-c' "tcp 127.0.0.1 $base") 'ok'
                    $type = Get-ServiceSidType 'ngtest-e2e-c'
                    Check 'service C has no service SID' ($type -eq 'NONE') "SID type '$type'"
                    $before = (Invoke-Ng @('list')).Out
                    foreach ($bad in @(
                            @{ Name = 'ngtest-e2e-c'; Why = 'has no service SID' },
                            @{ Name = 'ngtest-e2e-none'; Why = 'there is no service named' })) {
                        foreach ($more in @(@(), @('--allow'))) {
                            $r = Invoke-Ng (@('add', '--service', $bad.Name, '--out') + $more)
                            Check "add refuses --service $($bad.Name) $more" ($r.Code -ne 0 -and $r.Out -match $bad.Why) "code $($r.Code): $($r.Out)"
                        }
                    }
                    $after = (Invoke-Ng @('list')).Out
                    Check 'refused service rules left the rules as they were' ($after -notmatch 'ngtest-e2e-') "before: $before | after: $after"
                    # The advice in the refusal works: with a SID the same rule is accepted and blocks.
                    $o = & "$env:SystemRoot\System32\sc.exe" sidtype ngtest-e2e-c unrestricted | Out-String
                    Check 'service ngtest-e2e-c gets SID type unrestricted' ($LASTEXITCODE -eq 0) $o
                    $id = Add-NgRule 'block of service C once it has a SID' @('--service', 'ngtest-e2e-c', '--out')
                    Assert-Codes 'the rule for service C blocks it' @(Invoke-InService 'ngtest-e2e-c' "tcp 127.0.0.1 $base") 'denied'
                    Remove-NgRule $id
                }
            }
            catch { Check '--service checks could run' $false $_.Exception.Message }

            $pkgReady = $false
            try {
                # PowerShell 7 would fail on mere compiler warnings (unread fields of interop structs).
                Add-Type -TypeDefinition $appContainerSource -IgnoreWarnings -WarningAction SilentlyContinue -ErrorAction Stop
                $packages = 'netgate-e2e-pkg-a', 'netgate-e2e-pkg-b'
                $made = 0
                foreach ($name in $packages) {
                    $hr = [NetgateE2E.AppContainer]::Create($name)
                    if ($hr -eq 0) {
                        [void]$script:profiles.Add($name)
                        $o = & "$env:SystemRoot\System32\CheckNetIsolation.exe" LoopbackExempt -a "-n=$name" | Out-String
                        Check "loopback exemption for $name" ($LASTEXITCODE -eq 0) $o
                        $made++
                    }
                    else { Info ("NOT TESTABLE here: --package rules (profile $name not created, HRESULT 0x{0:X8}; an existing one is left alone)" -f $hr) }
                }
                if ($made -eq $packages.Count) {
                    # ALL APPLICATION PACKAGES may read and run the copy.
                    $o = & icacls $pkgProbe /grant '*S-1-15-2-1:(RX)' | Out-String
                    Check 'the package probe may be run by app packages' ($LASTEXITCODE -eq 0) $o
                    $pkgReady = $true
                    Assert-TargetRule 'package' $packages[0] $packages[1] $pkgProbe { param($n, $p) Invoke-InPackage $n $p }
                }
            }
            catch { Check '--package checks could run' $false $_.Exception.Message }
        }
        else { Info 'service and package checks skipped (pass -IncludeServiceAndPackage to run them)' }

        # --- blocklists (opt-in: they block for every application) ---
        if ($IncludeBlocklist -and $farRoute) {
            try {
                $trace = { param($ip) Try-Curl $copy "https://$ip/cdn-cgi/trace" 8 }
                $pubA = if ($Internet) { '1.1.1.1' } else { '192.0.2.200' }
                $pubB = if ($Internet) { '1.0.0.1' } else { '192.0.2.201' }
                $online = $Internet -and (& $trace $pubA) -and (& $trace $pubB)
                if ($Internet -and -not $online) { Info "NOT TESTABLE here: blocklists against real servers (https://$pubA or $pubB does not answer)" }
                $bl = Join-Path $work 'bl.txt'
                Set-Content -LiteralPath $bl -Value '192.0.2.1', '198.51.100.0/24', '203.0.113.5-203.0.113.9', $pubA, '127.0.0.1', '10.0.0.1', '0.0.0.0/0', 'example.com' -Encoding ascii
                $inList = $far, '198.51.100.0', '198.51.100.255', '203.0.113.5', '203.0.113.9'
                $notInList = '192.0.2.2', '203.0.113.4', '203.0.113.10'
                Assert-Probes 'baseline before the blocklist' @(Get-Cases $probe 'tcp' ($inList + $notInList) 9 'out')
                $dns = { (& nslookup.exe -timeout=3 github.com $pubA 2>&1 | Out-String) -match '(?m)^Name:\s+github\.com' }
                $dnsBefore = $online -and (& $dns)
                $before853 = if ($online) { (Invoke-Probe $probe 'tcp' $pubA 853).Code } else { 3 }

                $view = Invoke-Ng @('blocklist', 'update', 'e2ebl', $bl)
                $sha = (Get-FileHash -LiteralPath $bl -Algorithm SHA256).Hash.ToLowerInvariant()
                Check 'blocklist preview counts what it will and will not use' ($view.Code -eq 0 -and $view.Out -match '4 usable address\(es\); skipped: 2 in private, loopback, link-local or multicast space, 1 too wide, 1 unreadable line\(s\)') $view.Out
                Check 'blocklist preview shows the digest of the file and changes nothing' ($view.Out -match "SHA-256: $sha" -and $view.Out -match 'Nothing was changed' -and $view.Out -match "--sha256 $sha --yes") $view.Out
                $r = Invoke-Ng @('blocklist', 'update', 'e2ebl', $bl, '--sha256', ('0' * 64), '--yes')
                Check 'a wrong SHA-256 is refused' ($r.Code -eq 1 -and $r.Out -match 'nothing was changed') "code $($r.Code): $($r.Out)"
                $r = Invoke-Ng @('blocklist', 'update', 'e2ebl', $bl, '--yes')
                Check '--yes without --sha256 is refused' ($r.Code -eq 2) "code $($r.Code): $($r.Out)"
                $r = Invoke-Ng @('blocklist', 'update', 'e2ebl', 'http://example.com/l')
                Check 'a list over http is refused' ($r.Code -eq 2) "code $($r.Code): $($r.Out)"
                $l = Invoke-Ng @('blocklist', 'list')
                Check 'no list exists after preview and refusals' ($l.Out -match 'no blocklists') $l.Out
                Assert-Probes 'the preview blocks nothing' @(Get-Cases $probe 'tcp' $far 9 'out')

                $a = Add-NgList 'e2ebl' $bl
                Check 'blocklist applied' ($a.Apply.Code -eq 0 -and $a.Apply.Out -match 'group bl\.e2ebl replaced: 1 rule\(s\), 0 old one\(s\) removed') $a.Apply.Out
                $l = Invoke-Ng @('blocklist', 'list')
                Check 'blocklist list shows it' ($l.Out -match 'e2ebl\s+4 address\(es\) in 1 rule\(s\)\s+on') $l.Out
                $id = Get-ListRuleId 'e2ebl'
                $mark = Start-Watch
                $cases = @(Get-Cases $probe 'tcp' $inList 9 'denied') + @(Get-Cases $probe 'udp' $far 9 'blocked')
                $cases += @(Get-Cases $listen 'tcp' $far 9 'denied') + @(Get-Cases $probe 'tcp' $notInList 9 'out')
                $cases += @(Get-Cases $probe 'tcp' '127.0.0.1' $base 'ok')
                Assert-Probes 'blocklist on (every application)' $cases
                foreach ($ip in $far, '198.51.100.255', '203.0.113.9') { Assert-Attributed "blocklist entry covering $ip" $mark $probe 6 $ip 9 "rule $id" }
                Assert-Attributed 'blocklist, UDP' $mark $probe 17 $far 9 "rule $id"
                Assert-Attributed 'blocklist, a second program' $mark $listen 6 $far 9 "rule $id"
                if ($online) {
                    Check "blocklist: the listed $pubA can not be reached" (-not (& $trace $pubA))
                    Check "blocklist control: the unlisted $pubB still answers" (& $trace $pubB)
                }

                # Outbound port 53 is never part of a list. Port 53 first, then its neighbours: once
                # their drops have arrived, a drop of port 53 would have too.
                $mark = Start-Watch
                Assert-Probes 'blocklist leaves port 53 alone' (@(Get-Cases $probe 'tcp' $far 53 'out') + @(Get-Cases $probe 'udp' $far 53 'out'))
                Assert-Probes 'blocklist covers the ports beside 53' (@(Get-Cases $probe 'tcp' $far 52 'denied') + @(Get-Cases $probe 'tcp' $far 54 'denied'))
                Assert-Attributed 'port 52 of a listed address' $mark $probe 6 $far 52 "rule $id"
                Assert-Attributed 'port 54 of a listed address' $mark $probe 6 $far 54 "rule $id"
                Assert-NotDropped 'port 53 of a listed address' $mark $probe $far 53
                if ($dnsBefore) { Check "a listed resolver ($pubA) still answers name lookups" (& $dns) }
                elseif ($online) { Info "NOT TESTABLE here: name lookups through $pubA (they fail without the list too)" }
                if ($before853 -ne 3) {
                    $r = Invoke-Probe $probe 'tcp' $pubA 853
                    Check "DNS over TLS to a listed address is blocked ($pubA port 853)" ($r.Code -eq 3) "exit $($r.Code): $($r.Out)"
                }

                $exportFile = Join-Path $work 'with-list.json'
                $e = Invoke-Ng @('export', $exportFile)
                Check 'export leaves blocklist rules out and says so' ($e.Code -eq 0 -and $e.Out -match 'blocklist rule\(s\) are not exported' -and -not ((Get-Content -LiteralPath $exportFile -Raw) -match 'bl\.e2ebl')) $e.Out

                $r = Invoke-Ng @('blocklist', 'off', 'e2ebl')
                Check 'blocklist off' ($r.Code -eq 0) $r.Out
                Start-Sleep -Milliseconds 500
                Assert-Probes 'blocklist off' @(Get-Cases $probe 'tcp' $far, '203.0.113.5' 9 'out')
                # Replaced while off: it stays off.
                $bl2 = Join-Path $work 'bl2.txt'
                Set-Content -LiteralPath $bl2 -Value '192.0.2.1', $pubB -Encoding ascii
                $a = Add-NgList 'e2ebl' $bl2
                Check 'preview of a replacement shows what is added and removed' ($a.View.Out -match "\+ $([regex]::Escape($pubB))" -and $a.View.Out -match "- $([regex]::Escape($pubA))") $a.View.Out
                Check 'replacing a switched off list keeps it off' ($a.Apply.Code -eq 0 -and $a.View.Out -match 'stays off' -and $a.Apply.Out -match '1 old one\(s\) removed') $a.Apply.Out
                Assert-Probes 'replaced while off' @(Get-Cases $probe 'tcp' $far 9 'out')
                $r = Invoke-Ng @('blocklist', 'on', 'e2ebl')
                Check 'blocklist on again' ($r.Code -eq 0) $r.Out
                Start-Sleep -Milliseconds 500
                $id = Get-ListRuleId 'e2ebl'
                $mark = Start-Watch
                Assert-Probes 'the replaced list' (@(Get-Cases $probe 'tcp' $far 9 'denied') + @(Get-Cases $probe 'tcp' '203.0.113.5' 9 'out'))
                Assert-Attributed 'the replaced list' $mark $probe 6 $far 9 "rule $id"
                if ($online) {
                    Check "replaced list: $pubA answers again" (& $trace $pubA)
                    Check "replaced list: $pubB is blocked now" (-not (& $trace $pubB))
                }
                $r = Invoke-Ng @('blocklist', 'remove', 'e2ebl')
                Check 'blocklist remove without --yes only warns' ($r.Code -eq 2 -and $r.Out -match 'DELETES' -and (Get-ListRuleId 'e2ebl') -ne '0') "code $($r.Code): $($r.Out)"
                $r = Invoke-Ng @('blocklist', 'remove', 'e2ebl', '--yes')
                Check 'blocklist remove --yes' ($r.Code -eq 0 -and $r.Out -match 'rule\(s\) removed') $r.Out
                Start-Sleep -Milliseconds 500
                Check 'no blocklist is left' ((Invoke-Ng @('blocklist', 'list')).Out -match 'no blocklists')
                Assert-Probes 'after the list was removed' @(Get-Cases $probe 'tcp' $far 9 'out')

                if ($Internet) {
                    # Preview only, never applied. Another party's server: its failure is not ours.
                    $r = Invoke-Ng @('blocklist', 'update', 'e2eweb', 'https://www.cloudflare.com/ips-v4')
                    if ($r.Code -eq 0) { Check 'a list is downloaded over https and only previewed' ($r.Out -match 'SHA-256: [0-9a-f]{64}' -and $r.Out -match '[1-9]\d* usable' -and $r.Out -match 'Nothing was changed') $r.Out }
                    else { Info "NOT TESTABLE here: downloading a list ($($r.Out))" }
                }
            }
            catch { Check 'blocklist checks could run' $false $_.Exception.Message }
            finally { [void](Invoke-Ng @('blocklist', 'remove', 'e2ebl', '--yes')) }
        }
        else { Info 'blocklist checks skipped (they need -IncludeBlocklist and a default route)' }

        # --- schedules: the other side of the window edge ---
        $left = [int][math]::Ceiling(($edge - [DateTime]::UtcNow).TotalSeconds) + 2
        if ($left -gt 0) { Info "waiting $left s for the window edge..."; Start-Sleep -Seconds $left }
        $switched = $false
        for ($i = 0; $i -lt 20 -and -not $switched; $i++) {
            $switched = (Invoke-Ng @('list')).Out -match 'ngtest-sched-end\.exe.*off now: outside its schedule'
            if (-not $switched) { Start-Sleep -Milliseconds 500 }
        }
        Check 'after the edge the closed window is marked off, the rule kept' $switched (Invoke-Ng @('list')).Out
        Check 'after the edge the opened window is no longer marked off' (-not ((Invoke-Ng @('list')).Out -match 'ngtest-sched-begin\.exe.*off now'))
        Info ("window edge handled {0:N1} s after the minute at the latest" -f ([DateTime]::UtcNow - $edge).TotalSeconds)
        Assert-Reach 'schedule: after its window closed the rule has no effect' $schedEnds 'tcp' '127.0.0.1' $base
        $mark = Start-Watch
        Assert-Blocked 'schedule: after its window opened the rule blocks by itself' $schedBegins 'tcp' '127.0.0.1' $base
        Assert-Attributed 'the rule whose window opened' $mark $schedBegins 6 '127.0.0.1' $base "rule $beginsId"
        Remove-NgRule $endsId
        Remove-NgRule $beginsId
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
        # --- allow rules with a scope, a schedule or a pin, and for services and packages ---
        # Confirmed (it takes longer than the 60 s window); 'finally' returns to block_list. Nothing
        # else does, hence a switch of its own.
        if (-not $IncludeConfirmedAllowList) { Info 'confirmed allow-list checks skipped (pass -IncludeConfirmedAllowList to run them)' }
        elseif ($ready -and $farRoute) {
            $ids = @()
            $ids += Add-NgRule 'allow of 192.0.2.0/25 for the probe copy' @('--exe', $probe, '--out', '--allow', '--addr', '192.0.2.0/25')
            $ids += Add-NgRule 'allow from a source address this machine lacks' @('--exe', $listen, '--out', '--allow', '--local-addr', '192.0.2.77')
            # Its positive side: an allow rule whose source address does match must grant.
            if ($own) { $ids += Add-NgRule 'allow from the address of the network card' @('--exe', $allowSrc, '--out', '--allow', '--local-addr', $own) }
            else { Info 'NOT TESTABLE here: an allow rule matching its source address (no IPv4 address on the network card)' }
            $utc = [DateTime]::UtcNow
            $shift = 12 - $utc.Hour
            $noon = '{0}{1:00}:00' -f $(if ($shift -lt 0) { '-' } else { '+' }), [math]::Abs($shift)
            $today = $utc.AddHours($shift).DayOfWeek.ToString().Substring(0, 3).ToLowerInvariant()
            $tomorrow = $utc.AddHours($shift).AddDays(1).DayOfWeek.ToString().Substring(0, 3).ToLowerInvariant()
            $ids += Add-NgRule 'allow scheduled for today' @('--exe', $dayIn, '--out', '--allow', '--days', $today, '--utc-offset', $noon)
            $ids += Add-NgRule 'allow scheduled for tomorrow' @('--exe', $dayOut, '--out', '--allow', '--days', $tomorrow, '--utc-offset', $noon)
            $length = (Get-Item -LiteralPath $allowPin).Length
            $sha1 = (Get-FileHash -LiteralPath $allowPin -Algorithm SHA256).Hash.ToLowerInvariant()
            $r = Invoke-Ng @('add', '--exe', $allowPin, '--out', '--allow', '--pin')
            $pinId = if ($r.Code -eq 0 -and $r.Out -match 'rule (\d+) added') { $Matches[1] } else { '0' }
            Check 'add pinned allow rule' ($pinId -ne '0' -and $r.Out -match "pinned to $sha1") $r.Out
            $ids += $pinId
            $ids += Add-NgRule 'allow without a pin (control)' @('--exe', $allowCtl, '--out', '--allow')
            Assert-Probes 'baseline before allow-list' (@(Get-Cases $probe 'tcp' $far, '192.0.2.200' 9 'out') + @(Get-Cases $allowPin 'tcp' $far 9001 'out') + @(Get-Cases $dayOut 'tcp' $far 9 'out') + @(Get-Cases $allowSrc 'tcp' $far 9 'out'))
            if ($svcReady) { Assert-Codes 'baseline: service A reaches towards other machines' @(Invoke-InService 'ngtest-e2e-a' "tcp $far 9001") 'out' }
            if ($pkgReady) { Assert-Codes 'baseline: package A reaches towards other machines (Windows itself does not stop it)' @(Invoke-InPackage 'netgate-e2e-pkg-a' "tcp $far 9001") 'out' }
            if ($pkgReady) { Assert-Codes 'baseline: package B reaches towards other machines' @(Invoke-InPackage 'netgate-e2e-pkg-b' "tcp $far 9") 'out' }
            $listed = '0'
            if ($IncludeBlocklist) {
                # An address inside what the probe copy is allowed.
                $bl = Join-Path $work 'bl-allow.txt'
                Set-Content -LiteralPath $bl -Value '192.0.2.7' -Encoding ascii
                Assert-Probes 'baseline: the address to be listed is not denied' @(Get-Cases $probe 'tcp' '192.0.2.7' 9 'out')
                $a = Add-NgList 'e2eallow' $bl
                $listed = Get-ListRuleId 'e2eallow'
                Check 'blocklist applied before allow-list' ($listed -ne '0') $a.Apply.Out
            }
            Info 'ALLOW-LIST PHASE (confirmed): the network is limited for one to two minutes'
            $phase = [Diagnostics.Stopwatch]::StartNew()
            try {
                $a = Invoke-Ng @('mode', 'allow_list', '--yes')
                Check 'enter allow-list mode for the allow rules' ($a.Code -eq 0 -and $a.Out -match 'NOT granted') $a.Out
                $c = Invoke-Ng @('confirm')
                Check 'confirm allow-list mode' ($c.Code -eq 0) $c.Out
                Check 'every pinned program is read again' (Wait-NgList 'not checked yet' -Gone)

                $mark = Start-Watch
                $cases = @(Get-Cases $probe 'tcp' $far 9 'out') + @(Get-Cases $probe 'tcp' '192.0.2.200' 9 'denied')
                $cases += @(Get-Cases $listen 'tcp' $far 9 'denied') + @(Get-Cases $dayIn 'tcp' $far 9 'out') + @(Get-Cases $dayOut 'tcp' $far 9 'denied')
                $cases += @(Get-Cases $allowPin 'tcp' $far 9001 'out') + @(Get-Cases $allowCtl 'tcp' $far 9 'out')
                if ($own) { $cases += @(Get-Cases $allowSrc 'tcp' $far 9 'out') }
                Assert-Probes 'allow-list with scoped, scheduled and pinned allow rules' $cases
                Assert-Attributed 'outside the allowed block' $mark $probe 6 '192.0.2.200' 9 'no rule'
                Assert-Attributed 'a scheduled allow rule outside its day' $mark $dayOut 6 $far 9 'no rule'
                if ($listed -ne '0') {
                    $mark = Start-Watch
                    Assert-Probes 'a blocklist wins over an allow rule' @(Get-Cases $probe 'tcp' '192.0.2.7' 9 'denied')
                    Assert-Attributed 'the listed address inside the allowed block' $mark $probe 6 '192.0.2.7' 9 "rule $listed"
                }

                # The pinned program changes: its permit is withdrawn.
                $sha2 = Set-ProgramContent $allowPin $length -Grow
                $sw = [Diagnostics.Stopwatch]::StartNew()
                Check 'list reports the changed pinned program' (Wait-NgList "the program CHANGED, it is now $sha2")
                Info ("the change was reported after {0:N1} s" -f $sw.Elapsed.TotalSeconds)
                $l = Invoke-Ng @('list')
                Check 'no permit is stuck' (-not ($l.Out -match 'could NOT be withdrawn')) $l.Out
                $st = Invoke-Ng @('status')
                Check 'status warns about the pinned program' ($st.Out -match 'pinned program') $st.Out
                $mark = Start-Watch
                $cases = @(Get-Cases $allowPin 'tcp' $far 9002 'denied') + @(Get-Cases $allowPin 'udp' $far 9003 'blocked')
                $cases += @(Get-Cases $allowCtl 'tcp' $far 9 'out') + @(Get-Cases $allowPin 'tcp' '127.0.0.1' $base 'ok')
                Assert-Probes 'after the pinned program changed' $cases
                Assert-Attributed 'TCP of the changed pinned program' $mark $allowPin 6 $far 9002 'no rule'
                Assert-Attributed 'UDP of the changed pinned program' $mark $allowPin 17 $far 9003 'no rule'

                # The original content comes back, and with it the permit.
                $back = Set-ProgramContent $allowPin $length
                Check 'the original content is back' ($back -eq $sha1) $back
                Check 'list no longer reports a change' (Wait-NgList 'the program CHANGED' -Gone)
                Assert-Probes 'the original program is allowed again' @(Get-Cases $allowPin 'tcp' $far 9004 'out')

                # Changed again, then trusted with 'netgate pin'.
                $sha2 = Set-ProgramContent $allowPin $length -Grow
                Check 'list reports the second change' (Wait-NgList "the program CHANGED, it is now $sha2")
                $r = Invoke-Ng @('pin', $pinId, $sha1)
                Check 'pin with the digest of the old content is refused' ($r.Code -ne 0) $r.Out
                Assert-Probes 'still withdrawn after a refused pin' @(Get-Cases $allowPin 'tcp' $far 9005 'denied')
                $r = Invoke-Ng @('pin', $pinId, $sha2)
                Check 'pin trusts the new content' ($r.Code -eq 0) $r.Out
                Start-Sleep -Milliseconds 500
                Assert-Probes 'allowed again after pin' @(Get-Cases $allowPin 'tcp' $far 9005 'out')

                if ($svcReady) {
                    Assert-Codes 'allow-list: service A without a rule is refused' @(Invoke-InService 'ngtest-e2e-a' "tcp $far 9001") 'denied'
                    $ids += Add-NgRule 'allow service A' @('--service', 'ngtest-e2e-a', '--out', '--allow')
                    Assert-Codes 'allow-list: service A with an allow rule gets out' @(Invoke-InService 'ngtest-e2e-a' "tcp $far 9001") 'out'
                    $mark = Start-Watch
                    Assert-Codes 'allow-list control: service B is still refused' @(Invoke-InService 'ngtest-e2e-b' "tcp $far 9") 'denied'
                    Assert-Attributed 'service B without a rule' $mark $svcProbe 6 $far 9 'no rule'
                    Assert-Probes 'allow-list control: the service probe run directly is refused' @(Get-Cases $svcProbe 'tcp' $far 9 'denied')
                }
                if ($pkgReady) {
                    Assert-Codes 'allow-list: package A without a rule is refused' @(Invoke-InPackage 'netgate-e2e-pkg-a' "tcp $far 9001") 'denied'
                    $ids += Add-NgRule 'allow package A' @('--package', 'netgate-e2e-pkg-a', '--out', '--allow')
                    Assert-Codes 'allow-list: package A with an allow rule gets out' @(Invoke-InPackage 'netgate-e2e-pkg-a' "tcp $far 9001") 'out'
                    $mark = Start-Watch
                    Assert-Codes 'allow-list control: package B is still refused' @(Invoke-InPackage 'netgate-e2e-pkg-b' "tcp $far 9") 'denied'
                    Assert-Attributed 'package B without a rule' $mark $pkgProbe 6 $far 9 'no rule'
                    Assert-Probes 'allow-list control: the package probe run directly is refused' @(Get-Cases $pkgProbe 'tcp' $far 9 'denied')
                }
            }
            catch { Check 'allow-rule checks could run' $false $_.Exception.Message }
            finally {
                $b = Invoke-Ng @('mode', 'block_list')
                Check 'leave allow-list after the allow rules' ($b.Code -eq 0) $b.Out
                Info ("allow-list was on for {0:N0} s" -f $phase.Elapsed.TotalSeconds)
            }
            if ($listed -ne '0') { [void](Invoke-Ng @('blocklist', 'remove', 'e2eallow', '--yes')) }
            Start-Sleep -Milliseconds 500
            Assert-Probes 'after leaving allow-list' @(Get-Cases $probe 'tcp' '192.0.2.200' 9 'out')
            foreach ($id in $ids) { Remove-NgRule $id }
        }
        else { Info 'NOT TESTABLE here: allow rules with a scope, schedule or pin (needs netprobe and a default route)' }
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
    Remove-TestObjects
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Log "CLEANUP done (service stopped, test folder removed)"
    Log ("E2E RESULT: PASS {0}  FAIL {1}" -f $script:pass, $script:fail)
}
if ($script:fail -gt 0) { exit 1 }
# Explicit: the last native command (often a blocked probe) must not become the script's exit code.
exit 0
