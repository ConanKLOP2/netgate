# Elevated test of scripts\install.ps1 and uninstall.ps1 (run from an elevated PowerShell after `cargo build --release`)
# WITHOUT touching this machine's real install. The report is %TEMP%\netgate-insttest\report.txt.
# Private ProgramData, a temp InstallDir named 'netgate', no -Autostart (no scheduled task is created),
# the installed service only runs in a dynamic WFP session and is stopped at the end.
param([string]$Repo = '')
if (-not $Repo) { $Repo = (Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..')).Path }
$ErrorActionPreference = 'Continue'
$root = Join-Path $env:TEMP 'netgate-insttest'
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $root | Out-Null
# Hosted runners give TEMP in 8.3 form (RUNNER~1) while install.ps1 expands InstallDir: use the long
# name, or processes started here would not be recognised as running from the install folder.
if ($root -match '~') {
    $sig = '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathNameW(string s, System.Text.StringBuilder b, uint n);'
    $type = Add-Type -MemberDefinition $sig -Name 'LongPath' -Namespace 'NetgateInstallTest' -PassThru
    $buf = New-Object System.Text.StringBuilder 1024
    $n = $type::GetLongPathNameW($root, $buf, 1024)
    if ($n -gt 0 -and $n -lt 1024) { $root = $buf.ToString() }
}
$out = Join-Path $root 'report.txt'
$pass = 0; $fail = 0
function Rep([string]$m) { Add-Content -LiteralPath $out -Value $m -Encoding ascii; Write-Host $m }
function Check([string]$n, [bool]$ok, [string]$d = '') { if ($ok) { $script:pass++; Rep "PASS  $n" } else { $script:fail++; Rep "FAIL  $n  [$d]" } }
function Try-Run([scriptblock]$b) { try { & $b; return $null } catch { return $_.Exception.Message } }
$install = Join-Path $Repo 'scripts\install.ps1'
$uninstall = Join-Path $Repo 'scripts\uninstall.ps1'
$src = Join-Path $Repo 'target\release'
$realPD = $env:ProgramData
try {
    $pd = Join-Path $root 'programdata'; New-Item -ItemType Directory -Force -Path $pd | Out-Null
    $env:ProgramData = $pd
    $inst = Join-Path $root 'apps\netgate'
    New-Item -ItemType Directory -Force -Path (Split-Path $inst) | Out-Null
    $data = Join-Path $pd 'netgate'

    # 1. WhatIf changes nothing
    $o = (& $install -SourceDir $src -InstallDir $inst -WhatIf *>&1 | Out-String)
    Check 'WhatIf creates no install folder' (-not (Test-Path $inst)) $o
    Check 'WhatIf creates no data folder' (-not (Test-Path $data)) $o
    Check 'WhatIf says nothing was changed (no fake success)' ($o -match 'nothing was changed' -and $o -notmatch 'Installed to') $o

    # 2. refusals
    $e = Try-Run { & $install -SourceDir $src -InstallDir (Join-Path $root 'apps\other') }
    Check 'install refuses a folder not named netgate' ($e -match "named 'netgate'") $e
    $e = Try-Run { & $install -SourceDir (Join-Path $root 'nope') -InstallDir $inst }
    Check 'install explains a missing SourceDir' ($e -match 'SourceDir not found') $e

    # 3. real install, with a stray explicit ACE that must be removed (existing, admin-owned folder)
    New-Item -ItemType Directory -Force -Path $inst | Out-Null
    & icacls $inst /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    $o = (& $install -SourceDir $src -InstallDir $inst *>&1 | Out-String)
    Check 'install copies the binaries' ((Test-Path "$inst\netgate.exe") -and (Test-Path "$inst\netgate-service.exe")) $o
    Check 'install writes the marker' (Test-Path "$inst\.netgate-install") $o
    $acl = (& icacls $inst | Out-String)
    Check 'program folder: Users have no write/modify left' (-not ($acl -match 'BUILTIN\\Users:.*\((M|F|W)\)')) $acl
    Check 'program folder: Users keep read+execute' ($acl -match 'BUILTIN\\Users:.*\(RX\)') $acl
    # Drop the folder path from the output: it contains "Users" (C:\Users\...) and must not match.
    $dacl = (& icacls $data | Out-String).Replace($data, '')
    Check 'data folder: SYSTEM and Administrators only' ($dacl -match 'SYSTEM' -and $dacl -match 'Administrators' -and -not ($dacl -match 'Users|Everyone|Authenticated')) $dacl
    $acl2 = (& icacls "$inst\netgate-service.exe" | Out-String)
    Check 'binary inherits the strict ACL (no Users write)' (-not ($acl2 -match 'BUILTIN\\Users:.*\((M|F|W)\)')) $acl2
    Check 'shortcut with run-as-admin flag exists' ((Test-Path "$pd\Microsoft\Windows\Start Menu\Programs\netgate.lnk") -and (([IO.File]::ReadAllBytes("$pd\Microsoft\Windows\Start Menu\Programs\netgate.lnk"))[0x15] -band 0x20)) ''

    # 4. upgrade while the installed service runs (locked binary)
    $svc = Start-Process "$inst\netgate-service.exe" -ArgumentList 'run' -WindowStyle Hidden -PassThru
    Start-Sleep 3
    Check 'installed service is running' (-not $svc.HasExited) ''
    $o = (& $install -SourceDir $src -InstallDir $inst *>&1 | Out-String)
    Start-Sleep 1
    Check 'upgrade stopped the running service and replaced the binaries' ($svc.HasExited -and (Test-Path "$inst\netgate-service.exe") -and $o -match 'Installed to') $o

    # 4b. the install folder under another name as SourceDir must never cost the installed binaries
    $e = Try-Run { & $install -SourceDir "Microsoft.PowerShell.Core\FileSystem::$inst" -InstallDir $inst }
    Check 'install refuses its own folder given with a provider prefix' ($e -match 'must be different folders') $e
    $alias = Join-Path $root 'alias'
    cmd /c mklink /J "$alias" "$inst" | Out-Null
    $e = Try-Run { & $install -SourceDir $alias -InstallDir $inst *>&1 | Out-Null }
    Check 'install from a junction to its own folder keeps the binaries' (($null -eq $e) -and (Test-Path "$inst\netgate.exe") -and (Test-Path "$inst\netgate-service.exe")) $e
    cmd /c rmdir "$alias" | Out-Null

    # 5. a link as data folder is refused
    [void](Try-Run { Remove-Item -LiteralPath $data -Recurse -Force })
    $target = Join-Path $root 'elsewhere'; New-Item -ItemType Directory -Force -Path $target | Out-Null
    cmd /c mklink /J "$data" "$target" | Out-Null
    $e = Try-Run { & $install -SourceDir $src -InstallDir $inst }
    Check 'install refuses a junction as config folder' ($e -match 'is a link') $e
    cmd /c rmdir "$data" | Out-Null
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    Set-Content -LiteralPath (Join-Path $data 'config.json') -Value '{}' -Encoding ascii

    # 6. uninstall
    $e = Try-Run { New-Item -ItemType Directory -Force -Path (Join-Path $root 'apps2\netgate') | Out-Null; & $uninstall -InstallDir (Join-Path $root 'apps2\netgate') }
    Check 'uninstall refuses an unmarked folder' ($e -match 'no \.netgate-install') $e
    $o = (& $uninstall -InstallDir $inst -WhatIf *>&1 | Out-String)
    Check 'uninstall -WhatIf deletes nothing and says so' ((Test-Path "$inst\netgate.exe") -and $o -match 'nothing was changed') $o
    $o = (& $uninstall -InstallDir $inst *>&1 | Out-String)
    Check 'uninstall removes the install folder and shortcut' ((-not (Test-Path $inst)) -and (-not (Test-Path "$pd\Microsoft\Windows\Start Menu\Programs\netgate.lnk"))) $o
    Check 'uninstall keeps the config without -RemoveConfig' (Test-Path -LiteralPath (Join-Path $data 'config.json')) $o
    $e = Try-Run { & $uninstall -InstallDir $inst -RemoveConfig *>&1 | Out-Null }
    Check 'uninstall twice is harmless' ($null -eq $e) $e
    Check 'uninstall -RemoveConfig removes the config folder' (-not (Test-Path $data)) ''
}
catch { $script:fail++; Rep ('FAIL  script error: ' + $_.Exception.Message) }
finally {
    $env:ProgramData = $realPD
    Get-Process -Name netgate-service -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$root*" } | Stop-Process -Force -ErrorAction SilentlyContinue
    Rep ("RESULT: PASS {0}  FAIL {1}" -f $script:pass, $script:fail)
    Rep 'DONE'
}
# A failed check must fail the script, not only the report.
if ($script:fail -gt 0) { exit 1 }
