<#
.SYNOPSIS
  Test of the folder-overlap check in install.ps1 (runs in CI; safe: install.ps1 is only parsed).
.DESCRIPTION
  Takes the Test-FolderOverlap function out of the syntax tree of install.ps1 and calls it with made-up
  paths. Nothing else of install.ps1 runs, no elevation is needed and no file or folder is touched.
#>
$ErrorActionPreference = 'Stop'
$install = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'install.ps1'
$errors = $null; $tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($install, [ref]$tokens, [ref]$errors)
if ($errors) { throw "install.ps1 has syntax errors: $($errors[0].Message)" }

$func = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-FolderOverlap' }, $true)
if (-not $func) { throw 'install.ps1 has no Test-FolderOverlap function' }
. ([scriptblock]::Create($func.Extent.Text))

$failed = 0

# The function only matters if the script calls it with the two folders.
$call = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -eq 'Test-FolderOverlap $SourceDir $InstallDir' }, $true)
if (-not $call) { Write-Host 'FAIL install.ps1 does not call Test-FolderOverlap $SourceDir $InstallDir'; $failed++ }

# Source, install folder, whether install.ps1 must refuse the pair, case name.
$cases = @(
    @('C:\apps\netgate', 'C:\apps\netgate', $true, 'same folder'),
    @('C:\apps\netgate\', 'C:\apps\netgate', $true, 'same folder, trailing backslash'),
    @('C:\APPS\NetGate', 'C:\apps\netgate', $true, 'same folder, other case'),
    @('C:\apps\netgate\release', 'C:\apps\netgate', $true, 'source inside the install folder'),
    @('C:\apps', 'C:\apps\netgate', $true, 'install folder inside the source'),
    @('C:\', 'C:\apps\netgate', $true, 'source is the drive root'),
    @('C:\apps\netgate-src', 'C:\apps\netgate', $false, 'sibling whose name starts with the install folder name'),
    @('C:\apps\net', 'C:\apps\netgate', $false, 'sibling whose name is a prefix of the install folder name'),
    @('C:\apps\netgate', 'C:\apps\netgate-src\netgate', $false, 'install folder under a sibling with a longer name'),
    @('D:\', 'C:\apps\netgate', $false, 'another drive')
)
foreach ($c in $cases) {
    $source, $dest, $refused, $label = $c
    $got = Test-FolderOverlap $source $dest
    if ($got -ne $refused) {
        Write-Host "FAIL ${label}: '$source' and '$dest' gave $got, expected $refused"
        $failed++
    }
}
if ($failed) { Write-Host "$failed problem(s)"; exit 1 }
Write-Host "install path checks OK ($($cases.Count) cases)"
