<#
.SYNOPSIS
  Static check of every PowerShell script in scripts\ (runs in CI, safe: nothing is executed).
.DESCRIPTION
  Fails on:
    * syntax errors;
    * a function whose name is also a built-in alias or command (an alias wins over a function with the
      same name, so the script silently calls something else: `R` is Invoke-History, `Lp` is Out-Printer);
    * function names shorter than 3 characters (they are too easy to collide with aliases);
    * `"$var:"` inside a double-quoted string (PowerShell reads it as a drive-qualified variable; use `${var}:`).
#>
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$failed = 0
foreach ($file in Get-ChildItem -LiteralPath $here -Filter '*.ps1') {
    $errors = $null; $tokens = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    foreach ($e in $errors) {
        Write-Host "FAIL $($file.Name):$($e.Extent.StartLineNumber) syntax: $($e.Message)"
        $failed++
    }
    $funcs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    foreach ($f in $funcs) {
        $name = $f.Name
        if ($name.Length -lt 3) {
            Write-Host "FAIL $($file.Name):$($f.Extent.StartLineNumber) function '$name' is too short (use 3+ characters, e.g. Rep, Log-Line)"
            $failed++
        }
        $clash = Get-Command -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.CommandType -ne 'Function' } | Select-Object -First 1
        if ($clash) {
            Write-Host "FAIL $($file.Name):$($f.Extent.StartLineNumber) function '$name' clashes with the built-in $($clash.CommandType) '$($clash.Name)'; rename it"
            $failed++
        }
    }
    foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
        if ($s.Value -match '\$[A-Za-z_][A-Za-z0-9_]*:(?![:\w])' -and $s.Extent.Text -match '\$[A-Za-z_][A-Za-z0-9_]*:(?![:\w])') {
            Write-Host ('FAIL ' + $file.Name + ':' + $s.Extent.StartLineNumber + ' a double-quoted string contains a variable followed by a colon; write it with braces')
            $failed++
        }
    }
}
if ($failed) { Write-Host "$failed problem(s)"; exit 1 }
Write-Host 'scripts OK'
