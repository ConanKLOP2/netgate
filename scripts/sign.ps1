<#
.SYNOPSIS
  Sign files (exe, msi) with a code signing certificate from a PFX file.
.DESCRIPTION
  The PFX password is read from the environment variable NETGATE_SIGN_PASSWORD, never from the
  command line. Fails unless every file ends up carrying a signature of that certificate (and a
  timestamp, unless -NoTimestamp). Whether Windows TRUSTS the signature depends on the certificate.
.PARAMETER AllowUntrusted
  Accept a certificate this machine does not trust (the CI self-test uses a throwaway one).
.EXAMPLE
  $env:NETGATE_SIGN_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
  .\scripts\sign.ps1 -PfxPath cert.pfx -Files target\release\netgate.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PfxPath,
    [Parameter(Mandatory = $true)][string[]]$Files,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$NoTimestamp,
    [switch]$AllowUntrusted
)

$ErrorActionPreference = 'Stop'
$password = $env:NETGATE_SIGN_PASSWORD
if (-not $password) { throw 'Set NETGATE_SIGN_PASSWORD to the PFX password.' }
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path -LiteralPath $PfxPath).Path, $password)
try {
    if (-not $cert.HasPrivateKey) { throw 'The PFX holds no private key.' }
    foreach ($file in $Files) {
        $full = (Resolve-Path -LiteralPath $file).Path
        $options = @{ LiteralPath = $full; Certificate = $cert; HashAlgorithm = 'SHA256' }
        if (-not $NoTimestamp) { $options.TimestampServer = $TimestampServer }
        [void](Set-AuthenticodeSignature @options)
        $s = Get-AuthenticodeSignature -LiteralPath $full
        if (-not $s.SignerCertificate -or $s.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
            throw "$full is not signed ($($s.Status): $($s.StatusMessage))"
        }
        if ($s.Status -eq 'HashMismatch' -or $s.Status -eq 'NotSigned') { throw "$full has a broken signature ($($s.Status))" }
        if ($s.Status -ne 'Valid' -and -not $AllowUntrusted) { throw "$full signature is not valid ($($s.Status): $($s.StatusMessage))" }
        if (-not $NoTimestamp -and -not $s.TimeStamperCertificate) { throw "$full has no timestamp" }
        Write-Host "signed $full ($($s.Status))"
    }
}
finally { $cert.Dispose() }
