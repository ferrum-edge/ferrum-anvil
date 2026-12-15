<#
.SYNOPSIS
  Records what Windows says about a Ferrum Anvil installed FROM the Microsoft
  Store: the evidence that the Store signed and delivered the package.

.DESCRIPTION
  Run on a clean Windows 10 (2004 or later) or 11 machine after installing
  Ferrum Anvil from its Microsoft Store listing, as the user who installed it
  (no administrator rights needed). It changes nothing. It writes
  store-install.json with:
    - the package full name, family name, version and publisher;
    - SignatureKind, which Windows reports as "Store" only for a package the
      Microsoft Store signed (a development-signed package reports
      "Developer", a sideloaded enterprise one "Enterprise");
    - the installed executable's distribution channel and SHA-256, which
      should match package-info.json's executable_sha256 for that version.
  Attach the file to the release's evidence (docs/microsoft-store.md).

.EXAMPLE
  pwsh -File verify-store-install.ps1 -ExpectedFamilyName <family name> -ExpectedExecutableSha256 <executable_sha256 from package-info.json>
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $ExpectedFamilyName,
  # package-info.json's executable_sha256 for the release you installed.
  [Parameter(Mandatory)] [string] $ExpectedExecutableSha256,
  [string] $Out = 'store-install.json'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'common.ps1')

$pkg = @(Get-AppxPackage | Where-Object { $_.PackageFamilyName -eq $ExpectedFamilyName })
if ($pkg.Count -ne 1) { throw "expected one installed package in family $ExpectedFamilyName, found $($pkg.Count)" }
$pkg = $pkg[0]
$exe = Join-Path $pkg.InstallLocation 'FerrumAnvil.exe'
$exeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
$record = [ordered]@{
  observed_at          = (Get-Date).ToUniversalTime().ToString('o')
  windows              = [Environment]::OSVersion.VersionString
  package_full_name    = $pkg.PackageFullName
  family_name          = $pkg.PackageFamilyName
  version              = "$($pkg.Version)"
  publisher            = $pkg.Publisher
  signature_kind       = "$($pkg.SignatureKind)"
  is_development_mode  = [bool]$pkg.IsDevelopmentMode
  channel              = Get-ChannelMarker $exe
  executable_sha256    = $exeHash
  sha256_matches       = $exeHash -eq $ExpectedExecutableSha256.Trim().ToLowerInvariant()
}
$record.detail = if ($record.signature_kind -eq 'Store') { 'Windows reports the installed package as Store-signed' } else { "Windows reports SignatureKind '$($record.signature_kind)', not 'Store': this is not a Store-delivered package" }
$record | ConvertTo-Json | Set-Content -Encoding utf8NoBOM -LiteralPath $Out
$record | Format-List | Out-Host
if ($record.signature_kind -ne 'Store' -or $record.channel -ne 'microsoft-store' -or -not $record.sha256_matches) { exit 1 }
