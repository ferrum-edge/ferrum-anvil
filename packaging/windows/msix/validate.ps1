<#
.SYNOPSIS
  Validates a Ferrum Anvil Store MSIX without installing or running it.

.DESCRIPTION
  Checks, writing each result to -Results (JSON) and failing on any failure:
    digest      the package matches package-info.json and SHA256SUMS
    unpack      MakeAppx unpacks it (its own format and manifest-schema checks)
    unsigned    it carries no signature: the Store package is signed by the Store
    manifest    identity, version mapping, architecture, executable, full-trust
                runtime and the one capability match the resolved identity
    contents    exactly the expected files, each with the digest packaging recorded
    channel     the executable is the microsoft-store channel build
    logos       every logo has the size its name asks for
    imports     every DLL the executable imports ships with Windows (no VC++ or
                other redistributable the package would have to carry)
  The release artifact safety check (scripts/release-check.sh: no WebDriver
  server, no E2E hooks) runs on the same executable in the build workflow.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Package,
  [Parameter(Mandatory)] [string] $PackageInfo,
  [Parameter(Mandatory)] [string] $Info,
  [Parameter(Mandatory)] [string] $Results
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'common.ps1')

# $checks, not $results: PowerShell names are case-insensitive, so $results
# would overwrite the [string] parameter $Results.
$checks = [ordered]@{}
$failed = $false
function Record([string] $Name, [bool] $Ok, [string] $Detail) {
  $script:checks[$Name] = [ordered]@{ status = if ($Ok) { 'pass' } else { 'fail' }; detail = $Detail }
  if ($Ok) { Write-Host "ok: ${Name}: $Detail" } else { Write-Host "::error::${Name}: $Detail"; $script:failed = $true }
}
function Check([string] $Name, [scriptblock] $Body) {
  try { $detail = & $Body; Record $Name $true "$detail" } catch { Record $Name $false $_.Exception.Message }
}

$pkgInfo = Get-Content -Raw -LiteralPath $PackageInfo | ConvertFrom-Json
$sdk = Find-SdkTools
$work = Join-Path ([IO.Path]::GetTempPath()) ("anvil-msix-validate-" + [guid]::NewGuid().ToString('N'))
$unpacked = Join-Path $work 'unpacked'
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
  Check 'digest' {
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $Package).Hash.ToLowerInvariant()
    if ($h -ne $pkgInfo.sha256) { throw "package sha256 $h, package-info.json records $($pkgInfo.sha256)" }
    $sums = Join-Path (Split-Path -Parent $PackageInfo) 'SHA256SUMS'
    if (Test-Path $sums) {
      $line = "$h  $(Split-Path -Leaf $Package)"
      if (-not ((Get-Content -LiteralPath $sums) -contains $line)) { throw "SHA256SUMS has no line '$line'" }
    }
    "sha256 $h"
  }

  Check 'unpack' {
    $out = & $sdk.MakeAppx unpack /v /p $Package /d $unpacked /o 2>&1
    if ($LASTEXITCODE) { throw "makeappx unpack exited ${LASTEXITCODE}: $($out | Select-Object -Last 5)" }
    "makeappx $($sdk.Version) unpacked it"
  }

  Check 'unsigned' {
    # Read the package itself (an MSIX is a ZIP), not the unpacked folder, so a
    # failed unpack cannot make this pass.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Package).Path)
    try { $names = @($zip.Entries | ForEach-Object FullName) } finally { $zip.Dispose() }
    if (-not ($names -contains 'AppxManifest.xml')) { throw 'the package has no AppxManifest.xml at its root, so its signature cannot be judged' }
    if ($names -contains 'AppxSignature.p7x') { throw 'the package is signed; the Store package must be the unsigned one (a development-signed copy is for test installs only)' }
    'no AppxSignature.p7x in the package: the Microsoft Store signs it after certification'
  }

  Check 'manifest' {
    $out = node (Join-Path $PSScriptRoot 'msix.mjs') check-manifest --info $Info --manifest (Join-Path $unpacked 'AppxManifest.xml') 2>&1
    if ($LASTEXITCODE) { throw ($out -join '; ') }
    ($out -join ' ')
  }

  Check 'contents' {
    $footprint = @('AppxManifest.xml', 'AppxBlockMap.xml', '[Content_Types].xml')
    $recorded = @{}
    foreach ($f in $pkgInfo.staged_files) { $recorded[$f.path] = $f.sha256 }
    $actual = @(Get-ChildItem -LiteralPath $unpacked -Recurse -File | ForEach-Object { $_.FullName.Substring($unpacked.Length + 1).Replace('\', '/') })
    $extra = @($actual | Where-Object { -not $recorded.ContainsKey($_) -and $footprint -notcontains $_ })
    $missing = @($recorded.Keys | Where-Object { $actual -notcontains $_ })
    if ($extra) { throw "unexpected files: $($extra -join ', ')" }
    if ($missing) { throw "missing files: $($missing -join ', ')" }
    $allowed = '^(FerrumAnvil\.exe|resources\.pri|AppxManifest\.xml|licenses/(LICENSE|LICENSE-COMMERCIAL\.md|THIRD_PARTY_LICENSES\.md)|Assets/[A-Za-z0-9._-]+\.png)$'
    $odd = @($recorded.Keys | Where-Object { $_ -notmatch $allowed })
    if ($odd) { throw "files outside the allowed set: $($odd -join ', ')" }
    foreach ($p in $recorded.Keys) {
      if ($p -eq 'AppxManifest.xml') { continue } # MakeAppx may normalize the manifest it writes
      $h = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $unpacked $p)).Hash.ToLowerInvariant()
      if ($h -ne $recorded[$p]) { throw "$p has sha256 $h, packaging recorded $($recorded[$p])" }
    }
    foreach ($l in 'licenses/LICENSE', 'licenses/LICENSE-COMMERCIAL.md', 'licenses/THIRD_PARTY_LICENSES.md') { if ($actual -notcontains $l) { throw "license file $l is missing" } }
    "$($actual.Count) files: the executable, resources.pri, $(@($actual | Where-Object { $_ -like 'Assets/*' }).Count) logos, 3 license files and the package footprint"
  }

  $exe = Join-Path $unpacked 'FerrumAnvil.exe'
  Check 'channel' {
    $c = Get-ChannelMarker $exe
    if ($c -ne 'microsoft-store') { throw "the packaged executable is the '$c' channel build" }
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
    if ($h -ne $pkgInfo.executable_sha256) { throw "the packaged executable's sha256 $h is not the compiled one's ($($pkgInfo.executable_sha256))" }
    'microsoft-store channel build (in-app updater compiled out of use); same digest as the compiled executable'
  }

  Check 'logos' {
    $logos = @(Get-ChildItem -LiteralPath (Join-Path $unpacked 'Assets') -Filter '*.png')
    foreach ($l in $logos) { Assert-PngSize $l.FullName }
    foreach ($need in 'StoreLogo.scale-100.png', 'Square44x44Logo.scale-100.png', 'Square150x150Logo.scale-100.png', 'Square44x44Logo.targetsize-256_altform-unplated.png') {
      if (-not ($logos.Name -contains $need)) { throw "$need is missing" }
    }
    "$($logos.Count) logos, each the size its name asks for"
  }

  Check 'imports' {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $dumpbin = $null
    if (Test-Path $vswhere) {
      $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
      if ($vs) { $dumpbin = Get-ChildItem -Path (Join-Path $vs 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe') -ErrorAction SilentlyContinue | Select-Object -Last 1 -ExpandProperty FullName }
    }
    if (-not $dumpbin) { throw 'dumpbin.exe (Visual Studio C++ tools) was not found, so the imports were not checked' }
    $lines = & $dumpbin /nologo /dependents $exe
    if ($LASTEXITCODE) { throw "dumpbin exited $LASTEXITCODE" }
    $dlls = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9._-]+\.dll$' } | Sort-Object -Unique)
    if (-not $dlls) { throw 'dumpbin listed no imported DLLs' }
    $redist = @($dlls | Where-Object { $_ -match '^(vcruntime|msvcp|concrt|vccorlib|ucrtbased)' })
    if ($redist) { throw "imports Visual C++ runtime DLLs the package does not carry: $($redist -join ', ')" }
    $system = Join-Path $env:SystemRoot 'System32'
    $notSystem = @($dlls | Where-Object { $_ -notmatch '^api-ms-win-' -and $_ -notmatch '^ext-ms-' -and -not (Test-Path (Join-Path $system $_)) })
    if ($notSystem) { throw "imports DLLs that are not part of Windows: $($notSystem -join ', ')" }
    "$($dlls.Count) imported DLLs, all part of Windows: $($dlls -join ', ')"
  }

}
finally {
  $checks | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8NoBOM -LiteralPath $Results
  Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
if ($failed) { exit 1 }
