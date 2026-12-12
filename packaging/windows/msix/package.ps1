<#
.SYNOPSIS
  Packages the Microsoft Store build of Ferrum Anvil as an unsigned MSIX.

.DESCRIPTION
  Stages the Store-channel desktop executable (compiled with
  ANVIL_DISTRIBUTION=microsoft-store), the license files and the Store logos,
  renders AppxManifest.xml from the template and the resolved identity
  (msix.mjs), indexes the logos into resources.pri (MakePri) and packs the
  MSIX (MakeAppx, SHA-256 block map). The package is not signed: the Microsoft
  Store signs it after certification. A development-signed copy is made only
  by test-install.ps1, for a test install, and is never uploaded.

  Writes into -OutDir: the .msix, package-info.json (identity, version,
  digests of the package and of every staged file, tools) and SHA256SUMS.

.EXAMPLE
  pwsh packaging/windows/msix/package.ps1 -Exe target/x86_64-pc-windows-msvc/release/anvil-desktop.exe -Info msix-info.json -OutDir dist/msstore
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Exe,
  [Parameter(Mandatory)] [string] $Info,
  [Parameter(Mandatory)] [string] $OutDir,
  [string] $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
  # Unix time applied to every staged file, so the staging (and the block map's
  # file list) does not depend on when the job ran. Defaults to SOURCE_DATE_EPOCH.
  [long] $Epoch = $(if ($env:SOURCE_DATE_EPOCH) { [long]$env:SOURCE_DATE_EPOCH } else { 0 })
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'common.ps1')

$here = $PSScriptRoot
# $identity, not $info: PowerShell names are case-insensitive, so $info would
# overwrite the [string] parameter $Info with the parsed object.
$identity = Get-Content -Raw -LiteralPath $Info | ConvertFrom-Json
$exePath = (Resolve-Path -LiteralPath $Exe).Path

# --- the executable is the Store channel's ------------------------------------
$channel = Get-ChannelMarker $exePath
if ($channel -ne 'microsoft-store') {
  throw "$exePath was compiled for the '$channel' distribution channel; the Store package needs a build with ANVIL_DISTRIBUTION=microsoft-store"
}
Write-Host "ok: $exePath is the microsoft-store channel build"

# --- staging ------------------------------------------------------------------
$work = Join-Path ([IO.Path]::GetTempPath()) ("anvil-msix-" + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $work 'stage'
New-Item -ItemType Directory -Force -Path $stage, (Join-Path $stage 'Assets'), (Join-Path $stage 'licenses'), $OutDir | Out-Null
try {
  Copy-Item -LiteralPath $exePath -Destination (Join-Path $stage $identity.executable)
  foreach ($f in 'LICENSE', 'LICENSE-COMMERCIAL.md', 'THIRD_PARTY_LICENSES.md') {
    Copy-Item -LiteralPath (Join-Path $RepoRoot $f) -Destination (Join-Path $stage "licenses\$f")
  }
  $assets = @(Get-ChildItem -LiteralPath (Join-Path $here 'assets') -Filter '*.png' | Sort-Object Name)
  if ($assets.Count -eq 0) { throw 'packaging/windows/msix/assets has no logos (run generate-assets.sh)' }
  foreach ($a in $assets) { Assert-PngSize $a.FullName; Copy-Item -LiteralPath $a.FullName -Destination (Join-Path $stage 'Assets') }

  node (Join-Path $here 'msix.mjs') render --info $Info --template (Join-Path $here 'AppxManifest.xml.template') --out (Join-Path $stage 'AppxManifest.xml')
  if ($LASTEXITCODE) { throw 'rendering AppxManifest.xml failed' }
  node (Join-Path $here 'msix.mjs') check-manifest --info $Info --manifest (Join-Path $stage 'AppxManifest.xml')
  if ($LASTEXITCODE) { throw 'the rendered AppxManifest.xml does not match the resolved identity' }

  $sdk = Find-SdkTools
  Write-Host "Windows SDK tools: $($sdk.Dir)"

  # resources.pri: the logos' scale and target-size variants.
  $priConfig = Join-Path $work 'priconfig.xml'
  & $sdk.MakePri createconfig /cf $priConfig /dq en-US /pv 10.0.0 /o | Out-Host
  if ($LASTEXITCODE) { throw "makepri createconfig exited $LASTEXITCODE" }
  # Drop createconfig's <packaging> section: its automatic splits (language,
  # scale, DirectX level) write resources.scale-*.pri files that only an app
  # bundle uses. This single package keeps every logo variant in one
  # resources.pri.
  [xml]$cfg = Get-Content -Raw -LiteralPath $priConfig
  $splits = @($cfg.SelectNodes('//packaging'))
  if ($splits.Count -eq 0) { throw "makepri createconfig wrote no <packaging> section to remove; check $priConfig" }
  foreach ($node in $splits) { [void]$node.ParentNode.RemoveChild($node) }
  $cfg.Save($priConfig)
  & $sdk.MakePri new /pr $stage /cf $priConfig /mn (Join-Path $stage 'AppxManifest.xml') /of (Join-Path $stage 'resources.pri') /o | Out-Host
  if ($LASTEXITCODE) { throw "makepri new exited $LASTEXITCODE" }
  $pri = @(Get-ChildItem -LiteralPath $stage -Recurse -File -Filter '*.pri' | ForEach-Object { $_.Name })
  if ($pri.Count -ne 1 -or $pri[0] -ne 'resources.pri') { throw "makepri wrote $($pri -join ', '); expected resources.pri only" }

  $stamp = [DateTimeOffset]::FromUnixTimeSeconds($Epoch).UtcDateTime
  Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.LastWriteTimeUtc = $stamp; $_.CreationTimeUtc = $stamp }

  $suffix = if ($identity.kind -eq 'production') { '' } else { '_development' }
  $name = "FerrumAnvil_$($identity.msixVersion)_$($identity.architecture)$suffix.msix"
  $msix = Join-Path (Resolve-Path -LiteralPath $OutDir).Path $name
  & $sdk.MakeAppx pack /v /h SHA256 /d $stage /p $msix /o | Out-Host
  if ($LASTEXITCODE) { throw "makeappx pack exited $LASTEXITCODE" }

  $files = @(Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
      [ordered]@{
        path   = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
        size   = $_.Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
      }
    })
  $pkgHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $msix).Hash.ToLowerInvariant()
  $record = [ordered]@{
    product           = 'Ferrum Anvil'
    channel           = 'microsoft-store'
    kind              = $identity.kind
    version           = $identity.version
    msix_version      = $identity.msixVersion
    architecture      = $identity.architecture
    identity          = [ordered]@{
      name                   = $identity.name
      publisher              = $identity.publisher
      publisher_display_name = $identity.publisherDisplayName
      family_name            = $identity.familyName
      product_id             = $identity.productId
    }
    file              = $name
    size              = (Get-Item -LiteralPath $msix).Length
    sha256            = $pkgHash
    signed            = $false
    signing           = 'unsigned: the Microsoft Store signs the package after certification'
    executable_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $exePath).Hash.ToLowerInvariant()
    staged_files      = $files
    tools             = [ordered]@{ makeappx = $sdk.MakeAppx; makepri = $sdk.MakePri; sdk_version = $sdk.Version }
    commit            = $env:GITHUB_SHA
    run               = if ($env:GITHUB_RUN_ID) { "$env:GITHUB_SERVER_URL/$env:GITHUB_REPOSITORY/actions/runs/$env:GITHUB_RUN_ID" } else { $null }
    source_date_epoch = $Epoch
  }
  $record | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $OutDir 'package-info.json')
  "$pkgHash  $name" | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $OutDir 'SHA256SUMS')
  Write-Host "ok: $name ($($record.size) bytes) sha256 $pkgHash, $($files.Count) files, $($identity.kind) identity $($identity.familyName)"
}
finally {
  Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
