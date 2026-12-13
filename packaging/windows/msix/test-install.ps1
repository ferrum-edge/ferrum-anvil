<#
.SYNOPSIS
  Installs, launches, upgrades and removes a Ferrum Anvil Store MSIX on a
  disposable Windows machine (a GitHub-hosted runner), with an ephemeral
  development signature.

.DESCRIPTION
  Windows installs only signed packages. This script makes a throw-away
  self-signed certificate whose subject is the package's Publisher, trusts it
  in LocalMachine\TrustedPeople, signs a COPY of the package with it and
  installs that copy. The unsigned package passed in is not modified. The
  certificate, its trust and the copies are removed at the end, pass or fail.
  Never run this on a machine you use: it trusts a certificate machine-wide
  for the duration of the run.

  Checks, each recorded in -Results (JSON):
    dev_sign          the copy is signed with the ephemeral certificate
    install           Add-AppxPackage installs it; family name and version match
    launch            the app starts from its package identity (shell:AppsFolder),
                      stays up, shows the 'Ferrum Anvil' window and starts WebView2
    channel_log       the packaged app logs channel="microsoft-store",
                      updates="microsoft-store", packaged=true and its data
                      folder "Ferrum Anvil (Microsoft Store)" (no override):
                      the in-app updater is off in the packaged environment
    no_standalone_data with a standalone data folder planted beforehand, the
                      Store app neither changed it nor created the standalone
                      folder inside its package storage
    upgrade           a copy repacked one patch version higher installs over it
                      and files in the package's data (its log and a marker in
                      its data folder) are still there
  The app is not driven through its UI, so no profile is created or reopened:
  profile storage after an upgrade is not covered here.
    uninstall         Remove-AppxPackage removes it and its package data
    reinstall         it installs and launches again after removal
    wack              Windows App Certification Kit, when the runner has it
                      (recorded as not_run otherwise; never a silent pass)

  The runner's account is an administrator with UAC off, so this does not
  prove a standard-user launch; see docs/microsoft-store.md.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Package,
  [Parameter(Mandatory)] [string] $Info,
  [Parameter(Mandatory)] [string] $OutDir,
  [int] $AliveSeconds = 20,
  [switch] $SkipWack
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'common.ps1')

# $identity, not $info: PowerShell names are case-insensitive, so $info would
# overwrite the [string] parameter $Info with the parsed object.
$identity = Get-Content -Raw -LiteralPath $Info | ConvertFrom-Json
$sdk = Find-SdkTools
New-Item -ItemType Directory -Force -Path $OutDir, (Join-Path $OutDir 'screenshots'), (Join-Path $OutDir 'logs') | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("anvil-msix-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$results = [ordered]@{}
$failed = $false
function Record([string] $Name, [string] $Status, [string] $Detail) {
  $script:results[$Name] = [ordered]@{ status = $Status; detail = $Detail }
  switch ($Status) {
    'pass' { Write-Host "ok: ${Name}: $Detail" }
    'not_run' { Write-Host "::warning::${Name} not run: $Detail" }
    default { Write-Host "::error::${Name}: $Detail"; $script:failed = $true }
  }
}
function Check([string] $Name, [scriptblock] $Body) {
  try { $d = & $Body; Record $Name 'pass' "$d"; return $true } catch { Record $Name 'fail' $_.Exception.Message; return $false }
}

$pfn = $identity.familyName
$appId = 'FerrumAnvil'
$packageData = Join-Path $env:LOCALAPPDATA "Packages\$pfn"
$cert = $null
$trusted = $null
# A standalone install's data folder, planted before the Store app first runs.
$standaloneData = Join-Path $env:APPDATA 'Ferrum Anvil'
$fixture = Join-Path $standaloneData 'msix-test-standalone-fixture.txt'
$fixtureText = "standalone fixture $([guid]::NewGuid().ToString('N'))"
$planted = $false
# Where AppData writes of the packaged app land (file-system virtualization).
$virtualRoaming = Join-Path $packageData 'LocalCache\Roaming'
$storeFolder = 'Ferrum Anvil (Microsoft Store)'

function Remove-Installed {
  Get-AppxPackage -Name $identity.name -ErrorAction SilentlyContinue | ForEach-Object { Remove-AppxPackage -Package $_.PackageFullName -ErrorAction SilentlyContinue }
}

function Sign-Copy([string] $Source, [string] $Dest) {
  Copy-Item -LiteralPath $Source -Destination $Dest -Force
  $out = & $sdk.SignTool sign /fd SHA256 /sha1 $script:cert.Thumbprint /s My $Dest 2>&1
  if ($LASTEXITCODE) { throw "signtool sign exited ${LASTEXITCODE}: $($out | Select-Object -Last 3)" }
  $sig = Get-AuthenticodeSignature -LiteralPath $Dest
  if ($sig.SignerCertificate.Thumbprint -ne $script:cert.Thumbprint) { throw "the copy is not signed by the ephemeral certificate ($($sig.Status))" }
}

# The WebView2 processes started by the app (msedgewebview2.exe descendants).
function Get-WebViewCount([int] $AppPid) {
  $all = @(Get-CimInstance Win32_Process)
  $ids = @($AppPid); $found = @()
  for ($round = 0; $round -lt 4; $round++) {
    $seen = @($found | ForEach-Object { $_.ProcessId })
    $kids = @($all | Where-Object { $ids -contains $_.ParentProcessId -and $seen -notcontains $_.ProcessId })
    if (-not $kids) { break }
    $found += $kids; $ids += @($kids | ForEach-Object { $_.ProcessId })
  }
  @($found | Where-Object { $_.Name -eq 'msedgewebview2.exe' }).Count
}

function Save-Screenshot([string] $Name) {
  try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
    $bmp.Save((Join-Path $OutDir "screenshots\$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    return "screenshots/$Name.png"
  } catch { return 'none' }
}

# Start the installed app the way the Start menu does (through its package
# identity), check it stays up with its window and WebView2, then stop it.
function Start-Packaged([string] $Name) {
  $pkg = Get-AppxPackage -Name $identity.name
  if (-not $pkg) { throw 'the package is not installed' }
  $exe = Join-Path $pkg.InstallLocation $identity.executable
  Start-Process -FilePath 'explorer.exe' -ArgumentList "shell:AppsFolder\$($pkg.PackageFamilyName)!$appId"
  $proc = $null
  for ($i = 0; $i -lt 30 -and -not $proc; $i++) {
    Start-Sleep -Seconds 1
    $proc = Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($identity.executable)) -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | Select-Object -First 1
  }
  if (-not $proc) { throw "no $($identity.executable) process from $($pkg.InstallLocation) within 30s" }
  $title = ''
  for ($i = 1; $i -le $AliveSeconds; $i++) {
    Start-Sleep -Seconds 1
    $proc.Refresh()
    if ($proc.HasExited) { throw "the packaged app exited ${i}s after launch with code $($proc.ExitCode)" }
    if ($proc.MainWindowHandle -ne [IntPtr]::Zero) { $title = $proc.MainWindowTitle }
  }
  $web = Get-WebViewCount $proc.Id
  $shot = Save-Screenshot $Name
  & taskkill.exe /PID $proc.Id /T /F *> $null
  Start-Sleep -Seconds 3
  if ($title -ne 'Ferrum Anvil') { throw "the top-level window is titled '$title', expected 'Ferrum Anvil'" }
  if ($web -lt 1) { throw 'the app showed a window but started no WebView2 (msedgewebview2.exe) process' }
  "pid $($proc.Id) from $exe stayed up ${AliveSeconds}s; window 'Ferrum Anvil'; $web WebView2 process(es); screenshot: $shot"
}

# The app's log as the packaged process wrote it: AppData writes of a packaged
# app land in its package's LocalCache (file-system virtualization); the real
# folder is looked at too, so a change in that behaviour shows up as a finding
# rather than as a missing log.
function Find-AppLog {
  $virtual = Get-ChildItem -LiteralPath $packageData -Recurse -Filter 'anvil.log' -File -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($virtual) { return $virtual }
  Get-Item -LiteralPath (Join-Path $env:LOCALAPPDATA 'com.ferrumedge.anvil.msstore\logs\anvil.log') -ErrorAction SilentlyContinue
}

try {
  Remove-Installed
  if (Test-Path -LiteralPath $standaloneData) { throw "$standaloneData already exists; run this on a disposable machine without Ferrum Anvil" }
  New-Item -ItemType Directory -Path $standaloneData | Out-Null
  $planted = $true
  Set-Content -LiteralPath $fixture -Value $fixtureText -Encoding utf8NoBOM

  $ok = Check 'dev_sign' {
    $script:cert = New-SelfSignedCertificate -Type Custom -Subject $identity.publisher -KeyUsage DigitalSignature -KeyAlgorithm RSA -KeyLength 3072 `
      -FriendlyName 'Ferrum Anvil MSIX test (ephemeral, CI only)' -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1) `
      -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
    $cer = Join-Path $work 'ephemeral.cer'
    Export-Certificate -Cert $script:cert -FilePath $cer | Out-Null
    $script:trusted = Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople'
    Sign-Copy $Package (Join-Path $work 'dev-signed.msix')
    "copy signed by ephemeral certificate $($script:cert.Thumbprint) (subject $($identity.publisher)), trusted in LocalMachine\TrustedPeople for this run only"
  }
  if (-not $ok) { throw 'cannot install without a signed copy' }

  $installed = Check 'install' {
    Add-AppxPackage -Path (Join-Path $work 'dev-signed.msix')
    $pkg = Get-AppxPackage -Name $identity.name
    if (-not $pkg) { throw 'Get-AppxPackage does not list the package after Add-AppxPackage' }
    if ($pkg.PackageFamilyName -ne $pfn) { throw "family name $($pkg.PackageFamilyName), expected $pfn" }
    if ("$($pkg.Version)" -ne $identity.msixVersion) { throw "installed version $($pkg.Version), expected $($identity.msixVersion)" }
    if ("$($pkg.Architecture)" -ne 'X64') { throw "architecture $($pkg.Architecture), expected X64" }
    "$($pkg.PackageFullName) installed per user at $($pkg.InstallLocation) (signature kind $($pkg.SignatureKind))"
  }

  if ($installed) {
    Check 'launch' { Start-Packaged 'launch_first_run' } | Out-Null

    Check 'channel_log' {
      $log = Find-AppLog
      if (-not $log) { throw "the packaged app wrote no anvil.log under $packageData" }
      Copy-Item -LiteralPath $log.FullName -Destination (Join-Path $OutDir 'logs\anvil-first-run.log')
      $line = Select-String -LiteralPath $log.FullName -Pattern 'anvil_desktop: distribution ' | Select-Object -Last 1
      if (-not $line) { throw "anvil.log has no distribution line" }
      foreach ($want in 'channel="microsoft-store"', 'updates="microsoft-store"', 'packaged=true', "data_folder=`"$storeFolder`"", 'data_override=false') {
        if (-not $line.Line.Contains($want)) { throw "the distribution line '$($line.Line)' lacks $want" }
      }
      "$($line.Line.Trim()) (log at $($log.FullName))"
    } | Out-Null

    Check 'no_standalone_data' {
      $left = @(Get-ChildItem -LiteralPath $standaloneData -Recurse -Force | ForEach-Object { $_.FullName })
      if ($left.Count -ne 1 -or $left[0] -ne $fixture) { throw "the standalone data folder changed while the Store app ran: $($left -join ', ')" }
      if ((Get-Content -Raw -LiteralPath $fixture).Trim() -ne $fixtureText) { throw 'the standalone fixture file was modified' }
      $virtualStandalone = Join-Path $virtualRoaming 'Ferrum Anvil'
      if (Test-Path -LiteralPath $virtualStandalone) { throw "$virtualStandalone exists: the Store app wrote to the standalone data folder (redirected into its package storage)" }
      "the planted standalone folder $standaloneData is unchanged and the package storage has no standalone folder; the app logged its data folder as '$storeFolder' (no profile was created: the app is not driven through its UI)"
    } | Out-Null

    Check 'upgrade' {
      $before = Find-AppLog
      if (-not $before) { throw 'nothing from the first launch to check after the upgrade' }
      $marker = "msix-upgrade-marker-$([guid]::NewGuid().ToString('N'))"
      Add-Content -LiteralPath $before.FullName -Value $marker
      # The data folder as the packaged app sees it (%APPDATA%\$storeFolder).
      $dataMarker = Join-Path (Join-Path $virtualRoaming $storeFolder) 'msix-upgrade-marker.txt'
      New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dataMarker) | Out-Null
      Set-Content -LiteralPath $dataMarker -Value $marker -Encoding utf8NoBOM
      $unpacked = Join-Path $work 'upgrade'
      & $sdk.MakeAppx unpack /p $Package /d $unpacked /o | Out-Null
      if ($LASTEXITCODE) { throw "makeappx unpack exited $LASTEXITCODE" }
      $v = [version]$identity.msixVersion
      # Raise the fourth part, which production packages leave at 0 (the
      # Store owns it): X.Y.Z.1 is newer than X.Y.Z.0 for every valid release,
      # including a patch of 65535, where X.Y.(Z+1) is not a valid version.
      if ($v.Revision -ne 0) { throw "the package's fourth version part is $($v.Revision), expected 0" }
      $next = "$($v.Major).$($v.Minor).$($v.Build).1"
      $manifest = Join-Path $unpacked 'AppxManifest.xml'
      (Get-Content -Raw -LiteralPath $manifest).Replace("Version=`"$($identity.msixVersion)`"", "Version=`"$next`"") | Set-Content -Encoding utf8NoBOM -LiteralPath $manifest
      foreach ($f in 'AppxBlockMap.xml', '[Content_Types].xml', 'AppxSignature.p7x') { Remove-Item -LiteralPath (Join-Path $unpacked $f) -Force -ErrorAction SilentlyContinue }
      $nextPkg = Join-Path $work 'upgrade.msix'
      & $sdk.MakeAppx pack /h SHA256 /d $unpacked /p $nextPkg /o | Out-Null
      if ($LASTEXITCODE) { throw "makeappx pack exited $LASTEXITCODE" }
      Sign-Copy $nextPkg (Join-Path $work 'upgrade-signed.msix')
      Add-AppxPackage -Path (Join-Path $work 'upgrade-signed.msix')
      $pkg = Get-AppxPackage -Name $identity.name
      if ("$($pkg.Version)" -ne $next) { throw "after the upgrade the installed version is $($pkg.Version), expected $next" }
      $after = Find-AppLog
      if (-not $after -or -not (Select-String -LiteralPath $after.FullName -SimpleMatch $marker -Quiet)) { throw 'the data the first launch wrote is gone after the upgrade' }
      if (-not (Test-Path -LiteralPath $dataMarker) -or (Get-Content -Raw -LiteralPath $dataMarker).Trim() -ne $marker) { throw "the marker in the app's data folder ($dataMarker) is gone after the upgrade" }
      $launch = Start-Packaged 'launch_after_upgrade'
      "upgraded in place $($identity.msixVersion) -> $next (synthetic test version, never published); the log and a marker in the data folder were kept (no profile database: the app is not driven through its UI); $launch"
    } | Out-Null

    Check 'uninstall' {
      Remove-AppxPackage -Package (Get-AppxPackage -Name $identity.name).PackageFullName
      if (Get-AppxPackage -Name $identity.name) { throw 'Get-AppxPackage still lists the package' }
      for ($i = 0; $i -lt 30 -and (Test-Path $packageData); $i++) { Start-Sleep -Seconds 1 }
      if (Test-Path $packageData) { throw "$packageData (the package's data) is still there 30s after removal" }
      'removed; its package data folder is gone'
    } | Out-Null

    Check 'reinstall' {
      Add-AppxPackage -Path (Join-Path $work 'dev-signed.msix')
      $launch = Start-Packaged 'launch_after_reinstall'
      Remove-Installed
      "installed again from scratch and launched; $launch"
    } | Out-Null
  }

  if ($SkipWack) {
    Record 'wack' 'not_run' 'skipped (-SkipWack)'
  } else {
    $appcert = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\App Certification Kit\appcert.exe'
    if (-not (Test-Path $appcert)) {
      Record 'wack' 'not_run' "the Windows App Certification Kit is not installed on this runner ($appcert); run it on a Windows machine before the first submission (docs/microsoft-store.md)"
    } else {
      Check 'wack' {
        Remove-Installed
        $report = Join-Path $OutDir 'wack-report.xml'
        & $appcert reset | Out-Null
        & $appcert test -appxpackagepath (Join-Path $work 'dev-signed.msix') -reportoutputpath $report | Out-Host
        if (-not (Test-Path $report)) { throw "appcert wrote no report (exit $LASTEXITCODE)" }
        $overall = ([xml](Get-Content -Raw -LiteralPath $report)).REPORT.OVERALL_RESULT
        if ($overall -ne 'PASS') { throw "Windows App Certification Kit overall result: $overall (see wack-report.xml)" }
        'Windows App Certification Kit overall result: PASS (wack-report.xml)'
      } | Out-Null
    }
  }
}
catch {
  Record 'test_install' 'fail' $_.Exception.Message
}
finally {
  Remove-Installed
  if ($planted) { Remove-Item -Recurse -Force -LiteralPath $standaloneData -ErrorAction SilentlyContinue }
  if ($trusted) { Remove-Item -LiteralPath "Cert:\LocalMachine\TrustedPeople\$($trusted.Thumbprint)" -Force -ErrorAction SilentlyContinue }
  if ($cert) { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -Force -ErrorAction SilentlyContinue }
  Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
  $results | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $OutDir 'test-install.json')
}
if ($failed) { exit 1 }
