# Helpers shared by package.ps1, validate.ps1 and test-install.ps1 (PowerShell 7).

# The distribution channel an Anvil executable was compiled for, from the
# marker distribution.rs keeps in the binary ("anvil-distribution-channel=<c>;").
# Throws when there is none or more than one distinct marker.
function Get-ChannelMarker([string] $Path) {
  $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Path))
  $found = @([regex]::Matches($text, 'anvil-distribution-channel=([a-z-]+);') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
  if ($found.Count -ne 1) { throw "$Path has $($found.Count) distribution channel markers ($($found -join ', ')); expected exactly one" }
  return $found[0]
}

# MakeAppx, MakePri and SignTool (x64) from the newest Windows 10/11 SDK on the machine.
function Find-SdkTools {
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
  $dir = Get-ChildItem -LiteralPath $kits -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^10\.0\.(\d+)\.\d+$' -and (Test-Path (Join-Path $_.FullName 'x64\makeappx.exe')) -and (Test-Path (Join-Path $_.FullName 'x64\makepri.exe')) } |
    Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
  if (-not $dir) { throw "no Windows SDK with x64 makeappx.exe and makepri.exe under $kits" }
  $x64 = Join-Path $dir.FullName 'x64'
  [pscustomobject]@{
    Dir      = $x64
    Version  = $dir.Name
    MakeAppx = Join-Path $x64 'makeappx.exe'
    MakePri  = Join-Path $x64 'makepri.exe'
    SignTool = Join-Path $x64 'signtool.exe'
  }
}

# Width and height of a PNG, read from its IHDR chunk.
function Get-PngSize([string] $Path) {
  $b = [IO.File]::ReadAllBytes($Path)
  $sig = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
  for ($i = 0; $i -lt 8; $i++) { if ($b[$i] -ne $sig[$i]) { throw "$Path is not a PNG" } }
  $w = ([int]$b[16] -shl 24) -bor ([int]$b[17] -shl 16) -bor ([int]$b[18] -shl 8) -bor [int]$b[19]
  $h = ([int]$b[20] -shl 24) -bor ([int]$b[21] -shl 16) -bor ([int]$b[22] -shl 8) -bor [int]$b[23]
  [pscustomobject]@{ Width = $w; Height = $h }
}

# The pixel size a logo's file name asks for (Square44x44Logo.scale-200.png -> 88),
# rounded as generate-assets.sh rounds it.
function Get-ExpectedLogoSize([string] $FileName) {
  $base = @{ StoreLogo = 50; Square44x44Logo = 44; Square150x150Logo = 150 }
  if ($FileName -match '^(StoreLogo|Square44x44Logo|Square150x150Logo)\.scale-(100|125|150|200|400)\.png$') {
    return [int][math]::Floor(($base[$Matches[1]] * [int]$Matches[2] + 50) / 100)
  }
  if ($FileName -match '^Square44x44Logo\.targetsize-(\d+)(_altform-(light)?unplated)?\.png$') { return [int]$Matches[1] }
  throw "unexpected logo file name $FileName"
}

function Assert-PngSize([string] $Path) {
  $want = Get-ExpectedLogoSize (Split-Path -Leaf $Path)
  $got = Get-PngSize $Path
  if ($got.Width -ne $want -or $got.Height -ne $want) { throw "$(Split-Path -Leaf $Path) is $($got.Width)x$($got.Height), expected ${want}x${want}" }
}
