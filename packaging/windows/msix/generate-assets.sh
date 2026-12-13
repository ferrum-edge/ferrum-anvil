#!/usr/bin/env bash
# Regenerates packaging/windows/msix/assets/ from the app icon
# (apps/desktop/src-tauri/icons/icon.icns, its 1024x1024 image, which is the
# official Ferrum Anvil icon; see apps/desktop/src/assets/README.md). Run on
# macOS (sips and iconutil ship with it) and commit the result. package.ps1
# indexes the scale and target-size variants into resources.pri with MakePri.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
out="$here/assets"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
iconutil -c iconset -o "$work/icon.iconset" "$root/apps/desktop/src-tauri/icons/icon.icns"
src="$work/icon.iconset/icon_512x512@2x.png"
[ "$(sips -g pixelWidth "$src" | awk '/pixelWidth/ {print $2}')" = 1024 ] || { echo "expected a 1024x1024 source icon" >&2; exit 1; }
rm -f "$out"/*.png
size() { sips -s format png -z "$2" "$2" "$src" --out "$out/$1" >/dev/null; }
# Scale variants (100, 125, 150, 200, 400 %) of each logo the manifest names.
for pair in "StoreLogo 50" "Square44x44Logo 44" "Square150x150Logo 150"; do
  set -- $pair
  for scale in 100 125 150 200 400; do
    size "$1.scale-$scale.png" "$(( ($2 * scale + 50) / 100 ))"
  done
done
# Taskbar, Start and file-explorer icons: target sizes, plated and unplated
# (dark and light theme), so Windows does not draw the icon on an accent plate.
for t in 16 20 24 30 32 36 40 48 60 64 72 80 96 256; do
  size "Square44x44Logo.targetsize-$t.png" "$t"
  cp "$out/Square44x44Logo.targetsize-$t.png" "$out/Square44x44Logo.targetsize-${t}_altform-unplated.png"
  cp "$out/Square44x44Logo.targetsize-$t.png" "$out/Square44x44Logo.targetsize-${t}_altform-lightunplated.png"
done
ls "$out" | wc -l
