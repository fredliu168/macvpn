#!/bin/zsh
# Regenerates macos/Resources/AppIcon.icns (and a 1024px preview PNG) from the
# AppKit/SF Symbols drawing program. Run on macOS with Xcode Command Line Tools.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/svpn-icon.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

xcrun swift "$ROOT/scripts/make-app-icon.swift" "$WORK/AppIcon-1024.png"

ICONSET="$WORK/AppIcon.iconset"
mkdir "$ICONSET"
while read -r pixels name; do
  sips -z "$pixels" "$pixels" "$WORK/AppIcon-1024.png" --out "$ICONSET/icon_${name}.png" >/dev/null
done <<'SIZES'
16 16x16
32 16x16@2x
32 32x32
64 32x32@2x
128 128x128
256 128x128@2x
256 256x256
512 256x256@2x
512 512x512
1024 512x512@2x
SIZES

mkdir -p "$ROOT/macos/Resources"
iconutil -c icns "$ICONSET" -o "$ROOT/macos/Resources/AppIcon.icns"
cp "$WORK/AppIcon-1024.png" "$ROOT/macos/Resources/AppIcon-1024.png"
print "Wrote $ROOT/macos/Resources/AppIcon.icns"
print "Wrote $ROOT/macos/Resources/AppIcon-1024.png"
