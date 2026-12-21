#!/bin/zsh
# Build svpnctl + the SwiftUI menu-bar app on macOS 13+.
# Requirements: Xcode Command Line Tools (swiftc), Rust toolchain for the host architecture.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ARCH="$(uname -m)"
case "$ARCH" in
  arm64) RUST_TARGET="aarch64-apple-darwin" ;;
  x86_64) RUST_TARGET="x86_64-apple-darwin" ;;
  *) print -u2 "unsupported host architecture: $ARCH"; exit 1 ;;
esac
if ! rustup target list --installed | grep -qx "$RUST_TARGET"; then
  rustup target add "$RUST_TARGET"
fi

# 1. Release build of the from-scratch protocol core / CLI.
cargo build --release --locked --target "$RUST_TARGET"
ENGINE="$ROOT/target/$RUST_TARGET/release/svpnctl"
[[ -x "$ENGINE" ]] || { print -u2 "svpnctl build output missing: $ENGINE"; exit 1; }

# 2. Native SwiftUI app bundle (ad-hoc signed by default; set CODESIGN_IDENTITY for Developer ID).
APP="$ROOT/dist/SVPN.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ROOT/macos/Info.plist" "$APP/Contents/Info.plist"
swiftc -O -parse-as-library -target "${ARCH}-apple-macos13.0" \
  -framework SwiftUI -framework AppKit -framework Combine -framework Security \
  -swift-version 5 \
  -o "$APP/Contents/MacOS/SVPN" "$ROOT"/macos/SVPNMenuBar/*.swift
cp "$ENGINE" "$APP/Contents/Resources/svpnctl"
cp "$ROOT/macos/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
chmod 755 "$APP/Contents/MacOS/SVPN" "$APP/Contents/Resources/svpnctl"

IDENTITY="${CODESIGN_IDENTITY:--}"
codesign --force --deep --sign "$IDENTITY" "$APP"
codesign --verify --deep --strict "$APP"
print "Built $APP"
print "Run: open \"$APP\""
print "CLI: $APP/Contents/Resources/svpnctl --help"
