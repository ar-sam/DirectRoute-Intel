#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(/usr/bin/dirname "$0")"; ROOT="$PWD"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/drpkg.XXXXXXXX"); trap 'rm -rf "$WORK"' EXIT
PAYLOAD="$WORK/payload"
APP="$PAYLOAD/Applications/DirectRoute.app"
SCRIPTS="$WORK/scripts"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$SCRIPTS"

xcrun --sdk macosx clang -arch x86_64 -mmacosx-version-min=12.0 -std=c11 -O2 -Wall -Wextra -Werror "$ROOT/source/engine.c" -o "$APP/Contents/Resources/engine"
xcrun --sdk macosx clang -arch x86_64 -mmacosx-version-min=12.0 -std=c11 -O2 -Wall -Wextra -Werror "$ROOT/source/route-helper.c" -o "$APP/Contents/Resources/route-helper"
xcrun --sdk macosx swiftc -target x86_64-apple-macos12.0 -sdk "$(xcrun --sdk macosx --show-sdk-path)" -O -parse-as-library "$ROOT/source/App.swift" -o "$APP/Contents/MacOS/DirectRoute"
cp "$ROOT/source/Info.plist" "$APP/Contents/Info.plist"
cp "$ROOT/source/DirectRoute.icns" "$APP/Contents/Resources/"
plutil -lint "$APP/Contents/Info.plist"

codesign --force --sign - "$APP/Contents/Resources/engine"
codesign --force --sign - "$APP/Contents/Resources/route-helper"
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"
chmod -R a+rX "$APP"

cp "$ROOT/packaging/postinstall" "$SCRIPTS/postinstall"
chmod 755 "$SCRIPTS/postinstall"

OUT="$ROOT/DirectRoute-0.4.0.pkg"
pkgbuild --root "$PAYLOAD" --scripts "$SCRIPTS" --identifier "co.directroute.v3.pkg" --version "0.4.0" --install-location "/" "$OUT"
echo "Built package: $OUT"
