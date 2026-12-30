#!/bin/bash
set -euo pipefail
export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
cd "$(/usr/bin/dirname "$0")"
ROOT="$PWD"

VERSION="1.4.0"
PKG_ID="co.directroute.v3.pkg"
OUT="$ROOT/DirectRoute-$VERSION.pkg"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/drpkg.XXXXXXXX")
trap 'rm -rf "$WORK"' EXIT

PAYLOAD="$WORK/payload"
APP="$PAYLOAD/Applications/DirectRoute.app"
HELPERS="$PAYLOAD/Library/PrivilegedHelperTools"
DAEMONS="$PAYLOAD/Library/LaunchDaemons"
NEWSYSLOGD="$PAYLOAD/etc/newsyslog.d"
SCRIPTS="$WORK/scripts"

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$HELPERS" "$DAEMONS" "$NEWSYSLOGD" "$SCRIPTS"

verify_apple_libs_only() {
    local target="$1"
    local deps bad=0
    deps=$(otool -L "$target" | tail -n +2 | awk '{print $1}')
    while IFS= read -r lib; do
        [[ -z "$lib" ]] && continue
        case "$lib" in
            /usr/lib/*|/System/Library/*) ;;
            *)
                echo "ERROR: non-Apple library dependency in $target: $lib" >&2
                bad=1
                ;;
        esac
    done <<< "$deps"
    [[ "$bad" -eq 0 ]]
}

# Stage 1: Compile DirectRoute.app, sign with hardened runtime, and extract CDHash.
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
xcrun --sdk macosx swiftc \
    -target x86_64-apple-macos12.0 \
    -sdk "$SDK_PATH" \
    -O \
    -warnings-as-errors \
    -parse-as-library \
    -lxml2 \
    "$ROOT"/source/*.swift \
    -o "$APP/Contents/MacOS/DirectRoute"

cp "$ROOT/source/Info.plist" "$APP/Contents/Info.plist"
cp "$ROOT/source/DirectRoute.icns" "$APP/Contents/Resources/DirectRoute.icns"
plutil -lint "$APP/Contents/Info.plist" >/dev/null
chmod -R a+rX "$APP"
chmod 0755 "$APP/Contents/MacOS/DirectRoute"

codesign --force --sign - --options runtime "$APP"
codesign --verify --deep --strict "$APP"
verify_apple_libs_only "$APP/Contents/MacOS/DirectRoute"

CDHASH=$(codesign -d --verbose=4 "$APP" 2>&1 | awk -F= '/^CDHash=/{print $2; exit}' | tr -d '[:space:]')
if [[ ! "$CDHASH" =~ ^[0-9a-fA-F]{40}$ ]]; then
    echo "ERROR: failed to extract 40-hex CDHash from $APP (got: '$CDHASH')" >&2
    exit 1
fi
echo "Stage 1 DirectRoute.app CDHash: $CDHASH"

# Stage 2: Compile direct-egress & co.directroute.daemon (pinned to DirectRoute.app CDHash).
xcrun --sdk macosx clang \
    -arch x86_64 \
    -mmacosx-version-min=12.0 \
    -std=c11 \
    -O2 \
    -Wall \
    -Wextra \
    -Werror \
    -fstack-protector-strong \
    -D_FORTIFY_SOURCE=2 \
    "$ROOT/daemon/egress/direct_egress.c" \
    -o "$HELPERS/direct-egress"

(
    cd "$ROOT/daemon"
    GOTOOLCHAIN=local CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=12.0 GOOS=darwin GOARCH=amd64 \
        go build -ldflags "-X main.pinnedAppCDHash=$CDHASH" -o "$HELPERS/co.directroute.daemon" ./cmd/directrouted
)

chmod 0755 "$HELPERS/direct-egress" "$HELPERS/co.directroute.daemon"
codesign --force --sign - --options runtime "$HELPERS/direct-egress"
codesign --force --sign - --options runtime "$HELPERS/co.directroute.daemon"

codesign --verify --deep --strict "$HELPERS/direct-egress"
codesign --verify --deep --strict "$HELPERS/co.directroute.daemon"
verify_apple_libs_only "$HELPERS/direct-egress"
verify_apple_libs_only "$HELPERS/co.directroute.daemon"

# LaunchDaemon plist, newsyslog config & installer scripts.
cp "$ROOT/packaging/co.directroute.daemon.plist" "$DAEMONS/co.directroute.daemon.plist"
chmod 0644 "$DAEMONS/co.directroute.daemon.plist"
plutil -lint "$DAEMONS/co.directroute.daemon.plist" >/dev/null

cp "$ROOT/packaging/co.directroute.newsyslog.conf" "$NEWSYSLOGD/co.directroute.conf"
chmod 0644 "$NEWSYSLOGD/co.directroute.conf"

cp "$ROOT/packaging/preinstall" "$SCRIPTS/preinstall"
cp "$ROOT/packaging/postinstall" "$SCRIPTS/postinstall"
chmod 0755 "$SCRIPTS/preinstall" "$SCRIPTS/postinstall"

# Package DirectRoute-1.4.0.pkg.
pkgbuild --analyze --root "$PAYLOAD" "$WORK/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/components.plist"
plutil -replace 0.BundleOverwriteAction -string upgrade "$WORK/components.plist"

pkgbuild \
    --component-plist "$WORK/components.plist" \
    --ownership recommended \
    --root "$PAYLOAD" \
    --scripts "$SCRIPTS" \
    --identifier "$PKG_ID" \
    --version "$VERSION" \
    --install-location "/" \
    "$OUT"

echo "Built package: $OUT"
