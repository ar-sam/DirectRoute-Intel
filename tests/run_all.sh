#!/bin/bash
set -euo pipefail
export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin

ROOT="$(cd "$(/usr/bin/dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> [1/4] Syntax-checking shell scripts"
for sh in \
    "$ROOT/build-pkg.sh" \
    "$ROOT/Uninstall.command" \
    "$ROOT/packaging/preinstall" \
    "$ROOT/packaging/postinstall" \
    "$ROOT/tests/run_all.sh" \
    "$ROOT/tests/verify_live_leaks.sh"; do
    bash -n "$sh"
    echo "  ok: ${sh#$ROOT/}"
done

echo "==> [2/4] Running Go daemon unit & race tests"
(
    cd "$ROOT/daemon"
    GOTOOLCHAIN=local CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=12.0 go test -p 2 -race -count=1 ./...
)

echo "==> [3/4] Running Swift UI model, migration, VPN config & v6 discovery tests"
TMP_SWIFT_BIN=$(mktemp "${TMPDIR:-/tmp}/dr-swift-tests.XXXXXX")
TMP_DISCOVERY_BIN=$(mktemp "${TMPDIR:-/tmp}/dr-discovery-tests.XXXXXX")
TMP_DISCOVERY_V6_BIN=$(mktemp "${TMPDIR:-/tmp}/dr-discovery-v6-tests.XXXXXX")
trap 'rm -f "$TMP_SWIFT_BIN" "$TMP_DISCOVERY_BIN" "$TMP_DISCOVERY_V6_BIN"' EXIT
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
xcrun --sdk macosx swiftc \
    -target x86_64-apple-macos12.0 \
    -sdk "$SDK_PATH" \
    -O \
    -warnings-as-errors \
    -parse-as-library \
    "$ROOT/source/DomainNormalizer.swift" \
    "$ROOT/source/URLSanitizer.swift" \
    "$ROOT/source/PSLResolver.swift" \
    "$ROOT/source/Models.swift" \
    "$ROOT/source/RuleGraphValidator.swift" \
    "$ROOT/source/DomainClassifier.swift" \
    "$ROOT/source/RuleCompiler.swift" \
    "$ROOT/source/OfflineRuleAuditor.swift" \
    "$ROOT/source/Localization.swift" \
    "$ROOT/source/DaemonClient.swift" \
    "$ROOT/source/AppDiscovery.swift" \
    "$ROOT/tests/test_swift_models.swift" \
    -o "$TMP_SWIFT_BIN"
"$TMP_SWIFT_BIN"

xcrun --sdk macosx swiftc \
    -target x86_64-apple-macos12.0 \
    -sdk "$SDK_PATH" \
    -O \
    -warnings-as-errors \
    -parse-as-library \
    "$ROOT/source/VPNConfigDiscovery.swift" \
    "$ROOT/tests/test_vpn_config_discovery.swift" \
    -o "$TMP_DISCOVERY_BIN"
"$TMP_DISCOVERY_BIN"

xcrun --sdk macosx swiftc \
    -target x86_64-apple-macos12.0 \
    -sdk "$SDK_PATH" \
    -O \
    -warnings-as-errors \
    -parse-as-library \
    -lxml2 \
    "$ROOT/source/DomainNormalizer.swift" \
    "$ROOT/source/URLSanitizer.swift" \
    "$ROOT/source/PSLResolver.swift" \
    "$ROOT/source/Models.swift" \
    "$ROOT/source/RuleGraphValidator.swift" \
    "$ROOT/source/DomainClassifier.swift" \
    "$ROOT/source/RuleCompiler.swift" \
    "$ROOT/source/StaticScanner.swift" \
    "$ROOT/source/OfflineRuleAuditor.swift" \
    "$ROOT/source/BatchScanner.swift" \
    "$ROOT/source/Localization.swift" \
    "$ROOT/source/DaemonClient.swift" \
    "$ROOT/source/AppDiscovery.swift" \
    "$ROOT/source/EgressVerifier.swift" \
    "$ROOT/source/NetworkDiscovery.swift" \
    "$ROOT/source/VPNConfigDiscovery.swift" \
    "$ROOT/source/LoginItemManager.swift" \
    "$ROOT/source/Store.swift" \
    "$ROOT/tests/test_discovery_v6.swift" \
    -o "$TMP_DISCOVERY_V6_BIN"
"$TMP_DISCOVERY_V6_BIN"

echo "==> [4/4] Verifying DirectRoute-1.5.2.pkg (CDHash, codesign, otool -L, plutil)"
PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/tests/test_pkg_verify.py"

echo "ALL_AUTOMATED_CHECKS_PASS"
