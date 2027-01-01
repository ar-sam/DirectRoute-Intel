#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "This uninstaller only runs on macOS." >&2
    exit 1
fi

AUTO_YES=0
if [[ "${1:-}" == "--yes" || "${1:-}" == "-y" ]]; then
    AUTO_YES=1
fi

# Elevate cleanly with sudo if not already root.
if [[ "$EUID" -ne 0 ]]; then
    echo "Administrator privileges are required to remove the DirectRoute system daemon."
    exec sudo -- "$0" "$@"
fi

TARGET_USER="${SUDO_USER:-}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    TARGET_USER="$(stat -f %Su /dev/console 2>/dev/null || true)"
fi
TARGET_UID=""
TARGET_HOME=""
if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
    TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || true)"
    TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
fi

if [[ "$AUTO_YES" -eq 0 ]]; then
    echo "This will stop and remove DirectRoute, its system daemon, and its network rules."
    read -r -p "Type REMOVE to uninstall DirectRoute: " answer
    if [[ "$answer" != "REMOVE" ]]; then
        echo "Cancelled."
        exit 0
    fi
fi

# 1. Gracefully quit DirectRoute app if running.
if pgrep -x DirectRoute >/dev/null 2>&1; then
    pkill -TERM -x DirectRoute >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6; do
        pgrep -x DirectRoute >/dev/null 2>&1 || break
        sleep 0.5
    done
    if pgrep -x DirectRoute >/dev/null 2>&1; then
        pkill -KILL -x DirectRoute >/dev/null 2>&1 || true
    fi
fi

# 2. Unload system LaunchDaemon and legacy user LaunchAgent.
if launchctl print system/co.directroute.daemon >/dev/null 2>&1; then
    launchctl bootout system/co.directroute.daemon >/dev/null 2>&1 || true
fi
if [[ -n "$TARGET_UID" ]] && launchctl print "gui/$TARGET_UID/co.directroute.v3" >/dev/null 2>&1; then
    launchctl bootout "gui/$TARGET_UID/co.directroute.v3" >/dev/null 2>&1 || true
fi

# 3. Flush DirectRoute pf anchor, ephemeral DNS key, and any leftover DirectRoute routes
#    via the daemon's built-in orphan sweep before removing the daemon binary.
if [[ -x "/Library/PrivilegedHelperTools/co.directroute.daemon" ]]; then
    "/Library/PrivilegedHelperTools/co.directroute.daemon" --cleanup >/dev/null 2>&1 || true
fi

if command -v pfctl >/dev/null 2>&1; then
    for tbl in vpn_bypass_pinned vpn_bypass_ips vpn_bypass_cdn doh_pinned_ips; do
        pfctl -a co.directroute/policy -t "$tbl" -T flush >/dev/null 2>&1 || true
    done
    if pfctl -a co.directroute/policy -s rules >/dev/null 2>&1; then
        pfctl -a co.directroute/policy -F all >/dev/null 2>&1 || true
    fi
    if pfctl -a dr_bypass -s rules >/dev/null 2>&1; then
        pfctl -a dr_bypass -F all >/dev/null 2>&1 || true
    fi

    # Release persistent PF enable token via pfctl -X (never pfctl -d).
    PF_TOKEN_FILE="/var/run/co.directroute/pf.token"
    if [[ -f "$PF_TOKEN_FILE" && ! -L "$PF_TOKEN_FILE" ]]; then
        pf_token="$(tr -d '[:space:]' < "$PF_TOKEN_FILE" 2>/dev/null || true)"
        if [[ "$pf_token" =~ ^[0-9]+$ ]]; then
            pfctl -X "$pf_token" >/dev/null 2>&1 || true
        fi
        rm -f "$PF_TOKEN_FILE"
    fi

    # Strip # BEGIN/END co.directroute block from /etc/pf.conf atomically and validate before replacing.
    PF_CONF="/etc/pf.conf"
    if [[ -f "$PF_CONF" && ! -L "$PF_CONF" ]] && grep -qE '^# BEGIN co\.directroute$|^anchor "co\.directroute/\*"$' "$PF_CONF" 2>/dev/null; then
        tmp_pf="$(mktemp /etc/.pf.conf.directroute.XXXXXX)"
        tmp_live=""
        if awk '
            $0 == "# BEGIN co.directroute" { skip = 1; next }
            skip && $0 == "# END co.directroute" { skip = 0; next }
            !skip && $0 != "anchor \"co.directroute/*\"" { print }
            END { if (skip) exit 2 }
        ' "$PF_CONF" > "$tmp_pf" 2>/dev/null && pfctl -nf "$tmp_pf" >/dev/null 2>&1; then
            chmod 0644 "$tmp_pf"
            mv -f "$tmp_pf" "$PF_CONF"
            if pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' \
                && pfctl -sr 2>/dev/null | grep -q '"co\.directroute'; then
                tmp_live="$(mktemp /tmp/directroute.pf.live.XXXXXX)"
                if pfctl -sr 2>/dev/null | grep -v '"co\.directroute' > "$tmp_live" \
                    && pfctl -Rnf "$tmp_live" >/dev/null 2>&1; then
                    pfctl -Rf "$tmp_live" >/dev/null 2>&1 || true
                fi
                rm -f "$tmp_live"
            fi
        else
            rm -f "$tmp_pf"
        fi
    fi
fi

printf 'remove State:/Network/Service/co.directroute.dns/DNS\n' | scutil >/dev/null 2>&1 || true

# 4. Remove system daemon files, socket dir, logs, app bundle, and legacy artifacts.
rm -f "/Library/LaunchDaemons/co.directroute.daemon.plist"
rm -f "/Library/PrivilegedHelperTools/co.directroute.daemon"
rm -f "/Library/PrivilegedHelperTools/direct-egress"
rm -f "/etc/newsyslog.d/co.directroute.conf"
rm -rf "/var/run/co.directroute"
rm -rf "/var/log/co.directroute"
rm -rf "/Applications/DirectRoute.app"

if [[ ! -L "/Library/Application Support/DirectRoute3" && -d "/Library/Application Support/DirectRoute3" ]]; then
    rm -rf "/Library/Application Support/DirectRoute3"
fi

if [[ -n "$TARGET_HOME" && -d "$TARGET_HOME" ]]; then
    rm -f "$TARGET_HOME/Library/LaunchAgents/co.directroute.v3.plist"
    rm -rf "$TARGET_HOME/Applications/DirectRoute.app"

    USER_DATA="$TARGET_HOME/Library/Application Support/DirectRoute3"
    if [[ -e "$USER_DATA" && ! -L "$USER_DATA" ]]; then
        if [[ "$AUTO_YES" -eq 0 ]]; then
            read -r -p "Type DELETE-DATA to also erase local settings ($USER_DATA), otherwise keep: " del_answer
            if [[ "$del_answer" == "DELETE-DATA" ]]; then
                rm -rf "$USER_DATA"
            fi
        fi
    fi
fi

pkgutil --forget co.directroute.v3.pkg >/dev/null 2>&1 || true

echo "DirectRoute uninstalled cleanly."
