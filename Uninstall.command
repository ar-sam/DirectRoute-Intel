#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $(uname -s) == Darwin && $EUID != 0 ]] || exit 1
BASE="$HOME/Library/Application Support/DirectRoute3"; DOMAIN="gui/$(id -u)"; LABEL=co.directroute.v3
if [[ -e "$BASE/proxy-ownership.plist" ]]; then echo 'Open DirectRoute and choose Off / restore before uninstalling. No files removed.'; exit 1; fi
echo 'Restore any old manual browser PAC/SOCKS settings and quit DirectRoute BEFORE proceeding.' 
read -r -p 'Type REMOVE to remove agent and app: ' answer; [[ $answer == REMOVE ]] || exit 0
if pgrep -x DirectRoute >/dev/null; then echo 'Quit the app first.'; exit 1; fi
if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then launchctl bootout "$DOMAIN/$LABEL"; fi
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"; rm -rf "/Applications/DirectRoute.app" "$HOME/Applications/DirectRoute.app"
read -r -p 'Type DELETE-DATA to also erase local settings, otherwise keep: ' answer
if [[ $answer == DELETE-DATA ]]; then rm -rf "$BASE"; fi
echo 'Removed. No global routes or VPN settings changed by this version.'
