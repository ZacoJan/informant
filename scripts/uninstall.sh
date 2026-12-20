#!/bin/bash
# Removes Informant completely and restores unfiltered networking.
#   sudo ./uninstall.sh          keep per-user history and preferences
#   sudo ./uninstall.sh --purge  also delete them, for every user
set -uo pipefail

[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
SUPPORT="/Library/Application Support/Informant"

USER_ID="$(stat -f %u /dev/console)"
[ "$USER_ID" != 0 ] && launchctl bootout "gui/$USER_ID/com.informant.app" 2>/dev/null
pkill -x Informant 2>/dev/null
launchctl bootout system/com.informant.daemon 2>/dev/null

# Flush the rules here too, so fail-closed rules are removed as well.
pfctl -a com.apple/informant/apps -F rules 2>/dev/null
pfctl -a com.apple/informant -F all 2>/dev/null
# Release the pf token only if it is from this boot ("<token> <boot time>").
if [ -f "$SUPPORT/pf.token" ]; then
    read -r token boot < "$SUPPORT/pf.token" || true
    now_boot="$(sysctl -n kern.boottime | sed -E 's/.*sec = ([0-9]+).*/\1/')"
    if [[ "${token:-}" =~ ^[0-9]+$ ]] && [ "${boot:-}" = "$now_boot" ]; then
        pfctl -X "$token" 2>/dev/null
    fi
fi

rm -f /Library/LaunchDaemons/com.informant.daemon.plist /Library/LaunchAgents/com.informant.app.plist
rm -f /Library/PrivilegedHelperTools/informantd /Library/PrivilegedHelperTools/informant-dns \
      /Library/PrivilegedHelperTools/informant-feeds
rm -rf /Applications/Informant.app "$SUPPORT"
rm -f /Library/Logs/informantd.log
rm -rf /Library/Logs/Informant
security authorizationdb remove com.informant.daemon.modify >/dev/null 2>&1

if [ "${1:-}" = "--purge" ]; then
    for home in /Users/*; do
        # As the owner, because folders in there can be links to somewhere else.
        owner="$(stat -f %u "$home")"
        [ "${owner:-0}" != 0 ] || continue
        sudo -u "#$owner" rm -rf "$home/Library/Application Support/Informant" \
            "$home/Library/Preferences/com.informant.app.plist"
    done
fi
echo "Informant removed. Networking is unfiltered."
