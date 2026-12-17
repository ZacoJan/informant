#!/bin/bash
# Informant installer. No Apple Developer ID is required.
#
#   sudo ./install.sh                # from an extracted release folder
#   sudo ./install.sh --archive informant-0.1.0-arm64.tar.gz [--sha256 <hex>]
#   make install                     # from a source checkout (builds first)
#
# What it does (and nothing else):
#   /Applications/Informant.app                       menu bar app (root-owned)
#   /Library/PrivilegedHelperTools/informant{d,-dns,-feeds}
#   /Library/Application Support/Informant/           GeoIP DB, config, pinned app cdhash, uninstaller
#   /Library/LaunchDaemons/com.informant.daemon.plist root daemon
#   /Library/LaunchAgents/com.informant.app.plist     starts the app at login
#   authorization right com.informant.daemon.modify   admin prompt for setting changes
# /etc/pf.conf is never modified.
set -euo pipefail

die() { echo "install: $*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(uname -m)" = arm64 ] || die "Apple Silicon (arm64) only"
major="$(sw_vers -productVersion | cut -d. -f1)"
[ "$major" -ge 11 ] || die "macOS 11 or later required"
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"

SRC="$(cd "$(dirname "$0")" && pwd)"
ARCHIVE="" SHA=""
while [ $# -gt 0 ]; do
    case "$1" in
        --archive) ARCHIVE="$2"; shift 2 ;;
        --sha256) SHA="$2"; shift 2 ;;
        --from) SRC="$(cd "$2" && pwd)"; shift 2 ;;
        *) die "unknown argument $1" ;;
    esac
done

if [ -n "$ARCHIVE" ]; then
    [ -f "$ARCHIVE" ] || die "no such archive: $ARCHIVE"
    # Check and unpack a copy that only root can change.
    TMP="$(mktemp -d /tmp/informant-install.XXXXXXXX)"
    trap 'rm -rf "$TMP"' EXIT
    COPY="$TMP/$(basename "$ARCHIVE")"
    cp "$ARCHIVE" "$COPY"
    if [ -z "$SHA" ] && [ -f "$ARCHIVE.sha256" ]; then SHA="$(awk '{print $1; exit}' "$ARCHIVE.sha256")"; fi
    if [ -n "$SHA" ]; then
        actual="$(shasum -a 256 "$COPY" | awk '{print $1}')"
        [ "$actual" = "$SHA" ] || die "checksum mismatch: expected $SHA, got $actual"
    else
        echo "warning: no checksum given; pass --sha256 from the release page" >&2
    fi
    tar -C "$TMP" -xzf "$COPY"
    SRC="$(find "$TMP" -maxdepth 1 -type d -name 'informant-*' | head -1)"
    [ -n "$SRC" ] || die "archive layout not recognised"
fi

for f in Informant.app bin/informantd bin/informant-dns bin/informant-feeds share/dbip-country-lite.mmdb \
         share/com.informant.daemon.plist share/com.informant.app.plist share/authorization-right.plist; do
    [ -e "$SRC/$f" ] || die "missing $SRC/$f (run scripts/bundle.sh first, or use a release archive)"
done
codesign --verify --strict "$SRC/Informant.app" || die "app signature invalid"

echo "Stopping any running Informant..."
launchctl bootout system/com.informant.daemon 2>/dev/null || true
pkill -x Informant 2>/dev/null || true

echo "Installing files..."
rm -rf /Applications/Informant.app
ditto "$SRC/Informant.app" /Applications/Informant.app
xattr -dr com.apple.quarantine /Applications/Informant.app 2>/dev/null || true
chown -R root:wheel /Applications/Informant.app
chmod -R go-w /Applications/Informant.app

install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools
for b in informantd informant-dns informant-feeds; do
    install -o root -g wheel -m 755 "$SRC/bin/$b" "/Library/PrivilegedHelperTools/$b"
done

SUPPORT="/Library/Application Support/Informant"
install -d -o root -g wheel -m 755 "$SUPPORT"
install -o root -g wheel -m 644 "$SRC/share/dbip-country-lite.mmdb" "$SUPPORT/dbip-country-lite.mmdb"

# Pin the exact app build allowed to control the daemon.
CDHASH="$(codesign -dvvv /Applications/Informant.app 2>&1 | awk -F= '/^CDHash=/{print $2; exit}')"
[[ "$CDHASH" =~ ^[0-9a-f]{40}$ ]] || die "could not read app cdhash"
printf '{"cdhashes":["%s"]}\n' "$CDHASH" > "$SUPPORT/trusted-clients.json"
chown root:wheel "$SUPPORT/trusted-clients.json"
chmod 644 "$SUPPORT/trusted-clients.json"

security authorizationdb write com.informant.daemon.modify < "$SRC/share/authorization-right.plist" >/dev/null

install -o root -g wheel -m 644 "$SRC/share/com.informant.daemon.plist" /Library/LaunchDaemons/com.informant.daemon.plist
install -o root -g wheel -m 644 "$SRC/share/com.informant.app.plist" /Library/LaunchAgents/com.informant.app.plist
[ -f "$SRC/uninstall.sh" ] && install -o root -g wheel -m 755 "$SRC/uninstall.sh" "$SUPPORT/uninstall.sh"

echo "Starting daemon..."
launchctl bootstrap system /Library/LaunchDaemons/com.informant.daemon.plist

# Do not claim success until the daemon answers the installed app.
STATUS=""
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    STATUS="$(/Applications/Informant.app/Contents/MacOS/Informant --cli status 2>/dev/null </dev/null)" && break
    STATUS=""
    sleep 0.5
done
[ -n "$STATUS" ] || die "the files are in place, but the daemon does not answer. Nothing is blocked.
  Log:    /Library/Logs/informantd.log
  Remove: sudo \"$SUPPORT/uninstall.sh\""
if [[ "$STATUS" == *'"pfError"'* ]]; then
    echo "warning: monitoring works, but blocking is unavailable. Informant's window says why." >&2
fi

USER_ID="$(stat -f %u /dev/console)"
if [ "$USER_ID" != 0 ]; then
    launchctl bootstrap "gui/$USER_ID" /Library/LaunchAgents/com.informant.app.plist 2>/dev/null \
        || launchctl asuser "$USER_ID" open /Applications/Informant.app || true
fi

cat <<EOF

Informant is installed and running in fail-open mode (nothing is blocked
until you decide). Look for the hat icon in the menu bar. The first time,
Informant's window opens by itself.

Recovery, if you ever need it:
  Remove all Informant rules now:
    sudo pfctl -a com.apple/informant -F all
  Remove Informant completely:
    sudo "$SUPPORT/uninstall.sh"
  Rebooting also clears all rules until the daemon starts again.
EOF
