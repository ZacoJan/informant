#!/bin/bash
# Checks that Informant still builds and runs for every supported user.
#   scripts/check-compat.sh            source check, any system
#   scripts/check-compat.sh <stage>    also checks the built programs (macOS)
set -euo pipefail
cd "$(dirname "$0")/.."

# Plain @State needs a plugin that newer SDKs ship only with Xcode.
found="$(grep -rnE '^[^/]*@(SwiftUI\.)?State([^A-Za-z0-9_]|$)' Sources --include='*.swift' || true)"
if [ -n "$found" ]; then
    echo "$found"
    echo "error: use @ViewState, not @State, or Macs without Xcode cannot build Informant" >&2
    exit 1
fi

# Newer tools can quietly raise the oldest macOS a program runs on.
if [ $# -gt 0 ]; then
    want="$(/usr/libexec/PlistBuddy -c 'Print LSMinimumSystemVersion' Resources/Info.plist)"
    for b in "$1"/Informant.app/Contents/MacOS/Informant "$1"/bin/*; do
        got="$(xcrun vtool -show-build "$b" | awk '$1 == "minos" { print $2; exit }')"
        if [ "$got" != "$want" ]; then
            echo "error: $(basename "$b") needs macOS ${got:-unknown}, expected $want" >&2
            exit 1
        fi
    done
fi
echo "Compatibility checks passed"
