#!/bin/bash
# Builds Informant, signs it ad hoc (no Developer ID needed) and creates
# dist/informant-<version>-arm64.tar.gz and dist/install.sh.
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Resources/Info.plist)"
STAGE="dist/informant-$VERSION-arm64"

swift build -c release --arch arm64
# Where the programs end up depends on the Swift version.
BUILD="$(swift build -c release --arch arm64 --show-bin-path)"

rm -rf "$STAGE"
mkdir -p "$STAGE/Informant.app/Contents/MacOS" "$STAGE/Informant.app/Contents/Resources" "$STAGE/bin" "$STAGE/share"

cp "$BUILD/Informant" "$STAGE/Informant.app/Contents/MacOS/Informant"
cp Resources/Info.plist "$STAGE/Informant.app/Contents/Info.plist"
cp Resources/{world,world-detail,states,places}.bin Resources/AppIcon.icns "$STAGE/Informant.app/Contents/Resources/"
for b in informantd informant-dns informant-feeds; do cp "$BUILD/$b" "$STAGE/bin/$b"; done
cp Resources/countries.bin Resources/com.informant.daemon.plist Resources/authorization-right.plist \
   Resources/com.informant.app.plist "$STAGE/share/"
cp scripts/install.sh scripts/uninstall.sh LICENSE THIRD_PARTY_NOTICES.md "$STAGE/"

# Symbol names are only for debugging, and make up much of a Swift program.
for b in "$STAGE"/bin/* "$STAGE/Informant.app/Contents/MacOS/Informant"; do strip -x "$b" 2>/dev/null || true; done

# Sign ad hoc with the hardened runtime. The installer pins the app's code
# hash, so only this build can talk to the daemon.
for b in "$STAGE"/bin/*; do
    codesign --force --options runtime --timestamp=none --identifier "com.informant.$(basename "$b")" -s - "$b"
done
codesign --force --options runtime --timestamp=none -s - "$STAGE/Informant.app"
codesign --verify --strict --verbose=2 "$STAGE/Informant.app"

tar -C dist -czf "$STAGE.tar.gz" "$(basename "$STAGE")"
(cd dist && shasum -a 256 "$(basename "$STAGE").tar.gz" > "$(basename "$STAGE").tar.gz.sha256")
# The one-command installer for this archive. INFORMANT_RELEASE_URL changes
# the download location, for a local copy of the release.
SHA="$(awk '{print $1}' "$STAGE.tar.gz.sha256")"
URL="${INFORMANT_RELEASE_URL:-https://github.com/ZacoJan/informant/releases/download/v$VERSION}"
sed -e "s|@VERSION@|$VERSION|" -e "s|@SHA256@|$SHA|" -e "s|@RELEASE_URL@|$URL|" scripts/get.sh > dist/install.sh
chmod 755 dist/install.sh
echo "Built $STAGE.tar.gz and dist/install.sh"
