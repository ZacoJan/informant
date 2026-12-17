#!/bin/bash
# Builds Informant, signs it ad hoc (no Developer ID needed) and creates
# dist/informant-<version>-arm64.tar.gz and dist/install.sh.
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Resources/Info.plist)"
STAGE="dist/informant-$VERSION-arm64"

# INFORMANT_COVERAGE=1 adds code coverage instrumentation (CI only).
FLAGS=()
if [ "${INFORMANT_COVERAGE:-}" = 1 ]; then
    FLAGS=(-Xswiftc -profile-generate -Xswiftc -profile-coverage-mapping
           -Xcc -fprofile-instr-generate -Xcc -fcoverage-mapping)
fi
swift build -c release --arch arm64 ${FLAGS[@]+"${FLAGS[@]}"}
# Where the programs end up depends on the Swift version.
BUILD="$(swift build -c release --arch arm64 ${FLAGS[@]+"${FLAGS[@]}"} --show-bin-path)"

rm -rf "$STAGE"
mkdir -p "$STAGE/Informant.app/Contents/MacOS" "$STAGE/Informant.app/Contents/Resources" "$STAGE/bin" "$STAGE/share"

cp "$BUILD/Informant" "$STAGE/Informant.app/Contents/MacOS/Informant"
cp Resources/Info.plist "$STAGE/Informant.app/Contents/Info.plist"
cp Resources/{world,world-detail,states,places}.bin Resources/AppIcon.icns "$STAGE/Informant.app/Contents/Resources/"
for b in informantd informant-dns informant-feeds; do cp "$BUILD/$b" "$STAGE/bin/$b"; done
cp Resources/dbip-country-lite.mmdb Resources/com.informant.daemon.plist Resources/authorization-right.plist \
   Resources/com.informant.app.plist "$STAGE/share/"
cp scripts/install.sh scripts/uninstall.sh LICENSE THIRD_PARTY_NOTICES.md "$STAGE/"

if [ "${INFORMANT_COVERAGE:-}" = 1 ]; then
    # The daemon writes its coverage profile here when it exits.
    /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" \
        -c "Add :EnvironmentVariables:LLVM_PROFILE_FILE string /tmp/informant-prof/informantd-%c%p.profraw" \
        "$STAGE/share/com.informant.daemon.plist"
fi

# Symbol names are only for debugging, and make up much of a Swift program.
if [ "${INFORMANT_COVERAGE:-}" != 1 ]; then
    for b in "$STAGE"/bin/* "$STAGE/Informant.app/Contents/MacOS/Informant"; do strip -x "$b" 2>/dev/null || true; done
fi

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
# the download location, for tests.
SHA="$(awk '{print $1}' "$STAGE.tar.gz.sha256")"
URL="${INFORMANT_RELEASE_URL:-https://github.com/ZacoJan/informant/releases/download/v$VERSION}"
sed -e "s|@VERSION@|$VERSION|" -e "s|@SHA256@|$SHA|" -e "s|@RELEASE_URL@|$URL|" scripts/get.sh > dist/install.sh
chmod 755 dist/install.sh
echo "Built $STAGE.tar.gz and dist/install.sh"
