#!/bin/bash
# One-command Informant installer. Each release includes this file, with its
# version and checksum filled in, as "install.sh":
#
#   curl -fsSL https://github.com/ZacoJan/informant/releases/latest/download/install.sh | bash
#
# It downloads the release archive, checks its SHA-256 and runs the
# installer inside it. Running it again upgrades Informant and keeps your
# rules and settings.
set -euo pipefail

# Everything runs from main on the last line, so a partial download does nothing.
main() {
    local version="@VERSION@"
    local sha256="@SHA256@"
    local base="${INFORMANT_RELEASE_URL:-@RELEASE_URL@}"

    say() { printf '%s\n' "$*"; }
    die() { printf 'Informant install: %s\n' "$*" >&2; exit 1; }

    [ "$(uname -s)" = Darwin ] || die "Informant runs on macOS only."
    [ "$(uname -m)" = arm64 ] || die "Informant needs an Apple Silicon Mac (M1 or later)."
    [ "$(sw_vers -productVersion | cut -d. -f1)" -ge 11 ] || die "Informant needs macOS 11 Big Sur or later."
    case "$version$sha256" in *@*) die "this is the unreleased template; use the install.sh attached to a release." ;; esac
    [[ "$sha256" =~ ^[0-9a-f]{64}$ ]] || die "bad checksum in installer"
    case "$base" in
        https://*) ;;
        http://127.0.0.1:*) [[ "$base" =~ ^http://127\.0\.0\.1:[0-9]+(/[^@]*)?$ ]] || die "refusing to download over an insecure URL: $base" ;;
        *) die "refusing to download over an insecure URL: $base" ;;
    esac

    local name="informant-$version-arm64.tar.gz"
    # Global, because the EXIT trap runs after main returns.
    INFORMANT_TMP="$(mktemp -d)"
    trap 'rm -rf "$INFORMANT_TMP"' EXIT
    local tmp="$INFORMANT_TMP"

    say "Downloading Informant $version..."
    local proto='=https'
    case "$base" in http://127.0.0.1:*) proto='=http' ;; esac
    curl -fL --proto "$proto" --proto-redir "$proto" --retry 3 --progress-bar -o "$tmp/$name" "$base/$name" \
        || die "download failed: $base/$name"

    local actual
    actual="$(shasum -a 256 "$tmp/$name" | awk '{print $1}')"
    [ "$actual" = "$sha256" ] || die "checksum mismatch (expected $sha256, got $actual); nothing was installed."
    say "Checksum verified."

    say "Installing (macOS will ask for your administrator password)..."
    # sudo asks for the password on the terminal, which works with curl | bash.
    # Other programs of this user could swap the files while it waits, so root
    # checks its own copy and installs that.
    # shellcheck disable=SC2016
    sudo /bin/bash -c '
        set -euo pipefail
        dir="$(mktemp -d /tmp/informant-install.XXXXXXXX)"
        trap "rm -rf \"$dir\"" EXIT
        cp "$1" "$dir/archive.tar.gz"
        [ "$(shasum -a 256 "$dir/archive.tar.gz" | cut -c1-64)" = "$2" ] || {
            echo "Informant install: the download was changed; nothing was installed." >&2; exit 1; }
        tar -C "$dir" -xzf "$dir/archive.tar.gz"
        "$dir/$3/install.sh" --from "$dir/$3"
    ' informant-install "$tmp/$name" "$sha256" "informant-$version-arm64" </dev/null
}

main "$@"
