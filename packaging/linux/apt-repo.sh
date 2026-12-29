#!/usr/bin/env bash
# Run on the release host. Only index generation needs Linux.
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$(pwd -P)"
public="$root/docs/wiretire.asc"
export GNUPGHOME="${XDG_CONFIG_HOME:-$HOME/.config}/wiretire-release/apt-gnupg"

fail() { echo "APT: $*" >&2; exit 1; }

command -v gpg >/dev/null || fail "install GnuPG on the release host"
mkdir -p "$GNUPGHOME"
case "$(cd "$GNUPGHOME" && pwd -P)" in
  "$root"|"$root"/*) fail "the signing key must stay outside the repository" ;;
esac
chmod 700 "$GNUPGHOME"
if [[ -t 0 ]]; then
  GPG_TTY="$(tty)"
  export GPG_TTY
fi

# One dedicated keyring and one primary key. Never fall back to a default key.
primary_fingerprint() {
  gpg --no-options --with-colons "$@" | awk -F: '
    $1=="pub" { primary=1 }
    $1=="fpr" && primary { print $10; primary=0 }
  '
}

mkdir -p dist
stage="$(mktemp -d "$root/dist/.apt.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT

case "${1:-}" in
  keygen)
    fingerprint="$(primary_fingerprint --list-keys)"
    if [[ -z "$fingerprint" ]]; then
      [[ ! -e "$public" ]] || fail "published key exists; restore the original signing key"
      gpg --no-options --quick-generate-key "WireTire APT" rsa3072 sign 0
      fingerprint="$(primary_fingerprint --list-keys)"
    fi
    [[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]] || fail "expected one primary key in $GNUPGHOME"
    if [[ -e "$public" ]]; then
      [[ "$(primary_fingerprint --show-keys "$public")" == "$fingerprint" ]] ||
        fail "refusing to replace a different published key"
    else
      gpg --no-options --armor --export-options export-minimal --export "$fingerprint" > "$stage/key.asc"
      [[ -s "$stage/key.asc" ]] || fail "empty public key"
      mkdir -p docs
      install -m 0644 "$stage/key.asc" "$public"
    fi
    echo "docs/wiretire.asc fingerprint: $fingerprint"
    ;;
  build)
    [[ -s "$public" ]] || fail "run make apt-keygen first"
    fingerprint="$(primary_fingerprint --show-keys "$public")"
    [[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]] || fail "expected one public key in $public"
    index="$root/packaging/linux/apt-index.sh"
    if [[ "$(uname -s)" == Darwin ]]; then
      limactl shell "${LIMA_VM:-wiretire-lab}" -- bash "$index" "$WIRETIRE_VERSION" "$stage"
    else
      bash "$index" "$WIRETIRE_VERSION" "$stage"
    fi
    gpg --no-options --local-user "$fingerprint!" --digest-algo SHA256 \
      --output "$stage/InRelease" --clearsign "$stage/Release"
    gpg --no-options --verify "$stage/InRelease"
    mkdir -p dist/apt
    for asset in Packages Packages.gz InRelease; do
      install -m 0644 "$stage/$asset" "dist/apt/$asset"
    done
    echo "Upload dist/apt/{Packages,Packages.gz,InRelease} alongside the four .deb files for v$WIRETIRE_VERSION"
    ;;
  *) fail "usage: $0 keygen|build" ;;
esac
