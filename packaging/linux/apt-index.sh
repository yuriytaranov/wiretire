#!/usr/bin/env bash
# Linux / Lima. GitHub redirects latest/download/<index> to the current release.
# Package filenames are relative to releases/ and always refer to an immutable tag.
set -euo pipefail
export LC_ALL=C
version="$1"
out="$2"
cd "$(dirname "$0")/../../dist/linux"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {
  echo "Invalid release version: $version" >&2
  exit 1
}

# Select exactly this release. dist/linux may contain older builds.
for name in wiretire-client wiretire-server; do
  for arch in amd64 arm64; do
    deb="${name}_${version}_${arch}.deb"
    control="$(dpkg-deb --field "$deb")"
    for field in "Package: $name" "Version: $version" "Architecture: $arch"; do
      if ! grep -Fxq "$field" <<<"$control"; then
        echo "$deb: expected $field" >&2
        exit 1
      fi
    done
    if grep -Eiq '^(Filename|Size|SHA256):' <<<"$control"; then
      echo "$deb: control data contains archive-only fields" >&2
      exit 1
    fi
    digest="$(sha256sum "$deb")"
    printf '%s\n' "$control"
    printf 'Filename: download/v%s/%s\n' "$version" "$deb"
    printf 'Size: %s\nSHA256: %s\n\n' "$(stat -c %s "$deb")" "${digest%% *}"
  done
done > "$out/Packages"

cd "$out"
gzip -n -c Packages > Packages.gz
{
  echo "Origin: WireTire"
  echo "Label: WireTire"
  echo "Suite: latest/download/"
  echo "Architectures: amd64 arm64"
  echo "Date: $(date -Ru)"
  echo "SHA256:"
  for file in Packages Packages.gz; do
    digest="$(sha256sum "$file")"
    printf ' %s %s %s\n' "${digest%% *}" "$(stat -c %s "$file")" "$file"
  done
} > Release
