#!/usr/bin/env bash
# Run on Linux with a single built wiretire-server .deb as the argument.
set -euo pipefail
deb="${1:?pass a built wiretire-server .deb}"
[[ "$(dpkg-deb -f "$deb" Package)" == wiretire-server ]]
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Keep all paths local, even on a developer machine with a running node.
dpkg-deb -I "$deb" postinst | sed 's|/var/lib/wiretire-server|./state|g; s|/run/systemd/system|./systemd|g' > "$tmp/postinst"
version="$(dpkg-deb -f "$deb" Version)"
cd "$tmp"
mkdir systemd
export PATH="$tmp:$PATH" DPKG_ADMINDIR="$tmp"
cat > status <<EOF
Package: wiretire-server
Status: install ok unpacked
Version: $version
Architecture: all
Maintainer: Test <test@example.invalid>
Description: test
EOF

cat > systemctl <<'SH'
#!/bin/sh
case "$*" in
  daemon-reload) exit 0 ;;
  "is-active --quiet wiretire-server.service") test "$ACTIVE" = yes ;;
  *) echo "unexpected systemctl $*" >> calls; exit 1 ;;
esac
SH
cat > deb-systemd-invoke <<'SH'
#!/bin/sh
echo "$*" >> calls
exit "${RESULT:-0}"
SH
chmod +x systemctl deb-systemd-invoke

check() {
  : > calls
  ACTIVE=$1 sh postinst "$2" "$3"
  [[ "$(cat calls)" == "$4" ]] || { echo "unexpected calls for $*" >&2; exit 1; }
}

check yes configure "" ""
check yes configure "$version" ""
check yes configure "1:$version" ""
check no configure "$version~previous" ""
check yes abort-upgrade "$version~previous" ""
check yes configure "$version~previous" "try-restart wiretire-server.service"
if ACTIVE=yes RESULT=1 sh postinst configure "$version~previous"; then
  echo "postinst ignored a failed restart" >&2
  exit 1
fi
rmdir systemd
check yes configure "$version~previous" ""
echo "PASS: $deb"
