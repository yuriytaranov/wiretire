#!/usr/bin/env bash
set -euo pipefail

# Build separate Debian packages (wiretire-client and wiretire-server) for linux/amd64 and linux/arm64.
# Includes CLI (wiretire + wiretirectl), Desktop GUI & System Tray (wiretire-desktop),
# KDE Plasma Widget (org.wiretire.plasma), GNOME Shell Extension (wiretire@wiretire.io),
# and both system-mode (wiretire.service + wiretire-syshelper.service) and user-mode (wiretire-daemon.service) systemd units.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
OUT_DIR="${ROOT_DIR}/dist/linux"
STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

mkdir -p "${OUT_DIR}"

build_arch_debs() {
  local arch="$1" # amd64 | arm64
  local bin_dir="${ROOT_DIR}/bin/linux-${arch}"

  for b in wiretire wiretirectl wiretire-desktop wiretire-syshelper wiretire-server; do
    if [[ ! -x "${bin_dir}/${b}" ]]; then
      echo "ERROR: missing binary ${bin_dir}/${b}; run make build-linux-${arch} first" >&2
      exit 1
    fi
  done

  # --- 1. wiretire-client ---
  local cli_pkg="${STAGE_ROOT}/wiretire-client_${VERSION}_${arch}"
  mkdir -p \
    "${cli_pkg}/DEBIAN" \
    "${cli_pkg}/usr/bin" \
    "${cli_pkg}/usr/libexec/wiretire" \
    "${cli_pkg}/usr/lib/systemd/system" \
    "${cli_pkg}/usr/lib/systemd/user" \
    "${cli_pkg}/etc/wiretire" \
    "${cli_pkg}/etc/xdg/autostart" \
    "${cli_pkg}/usr/share/applications" \
    "${cli_pkg}/usr/share/icons/hicolor/scalable/apps" \
    "${cli_pkg}/usr/share/icons/hicolor/scalable/status" \
    "${cli_pkg}/usr/share/icons/hicolor/48x48/apps" \
    "${cli_pkg}/usr/share/icons/hicolor/128x128/apps" \
    "${cli_pkg}/usr/share/icons/hicolor/256x256/apps" \
    "${cli_pkg}/usr/share/plasma/plasmoids/org.wiretire.plasma/contents/ui" \
    "${cli_pkg}/usr/share/gnome-shell/extensions/wiretire@wiretire.io" \
    "${cli_pkg}/usr/share/doc/wiretire-client"

  install -m 0755 "${bin_dir}/wiretire" "${cli_pkg}/usr/bin/wiretire"
  install -m 0755 "${bin_dir}/wiretirectl" "${cli_pkg}/usr/bin/wiretirectl"
  install -m 0755 "${bin_dir}/wiretire-desktop" "${cli_pkg}/usr/bin/wiretire-desktop"
  install -m 0755 "${bin_dir}/wiretire-syshelper" "${cli_pkg}/usr/libexec/wiretire/wiretire-syshelper"

  # Desktop launcher, XFCE/LXDE/LXQt tray autostart, icons (matching Android launcher & status glyph), KDE Plasma widget, and GNOME Shell extension:
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire.desktop" "${cli_pkg}/usr/share/applications/wiretire.desktop"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-tray.desktop" "${cli_pkg}/etc/xdg/autostart/wiretire-tray.desktop"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire.svg" "${cli_pkg}/usr/share/icons/hicolor/scalable/apps/wiretire.svg"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-symbolic.svg" "${cli_pkg}/usr/share/icons/hicolor/scalable/apps/wiretire-symbolic.svg"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-symbolic.svg" "${cli_pkg}/usr/share/icons/hicolor/scalable/status/wiretire-symbolic.svg"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-active.svg" "${cli_pkg}/usr/share/icons/hicolor/scalable/status/wiretire-active.svg"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-active-symbolic.svg" "${cli_pkg}/usr/share/icons/hicolor/scalable/status/wiretire-active-symbolic.svg"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-48.png" "${cli_pkg}/usr/share/icons/hicolor/48x48/apps/wiretire.png"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-128.png" "${cli_pkg}/usr/share/icons/hicolor/128x128/apps/wiretire.png"
  install -m 0644 "${ROOT_DIR}/packaging/linux/desktop/wiretire-256.png" "${cli_pkg}/usr/share/icons/hicolor/256x256/apps/wiretire.png"
  sed "s/\"Version\": \"[^\"]*\"/\"Version\": \"${VERSION}\"/" \
    "${ROOT_DIR}/packaging/linux/kde/org.wiretire.plasma/metadata.json" \
    > "${cli_pkg}/usr/share/plasma/plasmoids/org.wiretire.plasma/metadata.json"
  chmod 0644 "${cli_pkg}/usr/share/plasma/plasmoids/org.wiretire.plasma/metadata.json"
  install -m 0644 "${ROOT_DIR}/packaging/linux/kde/org.wiretire.plasma/contents/ui/main.qml" "${cli_pkg}/usr/share/plasma/plasmoids/org.wiretire.plasma/contents/ui/main.qml"
  install -m 0644 "${ROOT_DIR}/packaging/linux/gnome/wiretire@wiretire.io/metadata.json" "${cli_pkg}/usr/share/gnome-shell/extensions/wiretire@wiretire.io/metadata.json"
  install -m 0644 "${ROOT_DIR}/packaging/linux/gnome/wiretire@wiretire.io/extension.js" "${cli_pkg}/usr/share/gnome-shell/extensions/wiretire@wiretire.io/extension.js"

  cat >"${cli_pkg}/etc/wiretire/syshelper.env" <<'EOF'
# WireTire privileged Linux system VPN helper configuration.
# Only local users in WIRETIRE_ALLOWED_GROUP (or root / WIRETIRE_ALLOWED_UID) may call
# the narrow typed Unix IPC socket /run/wiretire/syshelper.sock (verified via SO_PEERCRED).
WIRETIRE_HELPER_SOCKET=/run/wiretire/syshelper.sock
WIRETIRE_ALLOWED_UID=0
WIRETIRE_ALLOWED_GROUP=wiretire
WIRETIRE_DNS_MODE=auto
WIRETIRE_EXTRA_ARGS=
EOF
  chmod 0644 "${cli_pkg}/etc/wiretire/syshelper.env"

  cat >"${cli_pkg}/etc/wiretire/client.env" <<'EOF'
# WireTire System Client Service configuration (wiretire.service).
# Runs at OS boot, listens on /run/wiretire/daemon.sock (group wiretire, mode 0660),
# and restores autostart routes (System VPN and local SOCKS5 tunnels).
WIRETIRE_CLIENT_DIR=/var/lib/wiretire/client
WIRETIRE_ALLOWED_GROUP=wiretire
WIRETIRE_CLIENT_EXTRA_ARGS=
EOF
  chmod 0644 "${cli_pkg}/etc/wiretire/client.env"

  cat >"${cli_pkg}/usr/lib/systemd/system/wiretire.service" <<'EOF'
[Unit]
Description=WireTire System Client Service (AmneziaWG System VPN & Local SOCKS5 Tunnels)
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/wiretire/client.env
RuntimeDirectory=wiretire
RuntimeDirectoryMode=0755
StateDirectory=wiretire
StateDirectoryMode=0700
ExecStart=/usr/bin/wiretire daemon --mode system \
  --config-dir ${WIRETIRE_CLIENT_DIR} \
  --allowed-group ${WIRETIRE_ALLOWED_GROUP} \
  ${WIRETIRE_CLIENT_EXTRA_ARGS}
ExecStop=/usr/bin/wiretire daemon stop --mode system --config-dir ${WIRETIRE_CLIENT_DIR}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  cat >"${cli_pkg}/usr/lib/systemd/system/wiretire-syshelper.service" <<'EOF'
[Unit]
Description=WireTire Privileged System VPN Helper (narrow IPC for TUN, policy routes, nftables, DNS)
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/wiretire/syshelper.env
RuntimeDirectory=wiretire
RuntimeDirectoryMode=0755
StateDirectory=wiretire
StateDirectoryMode=0700
ExecStart=/usr/libexec/wiretire/wiretire-syshelper \
  --socket ${WIRETIRE_HELPER_SOCKET} \
  --allowed-uid ${WIRETIRE_ALLOWED_UID} \
  --allowed-group ${WIRETIRE_ALLOWED_GROUP} \
  --dns-mode ${WIRETIRE_DNS_MODE} \
  --state-file /var/lib/wiretire/syshelper.state.json \
  ${WIRETIRE_EXTRA_ARGS}
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

  cat >"${cli_pkg}/usr/lib/systemd/user/wiretire-daemon.service" <<'EOF'
[Unit]
Description=WireTire User Client Service (Control Plane, SOCKS5 & System VPN coordinator)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/wiretire daemon --mode user
ExecStop=/usr/bin/wiretire daemon stop --mode user
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=default.target
EOF

  cat >"${cli_pkg}/usr/share/doc/wiretire-client/README.md" <<'EOF'
# WireTire Linux Client (Desktop GUI, Tray, KDE/GNOME Widgets & CLI)

## Service modes
- System mode (starts on OS boot, restores System VPN & SOCKS5 routes automatically):
    sudo usermod -aG wiretire $USER
    sudo wiretirectl --system unit enable
- User mode (unprivileged per-user service for SOCKS5 tunnels; or with wiretire-syshelper):
    wiretirectl --user unit enable

## Control via Unix socket (`wiretirectl`)
    wiretirectl status
    wiretirectl connect work --system
    wiretirectl connect dev --socks 23480 --autostart
    wiretirectl disconnect work
    wiretirectl unit status

## Desktop GUI & Widgets
- GUI / XFCE / LXDE / LXQt tray: `wiretire-desktop`
- GNOME Shell extension: `gnome-extensions enable wiretire@wiretire.io`
- KDE Plasma widget: Add Widget -> `WireTire` (`org.wiretire.plasma`)
EOF

  cat >"${cli_pkg}/DEBIAN/conffiles" <<'EOF'
/etc/wiretire/syshelper.env
/etc/wiretire/client.env
/etc/xdg/autostart/wiretire-tray.desktop
EOF

  cat >"${cli_pkg}/DEBIAN/control" <<EOF
Package: wiretire-client
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${arch}
Depends: iproute2, nftables
Recommends: systemd, python3, python3-gi, gir1.2-gtk-3.0, gir1.2-ayatanaappindicator3-0.1
Suggests: gir1.2-webkit2-4.1
Maintainer: WireTire Project <wiretire@local>
Description: WireTire Linux desktop client, tray, KDE/GNOME widgets, wiretirectl, and service
 Self-hosted manual-route AmneziaWG client supporting simultaneous local loopback
 SOCKS5 proxies and an OS-wide Linux system VPN, with systemd system/user services,
 Unix-socket CLI (wiretirectl), system tray, KDE Plasma widget, and GNOME extension.
EOF

  cat >"${cli_pkg}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! getent group wiretire >/dev/null 2>&1; then
  groupadd --system wiretire || true
fi
# Automatically grant local WireTire IPC socket access to the installing desktop user
INSTALL_USER="${SUDO_USER:-}"
if [ -z "$INSTALL_USER" ] && [ -n "${PKEXEC_UID:-}" ]; then
  INSTALL_USER="$(getent passwd "$PKEXEC_UID" 2>/dev/null | cut -d: -f1 || true)"
fi
if [ -n "$INSTALL_USER" ] && [ "$INSTALL_USER" != "root" ] && id "$INSTALL_USER" >/dev/null 2>&1; then
  usermod -aG wiretire "$INSTALL_USER" >/dev/null 2>&1 || true
fi
mkdir -p /var/lib/wiretire /var/lib/wiretire/client
chmod 0700 /var/lib/wiretire /var/lib/wiretire/client
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now wiretire.service >/dev/null 2>&1 || true
  if systemctl is-active --quiet wiretire-syshelper.service; then
    systemctl restart wiretire-syshelper.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
  chmod 0755 "${cli_pkg}/DEBIAN/postinst"

  cat >"${cli_pkg}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop wiretire.service >/dev/null 2>&1 || true
    systemctl disable wiretire.service >/dev/null 2>&1 || true
    systemctl stop wiretire-syshelper.service >/dev/null 2>&1 || true
    systemctl disable wiretire-syshelper.service >/dev/null 2>&1 || true
  fi
  # Clean up ONLY WireTire-owned network objects if a system VPN was still active.
  if ip link show dev wt0 >/dev/null 2>&1; then
    if command -v resolvectl >/dev/null 2>&1; then
      resolvectl revert wt0 >/dev/null 2>&1 || true
      resolvectl flush-caches >/dev/null 2>&1 || true
    fi
    ip link del dev wt0 >/dev/null 2>&1 || true
  fi
  if command -v nft >/dev/null 2>&1 && nft list table inet wiretire_sysvpn >/dev/null 2>&1; then
    nft delete table inet wiretire_sysvpn >/dev/null 2>&1 || true
  fi
  ip -4 rule del priority 1000 table 51820 >/dev/null 2>&1 || true
  ip -6 rule del priority 1000 table 51820 >/dev/null 2>&1 || true
  ip -4 route flush table 51820 >/dev/null 2>&1 || true
  ip -6 route flush table 51820 >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 0755 "${cli_pkg}/DEBIAN/prerm"

  cat >"${cli_pkg}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /var/lib/wiretire/syshelper.state.json /run/wiretire
fi
exit 0
EOF
  chmod 0755 "${cli_pkg}/DEBIAN/postrm"

  dpkg-deb --root-owner-group --build "${cli_pkg}" "${OUT_DIR}/wiretire-client_${VERSION}_${arch}.deb"

  # --- 2. wiretire-server ---
  local srv_pkg="${STAGE_ROOT}/wiretire-server_${VERSION}_${arch}"
  mkdir -p \
    "${srv_pkg}/DEBIAN" \
    "${srv_pkg}/usr/bin" \
    "${srv_pkg}/usr/lib/systemd/system" \
    "${srv_pkg}/etc/wiretire" \
    "${srv_pkg}/usr/share/doc/wiretire-server"

  install -m 0755 "${bin_dir}/wiretire-server" "${srv_pkg}/usr/bin/wiretire-server"

  cat >"${srv_pkg}/etc/wiretire/server.env" <<'EOF'
# WireTire Server Node configuration.
GOMEMLIMIT=128MiB
WIRETIRE_DATA_DIR=/var/lib/wiretire-server
WIRETIRE_LISTEN=0.0.0.0:27443
WIRETIRE_RAFT_LISTEN=0.0.0.0:27444
WIRETIRE_RAFT_ADDR=
WIRETIRE_RELAY_BIND_IP=0.0.0.0
WIRETIRE_SERVER_EXTRA_ARGS=--enable-dataplane
EOF
  chmod 0644 "${srv_pkg}/etc/wiretire/server.env"

  cat >"${srv_pkg}/usr/lib/systemd/system/wiretire-server.service" <<'EOF'
[Unit]
Description=WireTire Control-Plane, Relay and Exit Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/wiretire/server.env
StateDirectory=wiretire-server
StateDirectoryMode=0700
ExecStart=/bin/sh -c 'exec /usr/bin/wiretire-server --data-dir "${WIRETIRE_DATA_DIR}" --listen "${WIRETIRE_LISTEN}" --raft-listen "${WIRETIRE_RAFT_LISTEN}" ${WIRETIRE_RAFT_ADDR:+--raft-addr "$WIRETIRE_RAFT_ADDR"} --relay-bind-ip "${WIRETIRE_RELAY_BIND_IP}" ${WIRETIRE_SERVER_EXTRA_ARGS}'
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  cat >"${srv_pkg}/usr/share/doc/wiretire-server/README.md" <<'EOF'
# WireTire Server Node

First installation leaves the server stopped. Upgrading to a newer version restarts
a running wiretire-server.service, subject to local policy. Upgrade one node at a time.
Initialize an empty data directory with `wiretire-server --init ...` or join an existing cluster
with `wiretire-server --join ...`, edit `/etc/wiretire/server.env`, then enable `wiretire-server.service`.
EOF

  cat >"${srv_pkg}/DEBIAN/conffiles" <<'EOF'
/etc/wiretire/server.env
EOF

  cat >"${srv_pkg}/DEBIAN/control" <<EOF
Package: wiretire-server
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${arch}
Depends: iproute2
Recommends: systemd
Maintainer: WireTire Project <wiretire@local>
Description: WireTire self-hosted VPN controller, UDP relay, and AmneziaWG exit node
 Single server binary capable of acting as controller (HashiCorp Raft),
 stateless UDP relay, and AmneziaWG exit node. Disabled by default until initialized.
EOF

  cat >"${srv_pkg}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/lib/wiretire-server
chmod 0700 /var/lib/wiretire-server
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  # On configure, $2 is the last successfully configured version (empty on first install).
  if [ "$1" = configure ] && [ -n "${2:-}" ]; then
    version=$(dpkg-query -W -f='${Version}' wiretire-server)
    if dpkg --compare-versions "$2" lt "$version" && systemctl is-active --quiet wiretire-server.service; then
      # Respect policy-rc.d and keep a node stopped if it was stopped during the upgrade.
      deb-systemd-invoke try-restart wiretire-server.service
    fi
  fi
fi
exit 0
EOF
  chmod 0755 "${srv_pkg}/DEBIAN/postinst"

  cat >"${srv_pkg}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop wiretire-server.service >/dev/null 2>&1 || true
    systemctl disable wiretire-server.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
  chmod 0755 "${srv_pkg}/DEBIAN/prerm"

  cat >"${srv_pkg}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 0755 "${srv_pkg}/DEBIAN/postrm"

  dpkg-deb --root-owner-group --build "${srv_pkg}" "${OUT_DIR}/wiretire-server_${VERSION}_${arch}.deb"
}

build_arch_debs amd64
build_arch_debs arm64

(cd "${OUT_DIR}" && sha256sum *.deb > SHA256SUMS)
ls -lh "${OUT_DIR}"
cat "${OUT_DIR}/SHA256SUMS"
