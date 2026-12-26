#!/usr/bin/env bash
set -euo pipefail

# Build separate Debian packages (wiretire-client and wiretire-server) for linux/amd64 and linux/arm64.
# Must be run on a host with dpkg-deb (e.g. inside Lima Ubuntu VM via `make build-linux-deb`).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-0.1.0}"
OUT_DIR="${ROOT_DIR}/dist/linux"
STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

mkdir -p "${OUT_DIR}"

build_arch_debs() {
  local arch="$1" # amd64 | arm64
  local bin_dir="${ROOT_DIR}/bin/linux-${arch}"

  for b in wiretire wiretire-syshelper wiretire-server; do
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
    "${cli_pkg}/usr/share/doc/wiretire-client"

  install -m 0755 "${bin_dir}/wiretire" "${cli_pkg}/usr/bin/wiretire"
  install -m 0755 "${bin_dir}/wiretire-syshelper" "${cli_pkg}/usr/libexec/wiretire/wiretire-syshelper"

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
Description=WireTire User Client Core Daemon (Control Plane, SOCKS5 & System VPN coordinator)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/wiretire daemon
ExecStop=/usr/bin/wiretire daemon stop
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=default.target
EOF

  cat >"${cli_pkg}/usr/share/doc/wiretire-client/README.md" <<'EOF'
# WireTire Linux Client (CLI)

- Default profile directory: `~/.config/wiretire/default` (override with `--config-dir` or `WIRETIRE_CONFIG_DIR`)
- User daemon systemd unit: `systemctl --user enable --now wiretire-daemon.service`
- User daemon logs: `journalctl --user -u wiretire-daemon` (or `~/.config/wiretire/default/daemon.log`)
- Privileged system VPN helper (only needed for `--system` mode; SOCKS5 works without it):
  1. Add your user to group `wiretire`: `sudo usermod -aG wiretire $USER` (re-login or `newgrp wiretire`)
  2. Enable helper: `sudo systemctl enable --now wiretire-syshelper.service`
- Route autostart on daemon startup (`wiretire connect work --socks 1081 --autostart`) is configured separately from boot-time service start (`systemctl --user enable wiretire-daemon.service`).
EOF

  cat >"${cli_pkg}/DEBIAN/conffiles" <<'EOF'
/etc/wiretire/syshelper.env
EOF

  cat >"${cli_pkg}/DEBIAN/control" <<EOF
Package: wiretire-client
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${arch}
Depends: iproute2, nftables
Recommends: systemd
Maintainer: WireTire Project <wiretire@local>
Description: WireTire headless Linux CLI client, user daemon, and narrow system VPN helper
 Self-hosted manual-route AmneziaWG client supporting simultaneous local loopback
 SOCKS5 proxies and an optional Linux system VPN via a narrow SO_PEERCRED helper.
 Installing this package does not start a server or modify host network settings.
EOF

  cat >"${cli_pkg}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! getent group wiretire >/dev/null 2>&1; then
  groupadd --system wiretire || true
fi
mkdir -p /var/lib/wiretire
chmod 0700 /var/lib/wiretire
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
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
    systemctl stop wiretire-syshelper.service >/dev/null 2>&1 || true
    systemctl disable wiretire-syshelper.service >/dev/null 2>&1 || true
  fi
  # Clean up ONLY WireTire-owned network objects if a system VPN was still active (never touch foreign rules!).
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
# Initialize first with `wiretire-server --init ...` or join with `wiretire-server --join ...`,
# then configure flags below and run `systemctl enable --now wiretire-server.service`.
GOMEMLIMIT=128MiB
WIRETIRE_DATA_DIR=/var/lib/wiretire-server
WIRETIRE_LISTEN=0.0.0.0:7443
WIRETIRE_RAFT_LISTEN=0.0.0.0:7444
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

Installing this package does NOT start a server or modify network settings.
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
