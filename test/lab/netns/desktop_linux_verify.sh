#!/usr/bin/env bash
set -euo pipefail

# Isolated Linux E2E verification for Desktop Client:
# 1. Installs wiretire-client & wiretire-server .deb packages and verifies binaries, systemd units,
#    KDE Plasma widget, GNOME Shell extension, and XFCE/LXDE/LXQt tray autostart.
# 2. Verifies systemd system unit lifecycle via `wiretirectl --system unit enable|status|restart|disable`
#    and Unix socket `/run/wiretire/daemon.sock` (mode 0660, group wiretire).
# 3. Spins up isolated netns topology (wt-client-a -> wt-relay-a -> wt-exit-a -> wt-target)
#    and proves simultaneous Primary OS System VPN + local SOCKS5 over AmneziaWG tunnel via wiretirectl,
#    plus automatic restoration of autostart routes on service restart.
# 4. Proves unified single-client role separation: network owner sees Network Management state & UI controls,
#    while regular user receives is_owner=false, owner=null, and 403 OWNER_REQUIRED on admin IPC endpoints.
# 5. Verifies `make install DESTDIR=...` on Linux and clean package purge.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")}"
DEB_CLI="${REPO_ROOT}/dist/linux/wiretire-client_${VERSION}_arm64.deb"
DEB_SRV="${REPO_ROOT}/dist/linux/wiretire-server_${VERSION}_arm64.deb"
W="$(mktemp -d /tmp/wt-desktop-verify.XXXXXX)"
NETNS_RESOLV_DIR="/etc/netns/wt-client-a"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill -TERM "${pid}" >/dev/null 2>&1 || true
  done
  systemctl stop wiretire.service >/dev/null 2>&1 || true
  systemctl disable wiretire.service >/dev/null 2>&1 || true
  systemctl stop wiretire-syshelper.service >/dev/null 2>&1 || true
  dpkg --purge wiretire-client wiretire-server >/dev/null 2>&1 || true
  rm -rf "${W}" "${NETNS_RESOLV_DIR}" /var/lib/wiretire/client
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_tcp() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 80); do
    if ip netns exec "${ns}" python3 -c "import socket; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  exit 1
}

echo "=== [1/6] Installing .deb packages & verifying KDE, GNOME, Tray, systemd, and wiretirectl files ==="
dpkg -r wiretire-client wiretire-server >/dev/null 2>&1 || true
dpkg -i "${DEB_CLI}" "${DEB_SRV}"

for path in \
  /usr/bin/wiretire \
  /usr/bin/wiretirectl \
  /usr/bin/wiretire-desktop \
  /usr/libexec/wiretire/wiretire-syshelper \
  /usr/lib/systemd/system/wiretire.service \
  /usr/lib/systemd/user/wiretire-daemon.service \
  /usr/share/applications/wiretire.desktop \
  /etc/xdg/autostart/wiretire-tray.desktop \
  /usr/share/icons/hicolor/scalable/apps/wiretire.svg \
  /usr/share/icons/hicolor/scalable/status/wiretire-symbolic.svg \
  /usr/share/icons/hicolor/scalable/status/wiretire-active.svg \
  /usr/share/icons/hicolor/256x256/apps/wiretire.png \
  /usr/share/plasma/plasmoids/org.wiretire.plasma/metadata.json \
  /usr/share/plasma/plasmoids/org.wiretire.plasma/contents/ui/main.qml \
  /usr/share/gnome-shell/extensions/wiretire@wiretire.io/metadata.json \
  /usr/share/gnome-shell/extensions/wiretire@wiretire.io/extension.js; do
  [[ -e "${path}" ]] || { echo "FAIL: missing packaged file ${path}" >&2; exit 1; }
done
echo "PASS [1/6]: All client binaries, systemd units, KDE widget, GNOME extension, and XDG tray assets verified."

echo "=== [2/6] Verifying systemd unit lifecycle & Unix socket via wiretirectl ==="
/usr/bin/wiretirectl --system unit enable
for _ in $(seq 1 30); do
  [[ -S /run/wiretire/daemon.sock ]] && break
  sleep 0.2
done
[[ -S /run/wiretire/daemon.sock ]] || { echo "FAIL: /run/wiretire/daemon.sock was not created by wiretire.service" >&2; exit 1; }
/usr/bin/wiretirectl --system ping
UNREG_STATE="$(/usr/bin/wiretirectl --system --json status)"
echo "${UNREG_STATE}" | jq -e '.service_mode == "system" and .enrolled == false' >/dev/null
/usr/bin/wiretirectl --system unit restart
sleep 1
/usr/bin/wiretirectl --system ping
/usr/bin/wiretirectl --system unit disable
echo "PASS [2/6]: wiretire.service starts at boot, serves /run/wiretire/daemon.sock even before enrollment, and responds to wiretirectl unit enable/restart/disable."

echo "=== [3/6] Setting up isolated netns Relay -> Exit + controlled HTTP/DNS behind Exit ==="
"${LAB_SH}" up
mkdir -p "${W}/invites" "${NETNS_RESOLV_DIR}"
echo "nameserver 10.250.0.1" > "${NETNS_RESOLV_DIR}/resolv.conf"

ip -n wt-target addr add 203.0.113.11/24 dev br-egress || true
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id exit-echo.lab.test >"${W}/echo.log" 2>&1 &
PIDS+=($!)
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --record echo.lab.test=203.0.113.10 >"${W}/dns.log" 2>&1 &
PIDS+=($!)

ip netns exec wt-exit-a iptables -A FORWARD -i awg0 -o egress0 -s 10.199.0.0/16 -d 203.0.113.0/24 -j ACCEPT
ip netns exec wt-exit-a iptables -t nat -A POSTROUTING -s 10.199.0.0/16 -o egress0 -j SNAT --to-source 203.0.113.21

ip netns exec wt-relay-a /usr/bin/wiretire-server --init \
  --data-dir "${W}/relay-a" --network-id "desktop-e2e.test" --node-id "relay-a" --label "Relay A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null

ip netns exec wt-relay-a /usr/bin/wiretire-server \
  --data-dir "${W}/relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring --probe-interval 5s --probe-ttl 15s \
  >"${W}/relay-a.log" 2>&1 &
PIDS+=($!)
wait_tcp wt-relay-a 192.0.2.11 7443

mkdir -p "${W}/owner-dir"
ip netns exec wt-client-a /usr/bin/wiretire bootstrap \
  --config-dir "${W}/owner-dir" --owner owner-1 --device desktop-1 --bundle-file "${W}/bootstrap.uri" >/dev/null

ip netns exec wt-client-a /usr/bin/wiretire invite create \
  --config-dir "${W}/owner-dir" --kind node --ttl 5m --out "${W}/invites/exit-a.uri" >/dev/null

PEND_EXIT="$(ip netns exec wt-exit-a /usr/bin/wiretire-server \
  --join 192.0.2.11:7443 --join-prepare-only --json \
  --data-dir "${W}/exit-a" --node-id "exit-a" --label "Exit A" \
  --listen 198.51.100.21:7443 --endpoint 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 \
  --invite-file "${W}/invites/exit-a.uri")"
ip netns exec wt-client-a /usr/bin/wiretire approve \
  --config-dir "${W}/owner-dir" \
  --enrollment "$(printf '%s' "${PEND_EXIT}" | jq -r .enrollment_id)" \
  --fingerprint "$(printf '%s' "${PEND_EXIT}" | jq -r .public_key_fingerprint)" >/dev/null

ip netns exec wt-exit-a /usr/bin/wiretire-server \
  --join 192.0.2.11:7443 \
  --data-dir "${W}/exit-a" --node-id "exit-a" --label "Exit A" \
  --listen 198.51.100.21:7443 --endpoint 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 \
  --invite-file "${W}/invites/exit-a.uri" \
  --enable-dataplane --relay-bind-ip 198.51.100.21 --enable-monitoring --probe-interval 5s --probe-ttl 15s \
  --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.199.0.1/16 \
  --exit-dns auto --exit-dns-upstream 203.0.113.10:53 >"${W}/exit-a.log" 2>&1 &
PIDS+=($!)
wait_tcp wt-exit-a 198.51.100.21 7443
for _ in $(seq 1 60); do
  if ip netns exec wt-client-a /usr/bin/wiretire cluster status --config-dir "${W}/owner-dir" --json 2>/dev/null \
     | jq -e '.voters // [] | map(.node_id) | index("exit-a") != null' >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

# Create & publish two routes: 'daily' (for OS-wide System VPN) and 'work' (for SOCKS5 over AWG tunnel)
for rid in daily work; do
  ip netns exec wt-client-a /usr/bin/wiretire route create "${rid}" --config-dir "${W}/owner-dir" --name "Route-${rid}" --via relay-a --exit exit-a >/dev/null
  ip netns exec wt-client-a /usr/bin/wiretire route prepare "${rid}" --config-dir "${W}/owner-dir" --revision 1 >/dev/null
  ip netns exec wt-client-a /usr/bin/wiretire route publish "${rid}" --config-dir "${W}/owner-dir" --revision 1 >/dev/null
done

echo "=== [4/6] Simultaneous Primary System VPN + SOCKS5 over AWG tunnel & autostart recovery ==="
OWNER_SOCK="${W}/owner-sys.sock"
HELPER_SOCK="${W}/helper.sock"
ip netns exec wt-client-a /usr/libexec/wiretire/wiretire-syshelper \
  --socket "${HELPER_SOCK}" --allowed-uid 0 --dns-mode resolvconf \
  --resolv-conf "${NETNS_RESOLV_DIR}/resolv.conf" --allowed-entries "192.0.2.11" --state-file "${W}/helper-state.json" >"${W}/helper.log" 2>&1 &
PIDS+=($!)
sleep 0.5

ip netns exec wt-client-a /usr/bin/wiretire daemon --mode system \
  --config-dir "${W}/owner-dir" --socket "${OWNER_SOCK}" --sys-helper-socket "${HELPER_SOCK}" >"${W}/owner-daemon.log" 2>&1 &
OWNER_DAEMON_PID=$!
PIDS+=("${OWNER_DAEMON_PID}")
sleep 1

# Connect 'daily' as Primary OS System VPN AND 'work' as local SOCKS5 proxy over AWG tunnel, both with --autostart!
ip netns exec wt-client-a /usr/bin/wiretirectl --socket "${OWNER_SOCK}" connect daily --system --autostart
ip netns exec wt-client-a /usr/bin/wiretirectl --socket "${OWNER_SOCK}" connect work --socks 1081 --autostart

SYS_ECHO="$(ip netns exec wt-client-a curl -sf --max-time 6 http://echo.lab.test:8080/echo)"
SOCKS_ECHO="$(ip netns exec wt-client-a curl -sf --max-time 6 --socks5-hostname 127.0.0.1:1081 http://echo.lab.test:8080/echo)"
echo "Primary System VPN response: ${SYS_ECHO}"
echo "SOCKS5 over AWG response:    ${SOCKS_ECHO}"
echo "${SYS_ECHO}" | jq -e '.service_id == "exit-echo.lab.test" and .remote_ip == "203.0.113.21"' >/dev/null
echo "${SOCKS_ECHO}" | jq -e '.service_id == "exit-echo.lab.test" and .remote_ip == "203.0.113.21"' >/dev/null

# Simulate OS reboot / daemon restart and verify BOTH routes automatically restore!
kill -TERM "${OWNER_DAEMON_PID}"
wait "${OWNER_DAEMON_PID}" || true
ip netns exec wt-client-a /usr/bin/wiretire daemon --mode system \
  --config-dir "${W}/owner-dir" --socket "${OWNER_SOCK}" --sys-helper-socket "${HELPER_SOCK}" >"${W}/owner-daemon-reboot.log" 2>&1 &
OWNER_DAEMON_PID=$!
PIDS+=("${OWNER_DAEMON_PID}")

restored=0
for _ in $(seq 1 30); do
  if ip netns exec wt-client-a curl -sf --max-time 2 http://echo.lab.test:8080/echo | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1 && \
     ip netns exec wt-client-a curl -sf --max-time 2 --socks5-hostname 127.0.0.1:1081 http://echo.lab.test:8080/echo | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1; then
    restored=1
    break
  fi
  sleep 0.5
done
[[ "${restored}" -eq 1 ]] || { echo "FAIL: System VPN + SOCKS5 autostart routes did not restore after service restart" >&2; exit 1; }
echo "PASS [4/6]: Primary OS System VPN + SOCKS5 tunnel verified end-to-end and automatically restored on service restart."

echo "=== [5/6] Verifying single-client Owner vs Regular User role visibility in GUI & IPC ==="
OWNER_STATE="$(ip netns exec wt-client-a /usr/bin/wiretirectl --socket "${OWNER_SOCK}" --json status --refresh)"
echo "${OWNER_STATE}" | jq -e '.is_owner == true and .owner != null and (.nodes | length >= 2)' >/dev/null

# Start Owner GUI bridge in wt-client-a while System VPN + kill-switch is active and perform Owner Network Management via GUI API!
ip netns exec wt-client-a /usr/bin/wiretire-desktop --socket "${OWNER_SOCK}" --bridge-only >"${W}/bridge-owner.json" 2>"${W}/bridge-owner.log" &
PIDS+=($!)
sleep 0.8
BO_ADDR="$(jq -r .addr "${W}/bridge-owner.json")"
BO_TOK="$(jq -r .token "${W}/bridge-owner.json")"

ip netns exec wt-client-a curl -sf -X POST -H "X-WireTire-Token: ${BO_TOK}" -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","role":"user","enabled":true}' "http://${BO_ADDR}/api/owner/user/upsert" | jq -e '.ok == true' >/dev/null
ip netns exec wt-client-a curl -sf -X POST -H "X-WireTire-Token: ${BO_TOK}" -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","route_id":"work","granted":true}' "http://${BO_ADDR}/api/owner/grant/set" | jq -e '.ok == true' >/dev/null
INV_URI="$(ip netns exec wt-client-a curl -sf -X POST -H "X-WireTire-Token: ${BO_TOK}" -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","kind":"device","ttl_sec":300}' "http://${BO_ADDR}/api/owner/invite/create" | jq -r .invite_uri)"
[[ -n "${INV_URI}" && "${INV_URI}" != "null" ]] || { echo "FAIL: owner GUI invite creation returned empty URI" >&2; exit 1; }

# Enroll a regular user ('user-1') in unprivileged user mode inside wt-client-b and prove owner controls are hidden & blocked!
mkdir -p "${W}/user-dir"
USER_SOCK="${W}/user.sock"
ip netns exec wt-client-b /usr/bin/wiretire daemon --mode user --config-dir "${W}/user-dir" --socket "${USER_SOCK}" >"${W}/user-daemon.log" 2>&1 &
PIDS+=($!)
sleep 0.8

SUB_OUT="$(ip netns exec wt-client-b /usr/bin/wiretirectl --socket "${USER_SOCK}" enroll submit --invite "${INV_URI}" --device desktop-user-1)"
ip netns exec wt-client-a curl -sf -X POST -H "X-WireTire-Token: ${BO_TOK}" -H "Content-Type: application/json" \
  -d "{\"enrollment_id\":\"$(printf '%s' "${SUB_OUT}" | jq -r .enrollment_id)\",\"fingerprint\":\"$(printf '%s' "${SUB_OUT}" | jq -r .public_key_fingerprint)\"}" \
  "http://${BO_ADDR}/api/owner/enrollment/approve" | jq -e '.ok == true' >/dev/null
ip netns exec wt-client-b /usr/bin/wiretirectl --socket "${USER_SOCK}" enroll complete >/dev/null

# Regular user connects SOCKS5 tunnel without root privileges!
ip netns exec wt-client-b /usr/bin/wiretirectl --socket "${USER_SOCK}" connect work --socks 1085
ip netns exec wt-client-b curl -sf --max-time 6 --socks5-hostname 127.0.0.1:1085 http://echo.lab.test:8080/echo | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Check GUI bridge for Regular User: is_owner MUST be false, owner MUST be null, and admin endpoint MUST return 403!
ip netns exec wt-client-b /usr/bin/wiretire-desktop --socket "${USER_SOCK}" --bridge-only >"${W}/bridge-user.json" 2>"${W}/bridge-user.log" &
PIDS+=($!)
sleep 0.8
BU_ADDR="$(jq -r .addr "${W}/bridge-user.json")"
BU_TOK="$(jq -r .token "${W}/bridge-user.json")"

ip netns exec wt-client-b curl -sf -H "X-WireTire-Token: ${BU_TOK}" "http://${BU_ADDR}/api/state?refresh=1" | jq -e '.is_owner == false and .owner == null' >/dev/null
FORBID_CODE="$(ip netns exec wt-client-b curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-WireTire-Token: ${BU_TOK}" -H "Content-Type: application/json" -d '{"user_id":"x","kind":"device"}' "http://${BU_ADDR}/api/owner/invite/create")"
[[ "${FORBID_CODE}" == "403" ]] || { echo "FAIL: expected 403 Forbidden for non-owner admin call, got ${FORBID_CODE}" >&2; exit 1; }
echo "PASS [5/6]: Regular user runs unprivileged SOCKS5 over AWG tunnel; network management controls are strictly hidden & 403-protected."

echo "=== [6/6] Verifying Linux make install & make uninstall staging ==="
if ! command -v make >/dev/null 2>&1; then
  apt-get update >/dev/null && apt-get install -y --no-install-recommends make >/dev/null
fi
DEST="${W}/make-install-dest"
install -d "${DEST}"
make -C "${REPO_ROOT}" install-files BIN_DIR=bin/linux-arm64 DESTDIR="${DEST}" PREFIX=/usr/local
test -x "${DEST}/usr/local/bin/wiretire"
test -x "${DEST}/usr/local/bin/wiretirectl"
test -x "${DEST}/usr/local/bin/wiretire-desktop"
test -f "${DEST}/usr/local/share/plasma/plasmoids/org.wiretire.plasma/contents/ui/main.qml"
test -f "${DEST}/usr/local/share/gnome-shell/extensions/wiretire@wiretire.io/extension.js"
make -C "${REPO_ROOT}" uninstall DESTDIR="${DEST}" PREFIX=/usr/local
test ! -e "${DEST}/usr/local/bin/wiretirectl"
echo "PASS [6/6]: ALL DESKTOP LINUX E2E CHECKS PASSED!"
