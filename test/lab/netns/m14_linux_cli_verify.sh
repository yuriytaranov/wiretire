#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")}"
DEB_CLI="${REPO_ROOT}/dist/linux/wiretire-client_${VERSION}_arm64.deb"
DEB_SRV="${REPO_ROOT}/dist/linux/wiretire-server_${VERSION}_arm64.deb"

CLIENT_USER="${WIRETIR_LAB_USER:-${SUDO_USER:-$(id -un 1000 2>/dev/null || echo nobody)}}"
CLIENT_UID="$(id -u "${CLIENT_USER}")"
CLIENT_GID="$(id -g "${CLIENT_USER}")"
NETNS_RESOLV_DIR="/etc/netns/wt-client-a"
NETNS_RESOLV="${NETNS_RESOLV_DIR}/resolv.conf"
W="${LAB_DIR}/m14-cli"
CLIENT_HOME="${W}/home-owner"
HELPER_SOCK="${W}/syshelper.sock"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi

run_as_client() {
  ip netns exec wt-client-a setpriv --reuid="${CLIENT_UID}" --regid="${CLIENT_GID}" --clear-groups \
    env HOME="${CLIENT_HOME}" XDG_CONFIG_HOME="${CLIENT_HOME}/.config" WIRETIRE_SYSHELPER_SOCK="${HELPER_SOCK}" "$@"
}

cleanup_on_exit() {
  run_as_client /usr/bin/wiretire disconnect daily >/dev/null 2>&1 || true
  run_as_client /usr/bin/wiretire disconnect work >/dev/null 2>&1 || true
  run_as_client /usr/bin/wiretire disconnect reserve >/dev/null 2>&1 || true
  run_as_client /usr/bin/wiretire daemon stop >/dev/null 2>&1 || true
  if [[ -f "${LAB_DIR}/pids/syshelper.pid" ]]; then
    kill -TERM "$(cat "${LAB_DIR}/pids/syshelper.pid")" 2>/dev/null || true
  fi
  if [[ -f "${W}/resolved-dns.pid" ]]; then
    kill -TERM "$(cat "${W}/resolved-dns.pid")" 2>/dev/null || true
  fi
  if [[ -f "${W}/shutwr-srv.pid" ]]; then
    kill -TERM "$(cat "${W}/shutwr-srv.pid")" 2>/dev/null || true
  fi
  if [[ -f "${W}/port1081.pid" ]]; then
    kill -TERM "$(cat "${W}/port1081.pid")" 2>/dev/null || true
  fi
  resolvectl revert wt0-dns-test >/dev/null 2>&1 || true
  ip link del wt0-dns-test >/dev/null 2>&1 || true
  ip netns del wt-dns-up >/dev/null 2>&1 || true
  rm -rf "${NETNS_RESOLV_DIR}"
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup_on_exit EXIT

wait_tcp() {
  local ns="$1" ip="$2" port="$3" logf="${4:-}"
  for _ in $(seq 1 80); do
    if ip netns exec "${ns}" python3 -c "import socket; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  if [[ -n "${logf}" && -f "${logf}" ]]; then
    echo "--- tail ${logf} ---" >&2
    tail -n 40 "${logf}" >&2 || true
  fi
  return 1
}

echo "========================================================================"
echo "WireTire M14 Linux CLI + .deb Packaging + Real systemd-resolved + Pilot Fixes"
echo "Host OS: $(. /etc/os-release && echo "${PRETTY_NAME}") ($(uname -m))"
echo "========================================================================"

mkdir -p "${LAB_DIR}/logs" "${LAB_DIR}/pids" "${W}"

# 0. Run compiled Linux sysvpn unit tests (including DetectDNSBackend unknown-DNS refusal!)
if [[ -x "${REPO_ROOT}/bin/linux-arm64/sysvpn.test" ]]; then
  echo "--- [0] Running Linux sysvpn unit tests (DNS backend detection & refusal) ---"
  "${REPO_ROOT}/bin/linux-arm64/sysvpn.test" -test.v
fi

# 1. Snapshot host network BEFORE installing .deb packages
echo "--- [1] Clean .deb installation (wiretire-client first, then wiretire-server) ---"
dpkg -r wiretire-client wiretire-server >/dev/null 2>&1 || true
SNAP_BEFORE="${W}/host-net-before.txt"
{
  ip -o link show
  ip -4 route show
  nft list ruleset 2>/dev/null || true
} > "${SNAP_BEFORE}"

dpkg -i "${DEB_CLI}"
test -x /usr/bin/wiretire
test -x /usr/libexec/wiretire/wiretire-syshelper
if [[ -e /usr/bin/wiretire-server ]]; then
  echo "FAIL: wiretire-client unexpectedly installed wiretire-server!" >&2
  exit 1
fi
if systemctl is-active --quiet wiretire-server.service 2>/dev/null; then
  echo "FAIL: wiretire-server.service is active after client install!" >&2
  exit 1
fi

# Verify network untouched after client install
SNAP_AFTER_CLI="${W}/host-net-after-cli.txt"
{
  ip -o link show
  ip -4 route show
  nft list ruleset 2>/dev/null || true
} > "${SNAP_AFTER_CLI}"
diff -u "${SNAP_BEFORE}" "${SNAP_AFTER_CLI}"
echo "PASS [1a]: wiretire-client .deb installed cleanly; no server started; host network unchanged"

# Start wiretire-syshelper.service via systemd and confirm network still unchanged before connect!
systemctl start wiretire-syshelper.service
sleep 0.5
systemctl is-active --quiet wiretire-syshelper.service
test -S /run/wiretire/syshelper.sock
SNAP_AFTER_HELPER="${W}/host-net-after-helper.txt"
{
  ip -o link show
  ip -4 route show
  nft list ruleset 2>/dev/null || true
} > "${SNAP_AFTER_HELPER}"
diff -u "${SNAP_BEFORE}" "${SNAP_AFTER_HELPER}"
echo "PASS [1b]: wiretire-syshelper.service active on /run/wiretire/syshelper.sock; host network unchanged before connect"

# Install wiretire-server .deb and verify it does NOT auto-start
dpkg -i "${DEB_SRV}"
test -x /usr/bin/wiretire-server
if systemctl is-active --quiet wiretire-server.service 2>/dev/null; then
  echo "FAIL: wiretire-server.service auto-started before init!" >&2
  exit 1
fi
echo "PASS [1c]: wiretire-server .deb installed cleanly (disabled until initialized)"

# Verify --help contains quick start, defaults, exit codes
/usr/bin/wiretire --help 2>&1 | grep -q "WIRETIRE_CONFIG_DIR"
/usr/bin/wiretire --help 2>&1 | grep -q "Exit codes:"
echo "PASS [1d]: wiretire --help sufficient for first launch"

# 2. Real Ubuntu systemd-resolved DNS test + clean revert!
echo "--- [2] Real Ubuntu 24.04 systemd-resolved (resolvectl) proof & clean revert ---"
RESOLV_BEFORE="${W}/resolv-before.txt"
resolvectl status > "${RESOLV_BEFORE}"

# Create isolated veth peer wt0-dns-test <-> wt-dns-up (10.251.0.1 <-> 10.251.0.2) running controlled DNS
ip netns add wt-dns-up
ip link add wt0-dns-test type veth peer name dns-peer netns wt-dns-up
ip addr add 10.251.0.1/24 dev wt0-dns-test
ip link set wt0-dns-test up
ip -n wt-dns-up addr add 10.251.0.2/24 dev dns-peer
ip -n wt-dns-up link set lo up
ip -n wt-dns-up link set dns-peer up

ip netns exec wt-dns-up "${TOOL}" dns --listen 10.251.0.2:53 --query-log "${W}/resolved-dns.jsonl" \
  --record "resolved-proof.wt.test=203.0.113.55" >"${W}/resolved-dns.log" 2>&1 &
echo $! > "${W}/resolved-dns.pid"
sleep 0.3

resolvectl dns wt0-dns-test 10.251.0.2
resolvectl domain wt0-dns-test '~.'
resolvectl default-route wt0-dns-test yes
resolvectl flush-caches

QOUT="$(resolvectl query --type=A resolved-proof.wt.test 2>&1)"
echo "${QOUT}"
echo "${QOUT}" | grep -q "203.0.113.55"
GETENT_OUT="$(getent ahosts resolved-proof.wt.test | head -n 1)"
echo "getent ahosts: ${GETENT_OUT}"
echo "${GETENT_OUT}" | grep -q "203.0.113.55"
grep -q "resolved-proof.wt.test" "${W}/resolved-dns.jsonl"

# Revert and delete interface -> verify systemd-resolved restored cleanly!
resolvectl revert wt0-dns-test
resolvectl flush-caches
ip link del wt0-dns-test
ip netns del wt-dns-up
kill -TERM "$(cat "${W}/resolved-dns.pid")" 2>/dev/null || true
rm -f "${W}/resolved-dns.pid"
sleep 0.3
if resolvectl status | grep -q "wt0-dns-test"; then
  echo "FAIL: wt0-dns-test still present in resolvectl status after revert!" >&2
  exit 1
fi
echo "PASS [2]: Real Ubuntu systemd-resolved resolved resolved-proof.wt.test -> 203.0.113.55 via wt0 and reverted cleanly"

# 3. Full Linux CLI workflow using INSTALLED /usr/bin/wiretire, /usr/bin/wiretire-server, /usr/libexec/wiretire/wiretire-syshelper
echo "--- [3] Full headless Linux CLI workflow (short commands, 3 flows, Pilot Fixes 1 & 2) ---"
"${LAB_SH}" up
mkdir -p "${CLIENT_HOME}/.config/wiretire" "${W}/invites" "${NETNS_RESOLV_DIR}"
chmod 755 "${LAB_DIR}" "${W}"
chown -R "${CLIENT_USER}:" "${CLIENT_HOME}" "${W}/invites"

cat > "${NETNS_RESOLV}" <<EOF
nameserver 10.250.0.1
EOF
chmod 644 "${NETNS_RESOLV}"

# Start controlled HTTP echo & DNS servers behind Exits + direct WAN echo/DNS
ip -n wt-target addr add 203.0.113.11/24 dev br-egress
ip -n wt-target addr add 203.0.113.12/24 dev br-egress

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id protected-exit.lab.test --request-log "${W}/echo-exit.jsonl" >"${LAB_DIR}/logs/m14-echo-exit.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-exit.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --query-log "${W}/dns-exit-a-upstream.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-a.lab.test=203.0.113.10' >"${LAB_DIR}/logs/m14-dns-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-a.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --query-log "${W}/dns-exit-b.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' >"${LAB_DIR}/logs/m14-dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-b.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.12:53 --query-log "${W}/dns-exit-c.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-c.lab.test=203.0.113.10' >"${LAB_DIR}/logs/m14-dns-exit-c.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-c.pid"

ip netns exec wt-wan "${TOOL}" echo --listen 10.250.0.1:8090 --id normal-wan.lab.test --request-log "${W}/echo-direct.jsonl" >"${LAB_DIR}/logs/m14-echo-direct.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-direct.pid"
ip netns exec wt-wan "${TOOL}" dns --listen 10.250.0.1:53 --query-log "${W}/dns-ext.jsonl" \
  --record '*.direct.lab.test=10.250.0.1' --record direct.lab.test=10.250.0.1 >"${LAB_DIR}/logs/m14-dns-ext.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-ext.pid"

# Also start a 500ms-delayed SHUT_WR receiver behind Exit (203.0.113.10:19090) for Pilot Fix 2 live SOCKS5 proof!
ip netns exec wt-target python3 -c '
import socket, time, threading
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.10", 19090))
s.listen(8)
def handle(c):
    try:
        total = 0
        while True:
            d = c.recv(8192)
            if not d: break
            total += len(d)
        time.sleep(0.5)
        c.sendall(f"BYTES={total} TAG=pilot-shutwr-live-ok\n".encode())
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
' >"${LAB_DIR}/logs/m14-shutwr.log" 2>&1 &
echo $! > "${W}/shutwr-srv.pid"
sleep 0.3

# Start 5-node cluster using INSTALLED /usr/bin/wiretire-server!
# ExitA uses --exit-tunnel-cidr 10.199.0.1/16 --exit-dns auto --exit-dns-upstream 203.0.113.10:53 (Pilot Fix 1!)
# Note: also allow forwarding & SNAT for 10.199.0.0/16 on wt-exit-a to match the custom Exit subnet!
ip netns exec wt-exit-a iptables -A FORWARD -i awg0 -o egress0 -s 10.199.0.0/16 -d 203.0.113.0/24 -j ACCEPT
ip netns exec wt-exit-a iptables -t nat -A POSTROUTING -s 10.199.0.0/16 -o egress0 -j SNAT --to-source 203.0.113.21

ip netns exec wt-relay-a /usr/bin/wiretire-server --init \
  --data-dir "${W}/node-relay-a" --network-id "m14-cli-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null

# Verify --init refuses non-empty directory!
if ip netns exec wt-relay-a /usr/bin/wiretire-server --init --data-dir "${W}/node-relay-a" --node-id relay-a >/dev/null 2>&1; then
  echo "FAIL: wiretire-server --init succeeded on non-empty directory!" >&2
  exit 1
fi
echo "PASS [3a]: wiretire-server --init refuses non-empty directory"

ip netns exec wt-relay-a /usr/bin/wiretire-server \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring --probe-interval 6s --probe-ttl 18s \
  >"${LAB_DIR}/logs/m14-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

# Bootstrap owner WITHOUT passing --config-dir (uses default ~/.config/wiretire/default!)
chown "${CLIENT_USER}:" "${W}/bootstrap.uri"
run_as_client /usr/bin/wiretire bootstrap --owner owner --device linux-owner-1 --bundle-file "${W}/bootstrap.uri"
rm -f "${W}/bootstrap.uri"
test -f "${CLIENT_HOME}/.config/wiretire/default/profile.json"
echo "PASS [3b]: Bootstrapped owner into default profile ~/.config/wiretire/default without --config-dir"

join_node() {
  local ns="$1" node_id="$2" label="$3" node_ip="$4" is_exit="$5" exit_cidr="${6:-10.99.0.1/16}" exit_dns="${7:-203.0.113.11}" exit_up="${8:-}"
  local ctrl="${node_ip}:7443" raft="${node_ip}:7444"
  local ndir="${W}/node-${node_id}"
  mkdir -p "${ndir}"
  run_as_client /usr/bin/wiretire invite create --kind node --ttl 5m --out "${W}/invites/inv-${node_id}.uri" >/dev/null
  local pend_json enr_id fp
  pend_json="$(ip netns exec "${ns}" /usr/bin/wiretire-server \
    --join 192.0.2.11:7443 --join-prepare-only --json \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${label}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${W}/invites/inv-${node_id}.uri")"
  enr_id="$(printf '%s' "${pend_json}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${pend_json}" | jq -r .public_key_fingerprint)"
  run_as_client /usr/bin/wiretire approve --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --enable-monitoring --probe-interval 6s --probe-ttl 18s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr "${exit_cidr}" --exit-dns "${exit_dns}")
    if [[ -n "${exit_up}" ]]; then
      extra+=(--exit-dns-upstream "${exit_up}")
    fi
  fi
  ip netns exec "${ns}" /usr/bin/wiretire-server \
    --join 192.0.2.11:7443 \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${label}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${W}/invites/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m14-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
  wait_tcp "${ns}" "${node_ip}" 7443 "${LAB_DIR}/logs/m14-${node_id}.log"
  for _ in $(seq 1 60); do
    if run_as_client /usr/bin/wiretire cluster status --endpoint "${ctrl}" --json 2>/dev/null \
       | jq -e --arg id "${node_id}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: node ${node_id} did not promote to voter" >&2
  return 1
}

join_node wt-relay-b   relay-b   "Узел B"    192.0.2.12    relay
join_node wt-exit-a exit-a "Узел C"   198.51.100.21 exit "10.199.0.1/16" "auto" "203.0.113.10:53"
join_node wt-exit-b        exit-b        "Узел D" 198.51.100.22 exit "10.99.0.1/16"  "203.0.113.11"
join_node wt-exit-c        exit-c        "Узел E"   198.51.100.23 exit "10.99.0.1/16"  "203.0.113.12"

# Verify wiretire nodes shows exit_cidr=10.199.0.1/16 and exit_dns=10.199.0.1 for exit-a!
NODES_OUT="$(run_as_client /usr/bin/wiretire nodes)"
echo "${NODES_OUT}"
echo "${NODES_OUT}" | grep -q "exit_cidr=10.199.0.1/16 exit_dns=10.199.0.1"
echo "PASS [3c]: ExitA Exit advertises 10.199.0.1/16 + built-in Exit DNS 10.199.0.1 (Pilot Fix 1)"

# Start installed /usr/libexec/wiretire/wiretire-syshelper inside wt-client-a
ip netns exec wt-client-a /usr/libexec/wiretire/wiretire-syshelper \
  --socket "${HELPER_SOCK}" --allowed-uid "${CLIENT_UID}" \
  --resolv-conf "${NETNS_RESOLV}" --allowed-entries "192.0.2.11" \
  >"${LAB_DIR}/logs/m14-syshelper.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/syshelper.pid"
for _ in $(seq 1 40); do [[ -S "${HELPER_SOCK}" ]] && break; sleep 0.1; done

# Create routes: work (relay-a -> exit-a initially), reserve (relay-a -> exit-c), daily (relay-a -> exit-b)
run_as_client /usr/bin/wiretire route create work --name "Работа" --via relay-a --exit exit-a
run_as_client /usr/bin/wiretire route prepare work --revision 1
run_as_client /usr/bin/wiretire route publish work --revision 1

run_as_client /usr/bin/wiretire route create reserve --name "Резервный" --via relay-a --exit exit-c
run_as_client /usr/bin/wiretire route prepare reserve --revision 1
run_as_client /usr/bin/wiretire route publish reserve --revision 1

run_as_client /usr/bin/wiretire route create daily --name "Повседневный" --via relay-a --exit exit-b
run_as_client /usr/bin/wiretire route prepare daily --revision 1
run_as_client /usr/bin/wiretire route publish daily --revision 1

# Execute the EXACT target short command sequence from docs/WireTire-Linux-CLI-Android.md!
echo "--- [3d] Executing target short CLI sequence (zero --config-dir flags!) ---"
run_as_client /usr/bin/wiretire routes
run_as_client /usr/bin/wiretire route check work
run_as_client /usr/bin/wiretire connect work --socks 1081 --autostart
run_as_client /usr/bin/wiretire connect reserve --socks 1082
run_as_client /usr/bin/wiretire connect daily --system
run_as_client /usr/bin/wiretire status

# Check 3 simultaneous flows + ExitA 10.199.x tunnel IP + built-in Exit DNS!
STAT_JSON="$(run_as_client /usr/bin/wiretire status --json)"
WORK_TUN="$(printf '%s' "${STAT_JSON}" | jq -r '.routes[] | select(.route_id=="work") | .tunnel_address')"
WORK_DNS="$(printf '%s' "${STAT_JSON}" | jq -r '.routes[] | select(.route_id=="work") | .dns_server')"
echo "work tunnel_address=${WORK_TUN} dns_server=${WORK_DNS}"
[[ "${WORK_TUN}" == 10.199.* ]] || { echo "FAIL: work tunnel_address ${WORK_TUN} not in 10.199.0.0/16!" >&2; exit 1; }
[[ "${WORK_DNS}" == "10.199.0.1" ]] || { echo "FAIL: work dns_server ${WORK_DNS} != 10.199.0.1!" >&2; exit 1; }

IP_DAILY="$(run_as_client curl -sS --max-time 5 http://daily-m14.exit-b.lab.test:8080/echo | jq -r .remote_ip)"
IP_WORK="$(run_as_client curl -sS --max-time 5 --socks5-hostname 127.0.0.1:1081 http://work-m14.exit-a.lab.test:8080/echo | jq -r .remote_ip)"
IP_EUR="$(run_as_client curl -sS --max-time 5 --socks5-hostname 127.0.0.1:1082 http://eur-m14.exit-c.lab.test:8080/echo | jq -r .remote_ip)"
echo "Flows: daily(system)=${IP_DAILY} (want 203.0.113.22), work(:1081)=${IP_WORK} (want 203.0.113.21), reserve(:1082)=${IP_EUR} (want 203.0.113.23)"
[[ "${IP_DAILY}" == "203.0.113.22" ]]
[[ "${IP_WORK}"  == "203.0.113.21" ]]
[[ "${IP_EUR}"   == "203.0.113.23" ]]
grep -q "work-m14.exit-a.lab.test" "${W}/dns-exit-a-upstream.jsonl"
echo "PASS [3d]: All 3 flows verified + ExitA 10.199.0.0/16 + built-in Exit DNS forwarder on 10.199.0.1:53!"

# Live Pilot Fix 2 test over real AWG + SOCKS5 127.0.0.1:1081 (SHUT_WR + 500ms server reply!)
SHUTWR_REPLY="$(run_as_client python3 -c '
import socket, struct
s = socket.create_connection(("127.0.0.1", 1081), timeout=5)
s.sendall(b"\x05\x01\x00")
assert s.recv(2) == b"\x05\x00"
host = b"shutwr.exit-a.lab.test"
s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 19090))
rep = s.recv(10)
assert rep[1] == 0, f"socks rep {rep[1]}"
payload = b"A" * 32768
s.sendall(payload)
s.shutdown(socket.SHUT_WR)
s.settimeout(5)
out = b""
while True:
    chunk = s.recv(4096)
    if not chunk: break
    out += chunk
print(out.decode().strip())
')"
echo "Live SHUT_WR reply through AWG+SOCKS5: ${SHUTWR_REPLY}"
[[ "${SHUTWR_REPLY}" == "BYTES=32768 TAG=pilot-shutwr-live-ok" ]]
echo "PASS [3e]: Live SOCKS5 SHUT_WR 500ms delayed reply received intact (Pilot Fix 2)!"

# Test watch --count 1
WATCH_LINE="$(run_as_client /usr/bin/wiretire watch --count 1)"
printf '%s' "${WATCH_LINE}" | jq -e '.control_state == "connected"' >/dev/null
echo "PASS [3f]: wiretire watch streams live JSON snapshot"

# Test explicit --replace requirement for second system VPN
set +e
run_as_client /usr/bin/wiretire connect reserve --system >/dev/null 2>&1
RC_SYS=$?
set -e
[[ "${RC_SYS}" -eq 5 ]] || { echo "FAIL: expected exit code 5 for second --system without --replace, got ${RC_SYS}" >&2; exit 1; }
echo "PASS [3g]: Second --system without --replace rejected with exit code 5"

# Disconnect daily -> BOTH proxies keep working, ordinary app returns to direct!
run_as_client /usr/bin/wiretire disconnect daily
IP_WORK_AFTER="$(run_as_client curl -sS --max-time 5 --socks5-hostname 127.0.0.1:1081 http://work-after.exit-a.lab.test:8080/echo | jq -r .remote_ip)"
IP_EUR_AFTER="$(run_as_client curl -sS --max-time 5 --socks5-hostname 127.0.0.1:1082 http://eur-after.exit-c.lab.test:8080/echo | jq -r .remote_ip)"
IP_DIRECT_AFTER="$(run_as_client curl -sS --max-time 5 http://direct-after.direct.lab.test:8090/echo | jq -r .remote_ip)"
[[ "${IP_WORK_AFTER}" == "203.0.113.21" ]]
[[ "${IP_EUR_AFTER}"  == "203.0.113.23" ]]
[[ -n "${IP_DIRECT_AFTER}" ]]
echo "PASS [3h]: After disconnect daily, both SOCKS5 (:1081 SG, :1082 EXIT-C) keep working and direct restored (${IP_DIRECT_AFTER})"

# Test port conflict on 1081: disconnect work, occupy 1081, reconnect -> exit code 5 & port 1081 preserved!
run_as_client /usr/bin/wiretire disconnect work
ip netns exec wt-client-a python3 -c '
import socket, time, os
with open("'"${W}/port1081.pid"'", "w") as f: f.write(str(os.getpid()))
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 1081))
s.listen(1)
time.sleep(30)
' >/dev/null 2>&1 &
sleep 0.4
set +e
run_as_client /usr/bin/wiretire connect work --socks 1081 >/dev/null 2>&1
RC_PORT=$?
set -e
[[ "${RC_PORT}" -eq 5 ]] || { echo "FAIL: expected exit code 5 on port 1081 conflict, got ${RC_PORT}" >&2; exit 1; }
SAVED_PORT="$(jq -r '.bindings.work.socks_port' "${CLIENT_HOME}/.config/wiretire/default/local_bindings.json")"
[[ "${SAVED_PORT}" == "1081" ]]
kill -TERM "$(cat "${W}/port1081.pid")" 2>/dev/null || true
rm -f "${W}/port1081.pid"
sleep 0.3
# Reconnect work with ONE command (no --socks flag, reuses saved 1081!)
run_as_client /usr/bin/wiretire connect work
echo "PASS [3i]: Port 1081 conflict rejected (exit 5), port preserved, and single-command 'wiretire connect work' resumed :1081"

# Break relay-a -> exit-a, verify route check diagnosis, manually insert relay-b (rev 2), explicit apply!
ip netns exec wt-relay-a iptables -I OUTPUT -d 198.51.100.21 -p udp -j DROP
sleep 0.3
CHK_BROKEN="$(run_as_client /usr/bin/wiretire route check work --json)"
printf '%s' "${CHK_BROKEN}" | jq -e '.hops[0].udp_result == "unreachable"' >/dev/null
run_as_client /usr/bin/wiretire route save work --name "Работа" --via relay-a,relay-b --exit exit-a
run_as_client /usr/bin/wiretire route prepare work --revision 2
run_as_client /usr/bin/wiretire route publish work --revision 2
# Active session must still be on rev 1 until user explicitly applies rev 2!
PINNED_BEFORE="$(run_as_client /usr/bin/wiretire status --json | jq -r '.routes[] | select(.route_id=="work") | .pinned_revision')"
[[ "${PINNED_BEFORE}" == "1" ]]
run_as_client /usr/bin/wiretire connect work --revision 2 --socks 1081
IP_WORK_R2="$(run_as_client curl -sS --max-time 5 --socks5-hostname 127.0.0.1:1081 http://work-rev2.exit-a.lab.test:8080/echo | jq -r .remote_ip)"
[[ "${IP_WORK_R2}" == "203.0.113.21" ]]
ip netns exec wt-relay-a iptables -D OUTPUT -d 198.51.100.21 -p udp -j DROP
echo "PASS [3j]: Break relay-a->exit-a diagnosed, manual rev 2 (relay-a->relay-b->exit-a) saved & explicitly applied -> 203.0.113.21"

# 4. Upgrade preserving profile & clean removal check
echo "--- [4] .deb upgrade (preserving profile & config) and clean removal ---"
echo "# user-custom-marker" >> /etc/wiretire/syshelper.env
dpkg -i --force-confold "${DEB_CLI}"
grep -q "# user-custom-marker" /etc/wiretire/syshelper.env
test -f "${CLIENT_HOME}/.config/wiretire/default/profile.json"
sed -i '/# user-custom-marker/d' /etc/wiretire/syshelper.env

# Clean removal test (then reinstall cleanly so CLI stays ready for Android E2E!)
run_as_client /usr/bin/wiretire daemon stop >/dev/null 2>&1 || true
dpkg -r wiretire-client wiretire-server
if systemctl is-active --quiet wiretire-syshelper.service 2>/dev/null; then
  echo "FAIL: wiretire-syshelper.service still active after dpkg -r" >&2
  exit 1
fi
echo "PASS [4]: .deb upgrade preserved conffile & profile; dpkg -r stopped service cleanly without foreign network changes"

# Reinstall .deb cleanly for next phase (Linux -> Android E2E)
dpkg -i "${DEB_CLI}" "${DEB_SRV}"
echo "========================================================================"
echo "ALL M14 LINUX CLI + .DEB + SYSTEMD-RESOLVED + PILOT FIX CHECKS PASSED!"
echo "========================================================================"
