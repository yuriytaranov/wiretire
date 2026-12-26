#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SERVER_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire-server"
CLI_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi
for b in "${SERVER_BIN}" "${CLI_BIN}" "${TOOL}"; do
  if [[ ! -x "${b}" ]]; then
    echo "error: ${b} not built (run make build-linux-arm64 first)" >&2
    exit 1
  fi
done

cleanup_on_exit() {
  ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${LAB_DIR}/m08/owner" >/dev/null 2>&1 || true
  if [[ -f "${LAB_DIR}/pids/port-blocker.pid" ]]; then
    kill -KILL "$(cat "${LAB_DIR}/pids/port-blocker.pid")" 2>/dev/null || true
  fi
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup_on_exit EXIT

wait_tcp() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 60); do
    if ip netns exec "${ns}" python3 -c "import socket; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  return 1
}

join_m08_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7" exit_dns="${8:-203.0.113.10}"
  local ctrl="${node_ip}:7443" raft="${node_ip}:7444"
  local ndir="${work}/node-${node_id}"
  mkdir -p "${ndir}"

  ip netns exec wt-client-a "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --kind node --ttl 5m --out "${work}/inv-${node_id}.uri" >/dev/null
  local pend_json enr_id fp
  pend_json="$(ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" --join-prepare-only --json \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri")"
  enr_id="$(printf '%s' "${pend_json}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${pend_json}" | jq -r .public_key_fingerprint)"
  ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --enable-monitoring --probe-interval 6s --probe-ttl 18s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns "${exit_dns}")
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m08-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
  wait_tcp "${ns}" "${node_ip}" 7443

  for _ in $(seq 1 60); do
    if ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${ctrl}" --json 2>/dev/null \
       | jq -e --arg id "${node_id}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: node ${node_id} did not promote to voter" >&2
  return 1
}

echo "========================================================================"
echo "WireTire M08 Independent Local SOCKS5 Verification (T14, T15 & Final Demo)"
echo "System VPN is OFF throughout the entire run."
echo "  127.0.0.1:1081 -> work (relay-a -> relay-b -> exit-a, 203.0.113.21)"
echo "  127.0.0.1:1082 -> daily-exit-b (relay-a -> exit-b, 203.0.113.22)"
echo "  127.0.0.1:1083 -> work-exit-c (relay-a -> exit-c -> exit-a, 203.0.113.21)"
echo "========================================================================"

"${LAB_SH}" up
W="${LAB_DIR}/m08"
OWNER="${W}/owner"
mkdir -p "${W}"

# 1. Start controlled services:
# - Behind Exits (wt-target 203.0.113.10): HTTP echo (:8080) + two distinct exit-only DNS servers:
#   - 203.0.113.10:53 (ExitA Exit DNS: knows sg-secret.lab.test=203.0.113.10, echo.lab.test=203.0.113.10)
#   - 203.0.113.11:53 (Netherlands Exit DNS: knows exit-b-secret.lab.test=203.0.113.10, echo.lab.test=203.0.113.10)
# - Normal non-VPN WAN service (wt-wan 10.250.0.1:8090): proves non-proxied requests keep normal lab client path!
ip -n wt-target addr add 203.0.113.11/24 dev br-egress
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id protected-exit.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 \
  --record echo.lab.test=203.0.113.10 \
  --record sg-secret.lab.test=203.0.113.10 >"${LAB_DIR}/logs/dns-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-a.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 \
  --record echo.lab.test=203.0.113.10 \
  --record exit-b-secret.lab.test=203.0.113.10 >"${LAB_DIR}/logs/dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-b.pid"

ip netns exec wt-wan "${TOOL}" echo --listen 10.250.0.1:8090 --id normal-wan.lab.test >"${LAB_DIR}/logs/wan-echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/wan-echo.pid"
sleep 0.3

# Start 5-node Raft cluster: relay-a, relay-b, exit-c (relays), exit-a (Exit w/ DNS 203.0.113.10), exit-b (Exit w/ DNS 203.0.113.11)
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m08-lab-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >"${LAB_DIR}/logs/m08-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-admin < "${W}/bootstrap.uri" >/dev/null
join_m08_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay"
join_m08_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-c "exit-c" "198.51.100.23" "relay"
join_m08_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10"
join_m08_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-b "exit-b" "198.51.100.22" "exit" "203.0.113.11"

# Create, prepare, publish 3 routes:
# 1) work (relay-a -> relay-b -> exit-a)
# 2) daily-exit-b (relay-a -> exit-b)
# 3) work-exit-c (relay-a -> exit-c -> exit-a)
for spec in \
  "work:Работа:relay-a,relay-b:exit-a" \
  "daily-exit-b:Узел D:relay-a:exit-b" \
  "work-exit-c:Работа-EXIT-C:relay-a,exit-c:exit-a"; do
  IFS=: read -r rid rname rvia rexit <<< "${spec}"
  ip netns exec wt-client-a "${CLI_BIN}" route create "${rid}" --config-dir "${OWNER}" --name "${rname}" --via "${rvia}" --exit "${rexit}" >/dev/null
  ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id "${rid}" --revision 1 >/dev/null
  ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id "${rid}" --revision 1 >/dev/null
done

# Add iptables counter on wt-client-a eth0 to detect ANY leaked UDP/TCP port 53 DNS query on physical interface!
ip netns exec wt-client-a iptables -F OUTPUT
ip netns exec wt-client-a iptables -A OUTPUT -o eth0 -p udp --dport 53 -j ACCEPT
ip netns exec wt-client-a iptables -A OUTPUT -o eth0 -p tcp --dport 53 -j ACCEPT

echo "[1/7] T14 / M08.1: Starting 127.0.0.1:1081 (work -> SG) and 127.0.0.1:1082 (daily-exit-b -> EXIT-B) with system VPN OFF..."
ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${OWNER}" --socks 1081 --autostart --allowed-entries 192.0.2.11 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" connect daily-exit-b --config-dir "${OWNER}" --socks 1082 --autostart --allowed-entries 192.0.2.11 >/dev/null

# Verify NO system TUN device exists in wt-client-a (system VPN is OFF!)
if ip -n wt-client-a link show | grep -qE 'awg|tun'; then
  echo "FAIL: unexpected kernel TUN interface present in SOCKS-only mode!" >&2; exit 1
fi

# Verify listeners are strictly loopback 127.0.0.1 ONLY (never 0.0.0.0 or eth0)!
SS_OUT="$(ip netns exec wt-client-a ss -tln)"
echo "Listening sockets in wt-client-a:"
echo "${SS_OUT}"
echo "${SS_OUT}" | grep -q '127.0.0.1:1081'
echo "${SS_OUT}" | grep -q '127.0.0.1:1082'
if echo "${SS_OUT}" | grep -E '(\*|0\.0\.0\.0|10\.200\.1\.10):(1081|1082)' >/dev/null; then
  echo "FAIL: SOCKS5 listener exposed on non-loopback interface!" >&2; exit 1
fi

# TCP CONNECT by IPv4 address
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=ip-sg" | jq -e '.remote_ip == "203.0.113.21" and .marker == "ip-sg"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5 127.0.0.1:1082 "http://203.0.113.10:8080/echo?marker=ip-exit-b" | jq -e '.remote_ip == "203.0.113.22" and .marker == "ip-exit-b"' >/dev/null

# TCP CONNECT by domain name via socks5h (exit-specific DNS records resolved ONLY through each route's own Exit DNS!)
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://sg-secret.lab.test:8080/echo?marker=dns-exit-a" | jq -e '.remote_ip == "203.0.113.21" and .marker == "dns-exit-a"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://exit-b-secret.lab.test:8080/echo?marker=dns-exit-b" | jq -e '.remote_ip == "203.0.113.22" and .marker == "dns-exit-b"' >/dev/null
# Cross-check: sg-secret.lab.test MUST NOT resolve via EXIT-B (1082) because EXIT-B DNS doesn't have that record!
if ip netns exec wt-client-a curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1082 "http://sg-secret.lab.test:8080/echo?marker=wrong-dns" >/dev/null 2>&1; then
  echo "FAIL: sg-secret.lab.test unexpectedly resolved through EXIT-B Exit!" >&2; exit 1
fi

# Verify normal unproxied traffic keeps normal lab client path (192.0.2.100 -> 10.250.0.1:8090), and ZERO DNS packets leaked on eth0!
ip netns exec wt-client-a curl -fsS --max-time 3 "http://10.250.0.1:8090/echo?marker=direct-normal" | jq -e '.remote_ip == "192.0.2.100" and .service_id == "normal-wan.lab.test"' >/dev/null
DNS_LEAK_UDP="$(ip netns exec wt-client-a iptables -L OUTPUT -v -n -x | awk '/eth0/ && /udp/ && /dpt:53/{print $1; exit}')"
DNS_LEAK_TCP="$(ip netns exec wt-client-a iptables -L OUTPUT -v -n -x | awk '/eth0/ && /tcp/ && /dpt:53/{print $1; exit}')"
echo "Physical eth0 port-53 DNS leak packets: udp=${DNS_LEAK_UDP}, tcp=${DNS_LEAK_TCP}"
[[ -n "${DNS_LEAK_UDP}" && -n "${DNS_LEAK_TCP}" && "${DNS_LEAK_UDP}" -eq 0 && "${DNS_LEAK_TCP}" -eq 0 ]]
echo "PASS [M08.1 / M08.4]: 1081->SG(203.0.113.21), 1082->EXIT-B(203.0.113.22), exit-isolated socks5h DNS, normal OS path preserved, 0 eth0 DNS leaks"

echo "[2/7] M08.3 & Final Demo: Stop RelayB -> 1081 stays bound & returns error (no fallback/switch), 1082 keeps working, then recover..."
kill -TERM "$(cat "${LAB_DIR}/pids/node-relay-b.pid")"
sleep 1.0
# 1081 MUST still be listening on 127.0.0.1:1081, and return an error (NEVER fallback to direct or 1082!)
ip netns exec wt-client-a ss -tln | grep -q '127.0.0.1:1081'
if ip netns exec wt-client-a curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1081 "http://sg-secret.lab.test:8080/echo?marker=ro-down" >/dev/null 2>&1; then
  echo "FAIL: 1081 succeeded while RelayB was stopped!" >&2; exit 1
fi
# 1082 MUST continue serving EXIT-B cleanly!
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://exit-b-secret.lab.test:8080/echo?marker=exit-b-alive-while-ro-down" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null

# Restart RelayB -> 1081 recovers on the SAME port 1081 and reaches ExitA (203.0.113.21) again!
ip netns exec wt-relay-b "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 \
  --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m08-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
wait_tcp wt-relay-b 192.0.2.12 7443

RECOVERED=0
for _ in $(seq 1 25); do
  if ip netns exec wt-client-a curl -fsS --max-time 3 --socks5-hostname 127.0.0.1:1081 "http://sg-secret.lab.test:8080/echo?marker=ro-back" 2>/dev/null \
     | jq -e '.remote_ip == "203.0.113.21" and .marker == "ro-back"' >/dev/null 2>&1; then
    RECOVERED=1
    break
  fi
  sleep 1
done
[[ "${RECOVERED}" -eq 1 ]]
echo "PASS [M08.3]: RelayB outage isolated to 1081 (no fallback), 1082 uninterrupted, 1081 recovered on same port after RelayB return"

echo "[3/7] T15 / M08.4: Two independent SOCKS5 ports (1081 via RO, 1083 via EXIT-C) to the SAME ExitA Exit (203.0.113.21)..."
ip netns exec wt-client-a "${CLI_BIN}" connect work-exit-c --config-dir "${OWNER}" --socks 1083 --allowed-entries 192.0.2.11 >/dev/null
ST_DUAL="$(ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${OWNER}" --json)"
IP_1081="$(echo "${ST_DUAL}" | jq -r '.routes[] | select(.route_id=="work") | .tunnel_address')"
IP_1083="$(echo "${ST_DUAL}" | jq -r '.routes[] | select(.route_id=="work-exit-c") | .tunnel_address')"
echo "Dual ExitA tunnels: work(1081)=${IP_1081}, work-exit-c(1083)=${IP_1083}"
[[ -n "${IP_1081}" && -n "${IP_1083}" && "${IP_1081}" != "${IP_1083}" ]]

ip netns exec wt-client-a curl -fsS --max-time 5 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=dual-ro" | jq -e '.remote_ip == "203.0.113.21" and .marker == "dual-ro"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5 127.0.0.1:1083 "http://203.0.113.10:8080/echo?marker=dual-exit-c" | jq -e '.remote_ip == "203.0.113.21" and .marker == "dual-exit-c"' >/dev/null

# Block RelayB UDP -> 1081 fails while 1083 (via EXIT-C to SAME ExitA Exit!) keeps working!
ip netns exec wt-wan iptables -A FORWARD -p udp -d 192.0.2.12 -j DROP
if ip netns exec wt-client-a curl -fsS --max-time 3 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=ro-cut" >/dev/null 2>&1; then
  echo "FAIL: 1081 succeeded while RelayB UDP was blocked!" >&2; exit 1
fi
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5 127.0.0.1:1083 "http://203.0.113.10:8080/echo?marker=exit-c-ok-same-exit" | jq -e '.remote_ip == "203.0.113.21" and .marker == "exit-c-ok-same-exit"' >/dev/null
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-client-a "${CLI_BIN}" disconnect work-exit-c --config-dir "${OWNER}" >/dev/null
echo "PASS [T15 dual-to-same-Exit]: Distinct tunnel IPs (${IP_1081} vs ${IP_1083}), zero peer hijacking"

echo "[4/7] T15 protocol checks: IPv6 ATYP=0x04 -> 0x08 (AddressTypeNotSupported), UDP ASSOCIATE CMD=0x03 -> 0x07 (CommandNotSupported)..."
ip netns exec wt-client-a python3 - <<'PY'
import socket, struct
def socks_cmd(cmd, atyp, addr_bytes, port):
    s = socket.create_connection(("127.0.0.1", 1082), timeout=3)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(bytes([5, cmd, 0, atyp]) + addr_bytes + struct.pack("!H", port))
    rep = s.recv(10)
    s.close()
    return rep[1]
assert socks_cmd(1, 4, b"\x00"*15 + b"\x01", 8080) == 8, "IPv6 must return 0x08"
assert socks_cmd(3, 1, b"\x7f\x00\x00\x01", 53) == 7, "UDP ASSOCIATE must return 0x07"
assert socks_cmd(2, 1, b"\x7f\x00\x00\x01", 8080) == 7, "BIND must return 0x07"
print("PASS: SOCKS5 rejected IPv6 (0x08), UDP ASSOCIATE (0x07), BIND (0x07)")
PY

echo "[5/7] M08.2: Rename route 'Работа' -> 'Работа-Узел C', restart daemon -> autostart preserves exact ports 1081 & 1082..."
ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${OWNER}" --id work --name "Работа-Узел C" >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${OWNER}" >/dev/null
sleep 0.4

# Start daemon freshly (autostart MUST bring up both work:1081 and daily-exit-b:1082 automatically!)
ip netns exec wt-client-a "${CLI_BIN}" daemon --config-dir "${OWNER}" --allowed-entries 192.0.2.11 >"${LAB_DIR}/logs/m08-daemon-restart.log" 2>&1 &
DAEMON_PID=$!
echo "${DAEMON_PID}" > "${LAB_DIR}/pids/m08-daemon.pid"
for _ in $(seq 1 50); do
  if ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${OWNER}" --json 2>/dev/null \
     | jq -e '(.routes[] | select(.route_id=="work") | .vpn_state=="connected") and (.routes[] | select(.route_id=="daily-exit-b") | .vpn_state=="connected")' >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done
ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${OWNER}" --json | jq -e '
  (.routes[] | select(.route_id=="work") | .route_name=="Работа-Узел C" and .socks_port==1081 and .autostart==true and .vpn_state=="connected") and
  (.routes[] | select(.route_id=="daily-exit-b") | .socks_port==1082 and .autostart==true and .vpn_state=="connected")
' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://sg-secret.lab.test:8080/echo?marker=post-rename" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://exit-b-secret.lab.test:8080/echo?marker=post-rename-exit-b" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
echo "PASS [M08.2 rename+autostart]: Route rename & daemon restart preserved exact ports 1081 and 1082"

echo "[6/7] M08.2 port conflict: occupy 127.0.0.1:1081 externally, restart daemon -> ONLY work fails (LOCAL_PORT_IN_USE), 1082 keeps working!"
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${OWNER}" >/dev/null
sleep 0.4

ip netns exec wt-client-a python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',1081)); s.listen(5); time.sleep(60)" &
echo $! > "${LAB_DIR}/pids/port-blocker.pid"
sleep 0.3

ip netns exec wt-client-a "${CLI_BIN}" daemon --config-dir "${OWNER}" --allowed-entries 192.0.2.11 >>"${LAB_DIR}/logs/m08-daemon-restart.log" 2>&1 &
DAEMON_PID2=$!
echo "${DAEMON_PID2}" > "${LAB_DIR}/pids/m08-daemon.pid"
for _ in $(seq 1 50); do
  if ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${OWNER}" --json 2>/dev/null \
     | jq -e '(.routes[] | select(.route_id=="work") | .vpn_state=="error") and (.routes[] | select(.route_id=="daily-exit-b") | .vpn_state=="connected")' >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

ST_CONFLICT="$(ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${OWNER}" --json)"
echo "${ST_CONFLICT}" | jq -e '
  (.routes[] | select(.route_id=="work") | .vpn_state=="error" and .last_error_reason=="LOCAL_PORT_IN_USE" and .socks_port==1081) and
  (.routes[] | select(.route_id=="daily-exit-b") | .vpn_state=="connected" and .socks_port==1082)
' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://exit-b-secret.lab.test:8080/echo?marker=1082-ok-during-conflict" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
kill -KILL "$(cat "${LAB_DIR}/pids/port-blocker.pid")" 2>/dev/null || true
rm -f "${LAB_DIR}/pids/port-blocker.pid"
echo "PASS [M08.2 conflict]: External port 1081 blocker yielded LOCAL_PORT_IN_USE ONLY for work (preserving port 1081) while 1082 kept serving"

echo "[7/7] Graceful shutdown & socket/FD cleanup after repeated connect/disconnect cycles..."
BASE_FDS="$(ls -1 "/proc/${DAEMON_PID2}/fd" | wc -l | tr -d ' ')"
for i in 1 2 3; do
  ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${OWNER}" --socks 1081 >/dev/null
  ip netns exec wt-client-a curl -fsS --max-time 4 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=cycle-${i}" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
  ip netns exec wt-client-a "${CLI_BIN}" disconnect work --config-dir "${OWNER}" >/dev/null
done
sleep 0.5
AFTER_FDS="$(ls -1 "/proc/${DAEMON_PID2}/fd" | wc -l | tr -d ' ')"
echo "Daemon FDs across 3 full connect/request/disconnect cycles: base=${BASE_FDS}, after=${AFTER_FDS}"
[[ "${AFTER_FDS}" -le $((BASE_FDS + 4)) ]]

ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${OWNER}" >/dev/null
sleep 0.5
if ip netns exec wt-client-a ss -tln | grep -qE '127\.0\.0\.1:(1081|1082|1083)'; then
  echo "FAIL: lingering SOCKS5 listener after daemon stop!" >&2; exit 1
fi
echo "PASS [M08 cleanup]: Graceful shutdown released all SOCKS5 ports and FDs cleanly"
echo ""
echo "=== PASS: ALL M08 Independent SOCKS5 & Final Demo Scenarios SUCCEEDED (7/7) ==="
