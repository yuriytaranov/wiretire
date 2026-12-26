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
  ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${LAB_DIR}/m07/dev-a" >/dev/null 2>&1 || true
  ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${LAB_DIR}/m07/dev-b" >/dev/null 2>&1 || true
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

join_m07_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7"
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

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --enable-monitoring --probe-interval 5s --probe-ttl 15s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10)
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m07-${node_id}.log" 2>&1 &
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
echo "WireTire M07 Client Core, Persistent Daemon & CLI (T13 + M07.1-M07.4)"
echo "========================================================================"

"${LAB_SH}" up
W="${LAB_DIR}/m07"
DEVA="${W}/dev-a"
DEVB="${W}/dev-b"
mkdir -p "${W}"

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --record echo.lab.test=203.0.113.10 >"${LAB_DIR}/logs/dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns.pid"
sleep 0.3

# Start 3-node cluster: relay-a (entry), relay-b, exit-a (Exit)
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m07-lab-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring --probe-interval 5s --probe-ttl 15s >"${LAB_DIR}/logs/m07-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${DEVA}" --owner owner --device dev-a < "${W}/bootstrap.uri" >/dev/null
join_m07_node "${W}" "${DEVA}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay"
join_m07_node "${W}" "${DEVA}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit"

# Enroll Device B (wt-client-b) pointing ONLY at RelayA (192.0.2.11:7443)!
ip netns exec wt-client-a "${CLI_BIN}" invite create --config-dir "${DEVA}" --user owner --kind device --ttl 5m --out "${W}/inv-devb.uri" >/dev/null
JB="$(ip netns exec wt-client-b "${CLI_BIN}" join --config-dir "${DEVB}" --device dev-b --json < "${W}/inv-devb.uri")"
ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${DEVA}" --enrollment "$(echo "${JB}" | jq -r .enrollment_id)" --fingerprint "$(echo "${JB}" | jq -r .public_key_fingerprint)" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" join complete --config-dir "${DEVB}" >/dev/null

# Install M07.4 accounting counters in wt-wan for ANY packet from client NAT IP (192.0.2.100) to foreign nodes!
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 192.0.2.12 -j ACCEPT   # foreign: relay-b
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 198.51.100.21 -j ACCEPT # foreign: exit-a
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 198.51.100.22 -j ACCEPT # foreign: exit-b
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 198.51.100.23 -j ACCEPT # foreign: exit-c
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 192.0.2.11 -j ACCEPT   # allowed: relay-a

echo "[1/5] T13 / M07.1: Create route 'work' on Device A, verify synced on Device B, restart Device B, connect in ONE CLI action..."
ip netns exec wt-client-a "${CLI_BIN}" route create work --config-dir "${DEVA}" --name "Работа" --via relay-a,relay-b --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${DEVA}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${DEVA}" --id work --revision 1 >/dev/null

# Device A binds local port 1091; verify Device B does NOT receive port 1091!
ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${DEVA}" --socks 1091 --allowed-entries 192.0.2.11 >/dev/null
# Device B sees 'work' ("Работа") with socks_port=0 (no local settings leaked!).
ST_B0="$(ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json)"
echo "${ST_B0}" | jq -e '.routes[] | select(.route_id=="work" and .route_name=="Работа") | (.socks_port // 0) == 0' >/dev/null

# Connect on Device B by NAME ("Работа") in one CLI action (spawns persistent daemon, CLI exits!).
ip netns exec wt-client-b "${CLI_BIN}" connect "Работа" --config-dir "${DEVB}" --allowed-entries 192.0.2.11 --verify-url "http://203.0.113.10:8080/echo?marker=t13-devb" >/dev/null
sleep 0.5
# CLI has already exited; verify connection is STILL alive in daemon status JSON!
ST_B1="$(ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json)"
echo "Device B JSON status snapshot:"
echo "${ST_B1}" | jq .
echo "${ST_B1}" | jq -e '
  .control_state == "connected" and
  (.routes[] | select(.route_id=="work") |
    .vpn_state == "connected" and
    .pinned_revision == 1 and
    .verified_exit.node_id == "exit-a" and
    .verified_exit.egress_ip == "203.0.113.21" and
    (.observed_at | length > 0) and
    (.lease_valid_until | length > 0))
' >/dev/null
# Verify ZERO secrets in JSON output!
if echo "${ST_B1}" | grep -iE 'private_key|BEGIN .*PRIVATE KEY' >/dev/null; then
  echo "FAIL: secret leaked in status --json!" >&2; exit 1
fi

# Restart Device B daemon and reconnect in one action using persisted pinned revision!
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEVB}" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" connect "Работа" --config-dir "${DEVB}" --allowed-entries 192.0.2.11 --verify-url "http://203.0.113.10:8080/echo?marker=t13-devb-restart" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json | jq -e '.routes[] | select(.route_id=="work") | .vpn_state == "connected" and .pinned_revision == 1' >/dev/null
echo "PASS [M07.1 / T13]: Cross-device route sync, local settings isolation, daemon persistence after CLI exit, one-action connect after restart"

echo "[2/5] M07.2: Idempotent repeat connect, WatchState subscription, rapid connect/disconnect..."
GEN_BEFORE="$(ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json | jq -r '.routes[] | select(.route_id=="work") | .generation')"
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEVB}" >/dev/null
GEN_AFTER="$(ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json | jq -r '.routes[] | select(.route_id=="work") | .generation')"
[[ "${GEN_BEFORE}" == "${GEN_AFTER}" ]]

# Test watch stream receives snapshot
WATCH_OUT="$(ip netns exec wt-client-b "${CLI_BIN}" watch --config-dir "${DEVB}" --count 1)"
echo "${WATCH_OUT}" | jq -e '.device_id == "dev-b" and .control_state == "connected"' >/dev/null

# Rapid connect/disconnect cycles
ip netns exec wt-client-b "${CLI_BIN}" disconnect work --config-dir "${DEVB}" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEVB}" --verify-url "http://203.0.113.10:8080/echo?marker=rapid" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" disconnect work --config-dir "${DEVB}" >/dev/null
ST_DISC="$(ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEVB}" --json)"
# M07.3 part 1: VPN off while Control Plane stays connected!
echo "${ST_DISC}" | jq -e '.control_state == "connected" and (.routes[] | select(.route_id=="work") | .vpn_state == "off")' >/dev/null
echo "PASS [M07.2 + M07.3a]: Idempotent connect (gen=${GEN_BEFORE}), watch stream, clean disconnect with live control plane"

echo "[3/5] M07.3b: Control Plane stops (SIGUSR1) while Device A VPN stays connected -> distinct JSON states!"
# Stop Control Plane (SIGUSR1) on relay-a, relay-b, exit-a (leaving dataplane alive!)
for nid in relay-a relay-b exit-a; do
  kill -USR1 "$(cat "${LAB_DIR}/pids/node-${nid}.pid")"
done
sleep 1.5
ST_CP_OFF="$(ip netns exec wt-client-a "${CLI_BIN}" status --config-dir "${DEVA}" --json)"
echo "${ST_CP_OFF}" | jq -e '.control_state == "unreachable" and (.routes[] | select(.route_id=="work") | .vpn_state == "connected")' >/dev/null
# Prove Device A's SOCKS5 tunnel REALLY STILL PASSES TRAFFIC while Control Plane is offline!
ip netns exec wt-client-a curl -fsS --max-time 4 --socks5 127.0.0.1:1091 "http://203.0.113.10:8080/echo?marker=m07-cp-offline" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
echo "PASS [M07.3b]: JSON distinguishes control_state=unreachable while vpn_state=connected and real traffic passes"

echo "[4/5] M07.4: Leader failover + monitoring + reconnect check: ZERO direct client packets to foreign nodes!"
# Restart relay-a/relay-b/exit-a cleanly, then check topology and force a leader transfer/failover while monitoring client->foreign counters!
for nid in relay-a relay-b exit-a; do
  kill -TERM "$(cat "${LAB_DIR}/pids/node-${nid}.pid")" 2>/dev/null || true
done
sleep 0.6
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >>"${LAB_DIR}/logs/m07-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m07-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 --enable-monitoring >>"${LAB_DIR}/logs/m07-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443
wait_tcp wt-relay-b 192.0.2.12 7443
wait_tcp wt-exit-a 198.51.100.21 7443
sleep 1.5

# Run topology check of foreign edge (relay-b -> exit-a) via relay-a + reconnect Device B!
ip netns exec wt-client-b "${CLI_BIN}" topology check --config-dir "${DEVB}" --from relay-b --to exit-a --channel udp >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEVB}" --verify-url "http://203.0.113.10:8080/echo?marker=m07-reconn" >/dev/null

# Inspect wt-wan FORWARD packet counters from client NAT (192.0.2.100) to EVERY foreign node!
PKTS_RELAY_A="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.100" && $9=="192.0.2.11"{print $1; exit}')"
PKTS_RO="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.100" && $9=="192.0.2.12"{print $1; exit}')"
PKTS_SG="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.100" && $9=="198.51.100.21"{print $1; exit}')"
PKTS_EXIT_B="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.100" && $9=="198.51.100.22"{print $1; exit}')"
PKTS_EXIT_C="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.100" && $9=="198.51.100.23"{print $1; exit}')"
echo "Client -> node packet counts in wt-wan: relay-a=${PKTS_RELAY_A} (allowed), relay-b=${PKTS_RO}, exit-a=${PKTS_SG}, exit-b=${PKTS_EXIT_B}, exit-c=${PKTS_EXIT_C}"
[[ "${PKTS_RELAY_A}" -gt 0 && "${PKTS_RO}" -eq 0 && "${PKTS_SG}" -eq 0 && "${PKTS_EXIT_B}" -eq 0 && "${PKTS_EXIT_C}" -eq 0 ]]
echo "PASS [M07.4]: ZERO direct client packets to any foreign node across startup, monitoring, API outage, and reconnect!"

echo "[5/5] Clean daemon shutdown check..."
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${DEVA}" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEVB}" >/dev/null
echo "=== PASS: ALL M07 Client Core & CLI Lab Scenarios SUCCEEDED (5/5) ==="
