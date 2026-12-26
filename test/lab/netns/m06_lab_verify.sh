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
  ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${LAB_DIR}/m06/owner" >/dev/null 2>&1 || true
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

join_m06_node() {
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

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --enable-monitoring --probe-interval 4s --probe-ttl 10s --probe-min-gap 500ms)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10)
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m06-${node_id}.log" 2>&1 &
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
echo "WireTire M06 Directed Topology & T12 Verification in wiretire-lab"
echo "========================================================================"

"${LAB_SH}" up
W="${LAB_DIR}/m06"
OWNER="${W}/owner"
mkdir -p "${W}"

# Target echo + DNS behind exits
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 \
  --record echo.lab.test=203.0.113.10 \
  --record sg-only.lab.test=203.0.113.10 >"${LAB_DIR}/logs/dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns.pid"
sleep 0.3

# 1. Start 3-node cluster with M06 monitoring enabled: relay-a, relay-b, exit-a (Exit)
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m06-lab-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 \
  --enable-monitoring --probe-interval 4s --probe-ttl 10s --probe-min-gap 500ms >"${LAB_DIR}/logs/m06-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-admin < "${W}/bootstrap.uri" >/dev/null
join_m06_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay"
join_m06_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit"

echo "[1/6] Preparing route 'work' rev 1 (client -> relay-a -> exit-a) & recording baseline..."
ip netns exec wt-client-a "${CLI_BIN}" route create work --config-dir "${OWNER}" --name "Работа" --via relay-a --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work --revision 1 >/dev/null

REV1_SHOW="$(ip netns exec wt-client-a "${CLI_BIN}" route show --config-dir "${OWNER}" --id work --revision 1 --json)"
REV1_PORT="$(echo "${REV1_SHOW}" | jq -r '.revision.links[0].listen_udp')"
REV1_NEXT="$(echo "${REV1_SHOW}" | jq -r '.revision.links[0].next_endpoint')"
EXIT_KEY_BEFORE="$(ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER}" --json | jq -r '.nodes[] | select(.node_id=="exit-a") | .awg_public_key')"
echo "Baseline rev 1: relay_a_udp=${REV1_PORT} -> ${REV1_NEXT}, exit_pub=${EXIT_KEY_BEFORE}"

# Connect rev 1 via M07/M08 client daemon on SOCKS5 1081 to verify real HTTP + in-tunnel DNS!
ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${OWNER}" --socks 1081 --verify-url "http://203.0.113.10:8080/echo?marker=m06-rev1" >/dev/null
BASELINE_RESP="$(ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://sg-only.lab.test:8080/echo?marker=m06-base")"
echo "Baseline HTTP+DNS via rev 1: ${BASELINE_RESP}"
echo "${BASELINE_RESP}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "m06-base"' >/dev/null

echo "[2/6] T12: Blocking ONLY unidirectional UDP relay-a (192.0.2.11) -> exit-a (198.51.100.21:51820) while keeping control TCP & reverse UDP open..."
ip netns exec wt-wan iptables -A FORWARD -p udp -s 192.0.2.11 -d 198.51.100.21 --dport 51820 -j DROP
sleep 4.5

# Confirm rev 1 data plane is now broken, while Control Plane stays 100% available!
if ip netns exec wt-client-a curl -fsS --max-time 3 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=should-fail" >/dev/null 2>&1; then
  echo "FAIL: rev 1 still succeeded after blocking unidirectional UDP relay-a->exit-a:51820!" >&2; exit 1
fi

# Run route check on 'work' -> MUST show control=available, udp=unreachable (uni=true), AND awg_result=unreachable!
CHK_REV1="$(ip netns exec wt-client-a "${CLI_BIN}" route check work --config-dir "${OWNER}" --revision 1 --json)"
echo "Route check rev 1 after unidirectional UDP block:"
echo "${CHK_REV1}" | jq .
echo "${CHK_REV1}" | jq -e '.hops[0].from == "relay-a" and .hops[0].to == "exit-a" and .hops[0].control_result == "available" and .hops[0].udp_result == "unreachable" and .hops[0].udp_unidirectional_confirmed == true and .awg_result == "unreachable"' >/dev/null

# Separately check relay-a -> relay-b and relay-b -> exit-a (both MUST be available with unidirectional_confirmed=true)!
CHK_SR="$(ip netns exec wt-client-a "${CLI_BIN}" topology check --config-dir "${OWNER}" --from relay-a --to relay-b --channel udp --json)"
CHK_RS="$(ip netns exec wt-client-a "${CLI_BIN}" topology check --config-dir "${OWNER}" --from relay-b --to exit-a --channel udp --json)"
echo "Candidate checks: relay-a->relay-b=$(echo "${CHK_SR}" | jq -r '.result') (uni=$(echo "${CHK_SR}" | jq -r '.unidirectional_confirmed')), relay-b->exit-a=$(echo "${CHK_RS}" | jq -r '.result') (uni=$(echo "${CHK_RS}" | jq -r '.unidirectional_confirmed'))"
echo "${CHK_SR}" | jq -e '.result == 2 and .unidirectional_confirmed == true' >/dev/null
echo "${CHK_RS}" | jq -e '.result == 2 and .unidirectional_confirmed == true' >/dev/null

# Verify reverse direction exit-a -> relay-a UDP is NOT poisoned by relay-a -> exit-a failure (strict directionality)!
CHK_REV_DIR="$(ip netns exec wt-client-a "${CLI_BIN}" topology check --config-dir "${OWNER}" --from exit-a --to relay-a --channel udp --json)"
echo "Reverse direction exit-a->relay-a UDP: result=$(echo "${CHK_REV_DIR}" | jq -r '.result') (2=AVAILABLE)"
echo "${CHK_REV_DIR}" | jq -e '.result == 2 and .unidirectional_confirmed == true' >/dev/null

echo "[3/6] M06.3: Confirming outage did NOT auto-change route, exit, revision, or ports..."
ROUTES_MID="$(ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${OWNER}" --json)"
echo "${ROUTES_MID}" | jq -e '.routes[] | select(.route_id=="work") | .active_revision == 1 and .latest_revision == 1' >/dev/null
REV1_AFTER="$(ip netns exec wt-client-a "${CLI_BIN}" route show --config-dir "${OWNER}" --id work --revision 1 --json)"
[[ "$(echo "${REV1_AFTER}" | jq -r '.revision.links[0].listen_udp')" == "${REV1_PORT}" ]]
echo "PASS [M06.3]: Outage caused zero automatic route/revision/port mutation"

echo "[4/6] Explicit operator action: insert RelayB -> save rev 2, prepare, publish, connect rev 2, verify same Exit & DNS..."
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id work --name "Работа" --via relay-a,relay-b --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work --revision 2 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work --revision 2 >/dev/null

# Verify rev 2 hops are both green while relay-a->exit-a:51820 is STILL blocked!
CHK_REV2="$(ip netns exec wt-client-a "${CLI_BIN}" route check work --config-dir "${OWNER}" --revision 2 --json)"
echo "${CHK_REV2}" | jq -e '.hops[0].from=="relay-a" and .hops[0].to=="relay-b" and .hops[0].udp_result=="available" and .hops[1].from=="relay-b" and .hops[1].to=="exit-a" and .hops[1].udp_result=="available"' >/dev/null

ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${OWNER}" --revision 2 --socks 1081 --verify-url "http://203.0.113.10:8080/echo?marker=m06-rev2" >/dev/null
REV2_RESP="$(ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://sg-only.lab.test:8080/echo?marker=m06-rev2-dns")"
echo "Rev 2 HTTP+DNS via relay-a->relay-b->exit-a: ${REV2_RESP}"
echo "${REV2_RESP}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "m06-rev2-dns"' >/dev/null
EXIT_KEY_AFTER="$(ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER}" --json | jq -r '.nodes[] | select(.node_id=="exit-a") | .awg_public_key')"
[[ "${EXIT_KEY_BEFORE}" == "${EXIT_KEY_AFTER}" ]]
echo "PASS [T12]: Same Exit IP (203.0.113.21) and identical Exit AWG identity (${EXIT_KEY_AFTER}) via RelayB!"

echo "[5/6] M06.2: Disabling transfer role on relay-b -> Disabled status, Raft voters unchanged (still 3)..."
ip netns exec wt-client-a "${CLI_BIN}" node set-enabled --config-dir "${OWNER}" --node relay-b --enabled=false >/dev/null
sleep 0.5
GRAPH_DIS="$(ip netns exec wt-client-a "${CLI_BIN}" topology --config-dir "${OWNER}" --from relay-a --json)"
echo "${GRAPH_DIS}" | jq -e '.observations[] | select(.source=="relay-a" and .destination=="relay-b" and .channel==2) | .result == 5' >/dev/null
VOTERS_DIS="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --json | jq -r '.voters | length')"
[[ "${VOTERS_DIS}" -eq 3 ]]
ip netns exec wt-client-a "${CLI_BIN}" node set-enabled --config-dir "${OWNER}" --node relay-b --enabled=true >/dev/null
echo "PASS [M06.2 Disabled]: Disabled transfer role yielded result=DISABLED(5) while Raft voters remained ${VOTERS_DIS}"

echo "[6/6] M06.2 TTL expiry: restart relay-a with --enable-monitoring=false -> old observations age to UNKNOWN after TTL (10s)..."
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${OWNER}" >/dev/null 2>&1 || true
# Stop relay-a & restart with monitoring disabled and 3s TTL, and stop monitoring on relay-b/exit-a by stopping their processes or checking relay-a's own observations after TTL.
for nid in relay-a relay-b exit-a; do
  kill -TERM "$(cat "${LAB_DIR}/pids/node-${nid}.pid")" 2>/dev/null || true
done
sleep 0.8
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 \
  --enable-monitoring=false --probe-ttl 3s >>"${LAB_DIR}/logs/m06-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 \
  --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.12 \
  --enable-monitoring=false --probe-ttl 3s >>"${LAB_DIR}/logs/m06-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" \
  --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 \
  --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 \
  --enable-dataplane --relay-bind-ip 198.51.100.21 \
  --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 \
  --enable-monitoring=false --probe-ttl 3s >>"${LAB_DIR}/logs/m06-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443
wait_tcp wt-relay-b 192.0.2.12 7443
wait_tcp wt-exit-a 198.51.100.21 7443
sleep 1.0

# Produce one observation via on-demand CheckEdge (TTL=3s), confirm AVAILABLE, wait 4s with monitoring OFF -> MUST become UNKNOWN(1)!
ip netns exec wt-client-a "${CLI_BIN}" topology check --config-dir "${OWNER}" --from relay-a --to relay-b --channel udp --json | jq -e '.result == 2' >/dev/null
sleep 4.0
GRAPH_EXP="$(ip netns exec wt-client-a "${CLI_BIN}" topology --config-dir "${OWNER}" --from relay-a --json)"
echo "${GRAPH_EXP}" | jq -e '.observations[] | select(.source=="relay-a" and .destination=="relay-b" and .channel==2) | .result == 1 and .reason == 3' >/dev/null
echo "PASS [M06.2 TTL]: With monitoring disabled, observation expired to UNKNOWN(1) / STALE_OBSERVATION(3)"

echo ""
echo "=== PASS: ALL M06 Directed Topology & T12 Lab Scenarios SUCCEEDED (6/6) ==="
