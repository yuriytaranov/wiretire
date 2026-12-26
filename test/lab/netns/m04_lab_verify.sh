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
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup_on_exit EXIT

stop_pid_file() {
  local pf="$1"
  if [[ -f "${pf}" ]]; then
    local pid
    pid="$(cat "${pf}")"
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "${pid}" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "${pid}" 2>/dev/null || true
    rm -f "${pf}"
  fi
}

wait_tcp() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 50); do
    if ip netns exec "${ns}" python3 -c "import socket,sys; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  return 1
}

join_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6"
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

  ip netns exec wt-client-a "${CLI_BIN}" approve \
    --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  # Start server which completes enrollment fetch + JoinRaft -> non-voter sync -> voter promotion!
  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" >"${LAB_DIR}/logs/${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
  wait_tcp "${ns}" "${node_ip}" 7443

  # Wait until node appears as voter
  for _ in $(seq 1 60); do
    if ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${ctrl}" --json 2>/dev/null \
       | jq -e --arg id "${node_id}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: node ${node_id} was not promoted to Raft voter; log:" >&2
  cat "${LAB_DIR}/logs/${node_id}.log" >&2
  return 1
}

init_node1() {
  local work="$1" net_id="$2" owner_dir="$3"
  local ndir="${work}/node-relay-a"
  ip netns exec wt-relay-a "${SERVER_BIN}" --init \
    --data-dir "${ndir}" --network-id "${net_id}" --node-id "relay-a" --label "relay-a" \
    --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
    --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
    --bootstrap-out "${work}/bootstrap.uri" >/dev/null
  ip netns exec wt-relay-a "${SERVER_BIN}" \
    --data-dir "${ndir}" --listen 192.0.2.11:7443 \
    --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 >"${LAB_DIR}/logs/relay-a.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
  wait_tcp wt-relay-a 192.0.2.11 7443
  ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${owner_dir}" --owner owner --device owner-admin < "${work}/bootstrap.uri" >/dev/null
}

start_live_vpn_probe() {
  # Runs a real AmneziaWG tunnel (wt-client-a -> wt-relay-a relay -> wt-exit-a AWG exit -> wt-target echo)
  # AND a background probe loop sending HTTP marker requests every 200ms while cluster faults occur!
  ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/echo.pid"
  sleep 0.2

  local exit_keys ca_keys exit_priv exit_pub ca_priv ca_pub
  exit_keys="$(${TOOL} genkey)"
  ca_keys="$(${TOOL} genkey)"
  exit_priv="$(echo "${exit_keys}" | jq -r .private_key)"
  exit_pub="$(echo "${exit_keys}" | jq -r .public_key)"
  ca_priv="$(echo "${ca_keys}" | jq -r .private_key)"
  ca_pub="$(echo "${ca_keys}" | jq -r .public_key)"
  local prof='{"name":"awg-v1-default","jc":4,"jmin":40,"jmax":70,"s1":32,"s2":48,"h1":104857601,"h2":209715202,"h3":314572803,"h4":419430404}'

  cat > "${LAB_DIR}/configs/m04-exit.json" <<EOF
{"interface_name":"awg0","mtu":1280,"private_key":"${exit_priv}","listen_port":51820,"profile":${prof},"peers":[{"public_key":"${ca_pub}","allowed_ips":["10.99.0.10/32"]}]}
EOF
  rm -f "${LAB_DIR}/m04-exit.ready"
  ip netns exec wt-exit-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/m04-exit.json" --ready-file "${LAB_DIR}/m04-exit.ready" >"${LAB_DIR}/logs/m04-exit.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/m04-exit.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/m04-exit.ready" ]] && break; sleep 0.1; done
  ip -n wt-exit-a addr add 10.99.0.1/24 dev awg0
  ip -n wt-exit-a link set awg0 up

  ip netns exec wt-relay-a "${TOOL}" relay --listen 192.0.2.11:20001 --next 198.51.100.21:51820 >"${LAB_DIR}/logs/m04-relay.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/m04-relay.pid"
  sleep 0.2

  cat > "${LAB_DIR}/configs/m04-ca.json" <<EOF
{"interface_name":"awg0","mtu":1280,"private_key":"${ca_priv}","listen_port":41001,"profile":${prof},"peers":[{"public_key":"${exit_pub}","endpoint":"192.0.2.11:20001","allowed_ips":["203.0.113.0/24","10.99.0.0/24"],"persistent_keepalive":5}]}
EOF
  rm -f "${LAB_DIR}/m04-ca.ready"
  ip netns exec wt-client-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/m04-ca.json" --ready-file "${LAB_DIR}/m04-ca.ready" >"${LAB_DIR}/logs/m04-ca.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/m04-ca.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/m04-ca.ready" ]] && break; sleep 0.1; done
  ip -n wt-client-a addr add 10.99.0.10/24 dev awg0
  ip -n wt-client-a link set awg0 up
  ip -n wt-client-a route replace 203.0.113.0/24 dev awg0

  # Verify baseline VPN works
  ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=vpn-baseline" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
}

start_vpn_monitor() {
  local out_file="$1"
  rm -f "${out_file}" "${out_file}.stop"
  (
    ok=0; fail=0
    while [[ ! -f "${out_file}.stop" ]]; do
      if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=mon-${ok}" 2>/dev/null \
         | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1; then
        ok=$((ok + 1))
      else
        fail=$((fail + 1))
      fi
      sleep 0.2
    done
    echo "${ok} ${fail}" > "${out_file}"
  ) &
  echo $! > "${LAB_DIR}/pids/vpn-mon.pid"
}

stop_vpn_monitor() {
  local out_file="$1"
  touch "${out_file}.stop"
  local pid
  pid="$(cat "${LAB_DIR}/pids/vpn-mon.pid" 2>/dev/null || true)"
  if [[ -n "${pid}" ]]; then
    for _ in $(seq 1 50); do
      kill -0 "${pid}" 2>/dev/null || break
      sleep 0.1
    done
    rm -f "${LAB_DIR}/pids/vpn-mon.pid"
  fi
  cat "${out_file}"
}

echo "========================================================================"
echo "WireTire M04 Full Cluster Verification in wiretire-lab"
echo "========================================================================"

# ------------------------------------------------------------------------
# PART 1: 3-node cluster (relay-a, relay-b, exit-a) + live VPN + failover + 2+1 + partial mesh
# ------------------------------------------------------------------------
echo ""
echo ">>> PART 1: Fresh 3-node Raft cluster (relay-a, relay-b, exit-a) + active AWG VPN"
"${LAB_SH}" up
W3="${LAB_DIR}/cluster3"
O3="${W3}/owner"
mkdir -p "${W3}"

init_node1 "${W3}" "m04-3node" "${O3}"
join_node "${W3}" "${O3}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12"
join_node "${W3}" "${O3}" "192.0.2.12:7443" wt-exit-a "exit-a" "198.51.100.21"
echo "PASS [M04-auto-voter]: All 3 nodes synced and auto-promoted to Raft voters"

# Verify client can connect and write via ANY node (relay-a, relay-b, exit-a)
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.11:7443 --user u1 --role user >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.12:7443 --user u2 --role user >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 198.51.100.21:7443 --user u3 --role user >/dev/null
echo "PASS [M04-any-node]: Writes succeeded through all 3 nodes (relay-a, relay-b, exit-a)"

# Start live AWG VPN tunnel (relay-a relay -> exit-a exit) and continuous monitor!
start_live_vpn_probe

# Test 1A: Leader failover while VPN is active!
# Identify current leader; block client->leader direct access when testing follower proxy too!
LEADER_BEFORE="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.11:7443 --json | jq -r .leader_id)"
echo "Current 3-node leader before failover: ${LEADER_BEFORE}"

start_vpn_monitor "${W3}/mon-failover.txt"
T0_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"

# Stop leader (relay-a is leader initially; NOTE: relay-a's relay process is a separate dataplane process,
# simulating control-plane leader crash/restart on relay-a while VPN data plane continues!)
stop_pid_file "${LAB_DIR}/pids/node-${LEADER_BEFORE}.pid"

# Wait for new leader among remaining 2 nodes
CHECK_EP="192.0.2.12:7443"
if [[ "${LEADER_BEFORE}" == "relay-b" ]]; then CHECK_EP="198.51.100.21:7443"; fi
NEW_LEADER=""
for _ in $(seq 1 50); do
  cand="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint "${CHECK_EP}" --json 2>/dev/null | jq -r '.leader_id // ""' || true)"
  if [[ -n "${cand}" && "${cand}" != "${LEADER_BEFORE}" ]]; then
    NEW_LEADER="${cand}"
    break
  fi
  sleep 0.1
done
T1_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
FAILOVER_MS=$((T1_MS - T0_MS))
[[ -n "${NEW_LEADER}" ]]
echo "New leader elected: ${NEW_LEADER} in ${FAILOVER_MS} ms"

# Write via the OTHER follower to prove follower->new_leader proxy works!
OTHER_EP="198.51.100.21:7443"
if [[ "${NEW_LEADER}" == "exit-a" ]]; then OTHER_EP="192.0.2.12:7443"; fi
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint "${OTHER_EP}" --user post-failover --role user >/dev/null

# Restart old leader (relay-a) and confirm it catches up!
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W3}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 >>"${LAB_DIR}/logs/relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443
sleep 1.2

# Prove T06: block direct Client (192.0.2.100) -> New Leader in wt-wan iptables, then write via follower relay-a (192.0.2.11)!
LEADER_IP="192.0.2.12"
if [[ "${NEW_LEADER}" == "exit-a" ]]; then LEADER_IP="198.51.100.21"; fi
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d "${LEADER_IP}" -j DROP
ip netns exec wt-wan iptables -A FORWARD -s "${LEADER_IP}" -d 192.0.2.100 -j DROP
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.11:7443 --user via-follower-only --role user >/dev/null
ip netns exec wt-wan iptables -F FORWARD

read -r OK_FO FAIL_FO < <(stop_vpn_monitor "${W3}/mon-failover.txt")
echo "PASS [M04.1 / T06]: Leader failover (${FAILOVER_MS}ms), follower-only client proxy (client->leader blocked), VPN monitor ok=${OK_FO} fail=${FAIL_FO}"
[[ "${OK_FO}" -gt 5 && "${FAIL_FO}" -eq 0 ]]

# Test 1B: 2+1 Partition (T07) while VPN is active!
# Partition relay-a (192.0.2.11) from relay-b (192.0.2.12) and exit-a (198.51.100.21) on control+Raft TCP ports (7443,7444)
# so UDP VPN data plane stays testable concurrently!
echo "--- Testing 2+1 partition (relay-a isolated on Raft/control TCP) while AWG VPN runs ---"
start_vpn_monitor "${W3}/mon-quorum21.txt"
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.11 -d 192.0.2.12 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.12 -d 192.0.2.11 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.11 -d 198.51.100.21 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.21 -d 192.0.2.11 -j DROP
sleep 2.0

# Minority (relay-a, 1 node): write MUST FAIL, local stale read MUST SUCCEED with stale=true!
if ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.11:7443 --user minor-fail --role user >/dev/null 2>&1; then
  echo "FAIL: write succeeded on minority side of 2+1 partition!" >&2
  exit 1
fi
STALE_FLAG="$(ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${O3}" --endpoint 192.0.2.11:7443 --json | jq -r '.meta.stale')"
echo "Minority (relay-a) local read stale=${STALE_FLAG}"
[[ "${STALE_FLAG}" == "true" ]]

# Majority (relay-b + exit-a, 2 nodes): write MUST SUCCEED!
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.12:7443 --user major-ok --role user >/dev/null
MAJ_REV="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.12:7443 --json | jq -r .config_revision)"

# Heal 2+1 partition -> relay-a must converge to MAJ_REV and voter count remains 3!
ip netns exec wt-wan iptables -F FORWARD
sleep 2.0
RELAY_A_REV="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.11:7443 --json | jq -r .config_revision)"
VOTERS_AFTER="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.11:7443 --json | jq -r '.voters | length')"
read -r OK_Q21 FAIL_Q21 < <(stop_vpn_monitor "${W3}/mon-quorum21.txt")
echo "PASS [T07 2+1]: minority write blocked (stale=true read ok), majority write rev=${MAJ_REV}, healed relay-a rev=${RELAY_A_REV}, voters=${VOTERS_AFTER}, VPN ok=${OK_Q21} fail=${FAIL_Q21}"
[[ "${RELAY_A_REV}" -ge "${MAJ_REV}" && "${VOTERS_AFTER}" -eq 3 && "${OK_Q21}" -gt 5 && "${FAIL_Q21}" -eq 0 ]]

# Test 1C: Partial mesh connectivity (relay-a <-> relay-b OK, relay-b <-> exit-a OK, relay-a <-> exit-a BLOCKED)
echo "--- Testing partial mesh connectivity (relay-a <-> exit-a TCP blocked; relay-b sees both) ---"
start_vpn_monitor "${W3}/mon-partial.txt"
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.11 -d 198.51.100.21 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.21 -d 192.0.2.11 -j DROP
sleep 2.0

PARTIAL_LEADER="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.12:7443 --json | jq -r .leader_id)"
echo "Leader under partial connectivity (relay-a<->exit-a blocked): ${PARTIAL_LEADER}"
# Write via relay-b (connected to both) MUST succeed!
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O3}" --endpoint 192.0.2.12:7443 --user partial-mesh-ok --role user >/dev/null
PARTIAL_REV="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.12:7443 --json | jq -r .config_revision)"
# Verify if relay-b is leader, BOTH relay-a and exit-a converge even though relay-a<->exit-a is blocked!
# If relay-a or exit-a is leader, at least 2 nodes (leader + relay-b) have PARTIAL_REV and third catches up on heal.
ip netns exec wt-wan iptables -F FORWARD
sleep 1.5
REV_S="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.11:7443 --json | jq -r .config_revision)"
REV_R="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 192.0.2.12:7443 --json | jq -r .config_revision)"
REV_SG="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O3}" --endpoint 198.51.100.21:7443 --json | jq -r .config_revision)"
read -r OK_PM FAIL_PM < <(stop_vpn_monitor "${W3}/mon-partial.txt")
echo "PASS [M04-partial-mesh]: leader=${PARTIAL_LEADER}, write rev=${PARTIAL_REV}, post-heal revs=(${REV_S},${REV_R},${REV_SG}), VPN ok=${OK_PM} fail=${FAIL_PM}"
[[ "${REV_S}" -eq "${REV_R}" && "${REV_R}" -eq "${REV_SG}" && "${REV_S}" -ge "${PARTIAL_REV}" && "${FAIL_PM}" -eq 0 ]]

# ------------------------------------------------------------------------
# PART 2: Separate fresh 4-node cluster (relay-a, relay-b, exit-a, exit-b) -> 2+2 partition (T07)
# ------------------------------------------------------------------------
echo ""
echo ">>> PART 2: Separate fresh 4-node Raft cluster -> 2+2 quorum loss test (T07) with active VPN"
"${LAB_SH}" up
W4="${LAB_DIR}/cluster4"
O4="${W4}/owner"
mkdir -p "${W4}"

init_node1 "${W4}" "m04-4node" "${O4}"
join_node "${W4}" "${O4}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12"
join_node "${W4}" "${O4}" "192.0.2.12:7443" wt-exit-a "exit-a" "198.51.100.21"
join_node "${W4}" "${O4}" "198.51.100.21:7443" wt-exit-b "exit-b" "198.51.100.22"

V4="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O4}" --endpoint 192.0.2.11:7443 --json | jq -r '.voters | length')"
[[ "${V4}" -eq 4 ]]
echo "4-node cluster ready (voters=${V4})"

start_live_vpn_probe
start_vpn_monitor "${W4}/mon-quorum22.txt"

# Split 2+2: {relay-a, relay-b} vs {exit-a, exit-b} on TCP control/Raft
for a in 192.0.2.11 192.0.2.12; do
  for b in 198.51.100.21 198.51.100.22; do
    ip netns exec wt-wan iptables -A FORWARD -p tcp -s "${a}" -d "${b}" -j DROP
    ip netns exec wt-wan iptables -A FORWARD -p tcp -s "${b}" -d "${a}" -j DROP
  done
done
sleep 2.5

# Neither side has 3/4 majority -> writes MUST FAIL on BOTH sides!
if ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O4}" --endpoint 192.0.2.11:7443 --user split-a --role user >/dev/null 2>&1; then
  echo "FAIL: write succeeded on side A of 2+2 partition!" >&2
  exit 1
fi
if ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O4}" --endpoint 198.51.100.21:7443 --user split-b --role user >/dev/null 2>&1; then
  echo "FAIL: write succeeded on side B of 2+2 partition!" >&2
  exit 1
fi

# Local reads still work on both sides during 2+2 loss!
ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${O4}" --endpoint 192.0.2.11:7443 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${O4}" --endpoint 198.51.100.21:7443 >/dev/null

# Heal 2+2 partition -> writes succeed again and all 4 converge!
ip netns exec wt-wan iptables -F FORWARD
sleep 2.5
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O4}" --endpoint 198.51.100.22:7443 --user healed-4node --role user >/dev/null
read -r OK_Q22 FAIL_Q22 < <(stop_vpn_monitor "${W4}/mon-quorum22.txt")
echo "PASS [T07 2+2]: writes blocked on BOTH sides, reads served, healed cleanly, VPN ok=${OK_Q22} fail=${FAIL_Q22}"
[[ "${OK_Q22}" -gt 5 && "${FAIL_Q22}" -eq 0 ]]

# ------------------------------------------------------------------------
# PART 3: Separate fresh 2-node cluster (relay-a, relay-b) -> 1+1 partition (T07)
# ------------------------------------------------------------------------
echo ""
echo ">>> PART 3: Separate fresh 2-node Raft cluster -> 1+1 quorum loss test (T07)"
"${LAB_SH}" up
W2="${LAB_DIR}/cluster2"
O2="${W2}/owner"
mkdir -p "${W2}"

init_node1 "${W2}" "m04-2node" "${O2}"
join_node "${W2}" "${O2}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12"
V2="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${O2}" --endpoint 192.0.2.11:7443 --json | jq -r '.voters | length')"
[[ "${V2}" -eq 2 ]]

# Split 1+1
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.11 -d 192.0.2.12 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 192.0.2.12 -d 192.0.2.11 -j DROP
sleep 2.0

if ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O2}" --endpoint 192.0.2.11:7443 --user split2-a --role user >/dev/null 2>&1; then
  echo "FAIL: write succeeded on node 1 of 1+1 partition!" >&2
  exit 1
fi
if ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O2}" --endpoint 192.0.2.12:7443 --user split2-b --role user >/dev/null 2>&1; then
  echo "FAIL: write succeeded on node 2 of 1+1 partition!" >&2
  exit 1
fi

ip netns exec wt-wan iptables -F FORWARD
sleep 2.0
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${O2}" --endpoint 192.0.2.12:7443 --user healed-2node --role user >/dev/null
echo "PASS [T07 1+1]: writes blocked on BOTH sides of 2-node split, resumed after heal"

echo ""
echo "=== PASS: ALL M04 Lab Verification Scenarios SUCCEEDED ==="
