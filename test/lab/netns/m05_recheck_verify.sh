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
  for _ in $(seq 1 60); do
    if ip netns exec "${ns}" python3 -c "import socket; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  return 1
}

join_dp_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7" lease_ttl="$8"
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

  local extra_flags=(--enable-dataplane --relay-bind-ip "${node_ip}" --peer-lease-ttl "${lease_ttl}")
  if [[ "${is_exit}" == "exit" ]]; then
    extra_flags+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10)
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" \
    "${extra_flags[@]}" >"${LAB_DIR}/logs/recheck-${node_id}.log" 2>&1 &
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

start_client_from_profile() {
  local ns="$1" ifname="$2" priv_key="$3" prof_json="$4" tag="$5"
  local entry exit_pub tun_addr tun_ip
  entry="$(printf '%s' "${prof_json}" | jq -r .entry_endpoint)"
  exit_pub="$(printf '%s' "${prof_json}" | jq -r .exit_public_awg_key)"
  tun_addr="$(printf '%s' "${prof_json}" | jq -r .tunnel_address)"
  tun_ip="${tun_addr%/*}"

  local awg_prof
  awg_prof="$(printf '%s' "${prof_json}" | jq -c '{name:.awg_profile.profile_id, jc:.awg_profile.jc, jmin:.awg_profile.jmin, jmax:.awg_profile.jmax, s1:.awg_profile.s1, s2:.awg_profile.s2, h1:.awg_profile.h1, h2:.awg_profile.h2, h3:.awg_profile.h3, h4:.awg_profile.h4}')"

  cat > "${LAB_DIR}/configs/${tag}.json" <<EOF
{
  "interface_name": "${ifname}",
  "mtu": 1280,
  "private_key": "${priv_key}",
  "profile": ${awg_prof},
  "peers": [
    {"public_key": "${exit_pub}", "endpoint": "${entry}", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/16"], "persistent_keepalive": 2}
  ]
}
EOF
  chmod 600 "${LAB_DIR}/configs/${tag}.json"
  rm -f "${LAB_DIR}/${tag}.ready"
  ip netns exec "${ns}" "${TOOL}" awg-tun --config "${LAB_DIR}/configs/${tag}.json" --ready-file "${LAB_DIR}/${tag}.ready" >"${LAB_DIR}/logs/${tag}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/${tag}.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/${tag}.ready" ]] && break; sleep 0.1; done
  ip -n "${ns}" addr replace "${tun_ip}/16" dev "${ifname}"
  ip -n "${ns}" link set "${ifname}" up
  ip -n "${ns}" route replace 203.0.113.0/24 dev "${ifname}"
  echo "${tun_ip}"
}

enroll_device() {
  local work="$1" owner_dir="$2" entry_ep="$3" user_id="$4" dev_id="$5" dev_dir="$6" ns="$7"
  ip netns exec wt-client-a "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --user "${user_id}" --kind device --ttl 5m --out "${work}/inv-${dev_id}.uri" >/dev/null
  local j enr fp
  j="$(ip netns exec "${ns}" "${CLI_BIN}" join --config-dir "${dev_dir}" --device "${dev_id}" --json < "${work}/inv-${dev_id}.uri")"
  enr="$(printf '%s' "${j}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${j}" | jq -r .public_key_fingerprint)"
  ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr}" --fingerprint "${fp}" >/dev/null
  ip netns exec "${ns}" "${CLI_BIN}" join complete --config-dir "${dev_dir}" >/dev/null
}

echo "========================================================================"
echo "WireTire M05 Section-1 Deep Recheck in wiretire-lab"
echo "1) Control-plane stop vs Mandatory relay stop on SAME managed chain"
echo "2) Multi-period lease renewal + mid-period CP stop + Exit restart expiry"
echo "3) Revoked dev1 vs active dev2 on lagged/healed EXIT-B Exit"
echo "========================================================================"

"${LAB_SH}" up
W="${LAB_DIR}/m05-recheck"
OWNER="${W}/owner-admin"
mkdir -p "${W}"

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
sleep 0.2

# 4-node cluster with 12s peer lease TTL (explicitly test-only short TTL, not production default).
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m05-recheck-net" --node-id "relay-a" --label "relay-a" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 12s >"${LAB_DIR}/logs/recheck-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-admin < "${W}/bootstrap.uri" >/dev/null
join_dp_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay" "12s"
join_dp_node "${W}" "${OWNER}" "192.0.2.12:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "12s"
join_dp_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-b "exit-b" "198.51.100.22" "exit" "12s"

# Prepare routes: work (relay-a -> relay-b -> exit-a) and daily-exit-b (relay-a -> exit-b)
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id work --name "Работа" --via relay-a,relay-b --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work --revision 1 >/dev/null

ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id daily-exit-b --name "Узел D" --via relay-a --exit exit-b >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id daily-exit-b --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id daily-exit-b --revision 1 >/dev/null

echo "[1/3] Checking lagged EXIT-B Exit revocation: dev1 blocked after heal, dev2 keeps working on EXIT-B..."
DEV1="${W}/dev1"; DEV2="${W}/dev2"
enroll_device "${W}" "${OWNER}" "192.0.2.11:7443" owner dev1 "${DEV1}" wt-client-a
enroll_device "${W}" "${OWNER}" "192.0.2.11:7443" owner dev2 "${DEV2}" wt-client-b

K1="$(${TOOL} genkey)"; K2="$(${TOOL} genkey)"
P1="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${DEV1}" --id daily-exit-b --slot d1nl --public-key "$(echo "${K1}" | jq -r .public_key)" --json)"
P2="$(ip netns exec wt-client-b "${CLI_BIN}" route profile --config-dir "${DEV2}" --id daily-exit-b --slot d2nl --public-key "$(echo "${K2}" | jq -r .public_key)" --json)"
start_client_from_profile wt-client-a awg0 "$(echo "${K1}" | jq -r .private_key)" "${P1}" "c-d1-exit-b" >/dev/null
start_client_from_profile wt-client-b awg0 "$(echo "${K2}" | jq -r .private_key)" "${P2}" "c-d2-exit-b" >/dev/null

# Positive control on EXIT-B
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=d1-exit-b-pre" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=d2-exit-b-pre" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null

# Partition EXIT-B on TCP, revoke dev1 on majority (relay-a, relay-b, exit-a), heal EXIT-B.
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.22 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -d 198.51.100.22 -j DROP
sleep 1.0
ip netns exec wt-client-a "${CLI_BIN}" device revoke --config-dir "${OWNER}" --device dev1 >/dev/null
ip netns exec wt-wan iptables -F FORWARD
sleep 2.0

# dev1 MUST be blocked on EXIT-B; dev2 MUST continue working on EXIT-B (renewing lease if needed)!
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=d1-exit-b-post" >/dev/null 2>&1; then
  echo "FAIL: revoked dev1 still worked on EXIT-B after partition heal!" >&2; exit 1
fi
ip netns exec wt-client-b "${CLI_BIN}" route profile --config-dir "${DEV2}" --id daily-exit-b --slot d2nl --public-key "$(echo "${K2}" | jq -r .public_key)" --json >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=d2-exit-b-post" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
echo "PASS [1/3]: On healed EXIT-B Exit, revoked dev1 key does not restore access while authorized dev2 continues working"
stop_pid_file "${LAB_DIR}/pids/c-d1-exit-b.pid"
stop_pid_file "${LAB_DIR}/pids/c-d2-exit-b.pid"

echo "[2/3] Multi-period lease renewal (12s TTL across 3 renewals = >18s alive) + mid-period CP stop + Exit restart..."
KR="$(${TOOL} genkey)"
KR_PRIV="$(echo "${KR}" | jq -r .private_key)"
KR_PUB="$(echo "${KR}" | jq -r .public_key)"
PR1="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work --slot ren1 --public-key "${KR_PUB}" --json)"
EXP1="$(echo "${PR1}" | jq -r .valid_until_unix_ns)"
start_client_from_profile wt-client-a awg0 "${KR_PRIV}" "${PR1}" "c-ren" >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=ren-p1" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Period 2 renewal at t=7s (within 6s renew window)
sleep 7
PR2="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work --slot ren1 --public-key "${KR_PUB}" --json)"
EXP2="$(echo "${PR2}" | jq -r .valid_until_unix_ns)"
[[ "${EXP2}" -gt "${EXP1}" ]]
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=ren-p2" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Period 3 renewal at t=14s (past original 12s expiry!)
sleep 7
PR3="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work --slot ren1 --public-key "${KR_PUB}" --json)"
EXP3="$(echo "${PR3}" | jq -r .valid_until_unix_ns)"
[[ "${EXP3}" -gt "${EXP2}" ]]
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=ren-p3" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
echo "Renewed across 3 periods: exp1=${EXP1} -> exp2=${EXP2} -> exp3=${EXP3}"

# Mid-period (after 3s of the 12s period, ~9s left): stop Control Plane on relay-a/relay-b/exit-b (SIGUSR1) AND restart exit-a Exit!
sleep 3
for nid in relay-a relay-b exit-b; do
  kill -USR1 "$(cat "${LAB_DIR}/pids/node-${nid}.pid")"
done
stop_pid_file "${LAB_DIR}/pids/node-exit-a.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" \
  --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 \
  --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 \
  --enable-dataplane --relay-bind-ip 198.51.100.21 --peer-lease-ttl 12s \
  --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 \
  >>"${LAB_DIR}/logs/recheck-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
wait_tcp wt-exit-a 198.51.100.21 7443

# Restart client tunnel so it initiates fresh Noise handshake against restarted Exit (whose session keys reset on restart).
stop_pid_file "${LAB_DIR}/pids/c-ren.pid"
start_client_from_profile wt-client-a awg0 "${KR_PRIV}" "${PR3}" "c-ren" >/dev/null

# Even after Exit restart (and with no quorum/control plane!), peer MUST still work for remaining lease (~8s)...
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=post-restart-mid-lease" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
# ...and MUST expire at the ORIGINAL valid_until (within ~9.5s), NOT extended to +12s from restart!
sleep 9.5
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=post-restart-expired" >/dev/null 2>&1; then
  echo "FAIL: peer survived past original valid_until after Exit restart!" >&2; exit 1
fi
echo "PASS [2/3]: Multi-period renewal survived >18s; mid-period CP stop + Exit restart expired at original valid_until"
stop_pid_file "${LAB_DIR}/pids/c-ren.pid"

echo "[3/3] On SAME managed chain (relay-a -> relay-b -> exit-a): stop CP first (lives), then stop mandatory relay relay-b (breaks)..."
# Restart relay-a, relay-b, exit-b cleanly with 60s peer lease so we have plenty of lease window.
for nid in relay-a relay-b exit-b exit-a; do
  stop_pid_file "${LAB_DIR}/pids/node-${nid}.pid"
done
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 60s >>"${LAB_DIR}/logs/recheck-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --peer-lease-ttl 60s >>"${LAB_DIR}/logs/recheck-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
ip netns exec wt-exit-b "${SERVER_BIN}" --data-dir "${W}/node-exit-b" --listen 198.51.100.22:7443 --raft-listen 198.51.100.22:7444 --raft-addr 198.51.100.22:7444 --enable-dataplane --relay-bind-ip 198.51.100.22 --peer-lease-ttl 60s --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/recheck-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --peer-lease-ttl 60s --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/recheck-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
for pair in "wt-relay-a:192.0.2.11" "wt-relay-b:192.0.2.12" "wt-exit-a:198.51.100.21" "wt-exit-b:198.51.100.22"; do
  IFS=: read -r ns ip <<< "${pair}"
  wait_tcp "${ns}" "${ip}" 7443
done
sleep 1.5

KC="$(${TOOL} genkey)"
PC="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work --slot chain1 --public-key "$(echo "${KC}" | jq -r .public_key)" --json)"
start_client_from_profile wt-client-a awg0 "$(echo "${KC}" | jq -r .private_key)" "${PC}" "c-chain" >/dev/null

# Positive control
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=chain-before" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Step A: Stop ONLY Control Plane (SIGUSR1) on ALL 4 nodes -> traffic MUST live!
for nid in relay-a relay-b exit-a exit-b; do
  kill -USR1 "$(cat "${LAB_DIR}/pids/node-${nid}.pid")"
done
sleep 0.8
if ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER}" >/dev/null 2>&1; then
  echo "FAIL: Control Plane still up after SIGUSR1!" >&2; exit 1
fi
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=chain-cp-stopped" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
echo "  Substep A OK: Control Plane stopped -> managed chain traffic still reaches 203.0.113.21"

# Step B: On the EXACT SAME managed chain, stop mandatory relay process 'relay-b' (SIGTERM) -> traffic MUST break!
stop_pid_file "${LAB_DIR}/pids/node-relay-b.pid"
sleep 0.5
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=chain-relay-stopped" >/dev/null 2>&1; then
  echo "FAIL: Traffic STILL passed after stopping mandatory relay 'relay-b'!" >&2; exit 1
fi
echo "  Substep B OK: Mandatory relay 'relay-b' stopped -> traffic immediately interrupted"
stop_pid_file "${LAB_DIR}/pids/c-chain.pid"

echo "=== PASS: ALL M05 Section-1 Deep Rechecks SUCCEEDED (3/3) ==="
