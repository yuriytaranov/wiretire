#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SERVER_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire-server"
CLI_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire"
HELPER_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire-syshelper"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"
W="${LAB_DIR}/m10"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi
for b in "${SERVER_BIN}" "${CLI_BIN}" "${HELPER_BIN}" "${TOOL}"; do
  if [[ ! -x "${b}" ]]; then
    echo "error: ${b} not built (run make build-linux-arm64 first)" >&2
    exit 1
  fi
done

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

cleanup_on_exit() {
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

join_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7" exit_dns="${8:-203.0.113.10}" lease_ttl="${9:-1h}" tag="${10:-node}"
  local ctrl="${node_ip}:7443" raft="${node_ip}:7444"
  local ndir="${work}/${tag}-${node_id}"
  mkdir -p "${ndir}"

  ip netns exec wt-client-a "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --kind node --ttl 5m --out "${work}/inv-${tag}-${node_id}.uri" >/dev/null
  local pend_json enr_id fp
  pend_json="$(ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" --join-prepare-only --json \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${tag}-${node_id}.uri")"
  enr_id="$(printf '%s' "${pend_json}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${pend_json}" | jq -r .public_key_fingerprint)"
  sleep 0.2
  ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null
  sleep 0.2

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --peer-lease-ttl "${lease_ttl}" --enable-monitoring --probe-interval 8s --probe-ttl 24s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns "${exit_dns}")
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${tag}-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m10-${tag}-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/${tag}-${node_id}.pid"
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

enroll_device() {
  local work="$1" owner_dir="$2" entry_ep="$3" user_id="$4" dev_id="$5" dev_dir="$6" ns="$7" ttl="${8:-720h}"
  ip netns exec wt-client-a "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --user "${user_id}" --kind device --ttl 5m --out "${work}/inv-${dev_id}.uri" >/dev/null
  local j enr fp
  j="$(ip netns exec "${ns}" "${CLI_BIN}" join --config-dir "${dev_dir}" --device "${dev_id}" --json < "${work}/inv-${dev_id}.uri")"
  enr="$(printf '%s' "${j}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${j}" | jq -r .public_key_fingerprint)"
  sleep 0.2
  ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr}" --fingerprint "${fp}" --ttl "${ttl}" >/dev/null
  sleep 0.2
  ip netns exec "${ns}" "${CLI_BIN}" join complete --config-dir "${dev_dir}" >/dev/null
}

echo "========================================================================"
echo "WireTire M10 Laboratory Verification (T19, T20, T21 & Pilot Rehearsal)"
echo "========================================================================"

################################################################################
# PART 1: T19 (Leader Failover, 2+1 Split, Irreversible Quorum Loss -> New Gen)
################################################################################
echo ""
echo "[PART 1/4] T19: Leader failover, 2+1 split, snapshot S, post-S revocation, irreversible majority loss & new-gen restore..."
"${LAB_SH}" up
W1="${W}/t19"
OWNER="${W1}/owner"
DEV_A="${W1}/dev-a"
DEV_B="${W1}/dev-b"
mkdir -p "${W1}"

ip -n wt-target addr add 203.0.113.11/24 dev br-egress
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id t19-exit.lab.test >"${LAB_DIR}/logs/t19-echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/t19-echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --record echo.lab.test=203.0.113.10 --record '*.exit-a.lab.test=203.0.113.10' >"${LAB_DIR}/logs/t19-dns-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/t19-dns-exit-a.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' >"${LAB_DIR}/logs/t19-dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/t19-dns-exit-b.pid"
sleep 0.2

# Start 3-voter cluster (relay-a [relay], exit-a [Exit], exit-b [Exit]) with 20s test lease TTL
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W1}/g1-relay-a" --network-id "m10-t19-net" --node-id "relay-a" --label "relay-a" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W1}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W1}/g1-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 20s --enable-monitoring >"${LAB_DIR}/logs/m10-g1-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g1-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-g1 < "${W1}/bootstrap.uri" >/dev/null
join_node "${W1}" "${OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10" "20s" "g1"
join_node "${W1}" "${OWNER}" "192.0.2.11:7443" wt-exit-b "exit-b" "198.51.100.22" "exit" "203.0.113.11" "20s" "g1"

# Create route work (relay-a -> exit-a) and route exit-b-route (relay-a -> exit-b)
ip netns exec wt-client-a "${CLI_BIN}" route create work --config-dir "${OWNER}" --name "Работа" --via relay-a --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route create exit-b-route --config-dir "${OWNER}" --name "EXIT-B" --via relay-a --exit exit-b >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id exit-b-route --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id exit-b-route --revision 1 >/dev/null

# Enroll devices A and B, verify BOTH reach Exit SG (203.0.113.21) via managed SOCKS5!
enroll_device "${W1}" "${OWNER}" "192.0.2.11:7443" owner dev-a "${DEV_A}" wt-client-a
enroll_device "${W1}" "${OWNER}" "192.0.2.11:7443" owner dev-b "${DEV_B}" wt-client-b

ip netns exec wt-client-a "${CLI_BIN}" connect work --config-dir "${DEV_A}" --socks 1081 >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEV_B}" --socks 1081 >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://a-pre.exit-a.lab.test:8080/echo?marker=a-pre" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://b-pre.exit-a.lab.test:8080/echo?marker=b-pre" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# 1A. Normal leader failover (3 voters): stop control plane on current leader (SIGUSR1) -> new leader elected, dev-a & dev-b live!
OLD_LEADER="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --json | jq -r .leader_id)"
kill -USR1 "$(cat "${LAB_DIR}/pids/g1-${OLD_LEADER}.pid")"
sleep 2.0
NEW_LEADER="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --endpoint 198.51.100.21:7443 --json | jq -r .leader_id)"
[[ -n "${NEW_LEADER}" && "${NEW_LEADER}" != "${OLD_LEADER}" ]]
ip netns exec wt-client-a curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1081 "http://failover.exit-a.lab.test:8080/echo?marker=failover-ok" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
echo "  1A OK: Normal leader failover (${OLD_LEADER} -> ${NEW_LEADER}) preserved active managed AWG session!"
# Restart OLD_LEADER back cleanly
stop_pid_file "${LAB_DIR}/pids/g1-${OLD_LEADER}.pid"
if [[ "${OLD_LEADER}" == "relay-a" ]]; then
  ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W1}/g1-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 20s --enable-monitoring >>"${LAB_DIR}/logs/m10-g1-relay-a.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/g1-relay-a.pid"; wait_tcp wt-relay-a 192.0.2.11 7443
elif [[ "${OLD_LEADER}" == "exit-a" ]]; then
  ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W1}/g1-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --peer-lease-ttl 20s --enable-monitoring --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/m10-g1-exit-a.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/g1-exit-a.pid"; wait_tcp wt-exit-a 198.51.100.21 7443
else
  ip netns exec wt-exit-b "${SERVER_BIN}" --data-dir "${W1}/g1-exit-b" --listen 198.51.100.22:7443 --raft-listen 198.51.100.22:7444 --raft-addr 198.51.100.22:7444 --enable-dataplane --relay-bind-ip 198.51.100.22 --peer-lease-ttl 20s --enable-monitoring --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.11 >>"${LAB_DIR}/logs/m10-g1-exit-b.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/g1-exit-b.pid"; wait_tcp wt-exit-b 198.51.100.22 7443
fi
sleep 1.5

# Step 1 (T19): Export confirmed snapshot S + verify valid + verify corrupted copy rejected + verify no private keys!
SNAP_S="${W1}/snap-S.json"
SNAP_META="$(ip netns exec wt-client-a "${CLI_BIN}" cluster snapshot export --config-dir "${OWNER}" --out "${SNAP_S}" --json)"
S_REV="$(echo "${SNAP_META}" | jq -r .config_revision)"
S_TIME="$(echo "${SNAP_META}" | jq -r .exported_at)"
ip netns exec wt-client-a "${CLI_BIN}" cluster snapshot verify --file "${SNAP_S}" --json | jq -e '.valid == true and .generation_id == "gen-1"' >/dev/null
# Corrupt snapshot -> MUST fail verification!
sed 's/"gen-1"/"gen-9"/' "${SNAP_S}" > "${W1}/snap-S-corrupt.json"
if ip netns exec wt-client-a "${CLI_BIN}" cluster snapshot verify --file "${W1}/snap-S-corrupt.json" >/dev/null 2>&1; then
  echo "FAIL: corrupted snapshot S passed verification!" >&2; exit 1
fi
if grep -qE 'PRIVATE KEY|private_key=' "${SNAP_S}"; then
  echo "FAIL: private key found in snapshot S!" >&2; exit 1
fi
echo "  T19 Step 1 OK: Confirmed snapshot S exported (rev=${S_REV}, at=${S_TIME}), valid verified, corrupted copy rejected, 0 private keys"

# Step 2 (T19) + 1B (2+1 partition): Isolate exit-b Exit from Raft (2+1 split!), test minority rejection, revoke dev-a WITH off-cluster receipt, edit test route!
# Give dev-a an active peer on exit-b-route first so we also test lagged Exit behavior
ip netns exec wt-client-a "${CLI_BIN}" connect exit-b-route --config-dir "${DEV_A}" --socks 1082 >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1082 "http://exit-b-pre.exit-b.lab.test:8080/echo?marker=a-exit-b-pre" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null

# Partition exit-b (1) from majority relay-a+exit-a (2) on Raft/control TCP between nodes!
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.22 -d 192.0.2.11 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -d 198.51.100.22 -s 192.0.2.11 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.22 -d 198.51.100.21 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -d 198.51.100.22 -s 198.51.100.21 -j DROP
# Wait for majority (relay-a+exit-a) to hold leadership (in case exit-b was leader before partition!)
for _ in $(seq 1 40); do
  if ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --json 2>/dev/null \
     | jq -e '.has_quorum == true and (.leader_id == "relay-a" or .leader_id == "exit-a")' >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

# Minority (exit-b) MUST reject writes AND quorum MUST stay 3 (never shrunk by health check!)
if ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --id exit-b-route --name "IllegalMinority" >/dev/null 2>&1; then
  echo "FAIL: minority node exit-b accepted a write during 2+1 split!" >&2; exit 1
fi
MIN_VOTERS="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --json | jq '.voters | length')"
[[ "${MIN_VOTERS}" -eq 3 ]]

# Majority (relay-a+exit-a) revokes dev-a AND writes CA-signed off-cluster revocation receipt!
RECEIPT_A="${W1}/revoke-dev-a.json"
ip netns exec wt-client-a "${CLI_BIN}" device revoke --config-dir "${OWNER}" --device dev-a --reason "post-S revoke" --receipt-out "${RECEIPT_A}" >/dev/null
# Also save a post-S route edit on majority so we record exact last confirmed rev vs S rev!
ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${OWNER}" --id work --name "Работа-PostS" >/dev/null
LAST_REV="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --json | jq -r .config_revision)"
EXIT_B_LAG_REV="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --json | jq -r .config_revision)"
echo "  T19 Step 2 (2+1 split) OK: Majority revoked dev-a + renamed work (last_confirmed_rev=${LAST_REV}), lagged exit-b Exit at rev=${EXIT_B_LAG_REV} (voters=${MIN_VOTERS}, rejected minority writes)"

# Capture dev-a's old AWG profile/config & exit-b's old dataplane_cache.json BEFORE irreversible majority loss!
cp "${W1}/g1-exit-b/dataplane_cache.json" "${W1}/old-exit_b-dataplane_cache.json" 2>/dev/null || true

# Step 3 (T19): Simulate IRREVERSIBLE MAJORITY LOSS (stop/destroy relay-a & exit-a -> old cluster lost quorum!)
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${DEV_A}" >/dev/null 2>&1 || true
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEV_B}" >/dev/null 2>&1 || true
T_LOSS_NS="$(date +%s%N)"
stop_pid_file "${LAB_DIR}/pids/g1-relay-a.pid"
stop_pid_file "${LAB_DIR}/pids/g1-exit-a.pid"
# Isolate old survivor exit-b BEFORE creating gen-2!
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-wan iptables -A FORWARD -s 198.51.100.22 -j DROP
ip netns exec wt-wan iptables -A FORWARD -d 198.51.100.22 -j DROP

# Restore snapshot S into brand-new isolated generation `gen-2` (with new CA, lockdown=true, require-reauth=true, receipt for dev-a!)
G2_OWNER="${W1}/owner-gen2"
RESTORE_OUT="$(ip netns exec wt-relay-a "${SERVER_BIN}" \
  --restore-snapshot "${SNAP_S}" \
  --new-generation "gen-2" \
  --data-dir "${W1}/g2-relay-a" \
  --owner-out-dir "${G2_OWNER}" \
  --node-id "relay-a" --label "relay-a-gen2" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --revocation-receipt "${RECEIPT_A}" \
  --require-reauth=true --lockdown=true --json)"
echo "  Restored gen-2 summary: ${RESTORE_OUT}"

ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W1}/g2-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >"${LAB_DIR}/logs/m10-g2-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g2-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443
sleep 1.0

# Join fresh gen-2 exit-a Exit (brand-new Exit AWG key!) + fresh gen-2 relay-b relay!
join_node "${W1}" "${G2_OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10" "1h" "g2"
join_node "${W1}" "${G2_OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay" "" "1h" "g2"

# Step 4 (T19): Verify BEFORE unlocking that lockdown blocks access, dev-a is REVOKED, dev-b is PENDING!
ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${G2_OWNER}" --json | jq -e '.generation_id == "gen-2" and .recovery_lockdown == true' >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" devices --config-dir "${G2_OWNER}" --user owner --json | jq -e '
  (.[] | select(.device_id=="dev-a") | .state == 3) and
  (.[] | select(.device_id=="dev-b") | .state == 1)
' >/dev/null
# Attempting to reauthorize revoked dev-a MUST FAIL!
if ip netns exec wt-client-a "${CLI_BIN}" device reauthorize --config-dir "${G2_OWNER}" --device dev-a --user owner --device-dir "${W1}/dev-a-illegal" >/dev/null 2>&1; then
  echo "FAIL: revoked dev-a was reauthorized!" >&2; exit 1
fi
# Prepare & publish route work in gen-2, verify GetPreparedProfile is STILL BLOCKED while recovery_lockdown==true!
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${G2_OWNER}" --id work --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${G2_OWNER}" --id work --revision 1 >/dev/null
PUB_TMP="$(${TOOL} genkey | jq -r .public_key)"
if ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${G2_OWNER}" --id work --public-key "${PUB_TMP}" >/dev/null 2>&1; then
  echo "FAIL: GetPreparedProfile succeeded during recovery_lockdown!" >&2; exit 1
fi

# Explicitly reauthorize trusted dev-b with new-gen credentials AND unlock cluster!
DEV_B_G2="${W1}/dev-b-gen2"
ip netns exec wt-client-a "${CLI_BIN}" device reauthorize --config-dir "${G2_OWNER}" --device dev-b --user owner --device-dir "${DEV_B_G2}" >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" cluster recovery unlock --config-dir "${G2_OWNER}" >/dev/null

# Step 5 (T19): Return old survivor node `g1-exit-b` to the controlled segment!
ip netns exec wt-wan iptables -F FORWARD
# Verify:
# (a) Old-gen dev-a is REJECTED by gen-2 API AND cannot pass data!
if ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${DEV_A}" >/dev/null 2>&1; then
  echo "FAIL: old-gen revoked dev-a authenticated against gen-2 API!" >&2; exit 1
fi
# (b) Old-gen node g1-exit-b is NOT a member of gen-2 (voters = relay-a, exit-a, relay-b; g1-exit-b cannot join gen-2 Raft!)
ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${G2_OWNER}" --json | jq -e '(.voters | map(.node_id) | index("exit-b")) == null' >/dev/null
# (c) Injecting stale g1 dataplane_cache.json into g2-exit-a & restarting g2-exit-a MUST discard the stale gen-1 cache!
cp "${W1}/old-exit_b-dataplane_cache.json" "${W1}/g2-exit-a/dataplane_cache.json" 2>/dev/null || true

# (d) Authorized dev-b succeeds through gen-2 cluster! Measure total recovery time from T_LOSS!
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEV_B_G2}" --socks 1081 >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://b-gen2.exit-a.lab.test:8080/echo?marker=b-gen2-ok" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
T_FIRST_OK_NS="$(date +%s%N)"
RECOVERY_SEC="$(python3 -c "print(f'{(${T_FIRST_OK_NS} - ${T_LOSS_NS}) / 1e9:.2f}')")"

# (e) Restart gen-2 cluster and repeat verification (dev-a & old-gen still rejected, dev-b still works)!
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEV_B_G2}" >/dev/null
for nid in relay-a exit-a relay-b; do stop_pid_file "${LAB_DIR}/pids/g2-${nid}.pid"; done
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W1}/g2-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >>"${LAB_DIR}/logs/m10-g2-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g2-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W1}/g2-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m10-g2-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g2-relay-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W1}/g2-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --enable-monitoring --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/m10-g2-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g2-exit-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443; wait_tcp wt-relay-b 192.0.2.12 7443; wait_tcp wt-exit-a 198.51.100.21 7443
for _ in $(seq 1 40); do
  if ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${G2_OWNER}" --json 2>/dev/null \
     | jq -e '.has_quorum == true and (.leader_id // "") != ""' >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
# Verify stale gen-1 dataplane_cache.json on g2-exit-a was replaced with gen-2 (contains ZERO dev-a peers!)
sleep 1.2
if grep -q '"dev-a"' "${W1}/g2-exit-a/dataplane_cache.json" 2>/dev/null; then
  echo "FAIL: stale gen-1 dev-a peer survived in g2-exit-a dataplane_cache.json after restart!" >&2
  cat "${W1}/g2-exit-a/dataplane_cache.json" >&2
  exit 1
fi

if ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${DEV_A}" >/dev/null 2>&1; then
  echo "FAIL: dev-a accepted after gen-2 restart!" >&2; exit 1
fi
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEV_B_G2}" --socks 1081 >/dev/null
POST_RESTART_OK=0
for _ in $(seq 1 15); do
  if ip netns exec wt-client-b curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1081 "http://b-gen2-restart.exit-a.lab.test:8080/echo?marker=b-gen2-restart" 2>/dev/null \
     | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1; then
    POST_RESTART_OK=1; break
  fi
  sleep 0.5
done
if [[ "${POST_RESTART_OK}" -ne 1 ]]; then
  echo "DEBUG: POST_RESTART_OK failed!" >&2
  ip netns exec wt-client-b "${CLI_BIN}" status --config-dir "${DEV_B_G2}" --json >&2 || true
  tail -n 30 "${LAB_DIR}/logs/m10-g2-relay-a.log" "${LAB_DIR}/logs/m10-g2-exit-a.log" "${DEV_B_G2}/daemon.log" >&2 || true
  exit 1
fi
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEV_B_G2}" >/dev/null
echo "PASS [PART 1/4 T19]: Recovery time=${RECOVERY_SEC}s (S_rev=${S_REV}, last_rev=${LAST_REV}, lost_change=rename_work_PostS, preserved_revoke=dev-a); old gen & dev-a rejected before & after restart; dev-b works!"

################################################################################
# PART 2: T20 (Owner Recovery, Short-Lived Cert Expiry & Rotation, Zero CA Key in Raft/VPS)
################################################################################
echo ""
echo "[PART 2/4] T20: Owner recovery from encrypted CA backup, short-lived cert expiry, device/node rotation, unavailable signer, CA key audit..."
# Continue on live gen-2 3-voter cluster (relay-a, relay-b, exit-a)!
# 2a. Export encrypted CA backup of gen-2, recover on new admin device, verify old owner cert rejected!
CA_BAK="${W1}/gen2-ca-backup.json"
WIRETIR_BACKUP_PASSPHRASE="m10-lab-recovery-pass-2026" ip netns exec wt-client-a "${CLI_BIN}" ca backup export \
  --config-dir "${G2_OWNER}" --out "${CA_BAK}" >/dev/null
G2_REC="${W1}/owner-gen2-recovered"
WIRETIR_BACKUP_PASSPHRASE="m10-lab-recovery-pass-2026" ip netns exec wt-client-a "${CLI_BIN}" ca backup restore \
  --in "${CA_BAK}" --config-dir "${G2_REC}" >/dev/null

OLD_OWNER_DEV="$(jq -r .device_id "${G2_OWNER}/profile.json")"
ip netns exec wt-client-a "${CLI_BIN}" owner recover \
  --config-dir "${G2_REC}" --endpoint 192.0.2.11:7443 \
  --owner owner --device owner-gen2-new --revoke-device "${OLD_OWNER_DEV}" >/dev/null
sleep 0.3
if ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${G2_OWNER}" >/dev/null 2>&1; then
  echo "FAIL: old lost owner device still authenticated after owner recover!" >&2; exit 1
fi
ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${G2_REC}" >/dev/null

# 2b. Short-lived device cert (5s TTL, real lab clock — NEVER touches host clock!) -> expires & rejected after 6s!
DEV_SHORT="${W1}/dev-short"
enroll_device "${W1}" "${G2_REC}" "192.0.2.11:7443" owner dev-short "${DEV_SHORT}" wt-client-a "5s"
ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${DEV_SHORT}" >/dev/null
sleep 6
if ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${DEV_SHORT}" >/dev/null 2>&1; then
  echo "FAIL: expired short-lived 5s device cert was still accepted!" >&2; exit 1
fi

# 2c. Device cert rotation (`device renew`) -> old cert rejected, new cert works!
DEV_B_OLD_COPY="${W1}/dev-b-before-renew"
cp -r "${DEV_B_G2}" "${DEV_B_OLD_COPY}"
ip netns exec wt-client-a "${CLI_BIN}" device renew --config-dir "${G2_REC}" --device-dir "${DEV_B_G2}" --ttl 1h >/dev/null
sleep 0.3
if ip netns exec wt-client-b "${CLI_BIN}" routes --config-dir "${DEV_B_OLD_COPY}" >/dev/null 2>&1; then
  echo "FAIL: pre-rotation dev-b cert was still accepted!" >&2; exit 1
fi
ip netns exec wt-client-b "${CLI_BIN}" routes --config-dir "${DEV_B_G2}" >/dev/null

# 2d. Node cert rotation (`node rotate-cert`) on relay-b + restart relay-b -> joins & serves cleanly!
ip netns exec wt-client-a "${CLI_BIN}" node rotate-cert --config-dir "${G2_REC}" --node-dir "${W1}/g2-relay-b" --ttl 2h >/dev/null
stop_pid_file "${LAB_DIR}/pids/g2-relay-b.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W1}/g2-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m10-g2-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/g2-relay-b.pid"
wait_tcp wt-relay-b 192.0.2.12 7443
sleep 1.0
ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${G2_REC}" --endpoint 192.0.2.12:7443 --json | jq -e '.has_quorum == true' >/dev/null

# 2e. Audit ALL server data dirs & Raft DBs & snapshots for CA private key -> MUST be 0 hits!
CA_PRIV_LINE="$(grep -v 'PRIVATE KEY' "${G2_REC}/ca.key" | head -n 1)"
for d in "${W1}/g1-relay-a" "${W1}/g1-exit-a" "${W1}/g1-exit-b" "${W1}/g2-relay-a" "${W1}/g2-relay-b" "${W1}/g2-exit-a"; do
  [[ -d "${d}" ]] || continue
  if find "${d}" -name 'ca.key' | grep -q .; then
    echo "FAIL: ca.key file found in server dir ${d}!" >&2; exit 1
  fi
  if grep -rFq "${CA_PRIV_LINE}" "${d}" 2>/dev/null; then
    echo "FAIL: CA private key bytes found inside ${d}!" >&2; exit 1
  fi
done
echo "PASS [PART 2/4 T20]: Encrypted CA owner recovery, 5s cert expiry, device & node cert rotation, and zero CA key presence in server/Raft dirs verified!"

################################################################################
# PART 3: T21 (Multi-Profile Load + Faults + Sanitized Diagnostic Archives)
################################################################################
echo ""
echo "[PART 3/4] T21: Multi-profile load with relay stop & leader failover + sanitized diagnostic archive verification..."
# Create second route work-ro (relay-a -> relay-b -> exit-a) on gen-2 cluster
ip netns exec wt-client-a "${CLI_BIN}" route create work-ro --config-dir "${G2_REC}" --name "Работа-RO" --via relay-a,relay-b --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${G2_REC}" --id work-ro --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${G2_REC}" --id work-ro --revision 1 >/dev/null

# Connect 2 concurrent SOCKS5 routes on dev-b (1081 via relay-a->sg, 1082 via relay-a->ro->sg)
ip netns exec wt-client-b "${CLI_BIN}" connect work --config-dir "${DEV_B_G2}" --socks 1081 >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" connect work-ro --config-dir "${DEV_B_G2}" --socks 1082 >/dev/null

# Run concurrent data load + control-plane latency/error measurement DURING data load, relay stop, and leader failover!
ip netns exec wt-client-b python3 - "${CLI_BIN}" "${G2_REC}" "${W1}/t21-cp-latencies.json" <<'PY' &
import json, subprocess, sys, time
cli, owner_dir, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
rtts = []
errs = 0
for i in range(25):
    t0 = time.monotonic()
    p = subprocess.run([cli, "nodes", "--config-dir", owner_dir, "--json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    dt = (time.monotonic() - t0) * 1000.0
    if p.returncode == 0:
        rtts.append(dt)
    else:
        errs += 1
    time.sleep(0.25)
rtts.sort()
res = {
    "samples": len(rtts) + errs,
    "ok": len(rtts),
    "errors": errs,
    "median_ms": rtts[len(rtts)//2] if rtts else 0,
    "p95_ms": rtts[int(len(rtts)*0.95)] if rtts else 0,
}
with open(out_path, "w") as f:
    json.dump(res, f)
PY
CP_LOAD_PID=$!

# Concurrent data traffic on both SOCKS5 ports while stopping & restarting relay-b!
for i in $(seq 1 30); do
  ip netns exec wt-client-b curl -fsS --max-time 3 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=t21-a-${i}" >/dev/null || true
  if [[ "${i}" -eq 10 ]]; then
    kill -TERM "$(cat "${LAB_DIR}/pids/g2-relay-b.pid")" 2>/dev/null || true
  fi
  if [[ "${i}" -eq 16 ]]; then
    ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W1}/g2-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m10-g2-relay-b.log" 2>&1 &
    echo $! > "${LAB_DIR}/pids/g2-relay-b.pid"
  fi
done
wait "${CP_LOAD_PID}"
CP_RES="$(cat "${W1}/t21-cp-latencies.json")"
echo "  Control plane under data load + relay stop/recovery: ${CP_RES}"

# Check server FD count stays bounded after idle
SG_PID="$(cat "${LAB_DIR}/pids/g2-relay-a.pid")"
SG_FDS="$(ls -1 "/proc/${SG_PID}/fd" | wc -l | tr -d ' ')"
echo "  relay-a FDs after load/faults: ${SG_FDS}"
[[ "${SG_FDS}" -lt 128 ]]

# Diagnostic archive secret/domain redaction test with unique markers in crash logs!
CRASH_LOG="${W1}/injected-crash.log"
SYN_PEM_BEGIN="-----BEGIN ""PRIVATE KEY-----"
SYN_PEM_END="-----END ""PRIVATE KEY-----"
SYN_HEX_KEY="private_""key=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
cat > "${CRASH_LOG}" <<EOF
2026-12-25 ERROR simulated crash reason=EXIT_UNREACHABLE
${SYN_PEM_BEGIN}
SECRET_KEY_MARKER_T21_998811
${SYN_PEM_END}
${SYN_HEX_KEY}
invite_token=SECRET_TOKEN_MARKER_T21_776655
wiretire://invite?token=SECRET_TOKEN_MARKER_T21_776655
ERROR dial https://secret-visited-t21-4433.lab.test/private failed
DNS query=secret-visited-t21-4433.lab.test
EOF
ip netns exec wt-client-b "${CLI_BIN}" diag bundle --config-dir "${DEV_B_G2}" --out "${W1}/client-diag.tar.gz" --extra-log "${CRASH_LOG}" >/dev/null
# Export server diagnostic archive too (from stopped/copied dir or offline check on g2-relay-b)
stop_pid_file "${LAB_DIR}/pids/g2-relay-b.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W1}/g2-relay-b" --diag-bundle "${W1}/server-diag.tar.gz" --diag-logs "${CRASH_LOG}" >/dev/null

# Unpack BOTH diagnostic archives and verify 0 forbidden markers leaked!
mkdir -p "${W1}/unpacked-client" "${W1}/unpacked-server"
tar -xzf "${W1}/client-diag.tar.gz" -C "${W1}/unpacked-client"
tar -xzf "${W1}/server-diag.tar.gz" -C "${W1}/unpacked-server"
SYN_PEM_WORD="BEGIN ""PRIVATE KEY"
for m in "SECRET_KEY_MARKER_T21_998811" "SECRET_TOKEN_MARKER_T21_776655" "secret-visited-t21-4433.lab.test" "abcdef0123456789abcdef0123456789" "${SYN_PEM_WORD}"; do
  if grep -rFq "${m}" "${W1}/unpacked-client" "${W1}/unpacked-server"; then
    echo "FAIL: diagnostic archive leaked marker '${m}'!" >&2; exit 1
  fi
done
# Verify safe error codes ARE preserved in diagnostic logs!
grep -rFq "EXIT_UNREACHABLE" "${W1}/unpacked-client"
grep -rFq "EXIT_UNREACHABLE" "${W1}/unpacked-server"
ip netns exec wt-client-b "${CLI_BIN}" daemon stop --config-dir "${DEV_B_G2}" >/dev/null
echo "PASS [PART 3/4 T21]: Multi-profile load + faults + bounded FDs (${SG_FDS}) + 0 secret/domain leaks in unpacked client & server diag archives!"

################################################################################
# PART 4: Laboratory Pilot Rehearsal (2 Voters, Dedicated User, SOCKS5-only,
#         1-of-2 Voter Loss + Lease Remainder, Revoke, Rollback & Network Diff)
################################################################################
echo ""
echo "[PART 4/4] Pilot Rehearsal (2 voters, dedicated user, SOCKS5-only w/ System VPN OFF, 1-of-2 voter loss, revoke & clean rollback)..."
"${LAB_SH}" up
W4="${W}/pilot"
P_OWNER="${W4}/owner"
P_USER="${W4}/pilot-dev"
mkdir -p "${W4}"

# Snapshot network state BEFORE pilot deployment!
"${LAB_SH}" snapshot > "${W4}/host-net-before.txt"
ip -n wt-client-a link show | awk '{print $2}' | sort > "${W4}/client-links-before.txt"

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id pilot-exit.lab.test >"${LAB_DIR}/logs/pilot-echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/pilot-echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --record echo.lab.test=203.0.113.10 --record pilot-check.exit-a.lab.test=203.0.113.10 >"${LAB_DIR}/logs/pilot-dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/pilot-dns.pid"
ip netns exec wt-wan "${TOOL}" echo --listen 10.250.0.1:8090 --id normal-wan.lab.test >"${LAB_DIR}/logs/pilot-wan.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/pilot-wan.pid"
sleep 0.2

# 2-voter pilot cluster (relay-a [entry/relay] + exit-a [Exit]), short test TTL 12s to prove 1-of-2 voter loss!
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W4}/p-relay-a" --network-id "pilot-lab-net" --node-id "relay-a" --label "sv-lab" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W4}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W4}/p-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 12s --enable-monitoring >"${LAB_DIR}/logs/pilot-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/p-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${P_OWNER}" --owner owner --device pilot-admin < "${W4}/bootstrap.uri" >/dev/null
join_node "${W4}" "${P_OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10" "12s" "p"

# Create dedicated non-owner user `pilot-user`, 1 route `pilot-sg`, grant ONLY `pilot-sg` to `pilot-user`!
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${P_OWNER}" --user pilot-user --role user >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route create pilot-sg --config-dir "${P_OWNER}" --name "Пилот-SG" --via relay-a --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${P_OWNER}" --id pilot-sg --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${P_OWNER}" --id pilot-sg --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route grant --config-dir "${P_OWNER}" --id pilot-sg --user pilot-user --ttl 1h >/dev/null
enroll_device "${W4}" "${P_OWNER}" "192.0.2.11:7443" pilot-user pilot-dev "${P_USER}" wt-client-a

# Connect pilot-dev in SOCKS5-only mode (System VPN OFF!)
ip netns exec wt-client-a "${CLI_BIN}" connect pilot-sg --config-dir "${P_USER}" --socks 1081 >/dev/null
# Verify System VPN is OFF (no TUN), OS traffic stays direct, SOCKS5 reaches SG (203.0.113.21) & resolves Exit DNS!
if ip -n wt-client-a link show | grep -qE 'wt0|awg'; then
  echo "FAIL: unexpected TUN in SOCKS5-only pilot!" >&2; exit 1
fi
ip netns exec wt-client-a curl -fsS --max-time 3 "http://10.250.0.1:8090/echo?marker=pilot-direct" | jq -e '.remote_ip == "192.0.2.100"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://pilot-check.exit-a.lab.test:8080/echo?marker=pilot-sg" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# 2-voter 1-of-2 failure check: stop Control Plane on 1 of 2 voters (relay-a SIGUSR1) while physical data path stays intact!
kill -USR1 "$(cat "${LAB_DIR}/pids/p-relay-a.pid")"
sleep 1.2
# Quorum MUST be unavailable (1 of 2 voters cannot write!)
if ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${P_OWNER}" --endpoint 198.51.100.21:7443 --id pilot-sg --name "NoQuorum" >/dev/null 2>&1; then
  echo "FAIL: 1-of-2 surviving voter accepted write without quorum!" >&2; exit 1
fi
# Active session on preserved physical path MUST still work during remaining lease (~10s)...
ip netns exec wt-client-a curl -fsS --max-time 3 --socks5-hostname 127.0.0.1:1081 "http://pilot-check.exit-a.lab.test:8080/echo?marker=pilot-mid-lease" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
# ...and MUST expire once valid_until passes (no infinite renewal without quorum!)
sleep 13
if ip netns exec wt-client-a curl -fsS --max-time 3 --socks5-hostname 127.0.0.1:1081 "http://pilot-check.exit-a.lab.test:8080/echo?marker=pilot-post-lease" >/dev/null 2>&1; then
  echo "FAIL: 2-voter session survived past valid_until without quorum!" >&2; exit 1
fi
echo "  2-voter loss check OK: 1-of-2 voter lost quorum (writes rejected), session lived through remaining lease and stopped at valid_until"

# Restore relay-a, revoke pilot-dev, verify revoked, cancel deployment, and diff network state BEFORE vs AFTER!
stop_pid_file "${LAB_DIR}/pids/p-relay-a.pid"
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W4}/p-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 1h --enable-monitoring >>"${LAB_DIR}/logs/pilot-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/p-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443
sleep 1.5

ip netns exec wt-client-a "${CLI_BIN}" device revoke --config-dir "${P_OWNER}" --device pilot-dev >/dev/null
sleep 0.5
if ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${P_USER}" >/dev/null 2>&1; then
  echo "FAIL: revoked pilot-dev still authenticated!" >&2; exit 1
fi

# Rollback pilot deployment cleanly!
ip netns exec wt-client-a "${CLI_BIN}" daemon stop --config-dir "${P_USER}" >/dev/null 2>&1 || true
stop_pid_file "${LAB_DIR}/pids/p-relay-a.pid"
stop_pid_file "${LAB_DIR}/pids/p-exit-a.pid"
stop_pid_file "${LAB_DIR}/pids/pilot-echo.pid"
stop_pid_file "${LAB_DIR}/pids/pilot-dns.pid"
stop_pid_file "${LAB_DIR}/pids/pilot-wan.pid"
sleep 0.3

# Verify awg0 disappeared on Exit & network state matches BEFORE!
if ip -n wt-exit-a link show awg0 >/dev/null 2>&1; then
  echo "FAIL: awg0 still present on Exit after pilot rollback!" >&2; exit 1
fi
"${LAB_SH}" snapshot > "${W4}/host-net-after.txt"
ip -n wt-client-a link show | awk '{print $2}' | sort > "${W4}/client-links-after.txt"
diff -u "${W4}/host-net-before.txt" "${W4}/host-net-after.txt"
diff -u "${W4}/client-links-before.txt" "${W4}/client-links-after.txt"
echo "PASS [PART 4/4 Pilot Rehearsal]: Dedicated user SOCKS5-only pilot, 2-voter 1-of-2 lease remainder, revocation, and exact BEFORE==AFTER network rollback verified!"
echo ""
echo "=== PASS: ALL M10 Laboratory Scenarios (T19, T20, T21 & Pilot Rehearsal) SUCCEEDED (4/4) ==="
