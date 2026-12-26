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

  ip netns exec wt-client-a "${CLI_BIN}" approve \
    --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  local extra_flags=(--enable-dataplane --relay-bind-ip "${node_ip}")
  if [[ "${is_exit}" == "exit" ]]; then
    extra_flags+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10)
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/inv-${node_id}.uri" \
    "${extra_flags[@]}" >"${LAB_DIR}/logs/m05-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
  wait_tcp "${ns}" "${node_ip}" 7443

  for _ in $(seq 1 60); do
    if ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${ctrl}" --json 2>/dev/null \
       | jq -e --arg id "${node_id}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: node ${node_id} did not promote to voter; log:" >&2
  cat "${LAB_DIR}/logs/m05-${node_id}.log" >&2
  return 1
}

start_client_from_profile() {
  local ns="$1" ifname="$2" priv_key="$3" prof_json="$4" tag="$5" table_id="${6:-}"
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
    {"public_key": "${exit_pub}", "endpoint": "${entry}", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/16"], "persistent_keepalive": 5}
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
  if [[ -n "${table_id}" ]]; then
    ip -n "${ns}" route replace 203.0.113.0/24 dev "${ifname}" table "${table_id}"
    ip -n "${ns}" rule del from "${tun_ip}/32" lookup "${table_id}" 2>/dev/null || true
    ip -n "${ns}" rule add from "${tun_ip}/32" lookup "${table_id}"
  else
    ip -n "${ns}" route replace 203.0.113.0/24 dev "${ifname}"
  fi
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
echo "WireTire M05 Full Routes & Data Plane Verification in wiretire-lab"
echo "5-node Raft cluster: relay-a, relay-b, exit-c (relays), exit-a & exit-b (Exits)"
echo "========================================================================"

"${LAB_SH}" up
W="${LAB_DIR}/m05"
OWNER="${W}/owner-admin"
mkdir -p "${W}"

# Start target echo + DNS behind exits (203.0.113.10)
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 \
  --record echo.lab.test=203.0.113.10 \
  --record marker.lab.test=203.0.113.99 >"${LAB_DIR}/logs/dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns.pid"
sleep 0.3

echo "[1/7] Bootstrapping 5-node Raft cluster with integrated dataplane (relays + 2 real AWG Exits)..."
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m05-lab-net" --node-id "relay-a" --label "relay-a" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 >"${LAB_DIR}/logs/m05-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-admin < "${W}/bootstrap.uri" >/dev/null
join_dp_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay"
join_dp_node "${W}" "${OWNER}" "192.0.2.12:7443" wt-exit-c "exit-c" "198.51.100.23" "relay"
join_dp_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit"
join_dp_node "${W}" "${OWNER}" "192.0.2.12:7443" wt-exit-b "exit-b" "198.51.100.22" "exit"
echo "PASS: 5-node cluster (relay-a, relay-b, exit-c, exit-a[Exit], exit-b[Exit]) is UP with 5 Raft voters"

echo ""
echo "[2/7] Testing CRUD (Save/Validate/Rename/Delete), 0-relay direct route, and unauthorized peer drop (T09 / M05.3)..."
if ip netns exec wt-client-a "${CLI_BIN}" route validate --config-dir "${OWNER}" --via relay-a,relay-a --exit exit-a >/dev/null 2>&1; then
  echo "FAIL: cyclic route passed validation!" >&2; exit 1
fi
if ip netns exec wt-client-a "${CLI_BIN}" route validate --config-dir "${OWNER}" --via relay-a,exit-a --exit exit-a >/dev/null 2>&1; then
  echo "FAIL: exit-in-relays passed validation!" >&2; exit 1
fi

# Direct 0-relay route -> exit-a
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id direct-sg --name "Direct-SG" --allow-direct --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${OWNER}" --id direct-sg --name "Direct-SG-Renamed" >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id direct-sg --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id direct-sg --revision 1 >/dev/null

K_DIR="$(${TOOL} genkey)"
K_DIR_PRIV="$(echo "${K_DIR}" | jq -r .private_key)"
K_DIR_PUB="$(echo "${K_DIR}" | jq -r .public_key)"
PROF_DIR="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id direct-sg --slot direct-1 --public-key "${K_DIR_PUB}" --json)"
start_client_from_profile wt-client-a awg0 "${K_DIR_PRIV}" "${PROF_DIR}" "c-direct" >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=m05-direct" | jq -e '.remote_ip == "203.0.113.21" and .marker == "m05-direct"' >/dev/null
stop_pid_file "${LAB_DIR}/pids/c-direct.pid"

# Unauthorized peer MUST fail on ExitA Exit
K_UNAUTH="$(${TOOL} genkey)"
K_UNAUTH_PRIV="$(echo "${K_UNAUTH}" | jq -r .private_key)"
PROF_UNAUTH="$(echo "${PROF_DIR}" | jq '.tunnel_address = "10.99.9.9/32"')"
start_client_from_profile wt-client-a awg0 "${K_UNAUTH_PRIV}" "${PROF_UNAUTH}" "c-unauth" >/dev/null
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=unauth" >/dev/null 2>&1; then
  echo "FAIL: unauthorized peer reached target service!" >&2; exit 1
fi
stop_pid_file "${LAB_DIR}/pids/c-unauth.pid"

# Delete direct-sg route via API
ip netns exec wt-client-a "${CLI_BIN}" route delete --config-dir "${OWNER}" --id direct-sg >/dev/null
if ip netns exec wt-client-a "${CLI_BIN}" routes --config-dir "${OWNER}" | grep "direct-sg" >/dev/null 2>&1; then
  echo "FAIL: deleted route direct-sg still listed!" >&2; exit 1
fi
echo "PASS: Direct 0-relay (203.0.113.21), unauthorized peer blocked, CRUD (save/rename/delete) verified"

echo ""
echo "[3/7] Testing MULTIPLE SIMULTANEOUS ROUTES through ONE entry node (relay-a -> relay-b -> exit-a AND relay-a -> exit-b)..."
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --endpoint 192.0.2.12:7443 --id work-sg --name "Работа" --via relay-a,relay-b --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --endpoint 192.0.2.12:7443 --id work-sg --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --endpoint 192.0.2.12:7443 --id work-sg --revision 1 >/dev/null

ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --id daily-exit-b --name "Повседневный" --via relay-a --exit exit-b >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --id daily-exit-b --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --endpoint 198.51.100.22:7443 --id daily-exit-b --revision 1 >/dev/null

K_WSG="$(${TOOL} genkey)"; K_DNL="$(${TOOL} genkey)"
PROF_WSG="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work-sg --slot wsg --public-key "$(echo "${K_WSG}" | jq -r .public_key)" --json)"
PROF_DNL="$(ip netns exec wt-client-b "${CLI_BIN}" route profile --config-dir "${OWNER}" --id daily-exit-b --slot dnl --public-key "$(echo "${K_DNL}" | jq -r .public_key)" --json)"

EP_WSG="$(echo "${PROF_WSG}" | jq -r .entry_endpoint)"
EP_DNL="$(echo "${PROF_DNL}" | jq -r .entry_endpoint)"
echo "Entry endpoints on relay-a: work-sg=${EP_WSG}, daily-exit-b=${EP_DNL}"
[[ "${EP_WSG}" != "${EP_DNL}" && "${EP_WSG}" == 192.0.2.11:* && "${EP_DNL}" == 192.0.2.11:* ]]

start_client_from_profile wt-client-a awg0 "$(echo "${K_WSG}" | jq -r .private_key)" "${PROF_WSG}" "c-wsg" >/dev/null
start_client_from_profile wt-client-b awg0 "$(echo "${K_DNL}" | jq -r .private_key)" "${PROF_DNL}" "c-dnl" >/dev/null

ip netns exec wt-client-a curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=multi-sg" | jq -e '.remote_ip == "203.0.113.21" and .marker == "multi-sg"' >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=multi-exit-b" | jq -e '.remote_ip == "203.0.113.22" and .marker == "multi-exit-b"' >/dev/null
DNS_RES="$(ip netns exec wt-client-a dig +short +time=3 @203.0.113.10 marker.lab.test A)"
[[ "${DNS_RES}" == "203.0.113.99" ]]
echo "PASS: Two simultaneous routes via relay-a reached SG (203.0.113.21) & EXIT-B (203.0.113.22) + DNS=${DNS_RES}"

stop_pid_file "${LAB_DIR}/pids/c-wsg.pid"
stop_pid_file "${LAB_DIR}/pids/c-dnl.pid"

echo ""
echo "[4/7] Testing TWO DIFFERENT ROUTES FROM THE SAME DEVICE (owner-admin) TO THE SAME EXIT (exit-a)..."
# Route 1: work-sg (relay-a -> relay-b -> exit-a)
# Route 2: work-sg-alt (relay-a -> exit-c -> exit-a)
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id work-sg-alt --name "Работа-EXIT-C" --via relay-a,exit-c --exit exit-a >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work-sg-alt --revision 1 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work-sg-alt --revision 1 >/dev/null

K_S1="$(${TOOL} genkey)"; K_S2="$(${TOOL} genkey)"
P_S1="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work-sg --slot dual-ro --public-key "$(echo "${K_S1}" | jq -r .public_key)" --json)"
P_S2="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work-sg-alt --slot dual-exit-c --public-key "$(echo "${K_S2}" | jq -r .public_key)" --json)"

IP_S1="$(start_client_from_profile wt-client-a awg1 "$(echo "${K_S1}" | jq -r .private_key)" "${P_S1}" "c-dual-1" 101)"
IP_S2="$(start_client_from_profile wt-client-a awg2 "$(echo "${K_S2}" | jq -r .private_key)" "${P_S2}" "c-dual-2" 102)"
echo "Same device (owner-admin) dual tunnels to ExitA Exit: awg1=${IP_S1} via $(echo "${P_S1}" | jq -r .entry_endpoint) (RO), awg2=${IP_S2} via $(echo "${P_S2}" | jq -r .entry_endpoint) (EXIT-C)"
[[ "${IP_S1}" != "${IP_S2}" ]]

# Add accounting rules in wt-wan to prove traffic traverses BOTH RelayB and Germany simultaneously
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.11 -d 192.0.2.12 -p udp -j ACCEPT
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.11 -d 198.51.100.23 -p udp -j ACCEPT

# Send concurrent requests through both interfaces of the SAME device!
ip netns exec wt-client-a curl -fsS --max-time 4 --interface "${IP_S1}" "http://203.0.113.10:8080/echo?marker=same-dev-ro" | jq -e '.remote_ip == "203.0.113.21" and .marker == "same-dev-ro"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 4 --interface "${IP_S2}" "http://203.0.113.10:8080/echo?marker=same-dev-exit-c" | jq -e '.remote_ip == "203.0.113.21" and .marker == "same-dev-exit-c"' >/dev/null

PKTS_RO="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.11" && $9=="192.0.2.12" {print $1; exit}')"
PKTS_EXIT_C="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.11" && $9=="198.51.100.23" {print $1; exit}')"
echo "wt-wan counters: relay-a->relay-b=${PKTS_RO} pkts, relay-a->exit-c=${PKTS_EXIT_C} pkts"
[[ "${PKTS_RO}" -gt 0 && "${PKTS_EXIT_C}" -gt 0 ]]

# Break ONLY relay-b UDP -> awg1 MUST fail while awg2 MUST keep working (zero peer hijacking!)
ip netns exec wt-wan iptables -I FORWARD 1 -d 192.0.2.12 -p udp -j DROP
if ip netns exec wt-client-a curl -fsS --max-time 2 --interface "${IP_S1}" "http://203.0.113.10:8080/echo?marker=ro-broken" >/dev/null 2>&1; then
  echo "FAIL: awg1 (via relay-b) succeeded while relay-b UDP was blocked!" >&2; exit 1
fi
ip netns exec wt-client-a curl -fsS --max-time 4 --interface "${IP_S2}" "http://203.0.113.10:8080/echo?marker=exit-c-still-ok" | jq -e '.remote_ip == "203.0.113.21" and .marker == "exit-c-still-ok"' >/dev/null
ip netns exec wt-wan iptables -F FORWARD
echo "PASS: Same device ran 2 simultaneous routes to same Exit (SG); breaking RO broke only awg1 while awg2 kept working"

stop_pid_file "${LAB_DIR}/pids/c-dual-1.pid"
stop_pid_file "${LAB_DIR}/pids/c-dual-2.pid"
ip -n wt-client-a rule del from "${IP_S1}/32" lookup 101 2>/dev/null || true
ip -n wt-client-a rule del from "${IP_S2}/32" lookup 102 2>/dev/null || true

echo ""
echo "[5/7] Testing intermediate relay change WITHOUT changing Exit + failed Prepare rollback (M05.1 / T10)..."
# work-sg rev 1 = relay-a -> relay-b -> exit-a (active & running)
K_SW="$(${TOOL} genkey)"
P_R1="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work-sg --revision 1 --slot sw1 --public-key "$(echo "${K_SW}" | jq -r .public_key)" --json)"
start_client_from_profile wt-client-a awg0 "$(echo "${K_SW}" | jq -r .private_key)" "${P_R1}" "c-r1" >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=rev1-before" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Save rev 2 changing intermediate relay relay-b -> exit-c, keeping Exit = exit-a!
ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id work-sg --via relay-a,exit-c --exit exit-a >/dev/null

# Inject failure: block control TCP to exit-c (198.51.100.23:7443) so Prepare rev 2 FAILS mid-way!
ip netns exec wt-wan iptables -A FORWARD -p tcp -d 198.51.100.23 --dport 7443 -j DROP
if ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work-sg --revision 2 >/dev/null 2>&1; then
  echo "FAIL: Prepare rev 2 succeeded while intermediate relay 'exit-c' was unreachable!" >&2; exit 1
fi
if ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work-sg --revision 2 >/dev/null 2>&1; then
  echo "FAIL: Publish rev 2 succeeded after failed Prepare!" >&2; exit 1
fi
# Active rev 1 MUST remain completely unaffected!
ip netns exec wt-client-a curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=rev1-unharmed" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Restore control TCP to exit-c -> Prepare & Publish rev 2 succeeds!
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id work-sg --revision 2 >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id work-sg --revision 2 >/dev/null

# Explicit client switch to rev 2 (same Exit exit-a 203.0.113.21, new intermediate relay exit-c!)
stop_pid_file "${LAB_DIR}/pids/c-r1.pid"
P_R2="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id work-sg --revision 2 --slot sw1 --public-key "$(echo "${K_SW}" | jq -r .public_key)" --json)"
[[ "$(echo "${P_R1}" | jq -r .entry_endpoint)" != "$(echo "${P_R2}" | jq -r .entry_endpoint)" ]]
start_client_from_profile wt-client-a awg0 "$(echo "${K_SW}" | jq -r .private_key)" "${P_R2}" "c-r2" >/dev/null

ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.11 -d 198.51.100.23 -p udp -j ACCEPT
ip netns exec wt-client-a curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=rev2-via-exit-c" | jq -e '.remote_ip == "203.0.113.21" and .marker == "rev2-via-exit-c"' >/dev/null
PKTS_SW="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x | awk '$8=="192.0.2.11" && $9=="198.51.100.23" {print $1; exit}')"
[[ "${PKTS_SW}" -gt 0 ]]
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-client-a "${CLI_BIN}" route retire --config-dir "${OWNER}" --id work-sg --revision 1 >/dev/null
echo "PASS: Failed prepare left rev 1 intact; rev 2 switched intermediate relay RO->EXIT-C (pkts=${PKTS_SW}) keeping Exit SG (203.0.113.21)"

echo ""
echo "[6/7] Testing Multi-Exit Device Revocation & Partitioned Exit Non-Resurrection (M05.4 / T11)..."
stop_pid_file "${LAB_DIR}/pids/c-r2.pid"
DEV1="${W}/dev1"; DEV2="${W}/dev2"
enroll_device "${W}" "${OWNER}" "192.0.2.11:7443" owner dev1 "${DEV1}" wt-client-a
enroll_device "${W}" "${OWNER}" "192.0.2.11:7443" owner dev2 "${DEV2}" wt-client-b

K_D1_SG="$(${TOOL} genkey)"; K_D1_EXIT_B="$(${TOOL} genkey)"; K_D2_SG="$(${TOOL} genkey)"
P_D1_SG="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${DEV1}" --id work-sg --slot d1sg --public-key "$(echo "${K_D1_SG}" | jq -r .public_key)" --json)"
P_D1_EXIT_B="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${DEV1}" --id daily-exit-b --slot d1nl --public-key "$(echo "${K_D1_EXIT_B}" | jq -r .public_key)" --json)"
P_D2_SG="$(ip netns exec wt-client-b "${CLI_BIN}" route profile --config-dir "${DEV2}" --id work-sg --slot d2sg --public-key "$(echo "${K_D2_SG}" | jq -r .public_key)" --json)"

IP_D1_SG="$(start_client_from_profile wt-client-a awg1 "$(echo "${K_D1_SG}" | jq -r .private_key)" "${P_D1_SG}" "c-d1-sg" 201)"
IP_D1_EXIT_B="$(start_client_from_profile wt-client-a awg2 "$(echo "${K_D1_EXIT_B}" | jq -r .private_key)" "${P_D1_EXIT_B}" "c-d1-exit-b" 202)"
start_client_from_profile wt-client-b awg0 "$(echo "${K_D2_SG}" | jq -r .private_key)" "${P_D2_SG}" "c-d2-sg" >/dev/null

# Positive control: all 3 tunnels work!
ip netns exec wt-client-a curl -fsS --max-time 4 --interface "${IP_D1_SG}" "http://203.0.113.10:8080/echo?marker=d1-sg-ok" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
ip netns exec wt-client-a curl -fsS --max-time 4 --interface "${IP_D1_EXIT_B}" "http://203.0.113.10:8080/echo?marker=d1-exit-b-ok" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
ip netns exec wt-client-b curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=d2-sg-ok" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Partition EXIT-B (198.51.100.22) on Raft/control TCP BEFORE revoking dev1!
ip netns exec wt-wan iptables -A FORWARD -p tcp -s 198.51.100.22 -j DROP
ip netns exec wt-wan iptables -A FORWARD -p tcp -d 198.51.100.22 -j DROP
sleep 1.0

# Revoke dev1 on majority cluster (4/5 nodes)!
ip netns exec wt-client-a "${CLI_BIN}" device revoke --config-dir "${OWNER}" --device dev1 >/dev/null
sleep 0.5

# On reachable Exit (SG), dev1 MUST be blocked immediately, while dev2 KEEPS WORKING!
if ip netns exec wt-client-a curl -fsS --max-time 2 --interface "${IP_D1_SG}" "http://203.0.113.10:8080/echo?marker=d1-sg-revoked" >/dev/null 2>&1; then
  echo "FAIL: revoked dev1 still passed traffic through ExitA Exit!" >&2; exit 1
fi
ip netns exec wt-client-b curl -fsS --max-time 4 "http://203.0.113.10:8080/echo?marker=d2-still-alive" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Heal EXIT-B partition -> EXIT-B catches up Raft log -> EXIT-B immediately evicts dev1 (no resurrection of revoked access)!
ip netns exec wt-wan iptables -F FORWARD
sleep 2.0
if ip netns exec wt-client-a curl -fsS --max-time 2 --interface "${IP_D1_EXIT_B}" "http://203.0.113.10:8080/echo?marker=d1-exit-b-revoked" >/dev/null 2>&1; then
  echo "FAIL: revoked dev1 still passed traffic through EXIT-B Exit after partition heal!" >&2; exit 1
fi
echo "PASS: dev1 revoked across both SG and lagged/healed EXIT-B Exits while dev2 continued uninterrupted"

stop_pid_file "${LAB_DIR}/pids/c-d1-sg.pid"
stop_pid_file "${LAB_DIR}/pids/c-d1-exit-b.pid"
stop_pid_file "${LAB_DIR}/pids/c-d2-sg.pid"
ip -n wt-client-a rule del from "${IP_D1_SG}/32" lookup 201 2>/dev/null || true
ip -n wt-client-a rule del from "${IP_D1_EXIT_B}/32" lookup 202 2>/dev/null || true

echo ""
echo "[7/7] Testing Control Plane / Data Plane INDEPENDENCE + Autonomous Lease Expiry (M05.2 / T11)..."
# Create user 'shortguest' with a 10s grant to work-sg!
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${OWNER}" --user shortguest --role user >/dev/null
GUEST_SHORT="${W}/shortguest"
enroll_device "${W}" "${OWNER}" "192.0.2.11:7443" shortguest guest-short "${GUEST_SHORT}" wt-client-a
ip netns exec wt-client-a "${CLI_BIN}" route grant --config-dir "${OWNER}" --id work-sg --user shortguest --ttl 10s >/dev/null

K_GS="$(${TOOL} genkey)"
P_GS="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${GUEST_SHORT}" --id work-sg --slot gs1 --public-key "$(echo "${K_GS}" | jq -r .public_key)" --json)"
start_client_from_profile wt-client-a awg0 "$(echo "${K_GS}" | jq -r .private_key)" "${P_GS}" "c-gs" >/dev/null

# Positive control before stopping Control Plane
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=cp-on" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Send SIGUSR1 to ALL 5 server nodes -> STOPS Control Plane (gRPC :7443 + Raft :7444) completely,
# leaving ONLY Data Plane (UDP relays + Exit AWG TUN + autonomous expiry watchdog) alive!
for nid in relay-a relay-b exit-c exit-a exit-b; do
  kill -USR1 "$(cat "${LAB_DIR}/pids/node-${nid}.pid")"
done
sleep 1.0

# Confirm Control Plane API is truly DOWN
if ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER}" >/dev/null 2>&1; then
  echo "FAIL: Control Plane API is still reachable after SIGUSR1!" >&2; exit 1
fi
echo "Confirmed: Control Plane (gRPC + Raft) is completely STOPPED on all 5 nodes"

# Active VPN Data Plane MUST STILL WORK while Control Plane is offline!
ip netns exec wt-client-a curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=cp-off-still-works" | jq -e '.remote_ip == "203.0.113.21" and .marker == "cp-off-still-works"' >/dev/null
echo "PASS: Active AWG VPN Data Plane continues working uninterrupted with Control Plane completely stopped!"

# Wait past the 10s grant lease while Control Plane remains completely offline -> Exit MUST evict peer autonomously!
sleep 10.5
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=after-lease-expired" >/dev/null 2>&1; then
  echo "FAIL: Expired peer still passed traffic after valid_until deadline!" >&2; exit 1
fi
echo "PASS: Exit autonomously evicted expired AWG peer after 10s lease deadline even with Control Plane offline!"

stop_pid_file "${LAB_DIR}/pids/c-gs.pid"

echo ""
echo "=== PASS: ALL M05 Routes & Data Plane Lab Scenarios SUCCEEDED (7/7) ==="
