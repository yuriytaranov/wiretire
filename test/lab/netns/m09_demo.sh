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

# Run the unprivileged WireTire client daemon & CLI as non-root user inside wt-client-a!
CLIENT_USER="${WIRETIR_LAB_USER:-${SUDO_USER:-$(id -un 1000 2>/dev/null || echo nobody)}}"
CLIENT_UID="$(id -u "${CLIENT_USER}")"
CLIENT_GID="$(id -g "${CLIENT_USER}")"
NETNS_RESOLV_DIR="/etc/netns/wt-client-a"
NETNS_RESOLV="${NETNS_RESOLV_DIR}/resolv.conf"
HELPER_SOCK="${LAB_DIR}/m09-demo/syshelper.sock"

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

run_as_client() {
  ip netns exec wt-client-a setpriv --reuid="${CLIENT_UID}" --regid="${CLIENT_GID}" --clear-groups \
    env HOME="${LAB_DIR}/m09-demo/owner" WIRETIR_SYSHELPER_SOCK="${HELPER_SOCK}" "$@"
}

cleanup_on_exit() {
  run_as_client "${CLI_BIN}" disconnect daily --config-dir "${LAB_DIR}/m09-demo/owner" >/dev/null 2>&1 || true
  run_as_client "${CLI_BIN}" daemon stop --config-dir "${LAB_DIR}/m09-demo/owner" >/dev/null 2>&1 || true
  if [[ -f "${LAB_DIR}/pids/syshelper.pid" ]]; then
    kill -TERM "$(cat "${LAB_DIR}/pids/syshelper.pid")" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$(cat "${LAB_DIR}/pids/syshelper.pid")" 2>/dev/null || true
  fi
  rm -rf "${NETNS_RESOLV_DIR}"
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
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7" exit_dns="${8:-203.0.113.10}"
  local ctrl="${node_ip}:7443" raft="${node_ip}:7444"
  local ndir="${work}/node-${node_id}"
  mkdir -p "${ndir}"

  run_as_client "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --kind node --ttl 5m --out "${work}/invites/inv-${node_id}.uri" >/dev/null
  local pend_json enr_id fp
  pend_json="$(ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" --join-prepare-only --json \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/invites/inv-${node_id}.uri")"
  enr_id="$(printf '%s' "${pend_json}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${pend_json}" | jq -r .public_key_fingerprint)"
  run_as_client "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --enable-monitoring --probe-interval 6s --probe-ttl 18s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns "${exit_dns}")
  fi

  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${work}/invites/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m09-demo-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
  wait_tcp "${ns}" "${node_ip}" 7443

  for _ in $(seq 1 60); do
    if run_as_client "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${ctrl}" --json 2>/dev/null \
       | jq -e --arg id "${node_id}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: node ${node_id} did not promote to voter" >&2
  return 1
}

echo "========================================================================"
echo "WireTire M09 T16 Three-Flow Demo (1 System VPN + 2 Independent SOCKS5)"
echo "  Ordinary app (daily, system): relay-a -> exit-b          -> 203.0.113.22 (DNS 203.0.113.11)"
echo "  SOCKS5 127.0.0.1:1081 (work): relay-a -> ro -> sg    -> 203.0.113.21 (DNS 203.0.113.10)"
echo "  SOCKS5 127.0.0.1:1082 (eur):  relay-a -> exit-c          -> 203.0.113.23 (DNS 203.0.113.12)"
echo "  Unprivileged daemon UID=${CLIENT_UID} (${CLIENT_USER}); Helper UID=0"
echo "========================================================================"

# Verify VM's own /etc/resolv.conf symlink BEFORE starting so we prove it is NEVER modified!
[[ -L /etc/resolv.conf ]] || { echo "FAIL: VM /etc/resolv.conf is not a symlink" >&2; exit 1; }
VM_RESOLV_LINK_BEFORE="$(readlink /etc/resolv.conf)"
VM_RESOLV_SHA_BEFORE="$(sha256sum /run/systemd/resolve/stub-resolv.conf | awk '{print $1}')"

"${LAB_SH}" up
W="${LAB_DIR}/m09-demo"
OWNER="${W}/owner"
mkdir -p "${W}" "${OWNER}" "${W}/invites" "${NETNS_RESOLV_DIR}"
chmod 755 "${LAB_DIR}" "${W}"
chown -R "${CLIENT_USER}:" "${OWNER}" "${W}/invites"
# Ensure wt-client-a uses ONLY its isolated per-netns resolv.conf (pointing initially to direct external DNS 10.250.0.1)
cat > "${NETNS_RESOLV}" <<EOF
nameserver 10.250.0.1
EOF
chmod 644 "${NETNS_RESOLV}"

# 1. Start controlled services:
# - Behind Exits (wt-target): HTTP echo on 203.0.113.10:8080 + 3 distinct Exit DNS servers with query logs:
#   SG: 203.0.113.10:53, EXIT-B: 203.0.113.11:53, EXIT-C: 203.0.113.12:53
# - Direct normal WAN service + external DNS on wt-wan (10.250.0.1)
ip -n wt-target addr add 203.0.113.11/24 dev br-egress
ip -n wt-target addr add 203.0.113.12/24 dev br-egress

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id protected-exit.lab.test --request-log "${W}/echo-exit.jsonl" >"${LAB_DIR}/logs/echo-exit.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-exit.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --query-log "${W}/dns-exit-a.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-a.lab.test=203.0.113.10' >"${LAB_DIR}/logs/dns-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-a.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --query-log "${W}/dns-exit-b.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' >"${LAB_DIR}/logs/dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-b.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.12:53 --query-log "${W}/dns-exit-c.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-c.lab.test=203.0.113.10' >"${LAB_DIR}/logs/dns-exit-c.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-c.pid"

ip netns exec wt-wan "${TOOL}" echo --listen 10.250.0.1:8090 --id normal-wan.lab.test --request-log "${W}/echo-direct.jsonl" >"${LAB_DIR}/logs/echo-direct.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-direct.pid"
ip netns exec wt-wan "${TOOL}" dns --listen 10.250.0.1:53 --query-log "${W}/dns-ext.jsonl" \
  --record '*.direct.lab.test=10.250.0.1' --record direct.lab.test=10.250.0.1 >"${LAB_DIR}/logs/dns-ext.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-ext.pid"
sleep 0.3

# Start 5-node cluster: relay-a (entry relay), relay-b (relay), exit-a (Exit), exit-b (Exit), exit-c (Exit!)
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m09-demo-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
chmod 644 "${W}/bootstrap.uri"
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >"${LAB_DIR}/logs/m09-demo-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

run_as_client "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device m09-linux < "${W}/bootstrap.uri" >/dev/null
join_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay"
join_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10"
join_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-b "exit-b" "198.51.100.22" "exit" "203.0.113.11"
join_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-exit-c "exit-c" "198.51.100.23" "exit" "203.0.113.12"

# Create, prepare, publish 3 routes:
for spec in \
  "daily:Узел D:relay-a:exit-b" \
  "work:Работа:relay-a,relay-b:exit-a" \
  "reserve:Узел E:relay-a:exit-c"; do
  IFS=: read -r rid rname rvia rexit <<< "${spec}"
  run_as_client "${CLI_BIN}" route create "${rid}" --config-dir "${OWNER}" --name "${rname}" --via "${rvia}" --exit "${rexit}" >/dev/null
  run_as_client "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id "${rid}" --revision 1 >/dev/null
  run_as_client "${CLI_BIN}" route publish --config-dir "${OWNER}" --id "${rid}" --revision 1 >/dev/null
done

# Start privileged wiretire-syshelper inside wt-client-a (root, allowing ONLY CLIENT_UID and ONLY entry 192.0.2.11!)
# Manage ONLY the isolated per-netns resolver file /etc/netns/wt-client-a/resolv.conf (never the VM's /etc/resolv.conf!).
ip netns exec wt-client-a "${HELPER_BIN}" \
  --socket "${HELPER_SOCK}" \
  --allowed-uid "${CLIENT_UID}" \
  --resolv-conf "${NETNS_RESOLV}" \
  --state-file "${W}/syshelper.state.json" \
  --allowed-entries 192.0.2.11 >"${LAB_DIR}/logs/syshelper.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/syshelper.pid"
for _ in $(seq 1 40); do [[ -S "${HELPER_SOCK}" ]] && break; sleep 0.1; done
[[ -S "${HELPER_SOCK}" ]]

# Add wt-wan packet counters for all 5 nodes from client NAT IP 192.0.2.100 (proves ONLY relay-a receives client traffic!)
ip netns exec wt-wan iptables -F FORWARD
for pair in "192.0.2.11:relay-a" "192.0.2.12:relay-b" "198.51.100.21:exit-a" "198.51.100.22:exit-b" "198.51.100.23:exit-c"; do
  IFS=: read -r nip nname <<< "${pair}"
  ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d "${nip}" -j ACCEPT
done

echo "[1/5] Step 1: System VPN OFF -> verify direct path, start SOCKS5 1081 & 1082, then start System VPN daily..."
run_as_client curl -fsS --max-time 3 "http://pre-direct.direct.lab.test:8090/echo?marker=step1-direct" \
  | jq -e '.remote_ip == "192.0.2.100" and .service_id == "normal-wan.lab.test"' >/dev/null

# Start long-lived unprivileged daemon explicitly with --allowed-entries 192.0.2.11
run_as_client "${CLI_BIN}" daemon --config-dir "${OWNER}" --allowed-entries 192.0.2.11 --sys-helper-socket "${HELPER_SOCK}" >"${LAB_DIR}/logs/m09-daemon.log" 2>&1 &
DAEMON_PID=$!
echo "${DAEMON_PID}" > "${LAB_DIR}/pids/m09-daemon.pid"
for _ in $(seq 1 40); do
  if run_as_client "${CLI_BIN}" status --config-dir "${OWNER}" --json >/dev/null 2>&1; then break; fi
  sleep 0.2
done

# Start both SOCKS5 while System VPN is OFF
run_as_client "${CLI_BIN}" connect work --config-dir "${OWNER}" --socks 1081 --allowed-entries 192.0.2.11 >/dev/null
run_as_client "${CLI_BIN}" connect reserve --config-dir "${OWNER}" --socks 1082 --allowed-entries 192.0.2.11 >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://s1.exit-a.lab.test:8080/echo?marker=s1-sg" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://s1.exit-c.lab.test:8080/echo?marker=s1-exit-c" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null

# Now start System VPN `daily` while both SOCKS5 are running!
run_as_client "${CLI_BIN}" connect daily --config-dir "${OWNER}" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=verify-daily" \
  --verify-dns "verify.exit-b.lab.test" >/dev/null

ST1="$(run_as_client "${CLI_BIN}" status --config-dir "${OWNER}" --json)"
echo "${ST1}" | jq -e '
  .kill_switch_active == true and
  .system_vpn_route_id == "daily" and
  (.routes[] | select(.route_id=="daily") | .mode=="system" and .actual_state=="connected" and .system_tun=="wt0") and
  (.routes[] | select(.route_id=="work") | .mode=="socks5" and .socks_port==1081 and .actual_state=="connected") and
  (.routes[] | select(.route_id=="reserve") | .mode=="socks5" and .socks_port==1082 and .actual_state=="connected")
' >/dev/null
echo "PASS [Step 1]: Direct path verified, SOCKS5 1081/1082 started, System VPN daily (wt0) activated alongside both proxies"

echo "[2/5] Step 2: Three parallel flows (IP + unique DNS names) + non-nesting & entry-only proof..."
EXT_DNS_BEFORE="$(wc -l < "${W}/dns-ext.jsonl" 2>/dev/null || echo 0)"
# Run 3 parallel flows simultaneously (both IP and unique domain names!)
(
  run_as_client curl -fsS --max-time 5 "http://203.0.113.10:8080/echo?marker=par-exit-b-ip" | jq -e '.remote_ip == "203.0.113.22" and .marker == "par-exit-b-ip"' >/dev/null
  run_as_client curl -fsS --max-time 5 "http://flow-exit-b-01.exit-b.lab.test:8080/echo?marker=par-exit-b-dns" | jq -e '.remote_ip == "203.0.113.22" and .marker == "par-exit-b-dns"' >/dev/null
) & P1=$!
(
  run_as_client curl -fsS --max-time 5 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=par-sg-ip" | jq -e '.remote_ip == "203.0.113.21" and .marker == "par-sg-ip"' >/dev/null
  run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://flow-sg-01.exit-a.lab.test:8080/echo?marker=par-sg-dns" | jq -e '.remote_ip == "203.0.113.21" and .marker == "par-sg-dns"' >/dev/null
) & P2=$!
(
  run_as_client curl -fsS --max-time 5 --socks5 127.0.0.1:1082 "http://203.0.113.10:8080/echo?marker=par-exit-c-ip" | jq -e '.remote_ip == "203.0.113.23" and .marker == "par-exit-c-ip"' >/dev/null
  run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://flow-exit-c-01.exit-c.lab.test:8080/echo?marker=par-exit-c-dns" | jq -e '.remote_ip == "203.0.113.23" and .marker == "par-exit-c-dns"' >/dev/null
) & P3=$!
wait "${P1}" "${P2}" "${P3}"

# Verify each unique domain was resolved ONLY at its own Exit DNS, and ZERO external DNS queries occurred!
grep -q '"flow-exit-b-01.exit-b.lab.test"' "${W}/dns-exit-b.jsonl"
grep -q '"flow-sg-01.exit-a.lab.test"' "${W}/dns-exit-a.jsonl"
grep -q '"flow-exit-c-01.exit-c.lab.test"' "${W}/dns-exit-c.jsonl"
EXT_DNS_AFTER="$(wc -l < "${W}/dns-ext.jsonl" 2>/dev/null || echo 0)"
[[ "${EXT_DNS_AFTER}" -eq "${EXT_DNS_BEFORE}" ]]

# Verify non-nesting: correlate outer UDP ports and measure wt0 vs eth0 packets during pure SOCKS5 burst!
PORT_DAILY="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="daily") | .outer_local_udp_port')"
PORT_WORK="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="work") | .outer_local_udp_port')"
PORT_EUR="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="reserve") | .outer_local_udp_port')"
EP_DAILY="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="daily") | .entry_endpoint')"
EP_WORK="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="work") | .entry_endpoint')"
EP_EUR="$(echo "${ST1}" | jq -r '.routes[] | select(.route_id=="reserve") | .entry_endpoint')"
echo "Outer UDP sockets (all -> relay-a 192.0.2.11): daily=:${PORT_DAILY}->${EP_DAILY}, work=:${PORT_WORK}->${EP_WORK}, reserve=:${PORT_EUR}->${EP_EUR}"
[[ "${PORT_DAILY}" != "${PORT_WORK}" && "${PORT_WORK}" != "${PORT_EUR}" && "${PORT_DAILY}" != "${PORT_EUR}" ]]

WT0_TX_BEFORE="$(ip -n wt-client-a -s link show wt0 | awk '/TX:/{getline; print $2}')"
ETH0_TX_BEFORE="$(ip -n wt-client-a -s link show eth0 | awk '/TX:/{getline; print $2}')"
for i in $(seq 1 15); do
  run_as_client curl -fsS --max-time 4 --socks5 127.0.0.1:1081 "http://203.0.113.10:8080/echo?marker=nonest-sg-${i}" >/dev/null
  run_as_client curl -fsS --max-time 4 --socks5 127.0.0.1:1082 "http://203.0.113.10:8080/echo?marker=nonest-exit-c-${i}" >/dev/null
done
WT0_TX_AFTER="$(ip -n wt-client-a -s link show wt0 | awk '/TX:/{getline; print $2}')"
ETH0_TX_AFTER="$(ip -n wt-client-a -s link show eth0 | awk '/TX:/{getline; print $2}')"
WT0_DELTA=$((WT0_TX_AFTER - WT0_TX_BEFORE))
ETH0_DELTA=$((ETH0_TX_AFTER - ETH0_TX_BEFORE))
echo "During 30 pure SOCKS5 requests: wt0_tx_pkts_delta=${WT0_DELTA}, eth0_tx_pkts_delta=${ETH0_DELTA}"
# 30 TCP HTTP requests generate >150 outer AWG UDP packets on eth0, while wt0 sees only background health/keepalive (<20 pkts)!
[[ "${ETH0_DELTA}" -gt 80 && "${WT0_DELTA}" -lt 25 ]]

# Check wt-wan entry-only counters from client 192.0.2.100:
WAN_COUNTERS="$(ip netns exec wt-wan iptables -L FORWARD -v -n -x)"
C_SG_ENTRY="$(echo "${WAN_COUNTERS}" | awk '$9=="192.0.2.11"{print $1; exit}')"
C_RO="$(echo "${WAN_COUNTERS}" | awk '$9=="192.0.2.12"{print $1; exit}')"
C_SG="$(echo "${WAN_COUNTERS}" | awk '$9=="198.51.100.21"{print $1; exit}')"
C_EXIT_B="$(echo "${WAN_COUNTERS}" | awk '$9=="198.51.100.22"{print $1; exit}')"
C_EXIT_C="$(echo "${WAN_COUNTERS}" | awk '$9=="198.51.100.23"{print $1; exit}')"
echo "wt-wan packets from client 192.0.2.100 -> relay-a=${C_SG_ENTRY}, relay-b=${C_RO}, exit-a=${C_SG}, exit-b=${C_EXIT_B}, exit-c=${C_EXIT_C}"
[[ "${C_SG_ENTRY}" -gt 0 && "${C_RO}" -eq 0 && "${C_SG}" -eq 0 && "${C_EXIT_B}" -eq 0 && "${C_EXIT_C}" -eq 0 ]]
echo "PASS [Step 2]: 3 parallel flows verified (EXIT-B=203.0.113.22, SG=203.0.113.21, EXIT-C=203.0.113.23), exit-isolated DNS, non-nested SOCKS5, entry-only relay-a"

echo "[3/5] Step 3: Stop RelayB -> ONLY 1081 fails (stays bound, no spill), daily & 1082 unaffected, then recover..."
kill -TERM "$(cat "${LAB_DIR}/pids/node-relay-b.pid")"
sleep 1.0
ip netns exec wt-client-a ss -tln | grep -q '127.0.0.1:1081'
if run_as_client curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1081 "http://ro-down.exit-a.lab.test:8080/echo?marker=ro-down" >/dev/null 2>&1; then
  echo "FAIL: 1081 succeeded while RelayB was stopped!" >&2; exit 1
fi
run_as_client curl -fsS --max-time 5 "http://ro-down-ok.exit-b.lab.test:8080/echo?marker=exit-b-ok" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://ro-down-ok.exit-c.lab.test:8080/echo?marker=exit-c-ok" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null

# Restart RelayB and verify 1081 recovers on SAME port without recreating daemon/network!
ip netns exec wt-relay-b "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 \
  --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.12 --enable-monitoring >>"${LAB_DIR}/logs/m09-demo-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
wait_tcp wt-relay-b 192.0.2.12 7443
RO_BACK=0
for _ in $(seq 1 25); do
  if run_as_client curl -fsS --max-time 3 --socks5-hostname 127.0.0.1:1081 "http://ro-back.exit-a.lab.test:8080/echo?marker=ro-back" 2>/dev/null \
     | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1; then
    RO_BACK=1; break
  fi
  sleep 1
done
[[ "${RO_BACK}" -eq 1 ]]
echo "PASS [Step 3]: RelayB outage isolated to 1081, daily (EXIT-B) & 1082 (EXIT-C) uninterrupted, 1081 recovered"

echo "[4/5] Step 4: Stop EXIT-B Exit -> ordinary app blocked with 0 direct leaks, BOTH SOCKS5 keep working, recover EXIT-B, disconnect daily..."
DIRECT_HITS_BEFORE="$(wc -l < "${W}/echo-direct.jsonl" 2>/dev/null || echo 0)"
kill -TERM "$(cat "${LAB_DIR}/pids/node-exit-b.pid")"
sleep 1.0
# Ordinary app MUST lose access to Exit target AND MUST NOT leak to direct WAN service!
if run_as_client curl -fsS --max-time 3 "http://203.0.113.10:8080/echo?marker=exit-b-down-exit" >/dev/null 2>&1; then
  echo "FAIL: ordinary app reached Exit target while EXIT-B Exit was stopped!" >&2; exit 1
fi
if run_as_client curl -fsS --max-time 3 "http://10.250.0.1:8090/echo?marker=exit-b-down-direct-leak" >/dev/null 2>&1; then
  echo "FAIL: ordinary app leaked directly to WAN while EXIT-B Exit was stopped!" >&2; exit 1
fi
DIRECT_HITS_AFTER="$(wc -l < "${W}/echo-direct.jsonl" 2>/dev/null || echo 0)"
[[ "${DIRECT_HITS_AFTER}" -eq "${DIRECT_HITS_BEFORE}" ]]

# BOTH SOCKS5 MUST continue working uninterrupted while System VPN Exit is down!
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://exit-b-down.exit-a.lab.test:8080/echo?marker=sg-while-exit-b-down" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://exit-b-down.exit-c.lab.test:8080/echo?marker=de-while-exit-b-down" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null

# Bring EXIT-B Exit back -> verify daily recovers automatically on same pinned path!
ip netns exec wt-exit-b "${SERVER_BIN}" \
  --data-dir "${W}/node-exit-b" --listen 198.51.100.22:7443 \
  --raft-listen 198.51.100.22:7444 --raft-addr 198.51.100.22:7444 \
  --enable-dataplane --relay-bind-ip 198.51.100.22 --enable-monitoring \
  --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.11 \
  >>"${LAB_DIR}/logs/m09-demo-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-b.pid"
wait_tcp wt-exit-b 198.51.100.22 7443
EXIT_B_BACK=0
for _ in $(seq 1 30); do
  if run_as_client curl -fsS --max-time 3 "http://exit-b-back.exit-b.lab.test:8080/echo?marker=exit-b-back" 2>/dev/null \
     | jq -e '.remote_ip == "203.0.113.22"' >/dev/null 2>&1; then
    EXIT_B_BACK=1; break
  fi
  sleep 1
done
[[ "${EXIT_B_BACK}" -eq 1 ]]

# Explicitly disconnect daily -> ordinary app returns to direct path, BOTH SOCKS5 stay alive on 1081 & 1082!
run_as_client "${CLI_BIN}" disconnect daily --config-dir "${OWNER}" >/dev/null
run_as_client curl -fsS --max-time 3 "http://post-disc.direct.lab.test:8090/echo?marker=post-disc-direct" \
  | jq -e '.remote_ip == "192.0.2.100" and .service_id == "normal-wan.lab.test"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://post-disc.exit-a.lab.test:8080/echo?marker=post-disc-sg" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://post-disc.exit-c.lab.test:8080/echo?marker=post-disc-exit-c" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null
echo "PASS [Step 4]: EXIT-B Exit outage blocked ordinary app (0 leaks) while 1081 & 1082 lived; explicit disconnect restored direct path & kept 1081/1082 alive"

echo "[5/5] Step 5: Reverse startup order (System VPN daily FIRST, then SOCKS5 1081 & 1082)..."
run_as_client "${CLI_BIN}" disconnect work --config-dir "${OWNER}" >/dev/null
run_as_client "${CLI_BIN}" disconnect reserve --config-dir "${OWNER}" >/dev/null
sleep 0.3
run_as_client "${CLI_BIN}" connect daily --config-dir "${OWNER}" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=rev-daily" \
  --verify-dns "rev.exit-b.lab.test" >/dev/null
run_as_client "${CLI_BIN}" connect work --config-dir "${OWNER}" --socks 1081 >/dev/null
run_as_client "${CLI_BIN}" connect reserve --config-dir "${OWNER}" --socks 1082 >/dev/null

run_as_client curl -fsS --max-time 5 "http://rev-check.exit-b.lab.test:8080/echo?marker=rev-exit-b" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1081 "http://rev-check.exit-a.lab.test:8080/echo?marker=rev-sg" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null
run_as_client curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:1082 "http://rev-check.exit-c.lab.test:8080/echo?marker=rev-exit-c" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null

run_as_client "${CLI_BIN}" disconnect daily --config-dir "${OWNER}" >/dev/null
run_as_client "${CLI_BIN}" disconnect work --config-dir "${OWNER}" >/dev/null
run_as_client "${CLI_BIN}" disconnect reserve --config-dir "${OWNER}" >/dev/null

# Verify host VM's /etc/resolv.conf symlink and stub-resolv.conf were NEVER modified!
[[ -L /etc/resolv.conf ]]
[[ "$(readlink /etc/resolv.conf)" == "${VM_RESOLV_LINK_BEFORE}" ]]
[[ "$(sha256sum /run/systemd/resolve/stub-resolv.conf | awk '{print $1}')" == "${VM_RESOLV_SHA_BEFORE}" ]]
echo "PASS [Step 5]: Reverse startup order (VPN -> SOCKS5) succeeded; VM /etc/resolv.conf symlink & stub untouched"
echo ""
echo "=== PASS: ALL M09 T16 Three-Flow Demo Scenarios SUCCEEDED (5/5) ==="
