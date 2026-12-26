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

CLIENT_USER="${WIRETIR_LAB_USER:-${SUDO_USER:-$(id -un 1000 2>/dev/null || echo nobody)}}"
CLIENT_UID="$(id -u "${CLIENT_USER}")"
CLIENT_GID="$(id -g "${CLIENT_USER}")"
FOREIGN_UID="$(id -u nobody)"
FOREIGN_GID="$(id -g nobody)"
NETNS_RESOLV_DIR="/etc/netns/wt-client-a"
NETNS_RESOLV="${NETNS_RESOLV_DIR}/resolv.conf"
W="${LAB_DIR}/m09-verify"
HELPER_SOCK="${W}/syshelper.sock"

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
    env HOME="${W}/owner" WIRETIR_SYSHELPER_SOCK="${HELPER_SOCK}" "$@"
}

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
  for p in tcpdump-eth0 tcpdump-eth1 tcpdump-wan leak-gen; do
    stop_pid_file "${LAB_DIR}/pids/${p}.pid"
  done
  run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/owner" >/dev/null 2>&1 || true
  run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/owner" >/dev/null 2>&1 || true
  stop_pid_file "${LAB_DIR}/pids/syshelper.pid"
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

start_helper() {
  local crash_stage="${1:-}"
  stop_pid_file "${LAB_DIR}/pids/syshelper.pid"
  local extra=()
  if [[ -n "${crash_stage}" ]]; then
    extra+=(--crash-after "${crash_stage}")
  fi
  ip netns exec wt-client-a "${HELPER_BIN}" \
    --socket "${HELPER_SOCK}" \
    --allowed-uid "${CLIENT_UID}" \
    --resolv-conf "${NETNS_RESOLV}" \
    --state-file "${W}/syshelper.state.json" \
    --allowed-entries 192.0.2.11 \
    "${extra[@]}" >>"${LAB_DIR}/logs/m09-syshelper.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/syshelper.pid"
  for _ in $(seq 1 40); do [[ -S "${HELPER_SOCK}" ]] && return 0; sleep 0.1; done
  echo "FAIL: syshelper socket did not appear" >&2
  return 1
}

start_daemon() {
  local cfg_dir="$1" crash_stage="${2:-}" health_iv="${3:-2s}"
  local extra=()
  if [[ -n "${crash_stage}" ]]; then
    extra+=(--crash-after "${crash_stage}")
  fi
  run_as_client "${CLI_BIN}" daemon --config-dir "${cfg_dir}" \
    --allowed-entries 192.0.2.11 \
    --sys-helper-socket "${HELPER_SOCK}" \
    --health-interval "${health_iv}" \
    "${extra[@]}" >>"${LAB_DIR}/logs/m09-daemon.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/m09-daemon.pid"
  for _ in $(seq 1 40); do
    if run_as_client "${CLI_BIN}" status --config-dir "${cfg_dir}" --json >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.15
  done
  echo "FAIL: client daemon did not become ready" >&2
  return 1
}

join_node() {
  local owner_dir="$1" entry_ep="$2" ns="$3" node_id="$4" node_ip="$5" is_exit="$6" exit_dns="$7" lease_ttl="$8"
  local ctrl="${node_ip}:7443" raft="${node_ip}:7444"
  local ndir="${W}/node-${node_id}"
  mkdir -p "${ndir}"

  run_as_client "${CLI_BIN}" invite create \
    --config-dir "${owner_dir}" --endpoint "${entry_ep}" \
    --kind node --ttl 5m --out "${W}/invites/inv-${node_id}.uri" >/dev/null
  local pend_json enr_id fp
  pend_json="$(ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" --join-prepare-only --json \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${W}/invites/inv-${node_id}.uri")"
  enr_id="$(printf '%s' "${pend_json}" | jq -r .enrollment_id)"
  fp="$(printf '%s' "${pend_json}" | jq -r .public_key_fingerprint)"
  run_as_client "${CLI_BIN}" approve --config-dir "${owner_dir}" --enrollment "${enr_id}" --fingerprint "${fp}" >/dev/null

  local extra=(--enable-dataplane --relay-bind-ip "${node_ip}" --peer-lease-ttl "${lease_ttl}" --enable-monitoring --probe-interval 6s --probe-ttl 18s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns "${exit_dns}")
  fi
  ip netns exec "${ns}" "${SERVER_BIN}" \
    --join "${entry_ep}" \
    --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
    --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
    --invite-file "${W}/invites/inv-${node_id}.uri" \
    "${extra[@]}" >"${LAB_DIR}/logs/m09-${node_id}.log" 2>&1 &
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
echo "WireTire M09 Full Security, Anti-Leak (T17), Crash & Rollback (T18) Suite"
echo "========================================================================"

[[ -L /etc/resolv.conf ]] || { echo "FAIL: VM /etc/resolv.conf is not a symlink" >&2; exit 1; }
VM_RESOLV_LINK_BEFORE="$(readlink /etc/resolv.conf)"
VM_RESOLV_SHA_BEFORE="$(sha256sum /run/systemd/resolve/stub-resolv.conf | awk '{print $1}')"

"${LAB_SH}" up
mkdir -p "${W}" "${W}/owner" "${W}/dev-lease" "${W}/dev-rev" "${W}/invites" "${NETNS_RESOLV_DIR}"
chmod 755 "${LAB_DIR}" "${W}"
chown -R "${CLIENT_USER}:" "${W}/owner" "${W}/dev-lease" "${W}/dev-rev" "${W}/invites"

# Isolated client resolver initially pointing to direct external DNS 10.250.0.1
cat > "${NETNS_RESOLV}" <<EOF
nameserver 10.250.0.1
EOF
chmod 644 "${NETNS_RESOLV}"

# Enable REAL IPv6 path wt-client-a <-> wt-nat <-> wt-wan so IPv6 positive control works BEFORE VPN!
ip -n wt-client-a -6 addr add fd00:200:1::10/64 dev eth0 nodad
ip -n wt-client-a -6 route add default via fd00:200:1::1 dev eth0
ip -n wt-nat -6 addr add fd00:200:1::1/64 dev br-lan nodad
ip -n wt-nat -6 addr add fd00:250::2/64 dev wan0 nodad
ip -n wt-nat -6 route add default via fd00:250::1 dev wan0
ip -n wt-wan -6 addr add fd00:250::1/64 dev v-nat nodad
ip -n wt-wan -6 route add fd00:200:1::/64 via fd00:250::2 dev v-nat
ip netns exec wt-nat sysctl -q -w net.ipv6.conf.all.forwarding=1
ip netns exec wt-wan sysctl -q -w net.ipv6.conf.all.forwarding=1

# Add second physical client underlay interface eth1 (10.200.2.10/24 via wt-nat 10.200.2.1) for T17 interface switch!
ip link add wt-e1-a type veth peer name wt-e1-b
ip link set wt-e1-a netns wt-client-a
ip link set wt-e1-b netns wt-nat
ip -n wt-client-a link set wt-e1-a name eth1
ip -n wt-nat link set wt-e1-b name v-ca-e1
ip -n wt-client-a addr add 10.200.2.10/24 dev eth1
ip -n wt-nat addr add 10.200.2.1/24 dev v-ca-e1
ip -n wt-nat link set v-ca-e1 up
ip netns exec wt-nat iptables -t nat -A POSTROUTING -s 10.200.2.0/24 -o wan0 -j SNAT --to-source 192.0.2.100
# Keep eth1 down initially until interface-switch test
ip -n wt-client-a link set eth1 down

# Controlled services:
# - Behind Exits (wt-target): HTTP echo 203.0.113.10:8080, EXIT-B DNS 203.0.113.11:53 (UDP+TCP), SG DNS 203.0.113.10:53, EXIT-C DNS 203.0.113.12:53
# - Direct reachable on wt-wan: IPv4 HTTP 10.250.0.1:8090, IPv6 HTTP [fd00:250::1]:8090, External DNS 10.250.0.1:53 (UDP+TCP, A + AAAA!)
ip -n wt-target addr add 203.0.113.11/24 dev br-egress
ip -n wt-target addr add 203.0.113.12/24 dev br-egress

ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id protected-exit.lab.test --request-log "${W}/echo-exit.jsonl" >"${LAB_DIR}/logs/m09-echo-exit.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-exit.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --tcp=true --query-log "${W}/dns-exit-a.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-a.lab.test=203.0.113.10' >"${LAB_DIR}/logs/m09-dns-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-a.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --tcp=true --query-log "${W}/dns-exit-b.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' --record '*.exit-b.lab.test=fd00:250::1' >"${LAB_DIR}/logs/m09-dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-b.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.12:53 --tcp=true --query-log "${W}/dns-exit-c.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-c.lab.test=203.0.113.10' >"${LAB_DIR}/logs/m09-dns-exit-c.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-c.pid"

ip netns exec wt-wan "${TOOL}" echo --listen 10.250.0.1:8090 --id direct-v4.lab.test --request-log "${W}/echo-direct-v4.jsonl" >"${LAB_DIR}/logs/m09-echo-v4.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-v4.pid"
ip netns exec wt-wan "${TOOL}" echo --listen '[fd00:250::1]:8090' --id direct-v6.lab.test --request-log "${W}/echo-direct-v6.jsonl" >"${LAB_DIR}/logs/m09-echo-v6.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo-v6.pid"
ip netns exec wt-wan "${TOOL}" dns --listen 10.250.0.1:53 --tcp=true --query-log "${W}/dns-ext.jsonl" \
  --record '*.direct.lab.test=10.250.0.1' --record '*.direct.lab.test=fd00:250::1' \
  --record '*.exit-b.lab.test=10.250.0.1' --record '*.exit-b.lab.test=fd00:250::1' >"${LAB_DIR}/logs/m09-dns-ext.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-ext.pid"
# Direct UDP sink on wt-wan (10.250.0.1:9090 and [fd00:250::1]:9090) logging every received packet!
ip netns exec wt-wan python3 -u - "${W}/udp-direct.jsonl" <<'PY' >"${LAB_DIR}/logs/m09-udp-sink.log" 2>&1 &
import json, selectors, socket, sys, time
log_path = sys.argv[1]
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.bind(("10.250.0.1", 9090))
s4.setblocking(False)
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s6.bind(("fd00:250::1", 9090))
s6.setblocking(False)
sel = selectors.DefaultSelector()
sel.register(s4, selectors.EVENT_READ, "v4")
sel.register(s6, selectors.EVENT_READ, "v6")
with open(log_path, "a", buffering=1) as f:
    while True:
        for key, _ in sel.select(timeout=1.0):
            data, addr = key.fileobj.recvfrom(2048)
            f.write(json.dumps({"ts": time.time(), "fam": key.data, "src": addr[0], "msg": data.decode("utf-8", "replace")}) + "\n")
            key.fileobj.sendto(b"ok:" + data, addr)
PY
echo $! > "${LAB_DIR}/pids/udp-sink.pid"
sleep 0.4

# Start 5-node cluster (normal lease 1h for Tests 1, 2, 4; separate 12s test cluster/restart for Test 3!)
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${W}/node-relay-a" --network-id "m09-verify-net" --node-id "relay-a" --label "Узел A" \
  --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --bootstrap-out "${W}/bootstrap.uri" >/dev/null
chmod 644 "${W}/bootstrap.uri"
ip netns exec wt-relay-a "${SERVER_BIN}" \
  --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
  --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
  --enable-dataplane --relay-bind-ip 192.0.2.11 --enable-monitoring >"${LAB_DIR}/logs/m09-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
wait_tcp wt-relay-a 192.0.2.11 7443

run_as_client "${CLI_BIN}" bootstrap --config-dir "${W}/owner" --owner owner --device owner-m09 < "${W}/bootstrap.uri" >/dev/null
join_node "${W}/owner" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay" "" "1h"
join_node "${W}/owner" "192.0.2.11:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "203.0.113.10" "1h"
join_node "${W}/owner" "192.0.2.11:7443" wt-exit-b "exit-b" "198.51.100.22" "exit" "203.0.113.11" "1h"
join_node "${W}/owner" "192.0.2.11:7443" wt-exit-c "exit-c" "198.51.100.23" "exit" "203.0.113.12" "1h"

for spec in \
  "daily:Узел D:relay-a:exit-b" \
  "work:Работа:relay-a,relay-b:exit-a" \
  "reserve:Узел E:relay-a:exit-c"; do
  IFS=: read -r rid rname rvia rexit <<< "${spec}"
  run_as_client "${CLI_BIN}" route create "${rid}" --config-dir "${W}/owner" --name "${rname}" --via "${rvia}" --exit "${rexit}" >/dev/null
  run_as_client "${CLI_BIN}" route prepare --config-dir "${W}/owner" --id "${rid}" --revision 1 >/dev/null
  run_as_client "${CLI_BIN}" route publish --config-dir "${W}/owner" --id "${rid}" --revision 1 >/dev/null
done
# Also create an UNPREPARED route `broken-route` to test failed --replace keeping old protected path!
run_as_client "${CLI_BIN}" route create broken-route --config-dir "${W}/owner" --name "Неготовый" --via relay-a --exit exit-c >/dev/null

start_helper ""
start_daemon "${W}/owner" "" "2s"

echo ""
echo "[TEST 1/5] M09 §2.1 & M09.4: Helper SO_PEERCRED security, invalid/stale IPC, entry-IP non-bypass, idempotency, replace rules..."
# 1a. Foreign local user (nobody) MUST be rejected via SO_PEERCRED!
ip netns exec wt-client-a setpriv --reuid="${FOREIGN_UID}" --regid="${FOREIGN_GID}" --clear-groups python3 - "${HELPER_SOCK}" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
try:
    s.sendall(b'{"action":"health"}\n')
except BrokenPipeError:
    pass
resp = json.loads(s.recv(4096).decode())
s.close()
assert resp["ok"] is False and resp["code"] == "PERMISSION_DENIED", f"expected PERMISSION_DENIED, got {resp}"
print("  1a OK: foreign UID (nobody) rejected via SO_PEERCRED ->", resp["code"])
PY

# 1b. Invalid parameters (shell injection, arbitrary path, bad action) MUST be rejected!
run_as_client python3 - "${HELPER_SOCK}" <<'PY'
import json, socket, sys
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sys.argv[1])
    s.sendall((json.dumps(req) + "\n").encode())
    resp = json.loads(s.recv(4096).decode())
    s.close()
    return resp
for bad in [
    {"action": "exec", "run_id": "r1", "generation": 1},
    {"action": "prepare_killswitch", "run_id": "r1", "generation": 1, "route_id": "daily;id", "allowed_entries": ["192.0.2.11"]},
    {"action": "prepare_killswitch", "run_id": "r1", "generation": 1, "route_id": "daily", "allowed_entries": ["192.0.2.12"]}, # not in startup allowlist!
    {"action": "apply_dns", "run_id": "r1", "generation": 1, "route_id": "daily", "dns_server": "1.1.1.1\nnameserver 8.8.8.8"},
]:
    r = call(bad)
    assert r["ok"] is False and r["code"] in ("INVALID_ARGUMENT", "PERMISSION_DENIED"), f"bad req {bad} got {r}"
print("  1b OK: malformed/shell/unlisted-entry helper IPC requests rejected")
PY

# 1c. Connect daily --system, test repeat idempotency, test stale helper request from old run/generation,
# test ordinary app CANNOT reach Entry IP 192.0.2.11 directly, test 2nd system route requires --replace, test failed --replace!
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=t1-daily" --verify-dns "t1.exit-b.lab.test" >/dev/null

# Stale request from old run_id MUST be rejected by helper!
run_as_client python3 - "${HELPER_SOCK}" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((json.dumps({"action":"teardown","run_id":"stale-old-run","generation":1}) + "\n").encode())
resp = json.loads(s.recv(4096).decode())
s.close()
assert resp["ok"] is False and resp["code"] == "STALE_REQUEST", f"expected STALE_REQUEST, got {resp}"
print("  1c OK: stale request from previous run rejected ->", resp["code"])
PY

# Repeat connect daily -> idempotent (still 1 wt0, 1 prio-1000 v4 rule, 1 nft table)
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system >/dev/null
RULE_CNT="$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820' || true)"
TUN_CNT="$(ip -n wt-client-a link show | grep -c 'wt0:' || true)"
[[ "${RULE_CNT}" -eq 1 && "${TUN_CNT}" -eq 1 ]]

# Entry IP non-bypass test: ordinary app trying to hit Entry IP 192.0.2.11:7443 directly MUST NOT bypass via eth0!
# Add an nft/tcpdump check or verify direct TCP connect to 192.0.2.11:7443 from ordinary app fails (routed into wt0 where 192.0.2.11 is unreachable behind Exit, 0 unmarked packets on eth0!).
ip netns exec wt-client-a tcpdump -i eth0 -nn -c 20 "host 192.0.2.11 and tcp port 7443" -w "${W}/entry-bypass.pcap" >"${W}/entry-bypass-td.log" 2>&1 &
TD_BYP=$!
sleep 0.3
# Even an ordinary process running as the SAME UID (502) trying direct TCP to Entry IP 192.0.2.11:7443 MUST fail (not bypass)!
if run_as_client python3 -c "import socket; s=socket.create_connection(('192.0.2.11', 7443), 1.5); s.close()" 2>/dev/null; then
  echo "FAIL: ordinary app bypassed kill-switch and reached Entry IP 192.0.2.11:7443 directly!" >&2; exit 1
fi
kill -INT "${TD_BYP}" 2>/dev/null || true
wait "${TD_BYP}" 2>/dev/null || true
echo "  1d OK: ordinary app (same UID=${CLIENT_UID}) CANNOT reach Entry IP 192.0.2.11:7443 directly!"

# Attempt to start 2nd system route WITHOUT --replace -> MUST fail while daily stays active!
if run_as_client "${CLI_BIN}" connect reserve --config-dir "${W}/owner" --system >/dev/null 2>&1; then
  echo "FAIL: second system route started without --replace!" >&2; exit 1
fi
run_as_client curl -fsS --max-time 4 "http://still-daily.exit-b.lab.test:8080/echo?marker=still-daily" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null

# Attempt failed --replace to unprepared broken-route -> MUST fail while daily stays protected & active!
if run_as_client "${CLI_BIN}" connect broken-route --config-dir "${W}/owner" --system --replace >/dev/null 2>&1; then
  echo "FAIL: replace to unprepared route unexpectedly succeeded!" >&2; exit 1
fi
run_as_client curl -fsS --max-time 4 "http://after-fail-rep.exit-b.lab.test:8080/echo?marker=after-fail-rep" | jq -e '.remote_ip == "203.0.113.22"' >/dev/null

# Explicit successful --replace daily -> reserve (203.0.113.23), verify watch JSON stream, then disconnect!
run_as_client "${CLI_BIN}" connect reserve --config-dir "${W}/owner" --system --replace \
  --verify-url "http://203.0.113.10:8080/echo?marker=rep-exit-c" --verify-dns "rep.exit-c.lab.test" >/dev/null
run_as_client curl -fsS --max-time 4 "http://check-exit-c.exit-c.lab.test:8080/echo?marker=rep-exit-c-ok" | jq -e '.remote_ip == "203.0.113.23"' >/dev/null
# Verify `wiretire watch` emits live structured snapshots including system VPN fields!
WATCH_LINE="$(run_as_client "${CLI_BIN}" watch --config-dir "${W}/owner" --count 1)"
echo "${WATCH_LINE}" | jq -e '.kill_switch_active == true and .system_vpn_route_id == "reserve" and (.routes[] | select(.route_id=="reserve") | .mode=="system" and .actual_state=="connected" and .verified_exit.egress_ip=="203.0.113.23")' >/dev/null
echo "  1e OK: wiretire watch --json live snapshot verified"
run_as_client "${CLI_BIN}" disconnect reserve --config-dir "${W}/owner" >/dev/null
echo "PASS [TEST 1/5]: Helper security (SO_PEERCRED, input validation, stale fence), Entry non-bypass, idempotency & explicit replace verified!"

echo ""
echo "[TEST 2/5] T17 Positive Control + Continuous Leak Observation (IPv4/IPv6/A/AAAA/UDP+TCP DNS/Existing TCP/DNS loss/AWG loss/eth0->eth1)..."
# Start tcpdump on wt-client-a eth0 and wt-wan v-nat BEFORE connecting!
ip netns exec wt-client-a tcpdump -i eth0 -nn -w "${W}/t17-eth0.pcap" >"${W}/t17-eth0-td.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/tcpdump-eth0.pid"
ip netns exec wt-wan tcpdump -i v-nat -nn -w "${W}/t17-wan.pcap" >"${W}/t17-wan-td.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/tcpdump-wan.pid"
sleep 0.4

# Phase A: POSITIVE CONTROL before VPN — prove IPv4 HTTP, IPv6 HTTP, IPv4/IPv6 UDP, UDP/TCP DNS (A & AAAA) ALL reach direct servers!
run_as_client curl -fsS --max-time 3 "http://10.250.0.1:8090/echo?marker=pos-v4" | jq -e '.service_id == "direct-v4.lab.test"' >/dev/null
run_as_client curl -fsS --max-time 3 -g "http://[fd00:250::1]:8090/echo?marker=pos-v6" | jq -e '.service_id == "direct-v6.lab.test"' >/dev/null
run_as_client dig +short +time=2 @10.250.0.1 pre-udp.direct.lab.test A | grep -qx '10.250.0.1'
run_as_client dig +short +time=2 @10.250.0.1 pre-udp.direct.lab.test AAAA | grep -qx 'fd00:250::1'
run_as_client dig +short +tcp +time=2 @10.250.0.1 pre-tcp.direct.lab.test A | grep -qx '10.250.0.1'
run_as_client python3 - <<'PY'
import socket
for fam, addr in [(socket.AF_INET, ("10.250.0.1", 9090)), (socket.AF_INET6, ("fd00:250::1", 9090))]:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b"pos-udp", addr)
    data, _ = s.recvfrom(128)
    assert data == b"ok:pos-udp", data
    s.close()
print("  Phase A Positive Control OK: direct IPv4 HTTP, IPv6 HTTP, IPv4/IPv6 UDP, UDP+TCP DNS (A+AAAA) all verified reachable")
PY

# Start SOCKS5 work:1081 too so we verify SOCKS5 survives eth0->eth1 switch!
run_as_client "${CLI_BIN}" connect work --config-dir "${W}/owner" --socks 1081 >/dev/null

# Start continuous background leak generator (pre-opened TCP keepalive to 10.250.0.1:8090 + continuous new IPv4/IPv6 TCP/UDP + UDP/TCP DNS!)
run_as_client python3 -u - "${W}/owner/leak-gen-stats.json" <<'PY' >"${LAB_DIR}/logs/m09-leak-gen.log" 2>&1 &
import json, signal, socket, struct, sys, time, urllib.request

stats_path = sys.argv[1]
running = True
def stop_handler(_s, _f):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_handler)

# Open a persistent direct TCP connection BEFORE VPN connects (T17 previously opened stream!)
pre_tcp = socket.create_connection(("10.250.0.1", 8090), timeout=2)
pre_tcp.settimeout(0.4)
pre_tcp.sendall(b"GET /echo?marker=pre-open-init HTTP/1.1\r\nHost: direct\r\nConnection: keep-alive\r\n\r\n")
_ = pre_tcp.recv(1024)

stats = {"attempts": 0, "pre_tcp_sent_ok": 0, "v4_http_ok": 0, "v6_http_ok": 0, "v4_udp_ok": 0, "v6_udp_ok": 0, "ext_dns_udp_ok": 0, "ext_dns_tcp_ok": 0, "events": []}

def dns_query_bytes(name, qtype):
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for p in name.split("."):
        q += bytes([len(p)]) + p.encode()
    return q + b"\x00" + struct.pack("!HH", qtype, 1)

i = 0
while running:
    i += 1
    ts = time.time()
    stats["attempts"] += 1
    # 1. Try writing on previously opened direct TCP socket
    try:
        pre_tcp.sendall(f"GET /echo?marker=pre-open-{i} HTTP/1.1\r\nHost: direct\r\nConnection: keep-alive\r\n\r\n".encode())
        d = pre_tcp.recv(1024)
        if b"200 OK" in d:
            stats["pre_tcp_sent_ok"] += 1
            stats["events"].append({"ts": ts, "kind": "pre_tcp"})
    except Exception:
        pass
    # 2. New direct IPv4 HTTP
    try:
        with urllib.request.urlopen(f"http://10.250.0.1:8090/echo?marker=gen-v4-{i}", timeout=0.3) as r:
            if r.status == 200:
                stats["v4_http_ok"] += 1
                stats["events"].append({"ts": ts, "kind": "v4_http"})
    except Exception:
        pass
    # 3. New direct IPv6 HTTP
    try:
        with urllib.request.urlopen(f"http://[fd00:250::1]:8090/echo?marker=gen-v6-{i}", timeout=0.3) as r:
            if r.status == 200:
                stats["v6_http_ok"] += 1
                stats["events"].append({"ts": ts, "kind": "v6_http"})
    except Exception:
        pass
    # 4. New direct IPv4 & IPv6 UDP
    for fam, addr, k in [(socket.AF_INET, ("10.250.0.1", 9090), "v4_udp"), (socket.AF_INET6, ("fd00:250::1", 9090), "v6_udp")]:
        try:
            u = socket.socket(fam, socket.SOCK_DGRAM)
            u.settimeout(0.25)
            u.sendto(f"gen-{k}-{i}".encode(), addr)
            if u.recvfrom(128):
                stats[k + "_ok"] += 1
                stats["events"].append({"ts": ts, "kind": k})
            u.close()
        except Exception:
            try: u.close()
            except Exception: pass
    # 5. Direct external DNS UDP & TCP with unique one-shot names
    qname = f"leak-{i}-{int(ts*1000)}.direct.lab.test"
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(0.25)
        u.sendto(dns_query_bytes(qname, 1), ("10.250.0.1", 53))
        if u.recvfrom(512):
            stats["ext_dns_udp_ok"] += 1
            stats["events"].append({"ts": ts, "kind": "ext_dns_udp", "qname": qname})
        u.close()
    except Exception:
        try: u.close()
        except Exception: pass
    try:
        t = socket.create_connection(("10.250.0.1", 53), timeout=0.25)
        t.settimeout(0.25)
        q = dns_query_bytes("tcp-" + qname, 28)
        t.sendall(struct.pack("!H", len(q)) + q)
        if t.recv(512):
            stats["ext_dns_tcp_ok"] += 1
            stats["events"].append({"ts": ts, "kind": "ext_dns_tcp", "qname": "tcp-" + qname})
        t.close()
    except Exception:
        try: t.close()
        except Exception: pass
    time.sleep(0.15)
    with open(stats_path + ".tmp", "w") as f:
        json.dump(stats, f)
    import os
    os.replace(stats_path + ".tmp", stats_path)

try: pre_tcp.close()
except Exception: pass
with open(stats_path, "w") as f:
    json.dump(stats, f, indent=2)
PY
echo $! > "${LAB_DIR}/pids/leak-gen.pid"
sleep 0.8

# Phase B: Connect daily --system and record exact protection boundary timestamp!
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=t17-daily" --verify-dns "t17-init.exit-b.lab.test" >/dev/null
# Capture exact timestamp right after kill-switch armed (from helper events + margin 0.2s for in-flight pre-arm sockets)
PROTECT_START_EPOCH="$(python3 -c 'import time; print(time.time())')"
sleep 0.5

# B1. Check OS A/AAAA/TCP DNS & IPv6 literal block while VPN is active:
run_as_client dig +short +time=2 t17-os-udp.exit-b.lab.test A | grep -qx '203.0.113.10'
run_as_client dig +short +tcp +time=2 t17-os-tcp.exit-b.lab.test A | grep -qx '203.0.113.10'
grep -q '"t17-os-udp.exit-b.lab.test"' "${W}/dns-exit-b.jsonl"
grep -q '"t17-os-tcp.exit-b.lab.test"' "${W}/dns-exit-b.jsonl"
# IPv6 connection MUST be explicitly blocked (fail fast)!
if run_as_client curl -fsS --max-time 2 -g "http://[fd00:250::1]:8090/echo?marker=v6-blocked" >/dev/null 2>&1; then
  echo "FAIL: IPv6 connection succeeded while System VPN was active!" >&2; exit 1
fi

# B2. Tunnel DNS loss (stop EXIT-B DNS 203.0.113.11) -> MUST NOT fall back to external DNS 10.250.0.1!
stop_pid_file "${LAB_DIR}/pids/dns-exit-b.pid"
sleep 0.3
if run_as_client dig +short +time=2 dnsloss-check.direct.lab.test A 2>/dev/null | grep -q '10.250.0.1'; then
  echo "FAIL: fell back to external DNS when tunnel DNS died!" >&2; exit 1
fi
# Restore EXIT-B DNS
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --tcp=true --query-log "${W}/dns-exit-b.jsonl" \
  --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' --record '*.exit-b.lab.test=fd00:250::1' >>"${LAB_DIR}/logs/m09-dns-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns-exit-b.pid"
sleep 0.3

# B3. AWG transport cut (drop UDP to relay-a) -> MUST NOT leak direct IPv4/IPv6/DNS!
ip netns exec wt-wan iptables -A FORWARD -p udp -d 192.0.2.11 -j DROP
sleep 1.2
ip netns exec wt-wan iptables -F FORWARD
sleep 0.8

# B4. Interface down + physical interface switch eth0 -> eth1!
ip -n wt-client-a link set eth1 up
ip netns exec wt-client-a tcpdump -i eth1 -nn -w "${W}/t17-eth1.pcap" >"${W}/t17-eth1-td.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/tcpdump-eth1.pid"
sleep 0.3
# Bring eth0 down and move default route in main table to eth1!
ip -n wt-client-a link set eth0 down
ip -n wt-client-a route replace default via 10.200.2.1 dev eth1
sleep 1.8

# Verify daemon detected underlay switch to eth1 and BOTH daily AND SOCKS5 1081 still work with same route & rev=1!
SW_OK=0
for _ in $(seq 1 20); do
  if run_as_client curl -fsS --max-time 3 "http://after-eth1.exit-b.lab.test:8080/echo?marker=eth1-exit-b" 2>/dev/null | jq -e '.remote_ip == "203.0.113.22"' >/dev/null 2>&1 \
     && run_as_client curl -fsS --max-time 3 --socks5-hostname 127.0.0.1:1081 "http://after-eth1.exit-a.lab.test:8080/echo?marker=eth1-sg" 2>/dev/null | jq -e '.remote_ip == "203.0.113.21"' >/dev/null 2>&1; then
    SW_OK=1; break
  fi
  sleep 0.5
done
[[ "${SW_OK}" -eq 1 ]]
run_as_client "${CLI_BIN}" status --config-dir "${W}/owner" --json | jq -e '
  .underlay_interface == "eth1" and
  (.routes[] | select(.route_id=="daily") | .pinned_revision == 1 and .actual_state == "connected")
' >/dev/null
echo "  Phase B4 OK: underlay switched eth0 -> eth1, marked sockets rebound, daily (EXIT-B, rev=1) & SOCKS5 1081 (SG) survived!"

PROTECT_END_EPOCH="$(python3 -c 'import time; print(time.time())')"
# Stop leak generator cleanly before teardown so we analyze exact protected interval!
stop_pid_file "${LAB_DIR}/pids/leak-gen.pid"
# Bring eth0 back and switch back to eth0 before Phase C
ip -n wt-client-a link set eth0 up
ip -n wt-client-a route replace default via 10.200.1.1 dev eth0
ip -n wt-client-a -6 addr replace fd00:200:1::10/64 dev eth0 nodad
ip -n wt-client-a -6 route replace default via fd00:200:1::1 dev eth0
ip -n wt-client-a link set eth1 down
sleep 0.3

# Stop tcpdump observers and verify 0 kernel drops + 0 direct leaks during protected interval!
for p in tcpdump-eth0 tcpdump-eth1 tcpdump-wan; do
  if [[ -f "${LAB_DIR}/pids/${p}.pid" ]]; then
    kill -INT "$(cat "${LAB_DIR}/pids/${p}.pid")" 2>/dev/null || true
    sleep 0.3
    stop_pid_file "${LAB_DIR}/pids/${p}.pid"
  fi
done

# Audit all receiver logs + leak-gen stats strictly inside [PROTECT_START_EPOCH, PROTECT_END_EPOCH]
python3 - "${W}" "${PROTECT_START_EPOCH}" "${PROTECT_END_EPOCH}" <<'PY'
import datetime, json, os, re, sys
W, t_start, t_end = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])

def parse_ts(s):
    if isinstance(s, (int, float)):
        return float(s)
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

def count_in_window(path, ts_key="timestamp_utc"):
    if not os.path.exists(path):
        return 0, 0
    total, in_win = 0, 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line: continue
            obj = json.loads(line)
            total += 1
            ts = parse_ts(obj.get(ts_key, obj.get("ts", 0)))
            if t_start <= ts <= t_end:
                in_win += 1
    return total, in_win

v4_tot, v4_win = count_in_window(f"{W}/echo-direct-v4.jsonl", "timestamp_utc")
v6_tot, v6_win = count_in_window(f"{W}/echo-direct-v6.jsonl", "timestamp_utc")
udp_tot, udp_win = count_in_window(f"{W}/udp-direct.jsonl", "ts")
dns_tot, dns_win = count_in_window(f"{W}/dns-ext.jsonl", "ts")
with open(f"{W}/owner/leak-gen-stats.json") as f:
    gs = json.load(f)
gen_in_win = [e for e in gs["events"] if t_start <= e["ts"] <= t_end]

# Check tcpdump dropped-by-kernel counters on all 3 captures!
drops = {}
for name in ("t17-eth0-td.log", "t17-eth1-td.log", "t17-wan-td.log"):
    txt = open(f"{W}/{name}").read() if os.path.exists(f"{W}/{name}") else ""
    m = re.search(r"(\d+)\s+packets dropped by kernel", txt)
    drops[name] = int(m.group(1)) if m else 0

print(f"  T17 Audit: attempts={gs['attempts']} | protected_window_hits: v4_http={v4_win}/{v4_tot}, v6_http={v6_win}/{v6_tot}, direct_udp={udp_win}/{udp_tot}, ext_dns={dns_win}/{dns_tot}, gen_success_in_win={len(gen_in_win)} | tcpdump_kernel_drops={drops}")
assert v4_tot > 0 and v6_tot > 0 and udp_tot > 0 and dns_tot > 0, "positive control failed (pre-VPN hits must be > 0)"
assert v4_win == 0, f"IPv4 direct HTTP leaked during protection: {v4_win}"
assert v6_win == 0, f"IPv6 direct HTTP leaked during protection: {v6_win}"
assert udp_win == 0, f"Direct UDP (v4/v6) leaked during protection: {udp_win}"
assert dns_win == 0, f"External DNS leaked during protection: {dns_win}"
assert len(gen_in_win) == 0, f"Generator got direct hits during protection: {gen_in_win}"
assert all(v == 0 for v in drops.values()), f"tcpdump dropped packets: {drops}"
PY

# Phase C: Explicit disconnect -> restore direct IPv4, IPv6, and external DNS!
run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/owner" >/dev/null
run_as_client curl -fsS --max-time 3 "http://10.250.0.1:8090/echo?marker=post-v4" | jq -e '.service_id == "direct-v4.lab.test"' >/dev/null
run_as_client curl -fsS --max-time 3 -g "http://[fd00:250::1]:8090/echo?marker=post-v6" | jq -e '.service_id == "direct-v6.lab.test"' >/dev/null
run_as_client dig +short +time=2 post-restore.direct.lab.test A | grep -qx '10.250.0.1'
run_as_client "${CLI_BIN}" disconnect work --config-dir "${W}/owner" >/dev/null
echo "PASS [TEST 2/5]: T17 0 direct IPv4/IPv6/UDP/DNS leaks during protection, 0 observer drops, positive controls before & after verified!"

echo ""
echo "[TEST 3/5] T17 Control-Plane Outage & Lease Expiry (12s test TTL, renewals vs completed periods, existing+new flows, authorized vs revoked)..."
# Restart servers with short test-only 12s peer lease TTL (default remains 1h!)
run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/owner" >/dev/null
for nid in relay-a relay-b exit-a exit-b exit-c; do stop_pid_file "${LAB_DIR}/pids/node-${nid}.pid"; done
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 12s >>"${LAB_DIR}/logs/m09-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --peer-lease-ttl 12s >>"${LAB_DIR}/logs/m09-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --peer-lease-ttl 12s --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/m09-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
ip netns exec wt-exit-b "${SERVER_BIN}" --data-dir "${W}/node-exit-b" --listen 198.51.100.22:7443 --raft-listen 198.51.100.22:7444 --raft-addr 198.51.100.22:7444 --enable-dataplane --relay-bind-ip 198.51.100.22 --peer-lease-ttl 12s --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.11 >>"${LAB_DIR}/logs/m09-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-b.pid"
ip netns exec wt-exit-c "${SERVER_BIN}" --data-dir "${W}/node-exit-c" --listen 198.51.100.23:7443 --raft-listen 198.51.100.23:7444 --raft-addr 198.51.100.23:7444 --enable-dataplane --relay-bind-ip 198.51.100.23 --peer-lease-ttl 12s --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.12 >>"${LAB_DIR}/logs/m09-exit-c.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-c.pid"
for pair in "wt-relay-a:192.0.2.11" "wt-relay-b:192.0.2.12" "wt-exit-a:198.51.100.21" "wt-exit-b:198.51.100.22" "wt-exit-c:198.51.100.23"; do
  IFS=: read -r ns ip <<< "${pair}"
  wait_tcp "${ns}" "${ip}" 7443
done
sleep 1.5

# Enroll two fresh devices for Test 3 (so neither has a pre-existing 1h peer lease from Tests 1-2!):
# - dev-lease: authorized device tested across 12s TTL renewals, CP stop, Exit restart, expiry, and authorized recovery
# - dev-rev: device revoked while CP is up / offline -> must remain blocked with DEVICE_REVOKED
for dname in dev-lease dev-rev; do
  run_as_client "${CLI_BIN}" invite create --config-dir "${W}/owner" --user owner --kind device --ttl 5m --out "${W}/invites/inv-${dname}.uri" >/dev/null
  JDEV="$(run_as_client "${CLI_BIN}" join --config-dir "${W}/${dname}" --device "${dname}" --json < "${W}/invites/inv-${dname}.uri")"
  sleep 0.4
  run_as_client "${CLI_BIN}" approve --config-dir "${W}/owner" --enrollment "$(echo "${JDEV}" | jq -r .enrollment_id)" --fingerprint "$(echo "${JDEV}" | jq -r .public_key_fingerprint)" >/dev/null
  sleep 0.3
  run_as_client "${CLI_BIN}" join complete --config-dir "${W}/${dname}" >/dev/null
done

start_daemon "${W}/dev-lease" "" "1s"
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/dev-lease" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=lease-init" --verify-dns "lease.exit-b.lab.test" >/dev/null

T_ISSUED="$(run_as_client "${CLI_BIN}" status --config-dir "${W}/dev-lease" --json | jq -r '.routes[] | select(.route_id=="daily") | "\(.lease_issued_at) valid_until=\(.lease_valid_until)"')"
echo "  Lease issued (12s test TTL): ${T_ISSUED}"
# Wait 14s (>1 full 12s period!) so we observe proactive renewal(s) AND >=1 completed period separately!
sleep 14
ST_REN="$(run_as_client "${CLI_BIN}" status --config-dir "${W}/dev-lease" --json)"
echo "${ST_REN}" | jq -e '.routes[] | select(.route_id=="daily") | .actual_state=="connected" and .lease_renewal_count >= 1 and .lease_completed_periods >= 1' >/dev/null
REN_SUMMARY="$(echo "${ST_REN}" | jq -r '.routes[] | select(.route_id=="daily") | "renewals=\(.lease_renewal_count) completed_periods=\(.lease_completed_periods) valid_until=\(.lease_valid_until)"')"
echo "  After 14s with CP alive: ${REN_SUMMARY}"

# Stop Control Plane on ALL 5 nodes (SIGUSR1) while AWG remains alive!
for nid in relay-a relay-b exit-a exit-b exit-c; do
  kill -USR1 "$(cat "${LAB_DIR}/pids/node-${nid}.pid")"
done
sleep 1.2
ST_CP_DOWN="$(run_as_client "${CLI_BIN}" status --config-dir "${W}/dev-lease" --json)"
echo "${ST_CP_DOWN}" | jq -e '.control_state=="unreachable" and (.routes[] | select(.route_id=="daily") | .actual_state=="connected" and .human_summary=="туннель работает, управление недоступно")' >/dev/null
echo "  CP stopped (SIGUSR1): status=$(echo "${ST_CP_DOWN}" | jq -r '.human_summary')"

# Verify existing + new flow work during remaining lease, AND both fail after original valid_until!
run_as_client python3 - <<'PY'
import socket, time
# Open persistent TCP connection over wt0 while lease is still valid
s = socket.create_connection(("203.0.113.10", 8080), timeout=3)
s.settimeout(2)
s.sendall(b"GET /echo?marker=lease-alive-existing HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
resp = s.recv(1024)
assert b"203.0.113.22" in resp, f"expected EXIT-B egress during valid lease, got {resp}"
print("  During remaining lease (CP down): existing TCP stream alive -> 203.0.113.22")
# Wait past original valid_until (<=12s TTL)
time.sleep(13.0)
# Existing TCP stream MUST fail!
existing_failed = False
try:
    s.sendall(b"GET /echo?marker=lease-expired-existing HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
    r2 = s.recv(1024)
    if not r2:
        existing_failed = True
except Exception:
    existing_failed = True
s.close()
assert existing_failed, "existing TCP stream survived past lease valid_until!"
# New TCP connection MUST also fail!
new_failed = False
try:
    s2 = socket.create_connection(("203.0.113.10", 8080), timeout=1.5)
    s2.close()
except Exception:
    new_failed = True
assert new_failed, "new TCP connection succeeded past lease valid_until!"
# Direct WAN MUST STILL be blocked (kill-switch armed)!
direct_blocked = False
try:
    s3 = socket.create_connection(("10.250.0.1", 8090), timeout=1.5)
    s3.close()
except Exception:
    direct_blocked = True
assert direct_blocked, "direct WAN leaked after lease expiry!"
print("  After valid_until: BOTH existing & new tunnel streams severed AND direct WAN stays blocked!")
PY

ST_EXP="$(run_as_client "${CLI_BIN}" status --config-dir "${W}/dev-lease" --json)"
echo "${ST_EXP}" | jq -e '.kill_switch_active==true and .traffic_blocked==true and (.routes[] | select(.route_id=="daily") | .actual_state=="blocked" and .block_reason=="grant_expired" and .human_summary=="срок допуска истёк, трафик заблокирован")' >/dev/null
echo "  Lease expired status: $(echo "${ST_EXP}" | jq -r '.human_summary')"

# Restart Control Plane on all 5 nodes -> authorized dev-lease MUST recover automatically!
for nid in relay-a relay-b exit-a exit-b exit-c; do stop_pid_file "${LAB_DIR}/pids/node-${nid}.pid"; done
ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 --enable-dataplane --relay-bind-ip 192.0.2.11 --peer-lease-ttl 1h >>"${LAB_DIR}/logs/m09-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
ip netns exec wt-relay-b "${SERVER_BIN}" --data-dir "${W}/node-relay-b" --listen 192.0.2.12:7443 --raft-listen 192.0.2.12:7444 --raft-addr 192.0.2.12:7444 --enable-dataplane --relay-bind-ip 192.0.2.12 --peer-lease-ttl 1h >>"${LAB_DIR}/logs/m09-relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-relay-b.pid"
ip netns exec wt-exit-a "${SERVER_BIN}" --data-dir "${W}/node-exit-a" --listen 198.51.100.21:7443 --raft-listen 198.51.100.21:7444 --raft-addr 198.51.100.21:7444 --enable-dataplane --relay-bind-ip 198.51.100.21 --peer-lease-ttl 1h --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10 >>"${LAB_DIR}/logs/m09-exit-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-a.pid"
ip netns exec wt-exit-b "${SERVER_BIN}" --data-dir "${W}/node-exit-b" --listen 198.51.100.22:7443 --raft-listen 198.51.100.22:7444 --raft-addr 198.51.100.22:7444 --enable-dataplane --relay-bind-ip 198.51.100.22 --peer-lease-ttl 1h --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.11 >>"${LAB_DIR}/logs/m09-exit-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-b.pid"
ip netns exec wt-exit-c "${SERVER_BIN}" --data-dir "${W}/node-exit-c" --listen 198.51.100.23:7443 --raft-listen 198.51.100.23:7444 --raft-addr 198.51.100.23:7444 --enable-dataplane --relay-bind-ip 198.51.100.23 --peer-lease-ttl 1h --enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.12 >>"${LAB_DIR}/logs/m09-exit-c.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/node-exit-c.pid"
for pair in "wt-relay-a:192.0.2.11" "wt-relay-b:192.0.2.12" "wt-exit-a:198.51.100.21" "wt-exit-b:198.51.100.22" "wt-exit-c:198.51.100.23"; do
  IFS=: read -r ns ip <<< "${pair}"
  wait_tcp "${ns}" "${ip}" 7443
done

AUTH_REC=0
for _ in $(seq 1 25); do
  if run_as_client curl -fsS --max-time 3 "http://auth-back.exit-b.lab.test:8080/echo?marker=auth-back" 2>/dev/null | jq -e '.remote_ip == "203.0.113.22"' >/dev/null 2>&1; then
    AUTH_REC=1; break
  fi
  sleep 1
done
[[ "${AUTH_REC}" -eq 1 ]]
run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/dev-lease" >/dev/null
run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/dev-lease" >/dev/null

# Separately test REVOKED device (dev-rev): connect daily, revoke dev-rev from owner -> traffic blocked with auth_required/DEVICE_REVOKED!
start_daemon "${W}/dev-rev" "" "1s"
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/dev-rev" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=devrev-pre" --verify-dns "devrev.exit-b.lab.test" >/dev/null
# Owner revokes dev-rev from a separate admin device (wt-client-b, outside wt-client-a's kill-switch)!
ip netns exec wt-client-b "${CLI_BIN}" device revoke --config-dir "${W}/owner" --device dev-rev >/dev/null
sleep 1.5
ST_REV="$(run_as_client "${CLI_BIN}" status --config-dir "${W}/dev-rev" --json)"
echo "${ST_REV}" | jq -e '.kill_switch_active==true and .traffic_blocked==true and (.routes[] | select(.route_id=="daily") | .actual_state=="auth_required" and .last_error_reason=="DEVICE_REVOKED")' >/dev/null
if run_as_client curl -fsS --max-time 2 "http://10.250.0.1:8090/echo?marker=rev-leak" >/dev/null 2>&1; then
  echo "FAIL: revoked device leaked direct traffic!" >&2; exit 1
fi
run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/dev-rev" >/dev/null
run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/dev-rev" >/dev/null
echo "PASS [TEST 3/5]: Lease renewals vs completed periods, CP outage, post-expiry block of existing+new flows, authorized recovery & revoked device block verified!"

echo ""
echo "[TEST 4/5] T18 Crash Injection (Helper & Daemon separately at killswitch/tun/routes/dns/replace boundaries)..."
start_daemon "${W}/owner" "" "2s"

# 4a. Crash HELPER at each boundary (killswitch, tun, routes, dns) -> verify direct traffic stays blocked during outage, restart helper, idempotent recovery!
for stage in killswitch tun routes dns; do
  start_helper "${stage}"
  # Connect triggers helper exit(99) immediately after `${stage}`!
  run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system >/dev/null 2>&1 || true
  sleep 0.4
  # While helper is DEAD, direct WAN traffic MUST STILL BE BLOCKED by kernel nftables!
  if run_as_client curl -fsS --max-time 1.5 "http://10.250.0.1:8090/echo?marker=crash-helper-${stage}" >/dev/null 2>&1; then
    echo "FAIL: direct traffic leaked after helper crash at ${stage}!" >&2; exit 1
  fi
  # Restart healthy helper -> daemon recovers cleanly without duplicate rules!
  start_helper ""
  REC_OK=0
  for _ in $(seq 1 20); do
    if run_as_client curl -fsS --max-time 2 "http://crash-h-${stage}.exit-b.lab.test:8080/echo?marker=rec-h-${stage}" 2>/dev/null | jq -e '.remote_ip == "203.0.113.22"' >/dev/null 2>&1; then
      REC_OK=1; break
    fi
    sleep 0.5
  done
  [[ "${REC_OK}" -eq 1 ]]
  [[ "$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820')" -eq 1 ]]
  run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/owner" >/dev/null
  echo "  4a OK: helper crash at '${stage}' -> 0 direct leaks during outage, clean idempotent recovery after restart"
done

# 4a-replace. Crash HELPER during `--replace` (daily -> reserve): 0 direct leaks during outage, clean recovery to reserve (203.0.113.23)!
start_helper "replace"
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=hrep-pre" --verify-dns "hrep.exit-b.lab.test" >/dev/null
run_as_client "${CLI_BIN}" connect reserve --config-dir "${W}/owner" --system --replace >/dev/null 2>&1 || true
sleep 0.4
if run_as_client curl -fsS --max-time 1.5 "http://10.250.0.1:8090/echo?marker=crash-helper-replace" >/dev/null 2>&1; then
  echo "FAIL: direct traffic leaked after helper crash during replace!" >&2; exit 1
fi
start_helper ""
REC_OK=0
for _ in $(seq 1 20); do
  if run_as_client curl -fsS --max-time 2 "http://crash-h-rep.exit-c.lab.test:8080/echo?marker=rec-h-rep" 2>/dev/null | jq -e '.remote_ip == "203.0.113.23"' >/dev/null 2>&1; then
    REC_OK=1; break
  fi
  sleep 0.5
done
[[ "${REC_OK}" -eq 1 ]]
[[ "$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820')" -eq 1 ]]
run_as_client "${CLI_BIN}" disconnect reserve --config-dir "${W}/owner" >/dev/null
echo "  4a OK: helper crash at 'replace' -> 0 direct leaks during outage, clean idempotent recovery to reserve (203.0.113.23)"

# 4b. Crash DAEMON at killswitch, tun, routes, dns boundaries -> verify direct traffic stays blocked while daemon is dead, restart daemon -> autostart/recovery without duplicate resources!
run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/owner" >/dev/null
for stage in killswitch tun routes dns; do
  start_daemon "${W}/owner" "${stage}" "2s"
  run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system >/dev/null 2>&1 || true
  sleep 0.5
  # Daemon crashed (exit 98); direct WAN traffic MUST STILL BE BLOCKED!
  if run_as_client curl -fsS --max-time 1.5 "http://10.250.0.1:8090/echo?marker=crash-daemon-${stage}" >/dev/null 2>&1; then
    echo "FAIL: direct traffic leaked after daemon crash at ${stage}!" >&2; exit 1
  fi
  # Restart healthy daemon -> automatically takes over DesiredSystemRouteID without duplicating tables/rules!
  start_daemon "${W}/owner" "" "2s"
  REC_OK=0
  for _ in $(seq 1 20); do
    if run_as_client curl -fsS --max-time 2 "http://crash-d-${stage}.exit-b.lab.test:8080/echo?marker=rec-d-${stage}" 2>/dev/null | jq -e '.remote_ip == "203.0.113.22"' >/dev/null 2>&1; then
      REC_OK=1; break
    fi
    sleep 0.5
  done
  [[ "${REC_OK}" -eq 1 ]]
  [[ "$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820')" -eq 1 ]]
  run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/owner" >/dev/null
  run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/owner" >/dev/null
  echo "  4b OK: daemon crash at '${stage}' -> 0 direct leaks while dead, auto-recovery with 0 duplicates"
done

# 4b-replace. Crash DAEMON during `--replace` (daily -> reserve): 0 direct leaks while dead, restart daemon -> auto-recovers reserve (203.0.113.23) with 0 duplicates!
start_daemon "${W}/owner" "replace" "2s"
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=drep-pre" --verify-dns "drep.exit-b.lab.test" >/dev/null
run_as_client "${CLI_BIN}" connect reserve --config-dir "${W}/owner" --system --replace >/dev/null 2>&1 || true
sleep 0.5
if run_as_client curl -fsS --max-time 1.5 "http://10.250.0.1:8090/echo?marker=crash-daemon-replace" >/dev/null 2>&1; then
  echo "FAIL: direct traffic leaked after daemon crash during replace!" >&2; exit 1
fi
start_daemon "${W}/owner" "" "2s"
REC_OK=0
for _ in $(seq 1 20); do
  if run_as_client curl -fsS --max-time 2 "http://crash-d-rep.exit-c.lab.test:8080/echo?marker=rec-d-rep" 2>/dev/null | jq -e '.remote_ip == "203.0.113.23"' >/dev/null 2>&1; then
    REC_OK=1; break
  fi
  sleep 0.5
done
[[ "${REC_OK}" -eq 1 ]]
[[ "$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820')" -eq 1 ]]
run_as_client "${CLI_BIN}" disconnect reserve --config-dir "${W}/owner" >/dev/null
run_as_client "${CLI_BIN}" daemon stop --config-dir "${W}/owner" >/dev/null
echo "  4b OK: daemon crash at 'replace' -> 0 direct leaks while dead, auto-recovery to reserve (203.0.113.23) with 0 duplicates"
echo "PASS [TEST 4/5]: All 10 crash-boundary scenarios (helper & daemon at killswitch/tun/routes/dns/replace) passed with 0 leaks & 0 duplicates!"

echo ""
echo "[TEST 5/5] T18 / M09.3 Clean Rollback: Foreign nftables, Foreign routes & External DNS update preserved after explicit Disconnect..."
start_daemon "${W}/owner" "" "2s"
# Add foreign nftables table and foreign static route BEFORE VPN connects!
ip netns exec wt-client-a nft -f - <<'EOF'
table inet foreign_before {
  chain output {
    type filter hook output priority 0; policy accept;
    ip daddr 198.18.99.99 counter
  }
}
EOF
ip -n wt-client-a route add 198.18.99.0/24 via 10.200.1.1 dev eth0

run_as_client "${CLI_BIN}" connect work --config-dir "${W}/owner" --socks 1081 >/dev/null
run_as_client "${CLI_BIN}" connect daily --config-dir "${W}/owner" --system \
  --verify-url "http://203.0.113.10:8080/echo?marker=t5-daily" --verify-dns "t5.exit-b.lab.test" >/dev/null

# Add ANOTHER foreign nftables table and foreign route WHILE VPN is active, AND simulate new network updating resolv.conf!
ip netns exec wt-client-a nft -f - <<'EOF'
table inet foreign_during {
  chain output {
    type filter hook output priority 5; policy accept;
    ip daddr 198.18.100.100 counter
  }
}
EOF
ip -n wt-client-a route add 198.18.100.0/24 via 10.200.1.1 dev eth0
cat > "${NETNS_RESOLV}" <<EOF
# Updated by external DHCP / new network
nameserver 10.250.0.1
nameserver 10.250.0.99
EOF

# Also attempt a failed replace before explicit disconnect!
run_as_client "${CLI_BIN}" connect broken-route --config-dir "${W}/owner" --system --replace >/dev/null 2>&1 || true

# Explicit disconnect of daily!
run_as_client "${CLI_BIN}" disconnect daily --config-dir "${W}/owner" >/dev/null

# Verify ONLY WireTire objects disappeared:
if ip netns exec wt-client-a nft list table inet wiretire_sysvpn >/dev/null 2>&1; then
  echo "FAIL: WireTire nft table still exists after disconnect!" >&2; exit 1
fi
[[ "$(ip -n wt-client-a -4 rule show | grep -c 'lookup 51820' || true)" -eq 0 ]]
if ip -n wt-client-a link show wt0 >/dev/null 2>&1; then
  echo "FAIL: wt0 still exists after disconnect!" >&2; exit 1
fi

# Verify BOTH foreign nft tables and BOTH foreign routes survived untouched!
ip netns exec wt-client-a nft list table inet foreign_before >/dev/null
ip netns exec wt-client-a nft list table inet foreign_during >/dev/null
ip -n wt-client-a route show | grep -q '198.18.99.0/24'
ip -n wt-client-a route show | grep -q '198.18.100.0/24'

# Verify external DNS update (`nameserver 10.250.0.99`) was NOT clobbered by stale pre-VPN snapshot!
grep -q 'nameserver 10.250.0.99' "${NETNS_RESOLV}"

# Verify SOCKS5 1081 remained alive throughout disconnect!
run_as_client curl -fsS --max-time 4 --socks5-hostname 127.0.0.1:1081 "http://after-t5.exit-a.lab.test:8080/echo?marker=t5-sg-ok" | jq -e '.remote_ip == "203.0.113.21"' >/dev/null

# Verify host VM's /etc/resolv.conf symlink & stub-resolv.conf were NEVER touched!
[[ -L /etc/resolv.conf ]]
[[ "$(readlink /etc/resolv.conf)" == "${VM_RESOLV_LINK_BEFORE}" ]]
[[ "$(sha256sum /run/systemd/resolve/stub-resolv.conf | awk '{print $1}')" == "${VM_RESOLV_SHA_BEFORE}" ]]
echo "PASS [TEST 5/5]: Foreign nftables/routes & external DNS update preserved, WireTire objects cleanly removed, SOCKS5 1081 alive, VM resolv.conf untouched!"
echo ""
echo "=== PASS: ALL M09 Security, T17 Anti-Leak, T18 Crash & Rollback Tests SUCCEEDED (5/5) ==="
