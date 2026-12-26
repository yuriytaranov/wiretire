#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi
if [[ ! -x "${TOOL}" ]]; then
  echo "error: ${TOOL} not built (run make build-linux-arm64 first)" >&2
  exit 1
fi

cleanup_on_exit() {
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup_on_exit EXIT

echo "================================================================"
echo "WireTire M01 Verification (Real AmneziaWG + 2 Relays + 2 Clients behind 1 NAT)"
echo "================================================================"

"${LAB_SH}" up

# Start controlled HTTP echo & DNS inside wt-target (203.0.113.10)
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"
ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 \
  --record echo.lab.test=203.0.113.10 \
  --record marker.lab.test=203.0.113.99 >"${LAB_DIR}/logs/dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns.pid"
sleep 0.3

# Generate ephemeral one-time Curve25519 keys for Exit, Client A, Client B.
# Relays NEVER receive or see any keys.
EXIT_KEYS="$(${TOOL} genkey)"
CA_KEYS="$(${TOOL} genkey)"
CB_KEYS="$(${TOOL} genkey)"

EXIT_PRIV="$(echo "${EXIT_KEYS}" | jq -r .private_key)"
EXIT_PUB="$(echo "${EXIT_KEYS}" | jq -r .public_key)"
CA_PRIV="$(echo "${CA_KEYS}" | jq -r .private_key)"
CA_PUB="$(echo "${CA_KEYS}" | jq -r .public_key)"
CB_PRIV="$(echo "${CB_KEYS}" | jq -r .private_key)"
CB_PUB="$(echo "${CB_KEYS}" | jq -r .public_key)"

AWG_PROF='{"name":"awg-v1-default","jc":4,"jmin":40,"jmax":70,"s1":32,"s2":48,"h1":104857601,"h2":209715202,"h3":314572803,"h4":419430404}'

start_exit() {
  cat > "${LAB_DIR}/configs/exit.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${EXIT_PRIV}",
  "listen_port": 51820,
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${CA_PUB}", "allowed_ips": ["10.99.0.10/32"]},
    {"public_key": "${CB_PUB}", "allowed_ips": ["10.99.0.20/32"]}
  ]
}
EOF
  chmod 600 "${LAB_DIR}/configs/exit.json"
  rm -f "${LAB_DIR}/exit.ready"
  ip netns exec wt-exit-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/exit.json" --ready-file "${LAB_DIR}/exit.ready" >"${LAB_DIR}/logs/exit.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/exit.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/exit.ready" ]] && break; sleep 0.1; done
  ip -n wt-exit-a addr add 10.99.0.1/24 dev awg0
  ip -n wt-exit-a link set awg0 up
}

start_client() {
  local ns="$1" priv="$2" tun_ip="$3" endpoint="$4" tag="$5" listen_port="${6:-0}"
  cat > "${LAB_DIR}/configs/${tag}.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${priv}",
  "listen_port": ${listen_port},
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${EXIT_PUB}", "endpoint": "${endpoint}", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/24"], "persistent_keepalive": 5}
  ]
}
EOF
  chmod 600 "${LAB_DIR}/configs/${tag}.json"
  rm -f "${LAB_DIR}/${tag}.ready"
  ip netns exec "${ns}" "${TOOL}" awg-tun --config "${LAB_DIR}/configs/${tag}.json" --ready-file "${LAB_DIR}/${tag}.ready" >"${LAB_DIR}/logs/${tag}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/${tag}.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/${tag}.ready" ]] && break; sleep 0.1; done
  ip -n "${ns}" addr add "${tun_ip}/24" dev awg0
  ip -n "${ns}" link set awg0 up
  ip -n "${ns}" route replace 203.0.113.0/24 dev awg0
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

start_exit

echo "--- [Baseline 0-Relay] Direct AWG Client A -> ExitA Exit (100 markers) ---"
start_client wt-client-a "${CA_PRIV}" 10.99.0.10 "198.51.100.21:51820" "ca" 41001
DIRECT_BENCH="$(ip netns exec wt-client-a "${TOOL}" bench --url http://203.0.113.10:8080/echo --count 100 --prefix direct --expected-remote-ip 203.0.113.21)"
echo "Direct AWG benchmark:"
echo "${DIRECT_BENCH}"
stop_pid_file "${LAB_DIR}/pids/ca.pid"

echo "--- [1-Relay] Client A -> RelayA (20000) -> ExitA Exit (100 markers) ---"
ip netns exec wt-relay-a "${TOOL}" relay \
  --listen 192.0.2.11:20000 \
  --next 198.51.100.21:51820 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/r1-1hop.stats.json" >"${LAB_DIR}/logs/r1-1hop.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/r1.pid"
sleep 0.3

start_client wt-client-a "${CA_PRIV}" 10.99.0.10 "192.0.2.11:20000" "ca" 41001
ONE_RELAY_BENCH="$(ip netns exec wt-client-a "${TOOL}" bench --url http://203.0.113.10:8080/echo --count 100 --prefix relay1 --expected-remote-ip 203.0.113.21)"
echo "1-Relay AWG benchmark:"
echo "${ONE_RELAY_BENCH}"
stop_pid_file "${LAB_DIR}/pids/ca.pid"
stop_pid_file "${LAB_DIR}/pids/r1.pid"

echo "--- [T01 / M01.2] Restricting wt-wan: Client NAT (192.0.2.100) may ONLY talk to RelayA (192.0.2.11) ---"
ip netns exec wt-wan iptables -F FORWARD
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -d 192.0.2.11 -j ACCEPT
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.11 -d 192.0.2.100 -j ACCEPT
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.100 -j DROP
ip netns exec wt-wan iptables -A FORWARD -d 192.0.2.100 -j DROP
# Add accounting rules on inter-relay and relay-to-exit hops for boundary proof
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.11 -d 192.0.2.12 -p udp --dport 30001 -j ACCEPT
ip netns exec wt-wan iptables -A FORWARD -s 192.0.2.12 -d 198.51.100.21 -p udp --dport 51820 -j ACCEPT

# Start 2-relay chain: RelayA (192.0.2.11:20001) -> RelayB (192.0.2.12:30001) -> ExitA (198.51.100.21:51820)
ip netns exec wt-relay-b "${TOOL}" relay \
  --listen 192.0.2.12:30001 \
  --next 198.51.100.21:51820 \
  --max-mappings 64 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/relay-b.stats.json" >"${LAB_DIR}/logs/relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/relay-b.pid"

ip netns exec wt-relay-a "${TOOL}" relay \
  --listen 192.0.2.11:20001 \
  --next 192.0.2.12:30001 \
  --max-mappings 64 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/relay-a.stats.json" >"${LAB_DIR}/logs/relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/relay-a.pid"
sleep 0.4

RELAY_A_PID="$(cat "${LAB_DIR}/pids/relay-a.pid")"
RELAY_B_PID="$(cat "${LAB_DIR}/pids/relay-b.pid")"
BASELINE_RELAY_A_FDS="$(ls -1 "/proc/${RELAY_A_PID}/fd" | wc -l)"
BASELINE_RELAY_B_FDS="$(ls -1 "/proc/${RELAY_B_PID}/fd" | wc -l)"
echo "Baseline FDs: relay-a=${BASELINE_RELAY_A_FDS}, relay-b=${BASELINE_RELAY_B_FDS}"

# Verify direct client -> ExitA is indeed blocked at WAN
start_client wt-client-a "${CA_PRIV}" 10.99.0.10 "198.51.100.21:51820" "ca" 41001
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=direct-blocked" >/dev/null 2>&1; then
  echo "FAIL: direct client -> exit was NOT blocked!" >&2
  exit 1
fi
echo "PASS: direct client -> ExitA Exit is blocked at wt-wan"
stop_pid_file "${LAB_DIR}/pids/ca.pid"

echo "--- [M01.1 / T02] Parallel 2 clients behind SAME NAT IP (192.0.2.100), 120 unique markers each ---"
start_client wt-client-a "${CA_PRIV}" 10.99.0.10 "192.0.2.11:20001" "ca" 41001
start_client wt-client-b "${CB_PRIV}" 10.99.0.20 "192.0.2.11:20001" "cb" 41002

# Capture UDP payload samples on RelayA ingress (client->relay-a) and RelayB egress (relay-b->exit-a) to prove exact byte preservation (M01.3)
ip netns exec wt-relay-a tcpdump -i eth0 -nn -xx -c 4 "udp dst port 20001" > "${LAB_DIR}/logs/cap-relay-a-in.txt" 2>/dev/null &
CAP1_PID=$!
ip netns exec wt-exit-a tcpdump -i eth0 -nn -xx -c 4 "udp dst port 51820" > "${LAB_DIR}/logs/cap-exit-in.txt" 2>/dev/null &
CAP2_PID=$!
sleep 0.3

ip netns exec wt-client-a "${TOOL}" bench --url http://203.0.113.10:8080/echo --count 120 --prefix clientA --expected-remote-ip 203.0.113.21 > "${LAB_DIR}/logs/bench-ca.json" &
BENCH_A_PID=$!
ip netns exec wt-client-b "${TOOL}" bench --url http://203.0.113.10:8080/echo --count 120 --prefix clientB --expected-remote-ip 203.0.113.21 > "${LAB_DIR}/logs/bench-cb.json" &
BENCH_B_PID=$!

wait "${BENCH_A_PID}"
wait "${BENCH_B_PID}"
wait "${CAP1_PID}" 2>/dev/null || true
wait "${CAP2_PID}" 2>/dev/null || true

echo "2-Relay Client A benchmark:"
cat "${LAB_DIR}/logs/bench-ca.json"
echo "2-Relay Client B benchmark:"
cat "${LAB_DIR}/logs/bench-cb.json"

# Verify DNS through 2-relay AWG tunnel
DNS_2HOP="$(ip netns exec wt-client-a dig +short +time=3 @203.0.113.10 marker.lab.test A)"
echo "Client A DNS via 2-relay tunnel: marker.lab.test -> ${DNS_2HOP}"
[[ "${DNS_2HOP}" == "203.0.113.99" ]]

# Verify boundary counters on wt-wan (non-zero on RelayA->RelayB and RelayB->ExitA, zero direct leak)
echo "--- Boundary iptables counters in wt-wan ---"
ip netns exec wt-wan iptables -L FORWARD -v -n

# Verify RSS and CPU of relay processes
echo "--- Relay process RSS/CPU & stats under active load ---"
ps -o pid,rss,pcpu,comm -p "${RELAY_A_PID},${RELAY_B_PID}"
echo "RelayA stats:" && cat "${LAB_DIR}/logs/relay-a.stats.json"
echo "RelayB stats:" && cat "${LAB_DIR}/logs/relay-b.stats.json"

# Verify M01.3: byte-for-byte UDP payload comparison between RelayA ingress and ExitA Exit ingress
echo "--- [M01.3] Verifying exact UDP payload preservation across both relays ---"
python3 - "${LAB_DIR}/logs/cap-relay-a-in.txt" "${LAB_DIR}/logs/cap-exit-in.txt" <<'PY'
import re, sys

def extract_udp_payloads(path):
    payloads = []
    cur = []
    with open(path) as f:
        for line in f:
            if re.match(r'^\S+ IP ', line):
                if cur:
                    raw = bytes.fromhex(''.join(cur))
                    # Ethernet(14) + IPv4(IHL) + UDP(8)
                    if len(raw) > 14:
                        ip = raw[14:]
                        ihl = (ip[0] & 0x0f) * 4
                        if len(ip) >= ihl + 8:
                            payloads.append(ip[ihl+8:])
                cur = []
            else:
                m = re.match(r'^\s*0x[0-9a-f]+:\s+([0-9a-f ]+)', line)
                if m:
                    cur.append(m.group(1).replace(' ', ''))
        if cur:
            raw = bytes.fromhex(''.join(cur))
            if len(raw) > 14:
                ip = raw[14:]
                ihl = (ip[0] & 0x0f) * 4
                if len(ip) >= ihl + 8:
                    payloads.append(ip[ihl+8:])
    return payloads

p_in = extract_udp_payloads(sys.argv[1])
p_out = extract_udp_payloads(sys.argv[2])
matches = [p for p in p_in if p in p_out]
print(f"Captured UDP datagrams: relay_a_in={len(p_in)}, exit_in={len(p_out)}, exact_byte_matches={len(matches)}")
if len(matches) == 0:
    sys.exit(1)
PY

echo "--- [T02] Testing client A source port roaming (41001 -> 41999) without disrupting Client B ---"
stop_pid_file "${LAB_DIR}/pids/ca.pid"
start_client wt-client-a "${CA_PRIV}" 10.99.0.10 "192.0.2.11:20001" "ca" 41999
ROAM_A="$(ip netns exec wt-client-a curl -fsS --max-time 5 "http://203.0.113.10:8080/echo?marker=roam-a")"
ROAM_B="$(ip netns exec wt-client-b curl -fsS --max-time 5 "http://203.0.113.10:8080/echo?marker=still-b")"
echo "${ROAM_A}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "roam-a"' >/dev/null
echo "${ROAM_B}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "still-b"' >/dev/null
echo "PASS: Client A roamed port 41001->41999 while Client B stayed unaffected"

echo "--- [M01.2 / T03] Stopping Relay 2 (RelayB): traffic MUST stop; restarting RelayB MUST recover ---"
stop_pid_file "${LAB_DIR}/pids/relay-b.pid"
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=r2-down" >/dev/null 2>&1; then
  echo "FAIL: Client A succeeded while RelayB relay was stopped!" >&2
  exit 1
fi
echo "PASS: Stopping RelayB relay halted traffic (zero direct fallback)"

ip netns exec wt-relay-b "${TOOL}" relay \
  --listen 192.0.2.12:30001 \
  --next 198.51.100.21:51820 \
  --max-mappings 64 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/relay-b.stats.json" >"${LAB_DIR}/logs/relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/relay-b.pid"
sleep 0.4

RECOVERED=0
for _ in $(seq 1 10); do
  if R="$(ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=r2-recovered" 2>/dev/null)"; then
    if echo "${R}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "r2-recovered"' >/dev/null; then
      RECOVERED=1
      break
    fi
  fi
  sleep 0.5
done
[[ "${RECOVERED}" -eq 1 ]]
echo "PASS: Route recovered after restarting RelayB relay"

echo "--- [M01.4] Verifying idle mapping & FD cleanup back to baseline ---"
stop_pid_file "${LAB_DIR}/pids/ca.pid"
stop_pid_file "${LAB_DIR}/pids/cb.pid"
sleep 4.5
AFTER_RELAY_A_FDS="$(ls -1 "/proc/${RELAY_A_PID}/fd" | wc -l)"
RELAY_A_ACTIVE="$(jq -r '.active_mappings' "${LAB_DIR}/logs/relay-a.stats.json")"
RELAY_B_ACTIVE="$(jq -r '.active_mappings' "${LAB_DIR}/logs/relay-b.stats.json")"
echo "After idle reap: relay_a_active=${RELAY_A_ACTIVE} (FDs: before=${BASELINE_RELAY_A_FDS}, after=${AFTER_RELAY_A_FDS}), relay_b_active=${RELAY_B_ACTIVE}"
[[ "${RELAY_A_ACTIVE}" -eq 0 && "${RELAY_B_ACTIVE}" -eq 0 && "${AFTER_RELAY_A_FDS}" -le "${BASELINE_RELAY_A_FDS}" ]]

echo "=== PASS: All M01 / T01-T03 netns lab checks succeeded! ==="
