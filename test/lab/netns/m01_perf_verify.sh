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

echo "========================================================================"
echo "WireTire M01 Extended Performance & Endurance Benchmark (wiretire-lab)"
echo "Identical load: TCP bidir 10s + UDP bidir 10s (30 Mbps/dir, 1160B pkt)"
echo "Plus 30s sustained bidirectional TCP+UDP leak/resource stability check"
echo "========================================================================"

"${LAB_SH}" up

ip netns exec wt-target "${TOOL}" perf-server \
  --tcp-listen 203.0.113.10:9001 \
  --udp-listen 203.0.113.10:9002 >"${LAB_DIR}/logs/perf-server.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/perf-server.pid"
sleep 0.3

EXIT_KEYS="$(${TOOL} genkey)"
CA_KEYS="$(${TOOL} genkey)"
EXIT_PRIV="$(echo "${EXIT_KEYS}" | jq -r .private_key)"
EXIT_PUB="$(echo "${EXIT_KEYS}" | jq -r .public_key)"
CA_PRIV="$(echo "${CA_KEYS}" | jq -r .private_key)"
CA_PUB="$(echo "${CA_KEYS}" | jq -r .public_key)"

AWG_PROF='{"name":"awg-v1-default","jc":4,"jmin":40,"jmax":70,"s1":32,"s2":48,"h1":104857601,"h2":209715202,"h3":314572803,"h4":419430404}'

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

start_exit() {
  cat > "${LAB_DIR}/configs/exit.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${EXIT_PRIV}",
  "listen_port": 51820,
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${CA_PUB}", "allowed_ips": ["10.99.0.10/32"]}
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
  local endpoint="$1"
  cat > "${LAB_DIR}/configs/ca.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${CA_PRIV}",
  "listen_port": 41001,
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${EXIT_PUB}", "endpoint": "${endpoint}", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/24"], "persistent_keepalive": 5}
  ]
}
EOF
  chmod 600 "${LAB_DIR}/configs/ca.json"
  rm -f "${LAB_DIR}/ca.ready"
  ip netns exec wt-client-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/ca.json" --ready-file "${LAB_DIR}/ca.ready" >"${LAB_DIR}/logs/ca.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/ca.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/ca.ready" ]] && break; sleep 0.1; done
  ip -n wt-client-a addr add 10.99.0.10/24 dev awg0
  ip -n wt-client-a link set awg0 up
  ip -n wt-client-a route replace 203.0.113.0/24 dev awg0
}

sample_proc() {
  local label="$1" pid="$2"
  if [[ -z "${pid}" ]] || ! kill -0 "${pid}" 2>/dev/null; then
    echo "${label}: not running"
    return
  fi
  local rss pcpu fds
  read -r rss pcpu < <(ps -o rss=,pcpu= -p "${pid}")
  fds="$(ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l)"
  echo "${label}: pid=${pid} rss_kib=${rss} cpu_pct=${pcpu} fds=${fds}"
}

run_mode_bench() {
  local name="$1" endpoint="$2" watch_pids="$3"
  echo ""
  echo ">>> MODE: ${name} (endpoint=${endpoint})"
  start_client "${endpoint}"
  # Warm-up handshake with 1s UDP
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --target 203.0.113.10:9002 --duration 1s --udp-mbps 5 --udp-pkt-bytes 1160 >/dev/null

  echo "[${name}] Running TCP bidirectional (10s)..."
  ip netns exec wt-client-a "${TOOL}" perf-client --mode tcp --target 203.0.113.10:9001 --duration 10s > "${LAB_DIR}/logs/tcp-${name}.json" &
  local tcp_pid=$!
  sleep 5
  echo "[${name}] Mid-TCP resource snapshot:"
  for item in ${watch_pids}; do
    IFS=: read -r lbl pid <<< "${item}"
    sample_proc "  ${lbl}" "${pid}"
  done
  wait "${tcp_pid}"
  echo "[${name}] TCP result:"
  cat "${LAB_DIR}/logs/tcp-${name}.json"

  echo "[${name}] Running UDP bidirectional (10s, target 30 Mbps/dir = 60 Mbps total, 1160B)..."
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --target 203.0.113.10:9002 --duration 10s --udp-mbps 30 --udp-pkt-bytes 1160 > "${LAB_DIR}/logs/udp-${name}.json" &
  local udp_pid=$!
  sleep 5
  echo "[${name}] Mid-UDP resource snapshot:"
  for item in ${watch_pids}; do
    IFS=: read -r lbl pid <<< "${item}"
    sample_proc "  ${lbl}" "${pid}"
  done
  wait "${udp_pid}"
  echo "[${name}] UDP result:"
  cat "${LAB_DIR}/logs/udp-${name}.json"

  stop_pid_file "${LAB_DIR}/pids/ca.pid"
}

start_exit
EXIT_PID="$(cat "${LAB_DIR}/pids/exit.pid")"

# 1. Direct AWG (0 relays)
run_mode_bench "direct-0relay" "198.51.100.21:51820" "exit:${EXIT_PID}"

# 2. 1 Relay (RelayA -> ExitA)
ip netns exec wt-relay-a "${TOOL}" relay \
  --listen 192.0.2.11:20000 \
  --next 198.51.100.21:51820 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/r1-1hop.stats.json" >"${LAB_DIR}/logs/r1-1hop.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/r1.pid"
sleep 0.3
R1_PID="$(cat "${LAB_DIR}/pids/r1.pid")"
run_mode_bench "1relay" "192.0.2.11:20000" "relay-a:${R1_PID} exit:${EXIT_PID}"
stop_pid_file "${LAB_DIR}/pids/r1.pid"

# 3. 2 Relays (RelayA -> RelayB -> ExitA)
ip netns exec wt-relay-b "${TOOL}" relay \
  --listen 192.0.2.12:30001 \
  --next 198.51.100.21:51820 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/relay-b.stats.json" >"${LAB_DIR}/logs/relay-b.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/relay-b.pid"

ip netns exec wt-relay-a "${TOOL}" relay \
  --listen 192.0.2.11:20001 \
  --next 192.0.2.12:30001 \
  --idle-timeout 3s \
  --stats-file "${LAB_DIR}/logs/relay-a.stats.json" >"${LAB_DIR}/logs/relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/relay-a.pid"
sleep 0.4

RELAY_A_PID="$(cat "${LAB_DIR}/pids/relay-a.pid")"
RELAY_B_PID="$(cat "${LAB_DIR}/pids/relay-b.pid")"
BASE_RELAY_A_FD="$(ls -1 "/proc/${RELAY_A_PID}/fd" | wc -l)"
BASE_RELAY_B_FD="$(ls -1 "/proc/${RELAY_B_PID}/fd" | wc -l)"

run_mode_bench "2relay" "192.0.2.11:20001" "relay-a:${RELAY_A_PID} relay-b:${RELAY_B_PID} exit:${EXIT_PID}"

# 4. Sustained 30s bidirectional TCP + UDP stress test through 2 relays with periodic leak sampling
echo ""
echo ">>> SUSTAINED ENDURANCE TEST: 30s simultaneous bidirectional TCP + UDP through 2 relays"
start_client "192.0.2.11:20001"
sleep 0.3

echo "Baseline (before sustained load):"
sample_proc "  relay-a" "${RELAY_A_PID}"
sample_proc "  relay-b" "${RELAY_B_PID}"
sample_proc "  exit" "${EXIT_PID}"

ip netns exec wt-client-a "${TOOL}" perf-client --mode tcp --target 203.0.113.10:9001 --duration 30s > "${LAB_DIR}/logs/sustained-tcp.json" &
STCP_PID=$!
ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --target 203.0.113.10:9002 --duration 30s --udp-mbps 20 --udp-pkt-bytes 1160 > "${LAB_DIR}/logs/sustained-udp.json" &
SUDP_PID=$!

S_RSS_FIRST=""
R_RSS_FIRST=""
for t in 5 10 15 20 25 30; do
  sleep 5
  echo "Sample t=${t}s:"
  sample_proc "  relay-a" "${RELAY_A_PID}"
  sample_proc "  relay-b" "${RELAY_B_PID}"
  sample_proc "  exit" "${EXIT_PID}"
  s_rss="$(ps -o rss= -p "${RELAY_A_PID}" | tr -d ' ')"
  r_rss="$(ps -o rss= -p "${RELAY_B_PID}" | tr -d ' ')"
  if [[ -z "${S_RSS_FIRST}" ]]; then
    S_RSS_FIRST="${s_rss}"
    R_RSS_FIRST="${r_rss}"
  fi
done

wait "${STCP_PID}"
wait "${SUDP_PID}"

S_RSS_END="$(ps -o rss= -p "${RELAY_A_PID}" | tr -d ' ')"
R_RSS_END="$(ps -o rss= -p "${RELAY_B_PID}" | tr -d ' ')"

echo "Sustained TCP (30s) result:"
cat "${LAB_DIR}/logs/sustained-tcp.json"
echo "Sustained UDP (30s) result:"
cat "${LAB_DIR}/logs/sustained-udp.json"

stop_pid_file "${LAB_DIR}/pids/ca.pid"
sleep 4.5

AFTER_RELAY_A_FD="$(ls -1 "/proc/${RELAY_A_PID}/fd" | wc -l)"
AFTER_RELAY_B_FD="$(ls -1 "/proc/${RELAY_B_PID}/fd" | wc -l)"
RELAY_A_ACTIVE="$(jq -r '.active_mappings' "${LAB_DIR}/logs/relay-a.stats.json")"
RELAY_B_ACTIVE="$(jq -r '.active_mappings' "${LAB_DIR}/logs/relay-b.stats.json")"

echo ""
echo "Post-idle resource verification:"
sample_proc "  relay-a" "${RELAY_A_PID}"
sample_proc "  relay-b" "${RELAY_B_PID}"
echo "FDs: relay-a base=${BASE_RELAY_A_FD} after=${AFTER_RELAY_A_FD}; relay-b base=${BASE_RELAY_B_FD} after=${AFTER_RELAY_B_FD}"
echo "Active mappings after idle: relay-a=${RELAY_A_ACTIVE}, relay-b=${RELAY_B_ACTIVE}"
echo "RSS stability (KiB): relay-a t5=${S_RSS_FIRST} -> t30=${S_RSS_END}; relay-b t5=${R_RSS_FIRST} -> t30=${R_RSS_END}"

[[ "${RELAY_A_ACTIVE}" -eq 0 && "${RELAY_B_ACTIVE}" -eq 0 ]]
[[ "${AFTER_RELAY_A_FD}" -le "${BASE_RELAY_A_FD}" && "${AFTER_RELAY_B_FD}" -le "${BASE_RELAY_B_FD}" ]]
# Ensure RSS did not grow by more than 16 MiB (16384 KiB) between t=5s and t=30s
[[ $((S_RSS_END - S_RSS_FIRST)) -lt 16384 ]]
[[ $((R_RSS_END - R_RSS_FIRST)) -lt 16384 ]]

echo "=== PASS: M01 Extended TCP/UDP Throughput & Endurance Verification SUCCEEDED ==="
