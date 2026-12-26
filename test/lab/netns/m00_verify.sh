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

SNAP_BEFORE="$(mktemp)"
SNAP_AFTER="$(mktemp)"
trap 'rm -f "${SNAP_BEFORE}" "${SNAP_AFTER}"' EXIT

echo "=== [M00.1] Capturing host network snapshot BEFORE lab ==="
"${LAB_SH}" clean >/dev/null 2>&1 || true
"${LAB_SH}" snapshot > "${SNAP_BEFORE}"

echo "=== Setting up isolated WireTire netns lab ==="
"${LAB_SH}" up

# Start controlled HTTP echo & local DNS inside wt-target (203.0.113.10)
ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id echo.lab.test >"${LAB_DIR}/logs/echo.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/echo.pid"

ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 \
  --record echo.lab.test=203.0.113.10 \
  --record marker.lab.test=203.0.113.99 >"${LAB_DIR}/logs/dns.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/dns.pid"

sleep 0.4

echo "=== [M00.3] Verifying isolation: client MUST NOT reach target without tunnel ==="
if ip netns exec wt-client-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=direct-must-fail" >/dev/null 2>&1; then
  echo "FAIL: client reached 203.0.113.10 without tunnel!" >&2
  "${LAB_SH}" clean
  exit 1
fi
echo "PASS: client cannot reach 203.0.113.10 directly without tunnel"

echo "=== [M00.3] Verifying positive control: Exit CAN reach echo & DNS ==="
EXIT_ECHO="$(ip netns exec wt-exit-a curl -fsS --max-time 2 "http://203.0.113.10:8080/echo?marker=exit-control")"
echo "Exit echo response: ${EXIT_ECHO}"
echo "${EXIT_ECHO}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "exit-control"' >/dev/null

EXIT_DNS="$(ip netns exec wt-exit-a dig +short +time=2 @203.0.113.10 marker.lab.test A)"
echo "Exit DNS marker.lab.test -> ${EXIT_DNS}"
[[ "${EXIT_DNS}" == "203.0.113.99" ]]

echo "=== [M00.2] Testing real AmneziaWG (kernel TUN) direct client <-> Exit in netns ==="
EXIT_KEYS="$(${TOOL} genkey)"
CLIENT_KEYS="$(${TOOL} genkey)"
EXIT_PRIV="$(echo "${EXIT_KEYS}" | jq -r .private_key)"
EXIT_PUB="$(echo "${EXIT_KEYS}" | jq -r .public_key)"
CLIENT_PRIV="$(echo "${CLIENT_KEYS}" | jq -r .private_key)"
CLIENT_PUB="$(echo "${CLIENT_KEYS}" | jq -r .public_key)"

AWG_PROF='{"name":"awg-v1-default","jc":4,"jmin":40,"jmax":70,"s1":32,"s2":48,"h1":104857601,"h2":209715202,"h3":314572803,"h4":419430404}'

cat > "${LAB_DIR}/configs/exit.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${EXIT_PRIV}",
  "listen_port": 51820,
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${CLIENT_PUB}", "allowed_ips": ["10.99.0.10/32"]}
  ]
}
EOF

cat > "${LAB_DIR}/configs/client-a.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${CLIENT_PRIV}",
  "profile": ${AWG_PROF},
  "peers": [
    {"public_key": "${EXIT_PUB}", "endpoint": "198.51.100.21:51820", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/24"], "persistent_keepalive": 5}
  ]
}
EOF
chmod 600 "${LAB_DIR}/configs/"*.json

ip netns exec wt-exit-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/exit.json" --ready-file "${LAB_DIR}/exit.ready" >"${LAB_DIR}/logs/exit-awg.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/exit-awg.pid"
ip netns exec wt-client-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/client-a.json" --ready-file "${LAB_DIR}/ca.ready" >"${LAB_DIR}/logs/ca-awg.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/ca-awg.pid"

for _ in $(seq 1 50); do
  [[ -f "${LAB_DIR}/exit.ready" && -f "${LAB_DIR}/ca.ready" ]] && break
  sleep 0.1
done

ip -n wt-exit-a addr add 10.99.0.1/24 dev awg0
ip -n wt-exit-a link set awg0 up
ip -n wt-client-a addr add 10.99.0.10/24 dev awg0
ip -n wt-client-a link set awg0 up
ip -n wt-client-a route add 203.0.113.0/24 dev awg0

TUN_ECHO="$(ip netns exec wt-client-a curl -fsS --max-time 5 "http://203.0.113.10:8080/echo?marker=m00-awg-ok")"
echo "Client through real AWG TUN echo response: ${TUN_ECHO}"
echo "${TUN_ECHO}" | jq -e '.remote_ip == "203.0.113.21" and .marker == "m00-awg-ok"' >/dev/null

TUN_DNS="$(ip netns exec wt-client-a dig +short +time=3 @203.0.113.10 marker.lab.test A)"
echo "Client through real AWG TUN DNS marker.lab.test -> ${TUN_DNS}"
[[ "${TUN_DNS}" == "203.0.113.99" ]]

echo "=== [M00.1] Tearing down lab and verifying host network snapshot AFTER ==="
"${LAB_SH}" clean
"${LAB_SH}" snapshot > "${SNAP_AFTER}"

if ! diff -u "${SNAP_BEFORE}" "${SNAP_AFTER}"; then
  echo "FAIL: host network snapshot changed after lab cleanup!" >&2
  exit 1
fi
echo "PASS: M00.1, M00.2, M00.3 all verified (host snapshot identical before/after)"
