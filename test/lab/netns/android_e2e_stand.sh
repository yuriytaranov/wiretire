#!/usr/bin/env bash
set -euo pipefail

# Starts a persistent 4-node Linux WireTire test network inside wiretire-lab using the
# INSTALLED Linux CLI (/usr/bin/wiretire & /usr/bin/wiretire-server), exposing ONLY the
# entry node 'relay-a' to a host LAN IP (e.g. 192.0.2.50) for Android E2E acceptance.
#
# Usage (inside wiretire-lab as root):
#   android_e2e_stand.sh up <LAN_IP>
#   android_e2e_stand.sh invite [USER_ID]
#   android_e2e_stand.sh approve-latest
#   android_e2e_stand.sh break-direct-exit-a
#   android_e2e_stand.sh restore-direct-exit-a
#   android_e2e_stand.sh revoke-device <DEVICE_ID>
#   android_e2e_stand.sh logs
#   android_e2e_stand.sh down

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
BRIDGE_PY="${REPO_ROOT}/test/lab/android_lan_bridge.py"

W="/tmp/wiretire-android-e2e"
OWNER_HOME="${W}/owner-home"
CLIENT_USER="${WIRETIR_LAB_USER:-${SUDO_USER:-$(id -un 1000 2>/dev/null || echo nobody)}}"
CLIENT_UID="$(id -u "${CLIENT_USER}")"
CLIENT_GID="$(id -g "${CLIENT_USER}")"

run_owner() {
  ip netns exec wt-client-a setpriv --reuid="${CLIENT_UID}" --regid="${CLIENT_GID}" --clear-groups \
    env HOME="${OWNER_HOME}" XDG_CONFIG_HOME="${OWNER_HOME}/.config" /usr/bin/wiretire "$@"
}

wait_tcp() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 80); do
    if ip netns exec "${ns}" python3 -c "import socket; s=socket.create_connection(('${ip}',${port}),0.3); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${ns} ${ip}:${port} not listening" >&2
  return 1
}

cmd_down() {
  if [[ -d "${W}/pids" ]]; then
    for pf in "${W}/pids"/*.pid; do
      [[ -f "${pf}" ]] || continue
      kill -TERM "$(cat "${pf}")" 2>/dev/null || true
    done
    sleep 0.3
  fi
  "${LAB_SH}" clean >/dev/null 2>&1 || true
  rm -rf "${W}"
  echo "Android E2E stand stopped and cleaned"
}

cmd_up() {
  local lan_ip="${1:?LAN_IP is required (e.g. android_e2e_stand.sh up <LAN_IP>)}"
  cmd_down >/dev/null 2>&1 || true

  "${LAB_SH}" up
  mkdir -p "${W}/pids" "${W}/logs" "${W}/invites" "${OWNER_HOME}/.config/wiretire"
  chown -R "${CLIENT_USER}:" "${OWNER_HOME}" "${W}/invites"
  chmod 755 "${W}" "${W}/logs" "${W}/pids"

  # Give wt-relay-a the advertised LAN IP as a secondary /32 routed through wt-wan so both
  # internal nodes (relay-b/exit-a/exit-b) AND the Android device (via host LAN bridge) reach relay-a
  # at the exact same advertised endpoint ${lan_ip}:7443 and UDP ${lan_ip}:20000..20009!
  ip -n wt-relay-a addr add "${lan_ip}/32" dev eth0
  ip -n wt-wan route replace "${lan_ip}/32" dev v-relay-a

  # Allow 10.199.0.0/16 forwarding & SNAT on wt-exit-a (Pilot Fix 1 custom subnet)
  ip netns exec wt-exit-a iptables -A FORWARD -i awg0 -o egress0 -s 10.199.0.0/16 -d 203.0.113.0/24 -j ACCEPT
  ip netns exec wt-exit-a iptables -t nat -A POSTROUTING -s 10.199.0.0/16 -o egress0 -j SNAT --to-source 203.0.113.21

  # Controlled services behind Exits:
  # HTTP echo on 203.0.113.10:8080 (logs remote_ip = 203.0.113.21 for exit-a, 203.0.113.22 for exit-b)
  # Upstream DNS for exit-a: 203.0.113.10:53 (resolves *.exit-a.lab.test -> 203.0.113.10)
  # Upstream DNS for exit-b: 203.0.113.11:53 (resolves *.exit-b.lab.test -> 203.0.113.10)
  ip -n wt-target addr add 203.0.113.11/24 dev br-egress 2>/dev/null || true

  ip netns exec wt-target "${TOOL}" echo --listen 203.0.113.10:8080 --id exit-target.lab.test --request-log "${W}/logs/echo-exit.jsonl" >"${W}/logs/echo-exit.log" 2>&1 &
  echo $! > "${W}/pids/echo-exit.pid"
  ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.10:53 --query-log "${W}/logs/dns-exit-a.jsonl" \
    --record echo.lab.test=203.0.113.10 --record '*.exit-a.lab.test=203.0.113.10' --record '*.wt-exit.test=203.0.113.10' >"${W}/logs/dns-exit-a.log" 2>&1 &
  echo $! > "${W}/pids/dns-exit-a.pid"
  ip netns exec wt-target "${TOOL}" dns --listen 203.0.113.11:53 --query-log "${W}/logs/dns-exit-b.jsonl" \
    --record echo.lab.test=203.0.113.10 --record '*.exit-b.lab.test=203.0.113.10' --record '*.wt-exit.test=203.0.113.10' >"${W}/logs/dns-exit-b.log" 2>&1 &
  echo $! > "${W}/pids/dns-exit-b.pid"
  sleep 0.3

  # 1. Init & start relay-a (entry relay + controller) advertising ${lan_ip}:7443
  ip netns exec wt-relay-a /usr/bin/wiretire-server --init \
    --data-dir "${W}/node-relay-a" --network-id "wt-android-e2e" --node-id "relay-a" --label "Узел A" \
    --listen "0.0.0.0:7443" --endpoint "${lan_ip}:7443" \
    --raft-listen "192.0.2.11:7444" --raft-addr "192.0.2.11:7444" \
    --bootstrap-out "${W}/bootstrap.uri" >/dev/null

  ip netns exec wt-relay-a /usr/bin/wiretire-server \
    --data-dir "${W}/node-relay-a" --listen "0.0.0.0:7443" --raft-listen "192.0.2.11:7444" --raft-addr "192.0.2.11:7444" \
    --enable-dataplane --relay-bind-ip "0.0.0.0" --enable-monitoring --probe-interval 5s --probe-ttl 18s \
    >"${W}/logs/node-relay-a.log" 2>&1 &
  echo $! > "${W}/pids/node-relay-a.pid"
  wait_tcp wt-relay-a "${lan_ip}" 7443

  chown "${CLIENT_USER}:" "${W}/bootstrap.uri"
  run_owner bootstrap --owner owner --device linux-owner-1 --bundle-file "${W}/bootstrap.uri" >/dev/null
  rm -f "${W}/bootstrap.uri"

  join_node() {
    local ns="$1" nid="$2" lbl="$3" nip="$4" is_exit="$5" cidr="${6:-10.99.0.1/16}" edns="${7:-auto}" up="${8:-}"
    local ndir="${W}/node-${nid}"
    mkdir -p "${ndir}"
    run_owner invite create --kind node --ttl 5m --out "${W}/invites/inv-${nid}.uri" >/dev/null
    local pj enr fp
    pj="$(ip netns exec "${ns}" /usr/bin/wiretire-server \
      --join "${lan_ip}:7443" --join-prepare-only --json \
      --data-dir "${ndir}" --node-id "${nid}" --label "${lbl}" \
      --listen "${nip}:7443" --endpoint "${nip}:7443" --raft-listen "${nip}:7444" --raft-addr "${nip}:7444" \
      --invite-file "${W}/invites/inv-${nid}.uri")"
    enr="$(printf '%s' "${pj}" | jq -r .enrollment_id)"
    fp="$(printf '%s' "${pj}" | jq -r .public_key_fingerprint)"
    run_owner approve --enrollment "${enr}" --fingerprint "${fp}" >/dev/null
    local extra=(--enable-dataplane --relay-bind-ip "${nip}" --enable-monitoring --probe-interval 5s --probe-ttl 18s)
    if [[ "${is_exit}" == "exit" ]]; then
      extra+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr "${cidr}" --exit-dns "${edns}" --exit-dns-upstream "${up}")
    fi
    ip netns exec "${ns}" /usr/bin/wiretire-server \
      --join "${lan_ip}:7443" \
      --data-dir "${ndir}" --node-id "${nid}" --label "${lbl}" \
      --listen "${nip}:7443" --endpoint "${nip}:7443" --raft-listen "${nip}:7444" --raft-addr "${nip}:7444" \
      --invite-file "${W}/invites/inv-${nid}.uri" "${extra[@]}" >"${W}/logs/node-${nid}.log" 2>&1 &
    echo $! > "${W}/pids/node-${nid}.pid"
    wait_tcp "${ns}" "${nip}" 7443
    for _ in $(seq 1 60); do
      if run_owner cluster status --endpoint "${nip}:7443" --json 2>/dev/null \
         | jq -e --arg id "${nid}" '.voters // [] | map(.node_id) | index($id) != null' >/dev/null 2>&1; then
        return 0
      fi
      sleep 0.2
    done
    echo "FAIL: node ${nid} did not promote to voter" >&2
    return 1
  }

  join_node wt-relay-b relay-b "Узел B" 192.0.2.12    relay
  join_node wt-exit-a  exit-a  "Узел C" 198.51.100.21 exit "10.199.0.1/16" "auto" "203.0.113.10:53"
  join_node wt-exit-b  exit-b  "Узел D" 198.51.100.22 exit "10.99.0.1/16"  "auto" "203.0.113.11:53"

  # Create & publish routes:
  # - work ("Работа"): relay-a -> exit-a (Exit 203.0.113.21, TUN 10.199.x, DNS 10.199.0.1)
  # - daily ("Повседневный"): relay-a -> exit-b (Exit 203.0.113.22, TUN 10.99.x, DNS 10.99.0.1)
  run_owner route create work --name "Работа" --via relay-a --exit exit-a >/dev/null
  run_owner route prepare work --revision 1 >/dev/null
  run_owner route publish work --revision 1 >/dev/null

  run_owner route create daily --name "Повседневный" --via relay-a --exit exit-b >/dev/null
  run_owner route prepare daily --revision 1 >/dev/null
  run_owner route publish daily --revision 1 >/dev/null

  # Start Unix+TCP bridge exposing ONLY relay-a (${lan_ip}:7443 + UDP 20000..20009) to Lima root localhost
  ip netns exec wt-relay-a python3 "${BRIDGE_PY}" vm-netns \
    --entry-ip "${lan_ip}" --ctrl-sock "${W}/ctrl.sock" --udp-sock "${W}/udp.sock" --ctrl-port 7443 \
    >"${W}/logs/bridge-netns.log" 2>&1 &
  echo $! > "${W}/pids/bridge-netns.pid"
  sleep 0.3

  python3 "${BRIDGE_PY}" vm-root \
    --ctrl-sock "${W}/ctrl.sock" --udp-sock "${W}/udp.sock" \
    --ctrl-tcp-port 17443 --udp-tcp-port 17445 \
    >"${W}/logs/bridge-root.log" 2>&1 &
  echo $! > "${W}/pids/bridge-root.pid"
  sleep 0.3

  echo "Android E2E stand UP! Entry endpoint=${lan_ip}:7443 (bridge localhost 17443/17445)"
  run_owner routes
}

case "${1:-}" in
  up) cmd_up "${2:?LAN_IP is required}" ;;
  down) cmd_down ;;
  invite)
    run_owner invite create --user "${2:-owner}" --kind device --ttl 15m
    ;;
  pending)
    run_owner pending --json
    ;;
  approve-latest)
    pj="$(run_owner pending --json)"
    enr="$(printf '%s' "${pj}" | jq -r '.[0].enrollment_id')"
    fp="$(printf '%s' "${pj}" | jq -r '.[0].public_key_fingerprint')"
    echo "Approving ${enr} fp=${fp}"
    run_owner approve --enrollment "${enr}" --fingerprint "${fp}"
    ;;
  break-direct-exit-a)
    ip netns exec wt-relay-a iptables -I OUTPUT -d 198.51.100.21 -p udp -j DROP
    echo "Injected UDP fault relay-a -> exit-a"
    ;;
  restore-direct-exit-a)
    ip netns exec wt-relay-a iptables -D OUTPUT -d 198.51.100.21 -p udp -j DROP 2>/dev/null || true
    echo "Restored UDP relay-a -> exit-a"
    ;;
  fix-work-via-relay-b)
    run_owner route save work --name "Работа" --via relay-a,relay-b --exit exit-a
    run_owner route prepare work --revision 2
    run_owner route publish work --revision 2
    ;;
  rename-work)
    run_owner route rename work --name "${2:-Работа-2}"
    ;;
  revoke-device)
    run_owner device revoke --device "${2:?device_id required}" --reason "E2E device revoke test"
    ;;
  owner-check)
    run_owner devices
    run_owner routes
    ;;
  logs)
    echo "=== echo-exit.jsonl ==="
    cat "${W}/logs/echo-exit.jsonl" 2>/dev/null || true
    echo "=== dns-exit-a.jsonl (tail 25) ==="
    tail -n 25 "${W}/logs/dns-exit-a.jsonl" 2>/dev/null || true
    echo "=== dns-exit-b.jsonl (tail 25) ==="
    tail -n 25 "${W}/logs/dns-exit-b.jsonl" 2>/dev/null || true
    ;;
  *)
    echo "usage: $0 {up|down|invite|pending|approve-latest|break-direct-exit-a|restore-direct-exit-a|fix-work-via-relay-b|rename-work|revoke-device|owner-check|logs}" >&2
    exit 2
    ;;
esac
