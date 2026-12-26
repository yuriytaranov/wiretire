#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="/tmp/wiretire-lab"
PID_DIR="${LAB_DIR}/pids"
NS_LIST=(
  wt-client-a
  wt-client-b
  wt-nat
  wt-wan
  wt-relay-a
  wt-relay-b
  wt-exit-a
  wt-exit-b
  wt-exit-c
  wt-target
)

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: lab.sh must be run as root (inside Lima VM via sudo)" >&2
    exit 1
  fi
}

snapshot_host_net() {
  echo "=== LINKS ==="
  ip -o link show | awk '{print $2, $3}' | sort
  echo "=== ADDRS ==="
  ip -o addr show | awk '{print $2, $3, $4}' | sort
  echo "=== ROUTES ==="
  ip route show | sort
  echo "=== NETNS ==="
  (ip netns list 2>/dev/null || true) | awk '{print $1}' | sort
  echo "=== IPTABLES ==="
  (iptables-save 2>/dev/null || true) | grep -v '^#' | grep -v '^:' | sort || true
}

stop_lab_pids() {
  if [[ -d "${PID_DIR}" ]]; then
    for pf in "${PID_DIR}"/*.pid; do
      [[ -e "${pf}" ]] || continue
      pid="$(cat "${pf}" 2>/dev/null || true)"
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
      fi
    done
    sleep 0.3
    for pf in "${PID_DIR}"/*.pid; do
      [[ -e "${pf}" ]] || continue
      pid="$(cat "${pf}" 2>/dev/null || true)"
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
      rm -f "${pf}"
    done
  fi
}

clean_lab() {
  require_root
  stop_lab_pids
  for ns in "${NS_LIST[@]}"; do
    if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "${ns}"; then
      ip netns pids "${ns}" 2>/dev/null | xargs -r kill -TERM 2>/dev/null || true
      sleep 0.1
      ip netns pids "${ns}" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
      ip netns del "${ns}"
    fi
  done
  rm -rf "${LAB_DIR}"
}

add_veth_pair() {
  local ns1="$1" if1="$2" ns2="$3" if2="$4"
  ip link add "wt-tmp-a" type veth peer name "wt-tmp-b"
  ip link set "wt-tmp-a" netns "${ns1}"
  ip link set "wt-tmp-b" netns "${ns2}"
  ip -n "${ns1}" link set "wt-tmp-a" name "${if1}"
  ip -n "${ns2}" link set "wt-tmp-b" name "${if2}"
}

setup_exit_firewall() {
  local ns="$1" egress_ip="$2"
  ip netns exec "${ns}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${ns}" iptables -P FORWARD DROP
  ip netns exec "${ns}" iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec "${ns}" iptables -A FORWARD -i awg0 -o egress0 -s 10.99.0.0/16 -d 203.0.113.0/24 -j ACCEPT
  ip netns exec "${ns}" iptables -t nat -A POSTROUTING -s 10.99.0.0/16 -o egress0 -j SNAT --to-source "${egress_ip}"
}

setup_lab() {
  require_root
  clean_lab
  mkdir -p "${PID_DIR}" "${LAB_DIR}/configs" "${LAB_DIR}/logs"
  chmod 700 "${LAB_DIR}" "${LAB_DIR}/configs"

  for ns in "${NS_LIST[@]}"; do
    ip netns add "${ns}"
    ip -n "${ns}" link set lo up
  done

  # 1. Client LAN (wt-client-a, wt-client-b -> wt-nat bridge br-lan 10.200.1.0/24)
  ip -n wt-nat link add br-lan type bridge
  ip -n wt-nat addr add 10.200.1.1/24 dev br-lan
  ip -n wt-nat link set br-lan up

  add_veth_pair wt-client-a eth0 wt-nat v-ca
  ip -n wt-client-a addr add 10.200.1.10/24 dev eth0
  ip -n wt-client-a link set eth0 up
  ip -n wt-client-a route add default via 10.200.1.1
  ip -n wt-nat link set v-ca master br-lan
  ip -n wt-nat link set v-ca up

  add_veth_pair wt-client-b eth0 wt-nat v-cb
  ip -n wt-client-b addr add 10.200.1.20/24 dev eth0
  ip -n wt-client-b link set eth0 up
  ip -n wt-client-b route add default via 10.200.1.1
  ip -n wt-nat link set v-cb master br-lan
  ip -n wt-nat link set v-cb up

  # 2. Outer transport links connected to wt-wan using /32 peer links with examples/network.yaml IPs
  add_veth_pair wt-nat wan0 wt-wan v-nat
  ip -n wt-nat addr add 192.0.2.100/32 peer 10.250.0.1 dev wan0
  ip -n wt-nat link set wan0 up
  ip -n wt-nat route add default via 10.250.0.1
  ip -n wt-wan addr add 10.250.0.1/32 peer 192.0.2.100 dev v-nat
  ip -n wt-wan link set v-nat up

  add_veth_pair wt-relay-a eth0 wt-wan v-relay-a
  ip -n wt-relay-a addr add 192.0.2.11/32 peer 10.250.0.2 dev eth0
  ip -n wt-relay-a link set eth0 up
  ip -n wt-relay-a route add default via 10.250.0.2
  ip -n wt-wan addr add 10.250.0.2/32 peer 192.0.2.11 dev v-relay-a
  ip -n wt-wan link set v-relay-a up

  add_veth_pair wt-relay-b eth0 wt-wan v-relay-b
  ip -n wt-relay-b addr add 192.0.2.12/32 peer 10.250.0.3 dev eth0
  ip -n wt-relay-b link set eth0 up
  ip -n wt-relay-b route add default via 10.250.0.3
  ip -n wt-wan addr add 10.250.0.3/32 peer 192.0.2.12 dev v-relay-b
  ip -n wt-wan link set v-relay-b up

  add_veth_pair wt-exit-a eth0 wt-wan v-exit-a
  ip -n wt-exit-a addr add 198.51.100.21/32 peer 10.250.0.4 dev eth0
  ip -n wt-exit-a link set eth0 up
  ip -n wt-exit-a route add default via 10.250.0.4
  ip -n wt-wan addr add 10.250.0.4/32 peer 198.51.100.21 dev v-exit-a
  ip -n wt-wan link set v-exit-a up

  add_veth_pair wt-exit-b eth0 wt-wan v-exit-b
  ip -n wt-exit-b addr add 198.51.100.22/32 peer 10.250.0.5 dev eth0
  ip -n wt-exit-b link set eth0 up
  ip -n wt-exit-b route add default via 10.250.0.5
  ip -n wt-wan addr add 10.250.0.5/32 peer 198.51.100.22 dev v-exit-b
  ip -n wt-wan link set v-exit-b up

  add_veth_pair wt-exit-c eth0 wt-wan v-exit-c
  ip -n wt-exit-c addr add 198.51.100.23/32 peer 10.250.0.6 dev eth0
  ip -n wt-exit-c link set eth0 up
  ip -n wt-exit-c route add default via 10.250.0.6
  ip -n wt-wan addr add 10.250.0.6/32 peer 198.51.100.23 dev v-exit-c
  ip -n wt-wan link set v-exit-c up

  # 3. Private egress bridge in wt-target (203.0.113.10/24) reachable ONLY from Exit nodes:
  # exit-a (203.0.113.21), exit-b (203.0.113.22), exit-c (203.0.113.23).
  # wt-wan has NO route to 203.0.113.0/24, guaranteeing direct access from clients is impossible.
  ip -n wt-target link add br-egress type bridge
  ip -n wt-target addr add 203.0.113.10/24 dev br-egress
  ip -n wt-target link set br-egress up

  add_veth_pair wt-exit-a egress0 wt-target v-eg-a
  ip -n wt-exit-a addr add 203.0.113.21/24 dev egress0
  ip -n wt-exit-a link set egress0 up
  ip -n wt-target link set v-eg-a master br-egress
  ip -n wt-target link set v-eg-a up

  add_veth_pair wt-exit-b egress0 wt-target v-eg-b
  ip -n wt-exit-b addr add 203.0.113.22/24 dev egress0
  ip -n wt-exit-b link set egress0 up
  ip -n wt-target link set v-eg-b master br-egress
  ip -n wt-target link set v-eg-b up

  add_veth_pair wt-exit-c egress0 wt-target v-eg-c
  ip -n wt-exit-c addr add 203.0.113.23/24 dev egress0
  ip -n wt-exit-c link set egress0 up
  ip -n wt-target link set v-eg-c master br-egress
  ip -n wt-target link set v-eg-c up

  # 4. Enable IPv4 forwarding inside router/exit namespaces ONLY.
  ip netns exec wt-nat sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec wt-wan sysctl -q -w net.ipv4.ip_forward=1

  # 5. Client NAT: both wt-client-a and wt-client-b share single external IP 192.0.2.100.
  ip netns exec wt-nat iptables -t nat -A POSTROUTING -s 10.200.1.0/24 -o wan0 -j SNAT --to-source 192.0.2.100

  # 6. Exit firewalls & egress NAT:
  setup_exit_firewall wt-exit-a 203.0.113.21
  setup_exit_firewall wt-exit-b 203.0.113.22
  setup_exit_firewall wt-exit-c 203.0.113.23
}

case "${1:-}" in
  up)
    setup_lab
    echo "WireTire netns lab is UP (5 nodes + 2 clients + target)"
    ;;
  clean)
    clean_lab
    echo "WireTire netns lab is CLEAN"
    ;;
  snapshot)
    snapshot_host_net
    ;;
  *)
    echo "usage: $0 {up|clean|snapshot}" >&2
    exit 2
    ;;
esac
