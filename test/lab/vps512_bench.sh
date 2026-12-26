#!/usr/bin/env bash
set -euo pipefail

# Whole-machine 1 vCPU / 512 MiB RAM (no swap) VPS benchmark for WireTire (M10 §3.3 / T21).
# Runs ONLY the measured wiretire-server inside disposable Lima VM `wiretire-vps-512` (1 vCPU, 512 MiB, Swap=0).
# Places the other 2 Raft controllers, 1..4 independent AWG clients, load generators, and target perf-server
# completely OUTSIDE the measured VM inside disposable Lima VM `wiretire-bench-driver` over Lima's isolated `user-v2` network.
# Never modifies `wiretire-lab`, other VMs, real VPS, or host networking.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/.lab-tmp/reports}"
MATRIX_JSONL="${OUT_DIR}/vps512_matrix.jsonl"
RELAY_CSV="${OUT_DIR}/vps512_relay_15m.csv"
EXIT_CSV="${OUT_DIR}/vps512_exit_15m.csv"

VPS_VM="${VPS_VM:-wiretire-vps-512}"
DRV_VM="${DRV_VM:-wiretire-bench-driver}"
ENDURANCE_SEC="${ENDURANCE_SEC:-900}" # >= 900s (15 min) per role
MATRIX_ONLY="${MATRIX_ONLY:-0}"

# Optional offline verification of discrete-slice MemAvailable aggregation on a saved matrix JSONL
# without modifying the saved file or starting any VMs.
if [[ "${1:-}" == "--reaggregate" ]]; then
  TARGET_JSONL="${2:-${MATRIX_JSONL}}"
  python3 - "${TARGET_JSONL}" <<'PY'
import json, sys

path = sys.argv[1]
rows = [json.loads(line) for line in open(path) if line.strip()]
mismatches = 0
print(f"Reaggregating saved discrete MemAvailable slices from {path} ({len(rows)} records):")
print("(Note: minimum across recorded discrete slices != continuous sampling during peak load)")
for r in rows:
    win_min = float(r["min_guest_avail_mib"])
    post_val = float(r["vps"]["mem_avail_mib"])
    combined = round(min(win_min, post_val), 1)
    if win_min > post_val:
        mismatches += 1
    flag = " <-- post_slice_lower" if win_min > post_val else ""
    print(f"  {r['role']:5s} / {r['gomemlimit']:7s} / {r['label']:18s}: recorded_window={win_min:5.1f} MiB, post_slice={post_val:5.1f} MiB -> min_of_slices={combined:5.1f} MiB{flag}")
print(f"Summary: {mismatches}/{len(rows)} records had min_guest_avail_mib > vps.mem_avail_mib.")
PY
  exit 0
fi

BIN_SHA="$(shasum -a 256 "${REPO_ROOT}/bin/linux-arm64/wiretire-server" | awk '{print $1}')"
echo "========================================================================"
echo "WireTire Whole-Machine 1 vCPU / 512 MiB VPS Benchmark (M10 T21)"
echo "  wiretire-server linux/arm64 sha256: ${BIN_SHA}"
echo "  Measured VM: ${VPS_VM} | Driver VM: ${DRV_VM} | Endurance: ${ENDURANCE_SEC}s/role"
echo "========================================================================"

vps_exec() { limactl shell "${VPS_VM}" -- sudo bash -lc "$1"; }
drv_exec() { limactl shell "${DRV_VM}" -- sudo bash -lc "$1"; }

# Discover isolated user-v2 IPs
VPS_IP="$(vps_exec "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1 | head -n1")"
DRV_IP="$(drv_exec "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1 | head -n1")"
echo "Isolated user-v2 IPs: ${VPS_VM}=${VPS_IP}, ${DRV_VM}=${DRV_IP}"

# Record exact guest hardware & baseline OS memory BEFORE starting wiretire-server!
VPS_CPU="$(vps_exec "nproc")"
VPS_MEM_TOTAL_KIB="$(vps_exec "awk '/^MemTotal:/{print \$2}' /proc/meminfo")"
VPS_SWAP_TOTAL_KIB="$(vps_exec "awk '/^SwapTotal:/{print \$2}' /proc/meminfo")"
VPS_BASE_AVAIL_KIB="$(vps_exec "awk '/^MemAvailable:/{print \$2}' /proc/meminfo")"
VPS_BASE_USED_MIB="$(python3 -c "print(f'{(${VPS_MEM_TOTAL_KIB} - ${VPS_BASE_AVAIL_KIB})/1024:.1f}')")"
VPS_PROCS_BASE="$(vps_exec "ps -e --no-headers | wc -l | tr -d ' '")"
echo "Measured VM specs: vCPU=${VPS_CPU}, MemTotal=$((VPS_MEM_TOTAL_KIB/1024)) MiB (${VPS_MEM_TOTAL_KIB} KiB), Swap=${VPS_SWAP_TOTAL_KIB} KiB, Baseline OS used=${VPS_BASE_USED_MIB} MiB (MemAvailable=$((VPS_BASE_AVAIL_KIB/1024)) MiB), procs=${VPS_PROCS_BASE}"
[[ "${VPS_CPU}" -eq 1 && "${VPS_SWAP_TOTAL_KIB}" -eq 0 ]]

mkdir -p "${OUT_DIR}"
: > "${MATRIX_JSONL}"
if [[ "${MATRIX_ONLY}" != "1" ]]; then
  echo "ts_unix,elapsed_s,role,phase,clients,pid,cg_procs,total_procs,rss_mib,cg_cur_mib,cg_peak_mib,guest_mem_avail_mib,guest_mem_avail_min_mib,live_heap_mib,runtime_total_mib,gc_cycles,fds,goroutines,active_mappings,active_peers,cpu_pct,oom_events,oom_kills,leader_id,cp_errors" > "${RELAY_CSV}"
  echo "ts_unix,elapsed_s,role,phase,clients,pid,cg_procs,total_procs,rss_mib,cg_cur_mib,cg_peak_mib,guest_mem_avail_mib,guest_mem_avail_min_mib,live_heap_mib,runtime_total_mib,gc_cycles,fds,goroutines,active_mappings,active_peers,cpu_pct,oom_events,oom_kills,leader_id,cp_errors" > "${EXIT_CSV}"
fi

# Setup isolated target IP (203.0.113.10/32) + 4 client namespaces (c1..c4) on wiretire-bench-driver!
setup_driver_env() {
  drv_exec "
    set -euo pipefail
    pkill -9 -x wiretire-server 2>/dev/null || true
    pkill -9 -x wiretire-lab-tool 2>/dev/null || true
    for i in 1 2 3 4; do
      ip netns del wt-c\${i} 2>/dev/null || true
      ip link del v-c\${i}-a 2>/dev/null || true
      ip link del v-c\${i}-b 2>/dev/null || true
    done
    ip link del wt-drv-br 2>/dev/null || true
    ip link del wt-target0 2>/dev/null || true
    rm -rf /tmp/wt-vps512-drv
    mkdir -p /tmp/wt-vps512-drv/logs /tmp/wt-vps512-drv/configs

    # Target dummy interface 203.0.113.10/32 on bench-driver (unreachable from client netns except via AWG tunnel!)
    ip link add wt-target0 type dummy
    ip addr add 203.0.113.10/32 dev wt-target0
    ip link set wt-target0 up

    # Client bridge 10.210.0.1/24 -> NAT out eth0 (${DRV_IP})
    ip link add wt-drv-br type bridge
    ip addr add 10.210.0.1/24 dev wt-drv-br
    ip link set wt-drv-br up
    sysctl -q -w net.ipv4.ip_forward=1
    iptables -t nat -F POSTROUTING
    iptables -t nat -A POSTROUTING -s 10.210.0.0/24 -o eth0 -j MASQUERADE
    iptables -t nat -A POSTROUTING -s 10.99.0.0/16 -o wt-target0 -j MASQUERADE

    for i in 1 2 3 4; do
      ip netns add wt-c\${i}
      ip -n wt-c\${i} link set lo up
      ip link add v-c\${i}-a type veth peer name v-c\${i}-b
      ip link set v-c\${i}-a netns wt-c\${i}
      ip -n wt-c\${i} link set v-c\${i}-a name eth0
      ip -n wt-c\${i} addr add 10.210.0.\$((10+i))/24 dev eth0
      ip -n wt-c\${i} link set eth0 up
      ip -n wt-c\${i} route add default via 10.210.0.1
      # Block direct route to 203.0.113.10 from client netns so traffic MUST go through awg0!
      ip -n wt-c\${i} route add unreachable 203.0.113.10/32 metric 500
      ip link set v-c\${i}-b master wt-drv-br
      ip link set v-c\${i}-b up
    done

    # Start target perf-server on 203.0.113.10:9001/9002
    ${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool perf-server \
      --tcp-listen 203.0.113.10:9001 --udp-listen 203.0.113.10:9002 \
      >/tmp/wt-vps512-drv/logs/perf-server.log 2>&1 &
    echo \$! > /tmp/wt-vps512-drv/perf-server.pid
  "
}

cleanup_vps() {
  vps_exec "
    pkill -TERM -x wiretire-server 2>/dev/null || true
    sleep 0.3
    pkill -KILL -x wiretire-server 2>/dev/null || true
    ip link del awg0 2>/dev/null || true
    ip route del 203.0.113.10/32 2>/dev/null || true
    iptables -t nat -F POSTROUTING 2>/dev/null || true
    if [[ -d /sys/fs/cgroup/wt-vps512 ]]; then
      rmdir /sys/fs/cgroup/wt-vps512 2>/dev/null || true
    fi
    rm -rf /tmp/wt-vps512
  " >/dev/null 2>&1 || true
}

# Read single snapshot of ALL metrics from wiretire-vps-512
sample_vps_json() {
  vps_exec '
    PID="$(cat /tmp/wt-vps512/server.pid 2>/dev/null || echo 0)"
    CG="/sys/fs/cgroup/wt-vps512"
    RSS_KIB="$(ps -o rss= -p "${PID}" 2>/dev/null | tr -d " " || echo 0)"
    CPU_TICKS="$(awk "{print \$14+\$15}" "/proc/${PID}/stat" 2>/dev/null || echo 0)"
    FDS="$(ls -1 "/proc/${PID}/fd" 2>/dev/null | wc -l | tr -d " " || echo 0)"
    CG_PROCS="$(wc -l < "${CG}/cgroup.procs" 2>/dev/null | tr -d " " || echo 0)"
    TOT_PROCS="$(ps -e --no-headers | wc -l | tr -d " ")"
    CG_CUR="$(cat "${CG}/memory.current" 2>/dev/null || echo 0)"
    CG_PEAK="$(cat "${CG}/memory.peak" 2>/dev/null || echo 0)"
    OOM="$(awk "\$1==\"oom\"{print \$2}" "${CG}/memory.events" 2>/dev/null || echo 0)"
    OOM_K="$(awk "\$1==\"oom_kill\"{print \$2}" "${CG}/memory.events" 2>/dev/null || echo 0)"
    MEM_AVAIL="$(awk "/^MemAvailable:/{print \$2}" /proc/meminfo)"
    DMESG_OOM="$(dmesg 2>/dev/null | grep -ci "Out of memory\|Killed process" || true)"
    METRICS="$(cat /tmp/wt-vps512/metrics.json 2>/dev/null || echo "{}")"
    jq -nc \
      --argjson pid "${PID:-0}" \
      --argjson rss_kib "${RSS_KIB:-0}" \
      --argjson cpu_ticks "${CPU_TICKS:-0}" \
      --argjson fds "${FDS:-0}" \
      --argjson cg_procs "${CG_PROCS:-0}" \
      --argjson total_procs "${TOT_PROCS:-0}" \
      --argjson cg_cur "${CG_CUR:-0}" \
      --argjson cg_peak "${CG_PEAK:-0}" \
      --argjson oom "${OOM:-0}" \
      --argjson oom_k "${OOM_K:-0}" \
      --argjson mem_avail_kib "${MEM_AVAIL:-0}" \
      --argjson dmesg_oom "${DMESG_OOM:-0}" \
      --argjson m "${METRICS}" \
      "{pid:\$pid, rss_mib:(\$rss_kib/1024), cpu_ticks:\$cpu_ticks, fds:\$fds, cg_procs:\$cg_procs, total_procs:\$total_procs, cg_cur_mib:(\$cg_cur/1048576), cg_peak_mib:(\$cg_peak/1048576), oom:\$oom, oom_kill:\$oom_k, mem_avail_mib:(\$mem_avail_kib/1024), dmesg_oom:\$dmesg_oom, live_heap_mib:((\$m.live_heap_bytes//0)/1048576), runtime_total_mib:((\$m.runtime_total_bytes//0)/1048576), gc_cycles:(\$m.gc_cycles//0), goroutines:(\$m.goroutines//0), active_mappings:(\$m.active_mappings//0), active_peers:(\$m.active_peers//0)}"
  '
}

# Start a 3-node cluster with `vps-node` on wiretire-vps-512 in the chosen role (`relay` or `exit`)
# and `ctrl2`, `ctrl3` on wiretire-bench-driver! Starts 4 independent AWG clients in wt-c1..wt-c4!
setup_cluster_and_clients() {
  local role="$1" gomemlimit="$2"
  cleanup_vps
  setup_driver_env

  local vps_exit_flags="" drv_ctrl2_exit_flags="" route_via="" route_exit=""
  if [[ "${role}" == "relay" ]]; then
    # vps-node = Relay+Controller (192.168.104.1), ctrl2 = Exit+Controller (192.168.104.3), ctrl3 = Controller (192.168.104.3:7543)
    drv_ctrl2_exit_flags="--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10"
    route_via="vps-node"
    route_exit="ctrl2"
  else
    # ctrl2 = Relay+Controller (192.168.104.3), vps-node = Exit+Controller (192.168.104.1:51820), ctrl3 = Controller (192.168.104.3:7543)
    vps_exit_flags="--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10"
    route_via="ctrl2"
    route_exit="vps-node"
  fi

  # 1. Init ctrl2 on bench-driver (192.168.104.3:7443) and bootstrap owner
  drv_exec "
    set -euo pipefail
    W=/tmp/wt-vps512-drv
    BIN=${REPO_ROOT}/bin/linux-arm64
    \${BIN}/wiretire-server --init \
      --data-dir \${W}/ctrl2 --network-id vps512-${role} --node-id ctrl2 --label ctrl2 \
      --listen ${DRV_IP}:7443 --endpoint ${DRV_IP}:7443 \
      --raft-listen ${DRV_IP}:7444 --raft-addr ${DRV_IP}:7444 \
      --bootstrap-out \${W}/bootstrap.uri >/dev/null
    \${BIN}/wiretire-server \
      --data-dir \${W}/ctrl2 --listen ${DRV_IP}:7443 \
      --raft-listen ${DRV_IP}:7444 --raft-addr ${DRV_IP}:7444 \
      --enable-dataplane --relay-bind-ip ${DRV_IP} ${drv_ctrl2_exit_flags} \
      --enable-monitoring --probe-interval 10s --probe-ttl 30s \
      >\${W}/logs/ctrl2.log 2>&1 &
    echo \$! > \${W}/ctrl2.pid
    for _ in \$(seq 1 50); do ss -tln | grep -q ':7443 ' && break; sleep 0.1; done
    \${BIN}/wiretire bootstrap --config-dir \${W}/owner --owner owner --device bench-owner < \${W}/bootstrap.uri >/dev/null

    # Join ctrl3 (3rd voter) on bench-driver (192.168.104.3:7543)
    \${BIN}/wiretire invite create --config-dir \${W}/owner --kind node --ttl 5m --out \${W}/inv-ctrl3.uri >/dev/null
    PJ=\$(\${BIN}/wiretire-server --join ${DRV_IP}:7443 --join-prepare-only --json \
      --data-dir \${W}/ctrl3 --node-id ctrl3 --label ctrl3 \
      --listen ${DRV_IP}:7543 --endpoint ${DRV_IP}:7543 \
      --raft-listen ${DRV_IP}:7544 --raft-addr ${DRV_IP}:7544 \
      --invite-file \${W}/inv-ctrl3.uri)
    \${BIN}/wiretire approve --config-dir \${W}/owner --enrollment \"\$(echo \"\${PJ}\" | jq -r .enrollment_id)\" --fingerprint \"\$(echo \"\${PJ}\" | jq -r .public_key_fingerprint)\" >/dev/null
    \${BIN}/wiretire-server --join ${DRV_IP}:7443 \
      --data-dir \${W}/ctrl3 --node-id ctrl3 --label ctrl3 \
      --listen ${DRV_IP}:7543 --endpoint ${DRV_IP}:7543 \
      --raft-listen ${DRV_IP}:7544 --raft-addr ${DRV_IP}:7544 \
      --enable-monitoring --probe-interval 10s --probe-ttl 30s --probe-bind-port 7545 \
      --invite-file \${W}/inv-ctrl3.uri >\${W}/logs/ctrl3.log 2>&1 &
    echo \$! > \${W}/ctrl3.pid
    for _ in \$(seq 1 60); do
      \${BIN}/wiretire cluster status --config-dir \${W}/owner --json 2>/dev/null | jq -e '(.voters | length) == 2' >/dev/null && break
      sleep 0.2
    done

    # Create node invite for vps-node on wiretire-vps-512!
    \${BIN}/wiretire invite create --config-dir \${W}/owner --kind node --ttl 5m --out \${W}/inv-vps.uri >/dev/null
  "
  local inv_vps
  inv_vps="$(drv_exec "cat /tmp/wt-vps512-drv/inv-vps.uri")"

  # 2. Prepare & join vps-node inside wiretire-vps-512 (placed in /sys/fs/cgroup/wt-vps512 for accounting!)
  local pj_vps enr_vps fp_vps
  pj_vps="$(vps_exec "
    set -euo pipefail
    mkdir -p /tmp/wt-vps512/data
    printf '%s\n' '${inv_vps}' > /tmp/wt-vps512/inv.uri
    chmod 600 /tmp/wt-vps512/inv.uri
    if [[ '${role}' == 'exit' ]]; then
      sysctl -q -w net.ipv4.ip_forward=1
      ip route replace 203.0.113.10/32 via ${DRV_IP} dev eth0
      iptables -t nat -F POSTROUTING
      iptables -t nat -A POSTROUTING -s 10.99.0.0/16 -o eth0 -j MASQUERADE
    fi
    /opt/wiretire-bin/wiretire-server --join ${DRV_IP}:7443 --join-prepare-only --json \
      --data-dir /tmp/wt-vps512/data --node-id vps-node --label vps-node \
      --listen ${VPS_IP}:7443 --endpoint ${VPS_IP}:7443 \
      --raft-listen ${VPS_IP}:7444 --raft-addr ${VPS_IP}:7444 \
      --invite-file /tmp/wt-vps512/inv.uri
  ")"
  enr_vps="$(printf '%s' "${pj_vps}" | jq -r .enrollment_id)"
  fp_vps="$(printf '%s' "${pj_vps}" | jq -r .public_key_fingerprint)"
  drv_exec "${REPO_ROOT}/bin/linux-arm64/wiretire approve --config-dir /tmp/wt-vps512-drv/owner --enrollment '${enr_vps}' --fingerprint '${fp_vps}' >/dev/null"

  local env_prefix=""
  if [[ -n "${gomemlimit}" && "${gomemlimit}" != "default" ]]; then
    env_prefix="GOMEMLIMIT=${gomemlimit}"
  fi
  vps_exec "
    set -euo pipefail
    mkdir -p /sys/fs/cgroup/wt-vps512
    # Start wiretire-server inside its own cgroup (no artificial sub-VM memory.max; whole VM is 512 MiB!)
    bash -c 'echo \$\$ > /sys/fs/cgroup/wt-vps512/cgroup.procs && exec env ${env_prefix} /opt/wiretire-bin/wiretire-server \
      --join ${DRV_IP}:7443 \
      --data-dir /tmp/wt-vps512/data --node-id vps-node --label vps-node \
      --listen ${VPS_IP}:7443 --endpoint ${VPS_IP}:7443 \
      --raft-listen ${VPS_IP}:7444 --raft-addr ${VPS_IP}:7444 \
      --enable-dataplane --relay-bind-ip ${VPS_IP} ${vps_exit_flags} \
      --enable-monitoring --probe-interval 10s --probe-ttl 30s \
      --metrics-file /tmp/wt-vps512/metrics.json --metrics-interval 1s \
      --invite-file /tmp/wt-vps512/inv.uri' >/tmp/wt-vps512/server.log 2>&1 &
    echo \$! > /tmp/wt-vps512/server.pid
    for _ in \$(seq 1 60); do ss -tln | grep -q ':7443 ' && break; sleep 0.1; done
  "

  # 3. Wait for 3 voters, create/prepare/publish bench route, and bring up 4 independent AWG clients!
  drv_exec "
    set -euo pipefail
    W=/tmp/wt-vps512-drv
    BIN=${REPO_ROOT}/bin/linux-arm64
    for _ in \$(seq 1 60); do
      \${BIN}/wiretire cluster status --config-dir \${W}/owner --json 2>/dev/null | jq -e '(.voters | length) == 3' >/dev/null && break
      sleep 0.2
    done
    \${BIN}/wiretire route create bench --config-dir \${W}/owner --name Bench --via ${route_via} --exit ${route_exit} >/dev/null
    \${BIN}/wiretire route prepare --config-dir \${W}/owner --id bench --revision 1 >/dev/null
    \${BIN}/wiretire route publish --config-dir \${W}/owner --id bench --revision 1 >/dev/null

    for i in 1 2 3 4; do
      K=\$(\${BIN}/wiretire-lab-tool genkey)
      PRIV=\$(echo \"\${K}\" | jq -r .private_key)
      PUB=\$(echo \"\${K}\" | jq -r .public_key)
      PROF=\$(\${BIN}/wiretire route profile --config-dir \${W}/owner --id bench --slot \"c\${i}\" --public-key \"\${PUB}\" --json)
      ENTRY=\$(echo \"\${PROF}\" | jq -r .entry_endpoint)
      EX_PUB=\$(echo \"\${PROF}\" | jq -r .exit_public_awg_key)
      TUN_IP=\$(echo \"\${PROF}\" | jq -r .tunnel_address | cut -d/ -f1)
      AWG_P=\$(echo \"\${PROF}\" | jq -c '{name:.awg_profile.profile_id, jc:.awg_profile.jc, jmin:.awg_profile.jmin, jmax:.awg_profile.jmax, s1:.awg_profile.s1, s2:.awg_profile.s2, h1:.awg_profile.h1, h2:.awg_profile.h2, h3:.awg_profile.h3, h4:.awg_profile.h4}')
      cat > \${W}/configs/c\${i}.json <<EOF
{
  \"interface_name\": \"awg0\",
  \"mtu\": 1280,
  \"private_key\": \"\${PRIV}\",
  \"listen_port\": \$((42000+i)),
  \"profile\": \${AWG_P},
  \"peers\": [{\"public_key\": \"\${EX_PUB}\", \"endpoint\": \"\${ENTRY}\", \"allowed_ips\": [\"203.0.113.10/32\", \"10.99.0.0/16\"], \"persistent_keepalive\": 5}]
}
EOF
      rm -f \${W}/c\${i}.ready
      ip netns exec wt-c\${i} \${BIN}/wiretire-lab-tool awg-tun --config \${W}/configs/c\${i}.json --ready-file \${W}/c\${i}.ready >\${W}/logs/c\${i}.log 2>&1 &
      echo \$! > \${W}/c\${i}.pid
      for _ in \$(seq 1 50); do [[ -f \${W}/c\${i}.ready ]] && break; sleep 0.1; done
      ip -n wt-c\${i} addr replace \"\${TUN_IP}/16\" dev awg0
      ip -n wt-c\${i} link set awg0 up
      ip -n wt-c\${i} route replace 203.0.113.10/32 dev awg0
    done
    # Warmup all 4 AWG handshakes
    for i in 1 2 3 4; do
      ip netns exec wt-c\${i} \${BIN}/wiretire-lab-tool perf-client --mode udp --direction tx --target 203.0.113.10:9002 --udp-mbps 1 --udp-pkt-bytes 1160 --duration 1s >/dev/null
    done
  "
}

# Run one measured scenario (1 or 4 parallel clients) and record full whole-VM metrics to MATRIX_JSONL!
run_matrix_case() {
  local role="$1" gomem="$2" label="$3" clients="$4" mode="$5" tcp_mbps="$6" udp_mbps="$7" dur_s="$8" saturation="$9"
  local pre post t0 t1 cpu_pct leader_before leader_after cp_err=0
  leader_before="$(drv_exec "${REPO_ROOT}/bin/linux-arm64/wiretire cluster status --config-dir /tmp/wt-vps512-drv/owner --json | jq -r .leader_id")"
  pre="$(sample_vps_json)"
  t0="$(python3 -c 'import time; print(time.time())')"

  # Start detached background guest MemAvailable 0.5s sampler BEFORE load (stopped AFTER post-load snapshot).
  # Redirecting stdin/stdout/stderr ensures `limactl shell` returns immediately instead of waiting for the loop.
  vps_exec "rm -f /tmp/wt-vps512/min_avail.txt /tmp/wt-vps512/min_avail.pid; nohup bash -c 'MIN=99999999; while true; do A=\$(awk \"/^MemAvailable:/{print \\\$2}\" /proc/meminfo); [[ \$A -lt \$MIN ]] && MIN=\$A; printf \"%s\n\" \"\$MIN\" > /tmp/wt-vps512/min_avail.txt.tmp && mv /tmp/wt-vps512/min_avail.txt.tmp /tmp/wt-vps512/min_avail.txt; sleep 0.5; done' </dev/null >/dev/null 2>&1 & echo \$! > /tmp/wt-vps512/min_avail.pid" >/dev/null 2>&1 || true

  local perf_res
  if [[ "${mode}" == "idle" ]]; then
    sleep "${dur_s}"
    perf_res='{"clients":0,"tcp_tx_mbps":0,"tcp_rx_mbps":0,"udp_tx_mbps":0,"udp_rx_mbps":0,"udp_loss_pct":0,"rtt_p95_ms":0}'
  else
    perf_res="$(drv_exec "
      set -euo pipefail
      BIN=${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool
      rm -f /tmp/wt-vps512-drv/pt-*.json /tmp/wt-vps512-drv/pu-*.json
      PIDS=()
      for i in \$(seq 1 ${clients}); do
        if [[ '${mode}' == 'udp-tx' ]]; then
          ip netns exec wt-c\${i} \${BIN} perf-client --mode udp --direction tx --target 203.0.113.10:9002 --udp-mbps '${udp_mbps}' --udp-pkt-bytes 1160 --duration '${dur_s}s' > /tmp/wt-vps512-drv/pu-\${i}.json &
          PIDS+=(\$!)
        elif [[ '${mode}' == 'udp-rx' ]]; then
          ip netns exec wt-c\${i} \${BIN} perf-client --mode udp --direction rx --target 203.0.113.10:9002 --udp-mbps '${udp_mbps}' --udp-pkt-bytes 1160 --duration '${dur_s}s' > /tmp/wt-vps512-drv/pu-\${i}.json &
          PIDS+=(\$!)
        elif [[ '${mode}' == 'mixed' ]]; then
          ip netns exec wt-c\${i} \${BIN} perf-client --mode tcp --direction bidir --target 203.0.113.10:9001 --tcp-mbps '${tcp_mbps}' --duration '${dur_s}s' > /tmp/wt-vps512-drv/pt-\${i}.json &
          PIDS+=(\$!)
          ip netns exec wt-c\${i} \${BIN} perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --udp-mbps '${udp_mbps}' --udp-pkt-bytes 1160 --duration '${dur_s}s' > /tmp/wt-vps512-drv/pu-\${i}.json &
          PIDS+=(\$!)
        fi
      done
      for p in \"\${PIDS[@]}\"; do wait \"\${p}\"; done
      python3 - ${clients} <<'PY'
import glob, json, sys
n = int(sys.argv[1])
trows = [json.load(open(p)) for p in sorted(glob.glob('/tmp/wt-vps512-drv/pt-*.json'))]
urows = [json.load(open(p)) for p in sorted(glob.glob('/tmp/wt-vps512-drv/pu-*.json'))]
tcp_tx = sum(r.get('tx_mbps', 0) for r in trows)
tcp_rx = sum(r.get('rx_mbps', 0) for r in trows)
udp_tx = sum(r.get('received_tx_mbps', r.get('tx_mbps', 0)) for r in urows)
udp_rx = sum(r.get('received_rx_mbps', r.get('rx_mbps', 0)) for r in urows)
udp_sent = sum(r.get('sent_packets', 0) for r in urows)
udp_recv = sum(r.get('recv_packets', 0) for r in urows)
loss = ((udp_sent - udp_recv) / udp_sent * 100.0) if udp_sent > 0 else 0.0
p95 = max((r.get('rtt_p95_ms', 0) for r in urows), default=0.0)
print(json.dumps({
    'clients': n, 'tcp_tx_mbps': round(tcp_tx, 2), 'tcp_rx_mbps': round(tcp_rx, 2),
    'udp_tx_mbps': round(udp_tx, 2), 'udp_rx_mbps': round(udp_rx, 2),
    'udp_loss_pct': round(max(0.0, loss), 3), 'rtt_p95_ms': round(p95, 2)
}))
PY
    ")"
  fi

  # Check control plane responsiveness right after/during run
  if ! drv_exec "${REPO_ROOT}/bin/linux-arm64/wiretire cluster status --config-dir /tmp/wt-vps512-drv/owner --json >/dev/null 2>&1"; then
    cp_err=1
  fi
  leader_after="$(drv_exec "${REPO_ROOT}/bin/linux-arm64/wiretire cluster status --config-dir /tmp/wt-vps512-drv/owner --json | jq -r .leader_id" || echo "")"
  t1="$(python3 -c 'import time; print(time.time())')"
  post="$(sample_vps_json)"
  local sampler_min_kib pre_avail_mib post_avail_mib sampler_min_mib min_avail_mib
  sampler_min_kib="$(vps_exec "PID=\$(cat /tmp/wt-vps512/min_avail.pid 2>/dev/null || true); [[ -n \"\$PID\" ]] && kill \"\$PID\" 2>/dev/null || true; rm -f /tmp/wt-vps512/min_avail.pid; cat /tmp/wt-vps512/min_avail.txt 2>/dev/null || awk '/^MemAvailable:/{print \$2}' /proc/meminfo")"
  pre_avail_mib="$(echo "${pre}" | jq -r .mem_avail_mib)"
  post_avail_mib="$(echo "${post}" | jq -r .mem_avail_mib)"
  sampler_min_mib="$(python3 -c "print(round(${sampler_min_kib}/1024.0, 2))")"
  # Aggregate across all recorded discrete slices (pre, 0.5s background sampler during load, post).
  min_avail_mib="$(python3 -c "print(round(min(${pre_avail_mib}, ${sampler_min_mib}, ${post_avail_mib}), 1))")"
  local ticks0 ticks1 elapsed_s
  ticks0="$(echo "${pre}" | jq -r .cpu_ticks)"
  ticks1="$(echo "${post}" | jq -r .cpu_ticks)"
  elapsed_s="$(python3 -c "print(round(max(0.1, ${t1}-${t0}), 2))")"
  cpu_pct="$(python3 -c "dt=max(0.1, ${t1}-${t0}); print(round(((${ticks1}-${ticks0})/100.0)/dt*100.0, 1))")"
  local leader_changed=0
  [[ "${leader_before}" != "${leader_after}" ]] && leader_changed=1

  local rec
  rec="$(jq -nc \
    --arg role "${role}" --arg gomem "${gomem}" --arg label "${label}" --arg bin_sha "${BIN_SHA}" \
    --arg avail_scope "discrete_slices_0.5s_plus_pre_post" \
    --argjson clients "${clients}" --argjson sat "${saturation}" --argjson elapsed_s "${elapsed_s}" \
    --argjson cpu_pct "${cpu_pct}" --argjson min_avail_mib "${min_avail_mib}" \
    --argjson pre_avail_mib "$(python3 -c "print(round(${pre_avail_mib}, 1))")" \
    --argjson sampler_min_mib "$(python3 -c "print(round(${sampler_min_mib}, 1))")" \
    --argjson post_avail_mib "$(python3 -c "print(round(${post_avail_mib}, 1))")" \
    --argjson base_used_mib "${VPS_BASE_USED_MIB}" \
    --argjson perf "${perf_res}" --argjson post "${post}" \
    --argjson leader_changed "${leader_changed}" --argjson cp_err "${cp_err}" \
    '{role:$role, gomemlimit:$gomem, label:$label, clients:$clients, saturation:$sat, elapsed_s:$elapsed_s, bin_sha256:$bin_sha, vm_vcpu:1, vm_mem_alloc_mib:512, vm_swap_mib:0, base_os_used_mib:$base_used_mib, min_guest_avail_mib:$min_avail_mib, min_guest_avail_scope:$avail_scope, pre_guest_avail_mib:$pre_avail_mib, sampler_min_avail_mib:$sampler_min_mib, post_guest_avail_mib:$post_avail_mib, cpu_pct_1core:$cpu_pct, perf:$perf, vps:$post, leader_changed:$leader_changed, cp_errors:$cp_err}')"
  echo "${rec}" >> "${MATRIX_JSONL}"
  echo "  [${role}/${gomem}] ${label} (c=${clients}, sat=${saturation}): cpu=${cpu_pct}% rss=$(echo "${post}" | jq -r '.rss_mib|.*10|round/10')MiB cg_peak=$(echo "${post}" | jq -r '.cg_peak_mib|.*10|round/10')MiB min_avail_slices=${min_avail_mib}MiB(pre=$(python3 -c "print(round(${pre_avail_mib},1))"),poll=${sampler_min_mib},post=$(python3 -c "print(round(${post_avail_mib},1))")) oom=$(echo "${post}" | jq -r '"\(.oom)/\(.oom_kill)"') perf=${perf_res} ldr_chg=${leader_changed} cp_err=${cp_err}"
}

run_15m_endurance() {
  local role="$1" gomem="$2" csv_path="$3"
  echo "=== Starting ${ENDURANCE_SEC}s continuous endurance for ${role} (${gomem}) on wiretire-vps-512 ==="
  setup_cluster_and_clients "${role}" "${gomem}"
  local start_s now_s elapsed_s=0 round=0 min_avail=99999.0 prev_ticks prev_t
  start_s="$(date +%s)"
  prev_t="$(python3 -c 'import time; print(time.time())')"
  prev_ticks="$(sample_vps_json | jq -r .cpu_ticks)"

  record_slice() {
    local phase="$1" ncli="$2"
    local cur_t cur_s snap ticks cpu cp_err=0 ldr avail
    cur_t="$(python3 -c 'import time; print(time.time())')"
    cur_s="$(date +%s)"
    snap="$(sample_vps_json)"
    ticks="$(echo "${snap}" | jq -r .cpu_ticks)"
    cpu="$(python3 -c "dt=max(0.2, ${cur_t}-${prev_t}); print(round(((${ticks}-${prev_ticks})/100.0)/dt*100.0, 1))")"
    prev_ticks="${ticks}"
    prev_t="${cur_t}"
    avail="$(echo "${snap}" | jq -r .mem_avail_mib)"
    min_avail="$(python3 -c "print(round(min(${min_avail}, ${avail}), 1))")"
    ldr="$(drv_exec "${REPO_ROOT}/bin/linux-arm64/wiretire cluster status --config-dir /tmp/wt-vps512-drv/owner --json | jq -r .leader_id" 2>/dev/null || echo "")"
    [[ -z "${ldr}" ]] && cp_err=1
    echo "${cur_s},$((cur_s - start_s)),${role},${phase},${ncli},$(echo "${snap}" | jq -r '[.pid,.cg_procs,.total_procs,(.rss_mib*10|round/10),(.cg_cur_mib*10|round/10),(.cg_peak_mib*10|round/10),(.mem_avail_mib*10|round/10)] | @csv'),${min_avail},$(echo "${snap}" | jq -r '[(.live_heap_mib*10|round/10),(.runtime_total_mib*10|round/10),.gc_cycles,.fds,.goroutines,.active_mappings,.active_peers] | @csv'),${cpu},$(echo "${snap}" | jq -r '[.oom,.oom_kill] | @csv'),${ldr},${cp_err}" >> "${csv_path}"
  }

  record_slice "start_idle" 0
  while true; do
    now_s="$(date +%s)"
    elapsed_s=$((now_s - start_s))
    [[ "${elapsed_s}" -ge "${ENDURANCE_SEC}" ]] && break
    round=$((round + 1))

    # 1. Mixed TCP 50 + UDP 25 across 4 independent clients (45s, sampled every 15s)
    drv_exec "
      BIN=${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool
      for i in 1 2 3 4; do
        ip netns exec wt-c\${i} \${BIN} perf-client --mode tcp --direction bidir --target 203.0.113.10:9001 --tcp-mbps 12.5 --duration 45s >/dev/null &
        ip netns exec wt-c\${i} \${BIN} perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --udp-mbps 6.25 --udp-pkt-bytes 1160 --duration 45s >/dev/null &
      done
      wait
    " >/dev/null 2>&1 &
    local lp=$!
    for _ in 1 2 3; do sleep 15; record_slice "r${round}_mixed_4c" 4; done
    wait "${lp}" || true

    # 2. UDP 100 TX (1 client, 30s)
    drv_exec "ip netns exec wt-c1 ${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool perf-client --mode udp --direction tx --target 203.0.113.10:9002 --udp-mbps 100 --udp-pkt-bytes 1160 --duration 30s >/dev/null" >/dev/null 2>&1 &
    lp=$!
    sleep 15; record_slice "r${round}_udp100_tx" 1
    sleep 15; record_slice "r${round}_udp100_tx" 1
    wait "${lp}" || true

    # 3. UDP 100 RX (1 client, 30s)
    drv_exec "ip netns exec wt-c1 ${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool perf-client --mode udp --direction rx --target 203.0.113.10:9002 --udp-mbps 100 --udp-pkt-bytes 1160 --duration 30s >/dev/null" >/dev/null 2>&1 &
    lp=$!
    sleep 15; record_slice "r${round}_udp100_rx" 1
    sleep 15; record_slice "r${round}_udp100_rx" 1
    wait "${lp}" || true

    # 4. Control-plane write (route rename) + reconnect client 1 on rotated UDP port + 45s idle!
    drv_exec "
      W=/tmp/wt-vps512-drv; BIN=${REPO_ROOT}/bin/linux-arm64
      \${BIN}/wiretire route rename --config-dir \${W}/owner --id bench --name 'Bench-R${round}' >/dev/null
      kill -TERM \$(cat \${W}/c1.pid) 2>/dev/null || true; sleep 0.2
      jq '.listen_port = $((43000 + round))' \${W}/configs/c1.json > \${W}/configs/c1.json.tmp && mv \${W}/configs/c1.json.tmp \${W}/configs/c1.json
      rm -f \${W}/c1.ready
      ip netns exec wt-c1 \${BIN}/wiretire-lab-tool awg-tun --config \${W}/configs/c1.json --ready-file \${W}/c1.ready >>\${W}/logs/c1.log 2>&1 &
      echo \$! > \${W}/c1.pid
      for _ in \$(seq 1 40); do [[ -f \${W}/c1.ready ]] && break; sleep 0.1; done
      TUN_IP=\$(ip -n wt-c1 -4 -o addr show dev awg0 2>/dev/null | awk '{print \$4}' || true)
      if [[ -z \"\${TUN_IP}\" ]]; then
        ip -n wt-c1 addr replace 10.99.0.10/16 dev awg0
      fi
      ip -n wt-c1 link set awg0 up
      ip -n wt-c1 route replace 203.0.113.10/32 dev awg0
      ip netns exec wt-c1 \${BIN}/wiretire-lab-tool perf-client --mode udp --direction tx --target 203.0.113.10:9002 --udp-mbps 2 --udp-pkt-bytes 1160 --duration 1s >/dev/null || true
    "
    for _ in 1 2 3; do sleep 15; record_slice "r${round}_idle_reconn" 0; done
    echo "  [${role}/${gomem}] completed endurance round ${round} (elapsed=$(( $(date +%s) - start_s ))s / ${ENDURANCE_SEC}s, min_avail=${min_avail}MiB)"
  done
  record_slice "end_idle" 0
  echo "=== Completed ${ENDURANCE_SEC}s endurance for ${role} (${gomem}) -> ${csv_path} ==="
}

################################################################################
# 1. RELAY + CONTROLLER MATRIX ON 1 vCPU / 512 MiB VM
################################################################################
echo ""
echo "=== [1/4] Relay + Controller Matrix (default Go) on wiretire-vps-512 ==="
setup_cluster_and_clients "relay" "default"
run_matrix_case "relay" "default" "idle"                0 "idle"   0    0    6  false
run_matrix_case "relay" "default" "1c_udp50_tx"         1 "udp-tx" 0    50   8  false
run_matrix_case "relay" "default" "1c_udp50_rx"         1 "udp-rx" 0    50   8  false
run_matrix_case "relay" "default" "1c_udp100_tx"        1 "udp-tx" 0    100  8  false
run_matrix_case "relay" "default" "1c_udp100_rx"        1 "udp-rx" 0    100  8  false
run_matrix_case "relay" "default" "1c_mixed_50t_25u"    1 "mixed"  50   25   10 false
run_matrix_case "relay" "default" "4c_udp100_tx"        4 "udp-tx" 0    25   8  false
run_matrix_case "relay" "default" "4c_udp100_rx"        4 "udp-rx" 0    25   8  false
run_matrix_case "relay" "default" "4c_mixed_50t_25u"    4 "mixed"  12.5 6.25 10 false
run_matrix_case "relay" "default" "1c_saturation_peak"  1 "mixed"  0    25   10 true

################################################################################
# 2. EXIT + CONTROLLER A/B COMPARISON AT IDENTICAL OFFERED TRAFFIC
################################################################################
for gomem in "default" "128MiB"; do
  echo ""
  echo "=== [2/4] Exit + Controller Matrix (Go=${gomem}) on wiretire-vps-512 ==="
  setup_cluster_and_clients "exit" "${gomem}"
  run_matrix_case "exit" "${gomem}" "idle"                0 "idle"   0    0    6  false
  run_matrix_case "exit" "${gomem}" "1c_udp50_tx"         1 "udp-tx" 0    50   8  false
  run_matrix_case "exit" "${gomem}" "1c_udp50_rx"         1 "udp-rx" 0    50   8  false
  run_matrix_case "exit" "${gomem}" "1c_udp100_tx"        1 "udp-tx" 0    100  8  false
  run_matrix_case "exit" "${gomem}" "1c_udp100_rx"        1 "udp-rx" 0    100  8  false
  run_matrix_case "exit" "${gomem}" "1c_mixed_50t_25u"    1 "mixed"  50   25   10 false
  run_matrix_case "exit" "${gomem}" "4c_udp100_tx"        4 "udp-tx" 0    25   8  false
  run_matrix_case "exit" "${gomem}" "4c_udp100_rx"        4 "udp-rx" 0    25   8  false
  run_matrix_case "exit" "${gomem}" "4c_mixed_50t_25u"    4 "mixed"  12.5 6.25 10 false
  run_matrix_case "exit" "${gomem}" "1c_saturation_peak"  1 "mixed"  0    25   10 true
done

if [[ "${MATRIX_ONLY}" != "1" ]]; then
  ################################################################################
  # 3. 15-MINUTE CONTINUOUS ENDURANCE FOR RELAY + CONTROLLER (default Go)
  ################################################################################
  echo ""
  echo "=== [3/4] 15-Minute Continuous Endurance: Relay + Controller (default Go) ==="
  run_15m_endurance "relay" "default" "${RELAY_CSV}"

  ################################################################################
  # 4. 15-MINUTE CONTINUOUS ENDURANCE FOR EXIT + CONTROLLER (GOMEMLIMIT=128MiB)
  ################################################################################
  echo ""
  echo "=== [4/4] 15-Minute Continuous Endurance: Exit + Controller (GOMEMLIMIT=128MiB) ==="
  run_15m_endurance "exit" "128MiB" "${EXIT_CSV}"
fi

cleanup_vps
echo ""
echo "=== PASS: Whole-Machine 1 vCPU / 512 MiB VPS Benchmark COMPLETE ==="
echo "  Matrix:          ${MATRIX_JSONL}"
echo "  Relay 15m CSV:   ${RELAY_CSV}"
echo "  Exit 15m CSV:    ${EXIT_CSV}"
