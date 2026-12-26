#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SERVER_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire-server"
CLI_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire"
TOOL="${REPO_ROOT}/bin/linux-arm64/wiretire-lab-tool"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"
CG_ROOT="/sys/fs/cgroup/wt-bench"
OUT_DIR="${REPO_ROOT}/reports"
TS_CSV="${OUT_DIR}/vps_endurance_timeseries.csv"
MATRIX_JSONL="${OUT_DIR}/vps_matrix_results.jsonl"

ENDURANCE_SEC="${ENDURANCE_SEC:-900}"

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

cleanup_cgroups() {
  if [[ -d "${CG_ROOT}" ]]; then
    for d in "${CG_ROOT}"/*; do
      [[ -d "${d}" ]] || continue
      if [[ -f "${d}/cgroup.procs" ]]; then
        while read -r p; do
          [[ -n "${p}" ]] && kill -KILL "${p}" 2>/dev/null || true
        done < "${d}/cgroup.procs" || true
      fi
      rmdir "${d}" 2>/dev/null || true
    done
    rmdir "${CG_ROOT}" 2>/dev/null || true
  fi
}

cleanup_on_exit() {
  "${LAB_SH}" clean >/dev/null 2>&1 || true
  cleanup_cgroups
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

init_cg_root() {
  cleanup_cgroups
  mkdir -p "${CG_ROOT}"
  echo "+memory +cpu" > "${CG_ROOT}/cgroup.subtree_control" 2>/dev/null || true
}

create_cg() {
  local name="$1" mem_max_bytes="$2"
  local d="${CG_ROOT}/${name}"
  if [[ -d "${d}" ]]; then
    rmdir "${d}" 2>/dev/null || true
  fi
  mkdir -p "${d}"
  echo "${mem_max_bytes}" > "${d}/memory.max"
  if [[ -f "${d}/memory.swap.max" ]]; then
    echo "0" > "${d}/memory.swap.max" 2>/dev/null || true
  fi
  echo "${d}"
}

read_proc_cpu_ticks() {
  local pid="$1"
  if [[ -r "/proc/${pid}/stat" ]]; then
    awk '{print $14 + $15}' "/proc/${pid}/stat" 2>/dev/null || echo 0
  else
    echo 0
  fi
}

read_proc_rss_kib() {
  local pid="$1"
  ps -o rss= -p "${pid}" 2>/dev/null | tr -d ' ' || echo 0
}

read_proc_fds() {
  local pid="$1"
  ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l | tr -d ' ' || echo 0
}

read_cg_metrics() {
  local cg="$1"
  local cur=0 peak=0 oom=0 oom_kill=0 anon=0 kernel=0 slab=0
  [[ -r "${cg}/memory.current" ]] && cur="$(cat "${cg}/memory.current")"
  [[ -r "${cg}/memory.peak" ]] && peak="$(cat "${cg}/memory.peak")"
  if [[ -r "${cg}/memory.events" ]]; then
    oom="$(awk '$1=="oom"{print $2}' "${cg}/memory.events" || echo 0)"
    oom_kill="$(awk '$1=="oom_kill"{print $2}' "${cg}/memory.events" || echo 0)"
  fi
  if [[ -r "${cg}/memory.stat" ]]; then
    anon="$(awk '$1=="anon"{print $2}' "${cg}/memory.stat" || echo 0)"
    kernel="$(awk '$1=="kernel"{print $2}' "${cg}/memory.stat" || echo 0)"
    slab="$(awk '$1=="slab"{print $2}' "${cg}/memory.stat" || echo 0)"
  fi
  echo "${cur} ${peak} ${oom:-0} ${oom_kill:-0} ${anon:-0} ${kernel:-0} ${slab:-0}"
}

start_client_tun() {
  local priv_key="$1" prof_json="$2" listen_port="$3" tag="$4"
  local entry exit_pub tun_addr tun_ip awg_prof
  entry="$(printf '%s' "${prof_json}" | jq -r .entry_endpoint)"
  exit_pub="$(printf '%s' "${prof_json}" | jq -r .exit_public_awg_key)"
  tun_addr="$(printf '%s' "${prof_json}" | jq -r .tunnel_address)"
  tun_ip="${tun_addr%/*}"
  awg_prof="$(printf '%s' "${prof_json}" | jq -c '{name:.awg_profile.profile_id, jc:.awg_profile.jc, jmin:.awg_profile.jmin, jmax:.awg_profile.jmax, s1:.awg_profile.s1, s2:.awg_profile.s2, h1:.awg_profile.h1, h2:.awg_profile.h2, h3:.awg_profile.h3, h4:.awg_profile.h4}')"

  cat > "${LAB_DIR}/configs/${tag}.json" <<EOF
{
  "interface_name": "awg0",
  "mtu": 1280,
  "private_key": "${priv_key}",
  "listen_port": ${listen_port},
  "profile": ${awg_prof},
  "peers": [
    {"public_key": "${exit_pub}", "endpoint": "${entry}", "allowed_ips": ["203.0.113.0/24", "10.99.0.0/16"], "persistent_keepalive": 5}
  ]
}
EOF
  chmod 600 "${LAB_DIR}/configs/${tag}.json"
  rm -f "${LAB_DIR}/${tag}.ready"
  ip netns exec wt-client-a "${TOOL}" awg-tun --config "${LAB_DIR}/configs/${tag}.json" --ready-file "${LAB_DIR}/${tag}.ready" >"${LAB_DIR}/logs/${tag}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/${tag}.pid"
  for _ in $(seq 1 50); do [[ -f "${LAB_DIR}/${tag}.ready" ]] && break; sleep 0.1; done
  ip -n wt-client-a addr replace "${tun_ip}/16" dev awg0
  ip -n wt-client-a link set awg0 up
  ip -n wt-client-a route replace 203.0.113.0/24 dev awg0
}

join_bench_node() {
  local work="$1" owner_dir="$2" entry_ep="$3" ns="$4" node_id="$5" node_ip="$6" is_exit="$7" cg_dir="$8" gomemlimit="$9" metrics_path="${10}"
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

  local extra_flags=(--enable-dataplane --relay-bind-ip "${node_ip}" --relay-idle-timeout 8s --metrics-file "${metrics_path}" --metrics-interval 1s)
  if [[ "${is_exit}" == "exit" ]]; then
    extra_flags+=(--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns 203.0.113.10)
  fi

  (
    if [[ -n "${cg_dir}" ]]; then
      echo "${BASHPID}" > "${cg_dir}/cgroup.procs"
    fi
    if [[ -n "${gomemlimit}" ]]; then
      export GOMEMLIMIT="${gomemlimit}"
    fi
    exec ip netns exec "${ns}" "${SERVER_BIN}" \
      --join "${entry_ep}" \
      --data-dir "${ndir}" --node-id "${node_id}" --label "${node_id}" \
      --listen "${ctrl}" --endpoint "${ctrl}" --raft-listen "${raft}" --raft-addr "${raft}" \
      --invite-file "${work}/inv-${node_id}.uri" \
      "${extra_flags[@]}"
  ) >"${LAB_DIR}/logs/bench-${node_id}.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-${node_id}.pid"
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

CLK_TCK="$(getconf CLK_TCK)"

measure_scenario() {
  local label="$1" role_desc="$2" pid="$3" cg_dir="$4" metrics_path="$5" owner_dir="$6" entry_ep="$7" load_cmd="$8"
  local rss_peak=0
  local t0_ns ticks0 t1_ns ticks1
  local leader_before leader_after leader_changes=0 cp_errors=0

  leader_before="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${entry_ep}" --json 2>/dev/null | jq -r '.leader_id // ""' || true)"
  t0_ns="$(date +%s%N)"
  ticks0="$(read_proc_cpu_ticks "${pid}")"

  local res_file="${LAB_DIR}/logs/res-${label}.json"
  rm -f "${res_file}" "${res_file}.udp" "${res_file}.tcp"
  eval "${load_cmd}" &
  local lpid=$!

  while kill -0 "${lpid}" 2>/dev/null; do
    if kill -0 "${pid}" 2>/dev/null; then
      local r
      r="$(read_proc_rss_kib "${pid}")"
      if [[ "${r}" -gt "${rss_peak}" ]]; then rss_peak="${r}"; fi
    fi
    sleep 0.5
  done
  local load_rc=0
  wait "${lpid}" || load_rc=$?

  t1_ns="$(date +%s%N)"
  ticks1="$(read_proc_cpu_ticks "${pid}")"
  local alive=1
  if ! kill -0 "${pid}" 2>/dev/null; then
    alive=0
    cp_errors=$((cp_errors + 1))
  fi

  # Brief post-idle settle (3s for GC/idle snapshot)
  sleep 3
  local rss_idle=0 fds=0 gc_cycles=0 live_heap=0 rt_total=0 mappings=0
  if [[ "${alive}" -eq 1 ]] && kill -0 "${pid}" 2>/dev/null; then
    rss_idle="$(read_proc_rss_kib "${pid}")"
    fds="$(read_proc_fds "${pid}")"
    if [[ -r "${metrics_path}" ]]; then
      gc_cycles="$(jq -r '.gc_cycles // 0' "${metrics_path}" 2>/dev/null || echo 0)"
      live_heap="$(jq -r '.live_heap_bytes // 0' "${metrics_path}" 2>/dev/null || echo 0)"
      rt_total="$(jq -r '.runtime_total_bytes // 0' "${metrics_path}" 2>/dev/null || echo 0)"
      mappings="$(jq -r '.active_mappings // 0' "${metrics_path}" 2>/dev/null || echo 0)"
    fi
  fi

  leader_after="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${owner_dir}" --endpoint "${entry_ep}" --json 2>/dev/null | jq -r '.leader_id // ""' || true)"
  if [[ -z "${leader_after}" ]]; then
    cp_errors=$((cp_errors + 1))
  elif [[ -n "${leader_before}" && "${leader_after}" != "${leader_before}" ]]; then
    leader_changes=1
  fi

  read -r cg_cur cg_peak cg_oom cg_oom_kill cg_anon cg_kernel cg_slab < <(read_cg_metrics "${cg_dir}")
  local cpu_pct
  cpu_pct="$(python3 -c "dt=(${t1_ns}-${t0_ns})/1e9; dticks=${ticks1}-${ticks0}; print(f'{(dticks/${CLK_TCK})/max(dt,0.001)*100:.1f}')")"

  local load_summary="{}"
  if [[ -f "${res_file}" ]]; then
    load_summary="$(cat "${res_file}")"
  elif [[ -f "${res_file}.tcp" && -f "${res_file}.udp" ]]; then
    load_summary="$(jq -n --slurpfile t "${res_file}.tcp" --slurpfile u "${res_file}.udp" '{tcp:$t[0], udp:$u[0]}')"
  fi

  local rec
  rec="$(jq -n \
    --arg label "${label}" \
    --arg role "${role_desc}" \
    --argjson pid "${pid}" \
    --argjson alive "${alive}" \
    --argjson load_rc "${load_rc}" \
    --argjson cpu_pct "${cpu_pct}" \
    --argjson rss_peak_kib "${rss_peak}" \
    --argjson rss_idle_kib "${rss_idle}" \
    --argjson cg_peak_bytes "${cg_peak}" \
    --argjson cg_cur_bytes "${cg_cur}" \
    --argjson cg_oom "${cg_oom}" \
    --argjson cg_oom_kill "${cg_oom_kill}" \
    --argjson cg_kernel_bytes "${cg_kernel}" \
    --argjson live_heap_bytes "${live_heap}" \
    --argjson runtime_total_bytes "${rt_total}" \
    --argjson gc_cycles "${gc_cycles}" \
    --argjson fds "${fds}" \
    --argjson mappings "${mappings}" \
    --argjson leader_changes "${leader_changes}" \
    --argjson cp_errors "${cp_errors}" \
    --argjson load "${load_summary}" \
    '{label:$label, role:$role, pid:$pid, alive:$alive, load_rc:$load_rc, cpu_pct:$cpu_pct, rss_peak_kib:$rss_peak_kib, rss_idle_kib:$rss_idle_kib, cg_peak_bytes:$cg_peak_bytes, cg_cur_bytes:$cg_cur_bytes, cg_oom:$cg_oom, cg_oom_kill:$cg_oom_kill, cg_kernel_bytes:$cg_kernel_bytes, live_heap_bytes:$live_heap_bytes, runtime_total_bytes:$runtime_total_bytes, gc_cycles:$gc_cycles, fds:$fds, mappings:$mappings, leader_changes:$leader_changes, cp_errors:$cp_errors, load:$load}')"
  echo "${rec}" >> "${MATRIX_JSONL}"
  printf "  %-34s pid=%s alive=%s cpu=%5.1f%% rss_pk=%6.1fMiB rss_id=%6.1fMiB cg_pk=%6.1fMiB oom=%s/%s gc=%s fd=%s map=%s ldr_chg=%s err=%s\n" \
    "${label}" "${pid}" "${alive}" "${cpu_pct}" \
    "$(python3 -c "print(${rss_peak}/1024)")" \
    "$(python3 -c "print(${rss_idle}/1024)")" \
    "$(python3 -c "print(${cg_peak}/1048576)")" \
    "${cg_oom}" "${cg_oom_kill}" "${gc_cycles}" "${fds}" "${mappings}" "${leader_changes}" "${cp_errors}"
}

setup_bench_cluster() {
  local tag="$1" relay_a_cg="$2" relay_a_mem="$3" sg_cg="$4" sg_mem="$5"
  "${LAB_SH}" up >/dev/null
  init_cg_root
  local cg_s="" cg_sg=""
  if [[ -n "${relay_a_cg}" ]]; then
    cg_s="$(create_cg "relay-a" "${relay_a_cg}")"
  fi
  if [[ -n "${sg_cg}" ]]; then
    cg_sg="$(create_cg "exit-a" "${sg_cg}")"
  fi

  local W="${LAB_DIR}/bench-${tag}"
  local OWNER="${W}/owner"
  mkdir -p "${W}"

  # perf-server outside cgroups in wt-target
  ip netns exec wt-target "${TOOL}" perf-server \
    --tcp-listen 203.0.113.10:9001 --udp-listen 203.0.113.10:9002 >"${LAB_DIR}/logs/perf-server.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/perf-server.pid"
  sleep 0.2

  # Node 1: relay-a (Relay + Controller)
  ip netns exec wt-relay-a "${SERVER_BIN}" --init \
    --data-dir "${W}/node-relay-a" --network-id "bench-${tag}" --node-id "relay-a" --label "relay-a" \
    --listen 192.0.2.11:7443 --endpoint 192.0.2.11:7443 \
    --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
    --bootstrap-out "${W}/bootstrap.uri" >/dev/null

  (
    if [[ -n "${cg_s}" ]]; then echo "${BASHPID}" > "${cg_s}/cgroup.procs"; fi
    if [[ -n "${relay_a_mem}" ]]; then export GOMEMLIMIT="${relay_a_mem}"; fi
    exec ip netns exec wt-relay-a "${SERVER_BIN}" \
      --data-dir "${W}/node-relay-a" --listen 192.0.2.11:7443 \
      --raft-listen 192.0.2.11:7444 --raft-addr 192.0.2.11:7444 \
      --enable-dataplane --relay-bind-ip 192.0.2.11 --relay-idle-timeout 8s \
      --metrics-file "${W}/metrics-relay-a.json" --metrics-interval 1s
  ) >"${LAB_DIR}/logs/bench-relay-a.log" 2>&1 &
  echo $! > "${LAB_DIR}/pids/node-relay-a.pid"
  wait_tcp wt-relay-a 192.0.2.11 7443

  ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER}" --owner owner --device owner-admin < "${W}/bootstrap.uri" >/dev/null

  # Node 2: relay-b (Controller voter outside limited cgroup)
  join_bench_node "${W}" "${OWNER}" "192.0.2.11:7443" wt-relay-b "relay-b" "192.0.2.12" "relay" "" "" "${W}/metrics-relay-b.json"

  # Node 3: exit-a (Exit + Controller)
  join_bench_node "${W}" "${OWNER}" "192.0.2.12:7443" wt-exit-a "exit-a" "198.51.100.21" "exit" "${cg_sg}" "${sg_mem}" "${W}/metrics-exit-a.json"

  # Prepare & publish route: relay-a -> exit-a
  ip netns exec wt-client-a "${CLI_BIN}" route save --config-dir "${OWNER}" --id bench --name "Bench" --via relay-a --exit exit-a >/dev/null
  ip netns exec wt-client-a "${CLI_BIN}" route prepare --config-dir "${OWNER}" --id bench --revision 1 >/dev/null
  ip netns exec wt-client-a "${CLI_BIN}" route publish --config-dir "${OWNER}" --id bench --revision 1 >/dev/null

  local k priv pub prof
  k="$(${TOOL} genkey)"
  priv="$(echo "${k}" | jq -r .private_key)"
  pub="$(echo "${k}" | jq -r .public_key)"
  prof="$(ip netns exec wt-client-a "${CLI_BIN}" route profile --config-dir "${OWNER}" --id bench --slot b1 --public-key "${pub}" --json)"
  echo "${priv}" > "${W}/client.priv"
  echo "${prof}" > "${W}/client.prof.json"
  chmod 600 "${W}/client.priv"
  start_client_tun "${priv}" "${prof}" 41001 "c-bench"
  sleep 0.5
  # Warm-up 1s handshake
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --duration 1s --udp-mbps 5 --udp-pkt-bytes 1160 >/dev/null
}

run_role_suite() {
  local suite_tag="$1" role_desc="$2" target_node="$3" cg_name="$4"
  local W="${LAB_DIR}/bench-${suite_tag}"
  local OWNER="${W}/owner"
  local pid cg_dir mpath
  pid="$(cat "${LAB_DIR}/pids/node-${target_node}.pid")"
  cg_dir="${CG_ROOT}/${cg_name}"
  mpath="${W}/metrics-${target_node}.json"
  local ep="192.0.2.12:7443" # query via relay-b (outside limited cgroup)

  local cg_procs
  cg_procs="$(wc -l < "${cg_dir}/cgroup.procs" | tr -d ' ')"
  echo ""
  echo ">>> SUITE: ${suite_tag} (${role_desc}) target=${target_node} pid=${pid} cg=${cg_dir} cg_procs=${cg_procs}"
  if [[ "${cg_procs}" -ne 1 ]]; then
    echo "ERROR: expected exactly 1 process in ${cg_dir}, found ${cg_procs} ($(cat "${cg_dir}/cgroup.procs"))" >&2
    exit 1
  fi
  # 1. Idle baseline after cluster sync
  measure_scenario "${suite_tag}_idle" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" "sleep 4"

  # 2. UDP 50 Mbps TX, then 50 Mbps RX
  measure_scenario "${suite_tag}_udp50_tx" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction tx --target 203.0.113.10:9002 --duration 6s --udp-mbps 50 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_udp50_tx.json'"
  measure_scenario "${suite_tag}_udp50_rx" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction rx --target 203.0.113.10:9002 --duration 6s --udp-mbps 50 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_udp50_rx.json'"

  # 3. UDP 100 Mbps TX, then 100 Mbps RX
  measure_scenario "${suite_tag}_udp100_tx" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction tx --target 203.0.113.10:9002 --duration 6s --udp-mbps 100 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_udp100_tx.json'"
  measure_scenario "${suite_tag}_udp100_rx" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction rx --target 203.0.113.10:9002 --duration 6s --udp-mbps 100 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_udp100_rx.json'"

  # 4. UDP 50+50 Mbps Bidirectional
  measure_scenario "${suite_tag}_udp50_bidir" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --duration 6s --udp-mbps 50 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_udp50_bidir.json'"

  # 5. Mixed paced TCP (50 Mbps bidir) + UDP (25 Mbps bidir)
  measure_scenario "${suite_tag}_mixed_tcp50_udp25" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "(ip netns exec wt-client-a '${TOOL}' perf-client --mode tcp --direction bidir --tcp-mbps 50 --target 203.0.113.10:9001 --duration 8s > '${LAB_DIR}/logs/res-${suite_tag}_mixed_tcp50_udp25.json.tcp' & p1=\$!; ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --duration 8s --udp-mbps 25 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_mixed_tcp50_udp25.json.udp' & p2=\$!; wait \$p1; wait \$p2)"

  # 6. Peak unpaced TCP bidir + UDP 25 Mbps bidir (tests OOM/memory behavior under saturation)
  measure_scenario "${suite_tag}_peak_tcp_udp25" "${role_desc}" "${pid}" "${cg_dir}" "${mpath}" "${OWNER}" "${ep}" \
    "(ip netns exec wt-client-a '${TOOL}' perf-client --mode tcp --direction bidir --tcp-mbps 0 --target 203.0.113.10:9001 --duration 8s > '${LAB_DIR}/logs/res-${suite_tag}_peak_tcp_udp25.json.tcp' & p1=\$!; ip netns exec wt-client-a '${TOOL}' perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --duration 8s --udp-mbps 25 --udp-pkt-bytes 1160 > '${LAB_DIR}/logs/res-${suite_tag}_peak_tcp_udp25.json.udp' & p2=\$!; wait \$p1; wait \$p2)"
}

echo "========================================================================"
echo "WireTire Section 2: Small-VPS Resource Benchmark (cgroup v2, wiretire-lab)"
echo "Host VM: $(nproc) vCPU, $(free -m | awk '/Mem:/{print $2}') MiB RAM, Swap=$(free -m | awk '/Swap:/{print $2}') MiB"
echo "MTU=1280, UDP payload=1160B, 1 client outside cgroup, 3-node Raft cluster"
echo "========================================================================"
mkdir -p "${OUT_DIR}"
rm -f "${MATRIX_JSONL}" "${TS_CSV}"

# --- PART A: Role & GOMEMLIMIT Matrix ---
# 1. Relay + Controller (default Go, 350 MiB cgroup = 512 MiB VPS process budget)
setup_bench_cluster "relay_350m_def" $((350*1024*1024)) "" "" ""
run_role_suite "relay_350m_def" "Relay+Controller (default Go, 350MiB cgroup / 512MiB VPS)" "relay-a" "relay-a"

# 2. Exit + Controller (default Go, 768 MiB cgroup = 1 GiB VPS process budget)
setup_bench_cluster "exit_768m_def" "" "" $((768*1024*1024)) ""
run_role_suite "exit_768m_def" "Exit+Controller (default Go, 768MiB cgroup / 1GiB VPS)" "exit-a" "exit-a"

# 3. Exit + Controller (default Go, 350 MiB cgroup = 512 MiB VPS process budget)
setup_bench_cluster "exit_350m_def" "" "" $((350*1024*1024)) ""
run_role_suite "exit_350m_def" "Exit+Controller (default Go, 350MiB cgroup / 512MiB VPS)" "exit-a" "exit-a"

# 4. Exit + Controller (GOMEMLIMIT=256MiB, 350 MiB cgroup = 512 MiB VPS process budget)
setup_bench_cluster "exit_350m_256m" "" "" $((350*1024*1024)) "256MiB"
run_role_suite "exit_350m_256m" "Exit+Controller (GOMEMLIMIT=256MiB, 350MiB cgroup / 512MiB VPS)" "exit-a" "exit-a"

# 5. Exit + Controller (GOMEMLIMIT=128MiB, 350 MiB cgroup = 512 MiB VPS process budget)
setup_bench_cluster "exit_350m_128m" "" "" $((350*1024*1024)) "128MiB"
run_role_suite "exit_350m_128m" "Exit+Controller (GOMEMLIMIT=128MiB, 350MiB cgroup / 512MiB VPS)" "exit-a" "exit-a"

# --- PART B: 15-Minute Continuous Endurance Run (Relay 350MiB default + Exit 350MiB GOMEMLIMIT=128MiB) ---
echo ""
echo "========================================================================"
echo "PART B: Continuous ${ENDURANCE_SEC}s Endurance Run (512 MiB VPS budget: 350 MiB cgroup each)"
echo "Relay+Controller (relay-a, default Go) + Exit+Controller (exit-a, GOMEMLIMIT=128MiB)"
echo "========================================================================"

setup_bench_cluster "endurance" $((350*1024*1024)) "" $((350*1024*1024)) "128MiB"
W="${LAB_DIR}/bench-endurance"
OWNER="${W}/owner"
PID_RELAY_A="$(cat "${LAB_DIR}/pids/node-relay-a.pid")"
PID_SG="$(cat "${LAB_DIR}/pids/node-exit-a.pid")"
PRIV="$(cat "${W}/client.priv")"
PROF="$(cat "${W}/client.prof.json")"

echo "elapsed_s,phase,relay_a_rss_kib,relay_a_live_heap_b,relay_a_rt_total_b,relay_a_cg_cur_b,relay_a_cg_peak_b,relay_a_cg_kernel_b,relay_a_gc,relay_a_fd,relay_a_map,sg_rss_kib,sg_live_heap_b,sg_rt_total_b,sg_cg_cur_b,sg_cg_peak_b,sg_cg_kernel_b,sg_oom,sg_gc,sg_fd,leader_id,config_rev,cp_ok" > "${TS_CSV}"

END_START="$(date +%s)"
LAST_LEADER=""
LEADER_CHANGES=0
CP_CHECKS=0
CP_ERRORS=0
ROUND=0

sample_endurance() {
  local phase="$1"
  local now el s_rss sg_rss s_fd sg_fd
  now="$(date +%s)"
  el=$((now - END_START))
  s_rss="$(read_proc_rss_kib "${PID_RELAY_A}")"
  sg_rss="$(read_proc_rss_kib "${PID_SG}")"
  s_fd="$(read_proc_fds "${PID_RELAY_A}")"
  sg_fd="$(read_proc_fds "${PID_SG}")"

  local s_live=0 s_rt=0 s_gc=0 s_map=0 sg_live=0 sg_rt=0 sg_gc=0
  if [[ -r "${W}/metrics-relay-a.json" ]]; then
    read -r s_live s_rt s_gc s_map < <(jq -r '[.live_heap_bytes,.runtime_total_bytes,.gc_cycles,.active_mappings] | @tsv' "${W}/metrics-relay-a.json" 2>/dev/null || echo "0 0 0 0")
  fi
  if [[ -r "${W}/metrics-exit-a.json" ]]; then
    read -r sg_live sg_rt sg_gc < <(jq -r '[.live_heap_bytes,.runtime_total_bytes,.gc_cycles] | @tsv' "${W}/metrics-exit-a.json" 2>/dev/null || echo "0 0 0")
  fi
  read -r s_cg_cur s_cg_pk _ _ _ s_cg_kern _ < <(read_cg_metrics "${CG_ROOT}/relay-a")
  read -r sg_cg_cur sg_cg_pk sg_oom sg_oom_k _ sg_cg_kern _ < <(read_cg_metrics "${CG_ROOT}/exit-a")

  local st_json ldr="" rev=0 cp_ok=1
  CP_CHECKS=$((CP_CHECKS + 1))
  if st_json="$(ip netns exec wt-client-a "${CLI_BIN}" cluster status --config-dir "${OWNER}" --endpoint 192.0.2.12:7443 --json 2>/dev/null)"; then
    ldr="$(echo "${st_json}" | jq -r '.leader_id // ""')"
    rev="$(echo "${st_json}" | jq -r '.config_revision // 0')"
    if [[ -n "${LAST_LEADER}" && -n "${ldr}" && "${ldr}" != "${LAST_LEADER}" ]]; then
      LEADER_CHANGES=$((LEADER_CHANGES + 1))
    fi
    [[ -n "${ldr}" ]] && LAST_LEADER="${ldr}"
  else
    cp_ok=0
    CP_ERRORS=$((CP_ERRORS + 1))
  fi

  echo "${el},${phase},${s_rss},${s_live},${s_rt},${s_cg_cur},${s_cg_pk},${s_cg_kern},${s_gc},${s_fd},${s_map},${sg_rss},${sg_live},${sg_rt},${sg_cg_cur},${sg_cg_pk},${sg_cg_kern},${sg_oom}/${sg_oom_k},${sg_gc},${sg_fd},${ldr},${rev},${cp_ok}" >> "${TS_CSV}"
  printf "  [t=%4ds %-16s] relay-a: rss=%5.1fMiB live=%4.1fMiB cg_pk=%5.1fMiB map=%s fd=%s | sg: rss=%5.1fMiB live=%4.1fMiB rt=%5.1fMiB cg_pk=%5.1fMiB oom=%s/%s gc=%s | ldr=%s rev=%s cp=%s\n" \
    "${el}" "${phase}" \
    "$(python3 -c "print(${s_rss}/1024)")" "$(python3 -c "print(${s_live}/1048576)")" "$(python3 -c "print(${s_cg_pk}/1048576)")" "${s_map}" "${s_fd}" \
    "$(python3 -c "print(${sg_rss}/1024)")" "$(python3 -c "print(${sg_live}/1048576)")" "$(python3 -c "print(${sg_rt}/1048576)")" "$(python3 -c "print(${sg_cg_pk}/1048576)")" "${sg_oom}" "${sg_oom_k}" "${sg_gc}" \
    "${ldr}" "${rev}" "${cp_ok}"
}

# Periodic sampler running in background every 15s during endurance run
END_STOP_FILE="${W}/endurance.stop"
rm -f "${END_STOP_FILE}"
CURRENT_PHASE_FILE="${W}/phase.txt"
echo "init" > "${CURRENT_PHASE_FILE}"

(
  while [[ ! -f "${END_STOP_FILE}" ]]; do
    ph="$(cat "${CURRENT_PHASE_FILE}" 2>/dev/null || echo "run")"
    sample_endurance "${ph}"
    sleep 15
  done
) &
SAMPLER_PID=$!

END_DEADLINE=$((END_START + ENDURANCE_SEC))
while [[ "$(date +%s)" -lt "${END_DEADLINE}" ]]; do
  ROUND=$((ROUND + 1))
  CLIENT_PORT=$((41000 + ROUND))
  echo "port_churn_r${ROUND}" > "${CURRENT_PHASE_FILE}"
  # Rotate client UDP port to test relay mapping creation & old mapping idle eviction + Exit roaming
  stop_pid_file "${LAB_DIR}/pids/c-bench.pid"
  start_client_tun "${PRIV}" "${PROF}" "${CLIENT_PORT}" "c-bench"
  sleep 1
  # Control-plane Raft write check (rename route back and forth)
  ip netns exec wt-client-a "${CLI_BIN}" route rename --config-dir "${OWNER}" --endpoint 192.0.2.12:7443 --id bench --name "Bench-R${ROUND}" >/dev/null || CP_ERRORS=$((CP_ERRORS + 1))

  # Phase 1: 60s mixed TCP (50 Mbps bidir) + UDP (25 Mbps bidir)
  rem=$((END_DEADLINE - $(date +%s)))
  [[ "${rem}" -le 0 ]] && break
  dur=$(( rem < 60 ? rem : 60 ))
  echo "mixed_load_r${ROUND}" > "${CURRENT_PHASE_FILE}"
  ip netns exec wt-client-a "${TOOL}" perf-client --mode tcp --direction bidir --tcp-mbps 50 --target 203.0.113.10:9001 --duration "${dur}s" > "${W}/end-tcp-r${ROUND}.json" &
  pt=$!
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --direction bidir --target 203.0.113.10:9002 --duration "${dur}s" --udp-mbps 25 --udp-pkt-bytes 1160 > "${W}/end-udp-r${ROUND}.json" &
  pu=$!
  wait "${pt}" || true
  wait "${pu}" || true

  # Phase 2: 30s UDP 100 Mbps TX + 30s UDP 100 Mbps RX
  rem=$((END_DEADLINE - $(date +%s)))
  [[ "${rem}" -le 0 ]] && break
  dur=$(( rem < 30 ? rem : 30 ))
  echo "udp100_tx_r${ROUND}" > "${CURRENT_PHASE_FILE}"
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --direction tx --target 203.0.113.10:9002 --duration "${dur}s" --udp-mbps 100 --udp-pkt-bytes 1160 > "${W}/end-u100tx-r${ROUND}.json" || true

  rem=$((END_DEADLINE - $(date +%s)))
  [[ "${rem}" -le 0 ]] && break
  dur=$(( rem < 30 ? rem : 30 ))
  echo "udp100_rx_r${ROUND}" > "${CURRENT_PHASE_FILE}"
  ip netns exec wt-client-a "${TOOL}" perf-client --mode udp --direction rx --target 203.0.113.10:9002 --duration "${dur}s" --udp-mbps 100 --udp-pkt-bytes 1160 > "${W}/end-u100rx-r${ROUND}.json" || true

  # Phase 3: 60s idle (stop client tunnel so relay mappings evict cleanly and Go GC releases memory)
  rem=$((END_DEADLINE - $(date +%s)))
  [[ "${rem}" -le 0 ]] && break
  dur=$(( rem < 60 ? rem : 60 ))
  echo "idle_r${ROUND}" > "${CURRENT_PHASE_FILE}"
  stop_pid_file "${LAB_DIR}/pids/c-bench.pid"
  sleep "${dur}"
done

touch "${END_STOP_FILE}"
wait "${SAMPLER_PID}" || true
sample_endurance "final_post_idle"

echo ""
echo "Endurance Summary: duration=${ENDURANCE_SEC}s rounds=${ROUND} relay_a_pid=${PID_RELAY_A} sg_pid=${PID_SG} cp_checks=${CP_CHECKS} cp_errors=${CP_ERRORS} leader_changes=${LEADER_CHANGES}"
echo "Saved matrix JSONL: ${MATRIX_JSONL}"
echo "Saved endurance CSV: ${TS_CSV}"
echo "=== PASS: VPS Resource Benchmark + 15-Minute Endurance COMPLETED ==="
