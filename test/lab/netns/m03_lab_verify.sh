#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SERVER_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire-server"
CLI_BIN="${REPO_ROOT}/bin/linux-arm64/wiretire"
LAB_SH="${SCRIPT_DIR}/lab.sh"
LAB_DIR="/tmp/wiretire-lab"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run with sudo inside wiretire-lab VM" >&2
  exit 1
fi
if [[ ! -x "${SERVER_BIN}" || ! -x "${CLI_BIN}" ]]; then
  echo "error: linux-arm64 binaries not built (run make build-linux-arm64 first)" >&2
  exit 1
fi

cleanup_on_exit() {
  "${LAB_SH}" clean >/dev/null 2>&1 || true
}
trap cleanup_on_exit EXIT

echo "========================================================================"
echo "WireTire M03 Lab Verification (Owner, Multi-Device, Certs, Revoke, Recovery)"
echo "========================================================================"

"${LAB_SH}" up

WORK="${LAB_DIR}/m03"
mkdir -p "${WORK}"
DATA_DIR="${WORK}/relay-a-data"
OWNER_ADMIN="${WORK}/owner-admin"
OWNER_PHONE="${WORK}/owner-phone"
OWNER_TABLET="${WORK}/owner-tablet"
GUEST_DEV="${WORK}/guest-phone"
RECOVER_DIR="${WORK}/owner-recovered"
ADDR="192.0.2.11:7443"

echo "[1/8] Initializing server in wt-relay-a (${ADDR}) and testing repeat --init refusal..."
ip netns exec wt-relay-a "${SERVER_BIN}" --init \
  --data-dir "${DATA_DIR}" \
  --network-id "lab-m03-net" \
  --node-id "relay-a" \
  --label "Узел A" \
  --endpoint "${ADDR}" \
  --bootstrap-out "${WORK}/bootstrap.uri" >/dev/null

if ip netns exec wt-relay-a "${SERVER_BIN}" --init --data-dir "${DATA_DIR}" --network-id "evil" >/dev/null 2>&1; then
  echo "FAIL: repeat --init succeeded!" >&2
  exit 1
fi

ip netns exec wt-relay-a "${SERVER_BIN}" --data-dir "${DATA_DIR}" --listen "${ADDR}" >"${LAB_DIR}/logs/m03-relay-a.log" 2>&1 &
echo $! > "${LAB_DIR}/pids/m03-relay-a.pid"
sleep 0.5

echo "[2/8] Bootstrapping first owner device (owner-admin) from wt-client-a over real netns network..."
ip netns exec wt-client-a "${CLI_BIN}" bootstrap --config-dir "${OWNER_ADMIN}" --owner owner --device owner-admin < "${WORK}/bootstrap.uri"
ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER_ADMIN}" | grep "relay-a" >/dev/null

echo "[3/8] Enrolling 2nd (owner-phone in wt-client-b) and 3rd (owner-tablet in wt-client-a) owner devices..."
for pair in "owner-phone:${OWNER_PHONE}:wt-client-b" "owner-tablet:${OWNER_TABLET}:wt-client-a"; do
  IFS=: read -r dev_id dev_dir ns <<< "${pair}"
  ip netns exec wt-client-a "${CLI_BIN}" invite create --config-dir "${OWNER_ADMIN}" --user owner --kind device --ttl 5m --out "${WORK}/inv-${dev_id}.uri" >/dev/null
  JOIN_JSON="$(ip netns exec "${ns}" "${CLI_BIN}" join --config-dir "${dev_dir}" --device "${dev_id}" --json < "${WORK}/inv-${dev_id}.uri")"
  ENR_ID="$(printf '%s' "${JOIN_JSON}" | jq -r .enrollment_id)"
  FP="$(printf '%s' "${JOIN_JSON}" | jq -r .public_key_fingerprint)"
  ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${OWNER_ADMIN}" --enrollment "${ENR_ID}" --fingerprint "${FP}" >/dev/null
  ip netns exec "${ns}" "${CLI_BIN}" join complete --config-dir "${dev_dir}" >/dev/null
  ip netns exec "${ns}" "${CLI_BIN}" devices --config-dir "${dev_dir}" | grep "${dev_id}" >/dev/null
  [[ ! -f "${dev_dir}/ca.key" ]]
done

echo "[4/8] Verifying distinct X.509 certificate profiles (server node vs devices)..."
NODE_CERT_JSON="$("${CLI_BIN}" cert check --cert "${DATA_DIR}/node.crt" --json)"
DEV1_CERT_JSON="$("${CLI_BIN}" cert check --cert "${OWNER_ADMIN}/device.crt" --json)"
DEV2_CERT_JSON="$("${CLI_BIN}" cert check --cert "${OWNER_PHONE}/device.crt" --json)"
[[ "$(echo "${NODE_CERT_JSON}" | jq -r .kind)" == "node" ]]
[[ "$(echo "${DEV1_CERT_JSON}" | jq -r .kind)" == "device" ]]
[[ "$(echo "${DEV2_CERT_JSON}" | jq -r .kind)" == "device" ]]
[[ "$(echo "${DEV1_CERT_JSON}" | jq -r .public_key_fingerprint)" != "$(echo "${DEV2_CERT_JSON}" | jq -r .public_key_fingerprint)" ]]
[[ "$(echo "${NODE_CERT_JSON}" | jq -r .public_key_fingerprint)" != "$(echo "${DEV1_CERT_JSON}" | jq -r .public_key_fingerprint)" ]]
echo "PASS: node cert (kind=node) and device certs (kind=device) have separate keys and profiles"

echo "[5/8] Creating regular user 'guest' and verifying RBAC isolation..."
ip netns exec wt-client-a "${CLI_BIN}" user create --config-dir "${OWNER_ADMIN}" --user guest --role user >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" invite create --config-dir "${OWNER_ADMIN}" --user guest --kind device --ttl 5m --out "${WORK}/inv-guest.uri" >/dev/null
GUEST_JSON="$(ip netns exec wt-client-b "${CLI_BIN}" join --config-dir "${GUEST_DEV}" --device guest-phone --json < "${WORK}/inv-guest.uri")"
G_ENR="$(printf '%s' "${GUEST_JSON}" | jq -r .enrollment_id)"
G_FP="$(printf '%s' "${GUEST_JSON}" | jq -r .public_key_fingerprint)"
ip netns exec wt-client-a "${CLI_BIN}" approve --config-dir "${OWNER_ADMIN}" --enrollment "${G_ENR}" --fingerprint "${G_FP}" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" join complete --config-dir "${GUEST_DEV}" >/dev/null
if ip netns exec wt-client-b "${CLI_BIN}" device revoke --config-dir "${GUEST_DEV}" --device owner-admin >/dev/null 2>&1; then
  echo "FAIL: guest revoked owner device!" >&2
  exit 1
fi
echo "PASS: guest RBAC enforced"

echo "[6/8] Revoking owner-phone and confirming owner-admin and owner-tablet remain unaffected..."
ip netns exec wt-client-a "${CLI_BIN}" device revoke --config-dir "${OWNER_ADMIN}" --device owner-phone >/dev/null
if ip netns exec wt-client-b "${CLI_BIN}" devices --config-dir "${OWNER_PHONE}" >/dev/null 2>&1; then
  echo "FAIL: revoked owner-phone still accessed API!" >&2
  exit 1
fi
ip netns exec wt-client-a "${CLI_BIN}" devices --config-dir "${OWNER_ADMIN}" | grep "owner-admin" >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" devices --config-dir "${OWNER_TABLET}" | grep "owner-tablet" >/dev/null
echo "PASS: independent device revocation confirmed"

echo "[7/8] Testing full Owner Access Recovery (encrypted CA backup -> restore -> recover new device & revoke lost owner-admin)..."
PASS="lab-m03-recovery-passphrase-2026"
WIRETIR_BACKUP_PASSPHRASE="${PASS}" "${CLI_BIN}" ca backup export --config-dir "${OWNER_ADMIN}" --out "${WORK}/ca.backup.enc" >/dev/null
WIRETIR_BACKUP_PASSPHRASE="${PASS}" "${CLI_BIN}" ca backup restore --config-dir "${RECOVER_DIR}" --in "${WORK}/ca.backup.enc" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" owner recover \
  --config-dir "${RECOVER_DIR}" \
  --endpoint "${ADDR}" \
  --owner owner \
  --device owner-recovered \
  --revoke-device owner-admin

# Lost owner-admin must now be rejected; recovered owner has full admin rights; owner-tablet stays active.
if ip netns exec wt-client-a "${CLI_BIN}" nodes --config-dir "${OWNER_ADMIN}" >/dev/null 2>&1; then
  echo "FAIL: lost owner-admin was NOT revoked by recovery!" >&2
  exit 1
fi
ip netns exec wt-client-b "${CLI_BIN}" nodes --config-dir "${RECOVER_DIR}" | grep "relay-a" >/dev/null
ip netns exec wt-client-b "${CLI_BIN}" invite create --config-dir "${RECOVER_DIR}" --user owner --kind device --ttl 5m --out "${WORK}/post-rec-inv.uri" >/dev/null
ip netns exec wt-client-a "${CLI_BIN}" devices --config-dir "${OWNER_TABLET}" | grep "owner-tablet" >/dev/null
echo "PASS: owner access recovered cleanly from encrypted CA backup, lost owner-admin revoked, owner-tablet unaffected"

echo "[8/8] Secret hygiene check on server data dir and logs..."
if grep -rnE 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|lab-m03-recovery-passphrase-2026' "${LAB_DIR}/logs/m03-relay-a.log" "${DATA_DIR}/state" "${DATA_DIR}/meta.json" "${DATA_DIR}/bootstrap.json" >/dev/null 2>&1; then
  echo "FAIL: secret material leaked in server logs/state!" >&2
  exit 1
fi
echo "=== PASS: M03 Lab Verification SUCCEEDED (8/8 checks) ==="
