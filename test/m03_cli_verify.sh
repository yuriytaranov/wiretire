#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="${ROOT_DIR}/bin/wiretire-server"
CLI_BIN="${ROOT_DIR}/bin/wiretire"

if [[ ! -x "$SERVER_BIN" || ! -x "$CLI_BIN" ]]; then
  echo "Building binaries..."
  (cd "$ROOT_DIR" && make build)
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wiretire-m03-XXXXXX")"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

DATA_DIR="$WORK_DIR/server"
OWNER_DIR="$WORK_DIR/owner-admin"
PHONE_DIR="$WORK_DIR/owner-phone"
GUEST_DIR="$WORK_DIR/guest-phone"
RECOVER_DIR="$WORK_DIR/recovered-ca"
SERVER_LOG="$WORK_DIR/server.log"
PORT=$((17443 + (RANDOM % 1000)))
ADDR="127.0.0.1:${PORT}"

echo "[1/11] Initializing clean server directory at $DATA_DIR (endpoint=$ADDR)..."
"$SERVER_BIN" --init \
  --data-dir "$DATA_DIR" \
  --network-id "cli-m03-net" \
  --node-id "relay-a" \
  --label "Узел A" \
  --endpoint "$ADDR" \
  --bootstrap-out "$WORK_DIR/bootstrap.uri" \
  --json > "$WORK_DIR/init.json"

META_SHA_BEFORE="$(shasum -a 256 "$DATA_DIR/meta.json" | awk '{print $1}')"
KEY_SHA_BEFORE="$(shasum -a 256 "$DATA_DIR/node.key" | awk '{print $1}')"

echo "[2/11] Verifying repeat --init is safely refused without altering state..."
if "$SERVER_BIN" --init --data-dir "$DATA_DIR" --network-id "overwrite" >/dev/null 2>&1; then
  echo "FAIL: repeat --init succeeded!" >&2
  exit 1
fi
META_SHA_AFTER="$(shasum -a 256 "$DATA_DIR/meta.json" | awk '{print $1}')"
KEY_SHA_AFTER="$(shasum -a 256 "$DATA_DIR/node.key" | awk '{print $1}')"
[[ "$META_SHA_BEFORE" == "$META_SHA_AFTER" && "$KEY_SHA_BEFORE" == "$KEY_SHA_AFTER" ]]

start_server() {
  "$SERVER_BIN" --data-dir "$DATA_DIR" --listen "$ADDR" >>"$SERVER_LOG" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 40); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      echo "FAIL: wiretire-server exited unexpectedly; log:" >&2
      cat "$SERVER_LOG" >&2
      exit 1
    fi
    if nc -z 127.0.0.1 "$PORT" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: wiretire-server did not listen on $ADDR" >&2
  cat "$SERVER_LOG" >&2
  exit 1
}

stop_server() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID"
    wait "$SERVER_PID" || true
  fi
  SERVER_PID=""
}

echo "[3/11] Starting wiretire-server and bootstrapping first owner device..."
start_server
"$CLI_BIN" bootstrap --config-dir "$OWNER_DIR" --owner owner --device owner-admin < "$WORK_DIR/bootstrap.uri"
"$CLI_BIN" nodes --config-dir "$OWNER_DIR" | grep -q "relay-a"
"$CLI_BIN" devices --config-dir "$OWNER_DIR" | grep -q "owner-admin"

echo "[4/11] Enrolling second owner device (owner-phone) via invite -> join -> approve -> complete..."
"$CLI_BIN" invite create --config-dir "$OWNER_DIR" --user owner --kind device --ttl 5m --out "$WORK_DIR/inv-phone.uri"
JOIN_PHONE_JSON="$("$CLI_BIN" join --config-dir "$PHONE_DIR" --device owner-phone --json < "$WORK_DIR/inv-phone.uri")"
PHONE_ENR_ID="$(printf '%s' "$JOIN_PHONE_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["enrollment_id"])')"
PHONE_FP="$(printf '%s' "$JOIN_PHONE_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["public_key_fingerprint"])')"
"$CLI_BIN" pending --config-dir "$OWNER_DIR" | grep -q "$PHONE_ENR_ID"
"$CLI_BIN" approve --config-dir "$OWNER_DIR" --enrollment "$PHONE_ENR_ID" --fingerprint "$PHONE_FP"
"$CLI_BIN" join complete --config-dir "$PHONE_DIR"
"$CLI_BIN" devices --config-dir "$PHONE_DIR" | grep -q "owner-phone"
[[ ! -f "$PHONE_DIR/ca.key" ]]

echo "[5/11] Creating regular user 'guest' and verifying RBAC restrictions..."
"$CLI_BIN" user create --config-dir "$OWNER_DIR" --user guest --role user
"$CLI_BIN" invite create --config-dir "$OWNER_DIR" --user guest --kind device --ttl 5m --out "$WORK_DIR/inv-guest.uri"
JOIN_GUEST_JSON="$("$CLI_BIN" join --config-dir "$GUEST_DIR" --device guest-phone --json < "$WORK_DIR/inv-guest.uri")"
GUEST_ENR_ID="$(printf '%s' "$JOIN_GUEST_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["enrollment_id"])')"
GUEST_FP="$(printf '%s' "$JOIN_GUEST_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["public_key_fingerprint"])')"
"$CLI_BIN" approve --config-dir "$OWNER_DIR" --enrollment "$GUEST_ENR_ID" --fingerprint "$GUEST_FP"
"$CLI_BIN" join complete --config-dir "$GUEST_DIR"
"$CLI_BIN" devices --config-dir "$GUEST_DIR" | grep -q "guest-phone"
if "$CLI_BIN" invite create --config-dir "$GUEST_DIR" --user guest >/dev/null 2>&1; then
  echo "FAIL: regular user was able to create invite!" >&2
  exit 1
fi
if "$CLI_BIN" device revoke --config-dir "$GUEST_DIR" --device owner-admin >/dev/null 2>&1; then
  echo "FAIL: regular user was able to revoke owner device!" >&2
  exit 1
fi

echo "[6/11] Restarting wiretire-server and confirming persistence of IDs and consumed invites..."
stop_server
start_server
"$CLI_BIN" nodes --config-dir "$OWNER_DIR" | grep -q "relay-a"
"$CLI_BIN" devices --config-dir "$PHONE_DIR" | grep -q "owner-phone"
if "$CLI_BIN" join --config-dir "$WORK_DIR/replay-dir" --device replay-dev < "$WORK_DIR/inv-phone.uri" >/dev/null 2>&1; then
  echo "FAIL: consumed invite succeeded after server restart!" >&2
  exit 1
fi

echo "[7/11] Revoking owner-phone and confirming owner-admin stays active..."
"$CLI_BIN" device revoke --config-dir "$OWNER_DIR" --device owner-phone
if "$CLI_BIN" devices --config-dir "$PHONE_DIR" >/dev/null 2>&1; then
  echo "FAIL: revoked owner-phone still accessed API!" >&2
  exit 1
fi
"$CLI_BIN" devices --config-dir "$OWNER_DIR" | grep -q "owner-admin"

echo "[8/11] Testing encrypted CA backup export & restore..."
BACKUP_PASS="wiretire-m03-test-passphrase-2026"
PEM_PRIV_MARKER="BEGIN ""PRIVATE KEY"
WIRETIR_BACKUP_PASSPHRASE="$BACKUP_PASS" "$CLI_BIN" ca backup export --config-dir "$OWNER_DIR" --out "$WORK_DIR/ca-backup.enc"
if grep -q "$PEM_PRIV_MARKER" "$WORK_DIR/ca-backup.enc"; then
  echo "FAIL: encrypted CA backup contains plaintext PRIVATE KEY!" >&2
  exit 1
fi
WIRETIR_BACKUP_PASSPHRASE="$BACKUP_PASS" "$CLI_BIN" ca backup restore --config-dir "$RECOVER_DIR" --in "$WORK_DIR/ca-backup.enc"
diff -q "$OWNER_DIR/ca.crt" "$RECOVER_DIR/ca.crt"
diff -q "$OWNER_DIR/ca.key" "$RECOVER_DIR/ca.key"

echo "[9/11] Running certificate expiry checks (CLI and server)..."
"$CLI_BIN" cert check --cert "$OWNER_DIR/device.crt"
"$SERVER_BIN" --data-dir "$DATA_DIR" --cert-check

echo "[10/11] Capturing server diagnostics and scanning for secret leaks..."
stop_server
"$SERVER_BIN" --data-dir "$DATA_DIR" --diag > "$WORK_DIR/diag.json"
grep -q '"network_id": "cli-m03-net"' "$WORK_DIR/diag.json"

BOOT_TOKEN="$(python3 -c 'import sys,json,base64; s=open(sys.argv[1]).read().strip().split("wiretire-bootstrap://v1/")[1]; s+="="*((4-len(s)%4)%4); print(json.loads(base64.urlsafe_b64decode(s))["bootstrap_token"])' "$WORK_DIR/bootstrap.uri")"
INV_PHONE_TOKEN="$(python3 -c 'import sys,json,base64; s=open(sys.argv[1]).read().strip().split("wiretire-invite://v1/")[1]; s+="="*((4-len(s)%4)%4); print(json.loads(base64.urlsafe_b64decode(s))["invite_token"])' "$WORK_DIR/inv-phone.uri")"
INV_GUEST_TOKEN="$(python3 -c 'import sys,json,base64; s=open(sys.argv[1]).read().strip().split("wiretire-invite://v1/")[1]; s+="="*((4-len(s)%4)%4); print(json.loads(base64.urlsafe_b64decode(s))["invite_token"])' "$WORK_DIR/inv-guest.uri")"

for target in "$SERVER_LOG" "$WORK_DIR/diag.json" "$DATA_DIR/meta.json" "$DATA_DIR/bootstrap.json" "$DATA_DIR/state"; do
  for secret in "$BOOT_TOKEN" "$INV_PHONE_TOKEN" "$INV_GUEST_TOKEN" "$BACKUP_PASS" "$PEM_PRIV_MARKER"; do
    if grep -rnF "$secret" "$target" >/dev/null 2>&1; then
      echo "FAIL: secret marker leaked in $target!" >&2
      exit 1
    fi
  done
done

echo "[11/11] Multi-process M03 CLI verification: ALL CHECKS PASSED"
