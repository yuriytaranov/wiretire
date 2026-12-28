#!/usr/bin/env bash
set -euo pipefail

# Generate a persistent 60-year (22000 days) Android release signing keystore OUTSIDE the Git repository.
# By default, stores:
#   ~/.config/wiretire-release/android-release.jks   (chmod 0600)
#   ~/.config/wiretire-release/android-signing.env   (chmod 0600)
#
# Never store release keystores or signing credentials inside the Git repository.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REL_DIR="${WIRETIRE_ANDROID_RELEASE_DIR:-${XDG_CONFIG_HOME:-${HOME}/.config}/wiretire-release}"
KEYSTORE_PATH="${REL_DIR}/android-release.jks"
ENV_PATH="${REL_DIR}/android-signing.env"
KEY_ALIAS="${WIRETIRE_ANDROID_KEY_ALIAS:-wiretire}"
VALIDITY_DAYS="${WIRETIRE_ANDROID_KEY_VALIDITY_DAYS:-22000}"

case "${REL_DIR}" in
  "${ROOT_DIR}"|"${ROOT_DIR}"/*)
    echo "ERROR: refusing to create Android release keystore inside the repository (${REL_DIR})" >&2
    exit 1
    ;;
esac

if [[ -f "${KEYSTORE_PATH}" && -f "${ENV_PATH}" ]]; then
  echo "Android release keystore already exists at: ${KEYSTORE_PATH}"
  echo "Signing env file: ${ENV_PATH}"
  exit 0
fi

if [[ -z "${JAVA_HOME:-}" && -d "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home" ]]; then
  export JAVA_HOME="/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
  export PATH="${JAVA_HOME}/bin:${PATH}"
fi

if ! command -v keytool >/dev/null 2>&1; then
  echo "ERROR: 'keytool' (JDK) not found in PATH" >&2
  exit 1
fi

mkdir -p "${REL_DIR}"
chmod 0700 "${REL_DIR}"

if command -v openssl >/dev/null 2>&1; then
  PASS="$(openssl rand -hex 24)"
else
  PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)"
fi

keytool -genkeypair \
  -v \
  -keystore "${KEYSTORE_PATH}" \
  -storetype PKCS12 \
  -alias "${KEY_ALIAS}" \
  -keyalg RSA \
  -keysize 4096 \
  -validity "${VALIDITY_DAYS}" \
  -storepass "${PASS}" \
  -keypass "${PASS}" \
  -dname "CN=WireTire Release, O=WireTire"

chmod 0600 "${KEYSTORE_PATH}"

umask 077
cat > "${ENV_PATH}" <<EOF
export WIRETIRE_ANDROID_KEYSTORE="${KEYSTORE_PATH}"
export WIRETIRE_ANDROID_KEY_ALIAS="${KEY_ALIAS}"
export WIRETIRE_ANDROID_KEYSTORE_PASSWORD="${PASS}"
export WIRETIRE_ANDROID_KEY_PASSWORD="${PASS}"
EOF
chmod 0600 "${ENV_PATH}"

echo "Created 60-year (${VALIDITY_DAYS} days) Android release keystore outside repo:"
echo "  Keystore: ${KEYSTORE_PATH}"
echo "  Env file: ${ENV_PATH}"
echo "IMPORTANT: Keep a secure offline backup of ${REL_DIR} so future Android updates install seamlessly over existing installations."
