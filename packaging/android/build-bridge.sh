#!/usr/bin/env bash
set -euo pipefail

# Cross-compile Go WireTire core (libwiretire_go.so) and JNI wrapper (libwiretire_jni.so)
# for Android arm64-v8a and x86_64 with strict 16 KiB ELF page-size alignment.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
UPDATE_URL="${WIRETIRE_UPDATE_URL:-https://yuriytaranov.github.io/wiretire/release.json}"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "${ANDROID_SDK_ROOT}" && -f "${ROOT_DIR}/android/local.properties" ]]; then
  ANDROID_SDK_ROOT="$(awk -F= '/^sdk\.dir=/{print $2}' "${ROOT_DIR}/android/local.properties" | tr -d '\r')"
fi
if [[ -z "${ANDROID_SDK_ROOT}" && -d "${HOME}/Library/Android/sdk" ]]; then
  ANDROID_SDK_ROOT="${HOME}/Library/Android/sdk"
fi
NDK_VERSION="${NDK_VERSION:-27.2.12479018}"
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_SDK_ROOT:+${ANDROID_SDK_ROOT}/ndk/${NDK_VERSION}}}"
if [[ -z "${NDK_DIR}" ]]; then
  echo "ERROR: set ANDROID_NDK_HOME or ANDROID_SDK_ROOT / ANDROID_HOME" >&2
  exit 1
fi
case "$(uname -s)" in
  Darwin) HOST_TAG="darwin-x86_64" ;;
  *)      HOST_TAG="linux-x86_64" ;;
esac
TOOLCHAIN="${NDK_DIR}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
JNI_LIBS_DIR="${ROOT_DIR}/android/app/src/main/jniLibs"
JNI_SRC="${ROOT_DIR}/android/jni/wiretire_jni.c"

if [[ ! -d "${TOOLCHAIN}" ]]; then
  echo "ERROR: Android NDK toolchain not found at ${TOOLCHAIN}" >&2
  exit 1
fi

build_abi() {
  local abi="$1" goarch="$2" cc_prefix="$3"
  local out_dir="${JNI_LIBS_DIR}/${abi}"
  local hdr_dir="$(mktemp -d)"
  trap 'rm -rf "${hdr_dir}"' RETURN

  mkdir -p "${out_dir}"
  local cc="${TOOLCHAIN}/${cc_prefix}26-clang"

  echo "=== Building libwiretire_go.so for ${abi} (GOARCH=${goarch}, 16 KiB aligned) ==="
  (
    cd "${ROOT_DIR}"
    CGO_ENABLED=1 \
    GOOS=android \
    GOARCH="${goarch}" \
    CC="${cc}" \
    CGO_LDFLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-soname,libwiretire_go.so" \
    go build -trimpath -buildmode=c-shared \
      -ldflags="-s -w -X wiretire/internal/buildinfo.Version=${VERSION} -X wiretire/internal/buildinfo.DefaultUpdateURL=${UPDATE_URL} -extldflags=-Wl,-z,max-page-size=16384" \
      -o "${out_dir}/libwiretire_go.so" \
      ./cmd/wiretire-android-bridge
  )
  mv "${out_dir}/libwiretire_go.h" "${hdr_dir}/libwiretire_go.h"

  echo "=== Building libwiretire_jni.so for ${abi} (16 KiB aligned) ==="
  "${cc}" -shared -fPIC -O2 \
    -I"${hdr_dir}" \
    -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
    -Wl,-soname,libwiretire_jni.so \
    "${JNI_SRC}" \
    -L"${out_dir}" -lwiretire_go -llog \
    -o "${out_dir}/libwiretire_jni.so"

  echo "=== Verifying 16 KiB (0x4000) ELF LOAD segment alignment for ${abi} ==="
  for lib in libwiretire_go.so libwiretire_jni.so; do
    "${TOOLCHAIN}/llvm-readelf" -l "${out_dir}/${lib}" | awk '/LOAD/{print "  " lib ": " $0}' lib="${lib}"
    if "${TOOLCHAIN}/llvm-readelf" -l "${out_dir}/${lib}" | awk '/LOAD/{align=$NF; if (align != "0x4000" && align != "0x10000") bad=1} END{exit bad}'; then
      echo "  PASS 16 KiB alignment: ${abi}/${lib}"
    else
      echo "  FAIL: ${abi}/${lib} has LOAD segment with <16 KiB alignment!" >&2
      exit 1
    fi
  done
}

build_abi "arm64-v8a" "arm64" "aarch64-linux-android"
build_abi "x86_64"    "amd64" "x86_64-linux-android"

ls -lh "${JNI_LIBS_DIR}/arm64-v8a" "${JNI_LIBS_DIR}/x86_64"
