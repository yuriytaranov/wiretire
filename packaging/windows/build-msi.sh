#!/usr/bin/env bash
set -euo pipefail

# Build Windows MSI installer package using wixl (msitools).
# Automatically fetches and verifies official WHQL-signed Wintun 0.14.1 (amd64) by SHA-256 if not yet staged.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
BASE_VER="${VERSION%%-*}"
WIN4_VERSION="${BASE_VER}.0"
BIN_DIR="${ROOT_DIR}/bin/windows-amd64"
OUT_DIR="${ROOT_DIR}/dist/windows"
WINTUN_URL="https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

for f in wiretire.exe wiretirectl.exe; do
  if [[ ! -f "${BIN_DIR}/${f}" ]]; then
    echo "ERROR: missing ${BIN_DIR}/${f}; run 'make build-windows-amd64' first" >&2
    exit 1
  fi
done

if [[ ! -f "${BIN_DIR}/wiretire.ico" || ! -f "${BIN_DIR}/bannrbmp.bmp" || ! -f "${BIN_DIR}/dlgbmp.bmp" ]]; then
  if command -v go >/dev/null 2>&1; then
    (cd "${ROOT_DIR}" && go run ./packaging/icons/gen.go --windows-ico "${BIN_DIR}/wiretire.ico" --windows-msi-bitmaps "${BIN_DIR}")
  elif [[ ! -f "${BIN_DIR}/wiretire.ico" || ! -f "${BIN_DIR}/bannrbmp.bmp" || ! -f "${BIN_DIR}/dlgbmp.bmp" ]]; then
    echo "ERROR: missing ${BIN_DIR}/wiretire.ico or MSI wizard bitmaps; run 'make build-windows-amd64' first" >&2
    exit 1
  fi
fi

# Compile 100% native C++17 Win32 + Direct2D/DirectWrite + DWM Windows client (zero browser/WebView/external DLLs)
if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1 && command -v x86_64-w64-mingw32-windres >/dev/null 2>&1; then
  echo "[windows-msi] Compiling 100% native C++17 Direct2D/Win32 wiretire-desktop.exe (v${VERSION})..."
  TMP_RES="$(mktemp -d)"
  sed "s/version=\"[0-9.]*\" processorArchitecture=\"amd64\"/version=\"${WIN4_VERSION}\" processorArchitecture=\"amd64\"/" \
    "${ROOT_DIR}/packaging/windows/native/wiretire.manifest" > "${TMP_RES}/wiretire.manifest"
  cat > "${TMP_RES}/wiretire.rc" <<RCEOF
#include <windows.h>
1 ICON "${ROOT_DIR}/packaging/windows/wiretire.ico"
1 RT_MANIFEST "${TMP_RES}/wiretire.manifest"
RCEOF
  (
    cd "${ROOT_DIR}/packaging/windows/native"
    x86_64-w64-mingw32-windres "${TMP_RES}/wiretire.rc" -O coff -o "${TMP_RES}/wiretire_res.o"
    x86_64-w64-mingw32-g++ -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -municode -mwindows \
      -DWIRETIRE_APP_VERSION="\"${VERSION}\"" \
      -static -static-libgcc -static-libstdc++ \
      win_main.cpp "${TMP_RES}/wiretire_res.o" \
      -ld2d1 -ldwrite -ldwmapi -lcomctl32 -lshell32 -lole32 -lbcrypt -lgdi32 -luser32 -ladvapi32 \
      -o "${BIN_DIR}/wiretire-desktop.exe"
    x86_64-w64-mingw32-strip "${BIN_DIR}/wiretire-desktop.exe"
  )
  rm -rf "${TMP_RES}"
elif [[ ! -f "${BIN_DIR}/wiretire-desktop.exe" ]]; then
  echo "ERROR: x86_64-w64-mingw32-g++ not found and ${BIN_DIR}/wiretire-desktop.exe missing" >&2
  exit 1
fi

if [[ ! -f "${BIN_DIR}/wintun.dll" ]]; then
  echo "[windows-msi] Downloading official WHQL-signed Wintun 0.14.1 (amd64)..."
  TMP_WT="$(mktemp -d)"
  curl -fsSL "${WINTUN_URL}" -o "${TMP_WT}/wintun.zip"
  echo "${WINTUN_SHA256}  ${TMP_WT}/wintun.zip" | sha256sum -c -
  python3 -c "import zipfile; z=zipfile.ZipFile('${TMP_WT}/wintun.zip'); open('${BIN_DIR}/wintun.dll','wb').write(z.read('wintun/bin/amd64/wintun.dll'))"
  rm -rf "${TMP_WT}"
fi

if ! command -v wixl >/dev/null 2>&1; then
  echo "ERROR: wixl (msitools) is required to build .msi packages" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
MSI_OUT="${OUT_DIR}/wiretire-windows-${VERSION}-amd64.msi"
rm -f "${MSI_OUT}"

wixl -v \
  -a x64 \
  --ext ui \
  -D Version="${VERSION}" \
  -D BinDir="${BIN_DIR}" \
  -o "${MSI_OUT}" \
  "${ROOT_DIR}/packaging/windows/wiretire.wxs"

(cd "${OUT_DIR}" && sha256sum *.msi > SHA256SUMS)
ls -lh "${MSI_OUT}"
cat "${OUT_DIR}/SHA256SUMS"
