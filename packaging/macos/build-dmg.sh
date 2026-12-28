#!/usr/bin/env bash
set -euo pipefail

# Build native macOS WireTire.app bundle and distributable .dmg installer.
# Does NOT modify host routes, DNS, firewall, or launchd services during build.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
UPDATE_URL="${WIRETIRE_UPDATE_URL:-https://yuriytaranov.github.io/wiretire/release.json}"
GO_LDFLAGS="-X wiretire/internal/buildinfo.Version=${VERSION} -X wiretire/internal/buildinfo.DefaultUpdateURL=${UPDATE_URL}"
ARCH="${WIRETIRE_DARWIN_ARCH:-$(uname -m)}"
if [[ "${ARCH}" == "x86_64" ]]; then
  GOARCH="amd64"
  SWIFT_TARGET="x86_64-apple-macosx13.0"
else
  ARCH="arm64"
  GOARCH="arm64"
  SWIFT_TARGET="arm64-apple-macosx13.0"
fi

OUT_DIR="${ROOT_DIR}/dist/macos"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "${OUT_DIR}"
APP_DIR="${STAGE_DIR}/WireTire.app"
MACOS_DIR="${APP_DIR}/Contents/MacOS"
RES_DIR="${APP_DIR}/Contents/Resources"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"

echo "[macos-dmg] Building Go binaries for darwin/${GOARCH} (v${VERSION})..."
(
  cd "${ROOT_DIR}"
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretire" ./cmd/wiretire
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretirectl" ./cmd/wiretirectl
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretire-desktop" ./cmd/wiretire-desktop
)

echo "[macos-dmg] Generating AppIcon.icns matching Android WireTire launcher icon..."
ICONSET_DIR="$(mktemp -d)/AppIcon.iconset"
(
  cd "${ROOT_DIR}"
  go run ./packaging/icons/gen.go --macos-iconset "${ICONSET_DIR}"
)
iconutil -c icns "${ICONSET_DIR}" -o "${RES_DIR}/AppIcon.icns"
rm -rf "$(dirname "${ICONSET_DIR}")"

echo "[macos-dmg] Compiling 100% native SwiftUI & AppKit macOS app (no WebView)..."
swiftc -O -parse-as-library -target "${SWIFT_TARGET}" \
  "${ROOT_DIR}"/packaging/macos/Sources/*.swift \
  -o "${MACOS_DIR}/WireTireMacHost"

cat >"${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>WireTire</string>
  <key>CFBundleDisplayName</key>
  <string>WireTire</string>
  <key>CFBundleIdentifier</key>
  <string>io.wiretire.desktop</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleExecutable</key>
  <string>WireTireMacHost</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

cat >"${RES_DIR}/install-service.command" <<'EOF'
#!/bin/sh
set -e
APP_BIN="/Applications/WireTire.app/Contents/MacOS/wiretire"
if [ ! -x "$APP_BIN" ]; then
  DIR="$(cd "$(dirname "$0")/../MacOS" && pwd)"
  APP_BIN="$DIR/wiretire"
fi
if [ "$(id -u)" -eq 0 ]; then
  exec "$APP_BIN" service install --mode system
fi
if id -Gn | tr ' ' '\n' | grep -qx "admin"; then
  echo "Account has macOS admin rights -> installing system LaunchDaemon (fallback to user LaunchAgent if declined)..."
  sudo "$APP_BIN" service install --mode system || "$APP_BIN" service install --mode user
else
  echo "Standard user account -> installing user LaunchAgent..."
  "$APP_BIN" service install --mode user
fi
EOF
chmod 0755 "${RES_DIR}/install-service.command"

cat >"${RES_DIR}/install-user-service.command" <<'EOF'
#!/bin/sh
set -e
APP_BIN="/Applications/WireTire.app/Contents/MacOS/wiretire"
if [ ! -x "$APP_BIN" ]; then
  DIR="$(cd "$(dirname "$0")/../MacOS" && pwd)"
  APP_BIN="$DIR/wiretire"
fi
echo "Installing WireTire macOS LaunchAgent (unprivileged user SOCKS5 mode)..."
"$APP_BIN" service install --mode user
echo "Done. WireTire user service is active."
EOF
chmod 0755 "${RES_DIR}/install-user-service.command"

cat >"${RES_DIR}/uninstall-services.command" <<'EOF'
#!/bin/sh
APP_BIN="/Applications/WireTire.app/Contents/MacOS/wiretire"
if [ ! -x "$APP_BIN" ]; then
  DIR="$(cd "$(dirname "$0")/../MacOS" && pwd)"
  APP_BIN="$DIR/wiretire"
fi
"$APP_BIN" service uninstall --mode user >/dev/null 2>&1 || true
sudo "$APP_BIN" service uninstall --mode system >/dev/null 2>&1 || true
echo "WireTire launchd services removed."
EOF
chmod 0755 "${RES_DIR}/uninstall-services.command"

if command -v codesign >/dev/null 2>&1; then
  echo "[macos-dmg] Ad-hoc signing WireTire.app..."
  codesign --force --deep --sign - "${APP_DIR}"
fi

ln -s /Applications "${STAGE_DIR}/Applications"
cat >"${STAGE_DIR}/README.txt" <<'EOF'
WireTire for macOS
==================
1. Drag WireTire.app into Applications.
2. Launch WireTire.app — an icon will appear in the macOS menu bar (top-right tray).
3. Optional OS-boot background service:
   - System mode (OS-wide System VPN + SOCKS5, starts on macOS boot):
       sudo /Applications/WireTire.app/Contents/MacOS/wiretire service install --mode system
   - User mode (unprivileged SOCKS5 tunnels, starts on user login):
       /Applications/WireTire.app/Contents/MacOS/wiretire service install --mode user
4. CLI control over Unix socket:
   /Applications/WireTire.app/Contents/MacOS/wiretirectl status
EOF

DMG_PATH="${OUT_DIR}/wiretire-macos-${VERSION}-${ARCH}.dmg"
rm -f "${DMG_PATH}"
echo "[macos-dmg] Creating ${DMG_PATH}..."
hdiutil create -volname "WireTire ${VERSION}" -srcfolder "${STAGE_DIR}" -ov -format UDZO "${DMG_PATH}" >/dev/null

(cd "${OUT_DIR}" && shasum -a 256 *.pkg *.dmg 2>/dev/null > SHA256SUMS || shasum -a 256 *.dmg > SHA256SUMS)
ls -lh "${DMG_PATH}"
cat "${OUT_DIR}/SHA256SUMS"
