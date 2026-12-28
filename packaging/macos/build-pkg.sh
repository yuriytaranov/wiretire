#!/usr/bin/env bash
set -euo pipefail

# Build standard native macOS Installer package (.pkg) using Apple pkgbuild + productbuild.
# Installs:
#   1. /Applications/WireTire.app (100% native SwiftUI + AppKit client & menu-bar tray, runs unprivileged)
#   2. /Library/LaunchDaemons/io.wiretire.daemon.plist (system-wide LaunchDaemon service for System VPN + SOCKS5)
#   3. /Library/LaunchAgents/io.wiretire.tray.plist (menu-bar tray autostart on Aqua GUI login)
#   4. /usr/local/bin/wiretirectl & /usr/local/bin/wiretire CLI symlinks
# Prompts for macOS Administrator password / Touch ID once during installation; no password needed afterwards.
# Does NOT modify the build host's system during build.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${WIRETIRE_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
UPDATE_URL="${WIRETIRE_UPDATE_URL:-https://yuriytaranov.github.io/wiretire/release.json}"
GO_LDFLAGS="-X wiretire/internal/buildinfo.Version=${VERSION} -X wiretire/internal/buildinfo.DefaultUpdateURL=${UPDATE_URL}"
ARCH="${WIRETIRE_DARWIN_ARCH:-$(uname -m)}"
if [[ "${ARCH}" == "x86_64" ]]; then
  GOARCH="amd64"
  SWIFT_TARGET="x86_64-apple-macosx13.0"
  HOST_ARCH_ATTR="x86_64"
else
  ARCH="arm64"
  GOARCH="arm64"
  SWIFT_TARGET="arm64-apple-macosx13.0"
  HOST_ARCH_ATTR="arm64"
fi

OUT_DIR="${ROOT_DIR}/dist/macos"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

PAYLOAD_ROOT="${WORK_DIR}/payload"
SCRIPTS_DIR="${WORK_DIR}/scripts"
RESOURCES_DIR="${WORK_DIR}/resources"
COMPONENT_PKG="${WORK_DIR}/WireTireComponent.pkg"

mkdir -p \
  "${OUT_DIR}" \
  "${PAYLOAD_ROOT}/Applications" \
  "${PAYLOAD_ROOT}/Library/LaunchDaemons" \
  "${PAYLOAD_ROOT}/Library/LaunchAgents" \
  "${PAYLOAD_ROOT}/usr/local/bin" \
  "${SCRIPTS_DIR}" \
  "${RESOURCES_DIR}"

APP_DIR="${PAYLOAD_ROOT}/Applications/WireTire.app"
MACOS_DIR="${APP_DIR}/Contents/MacOS"
RES_DIR="${APP_DIR}/Contents/Resources"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"

echo "[macos-pkg] Building Go binaries for darwin/${GOARCH} (v${VERSION})..."
(
  cd "${ROOT_DIR}"
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretire" ./cmd/wiretire
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretirectl" ./cmd/wiretirectl
  CGO_ENABLED=0 GOOS=darwin GOARCH="${GOARCH}" go build -ldflags="${GO_LDFLAGS}" -o "${MACOS_DIR}/wiretire-desktop" ./cmd/wiretire-desktop
)

echo "[macos-pkg] Generating AppIcon.icns..."
ICONSET_DIR="$(mktemp -d)/AppIcon.iconset"
(
  cd "${ROOT_DIR}"
  go run ./packaging/icons/gen.go --macos-iconset "${ICONSET_DIR}"
)
iconutil -c icns "${ICONSET_DIR}" -o "${RES_DIR}/AppIcon.icns"
cp "${ICONSET_DIR}/icon_256x256.png" "${RESOURCES_DIR}/background.png"
rm -rf "$(dirname "${ICONSET_DIR}")"

echo "[macos-pkg] Compiling native SwiftUI & AppKit WireTireMacHost..."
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

cat >"${RES_DIR}/uninstall-wiretire.command" <<'EOF'
#!/bin/sh
set -e
echo "Удаление служб и приложения WireTire (потребуется пароль администратора)..."
launchctl bootout "gui/$(id -u)/io.wiretire.tray" 2>/dev/null || true
launchctl bootout "gui/$(id -u)/io.wiretire.agent" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/io.wiretire.agent.plist"
killall WireTireMacHost 2>/dev/null || true
sudo sh -c '
  launchctl bootout system/io.wiretire.daemon 2>/dev/null || true
  rm -f /Library/LaunchDaemons/io.wiretire.daemon.plist
  rm -f /Library/LaunchAgents/io.wiretire.tray.plist
  rm -f /usr/local/bin/wiretire /usr/local/bin/wiretirectl
  rm -rf /Applications/WireTire.app
  pkgutil --forget io.wiretire.pkg.client 2>/dev/null || true
'
echo "WireTire удалён."
EOF
chmod 0755 "${RES_DIR}/uninstall-wiretire.command"

if command -v codesign >/dev/null 2>&1; then
  echo "[macos-pkg] Ad-hoc signing WireTire.app..."
  codesign --force --deep --sign - "${APP_DIR}"
fi

# System-wide LaunchDaemon (starts at macOS boot as root, exposes /var/run/wiretire/daemon.sock 0660 to desktop app)
cat >"${PAYLOAD_ROOT}/Library/LaunchDaemons/io.wiretire.daemon.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.wiretire.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Applications/WireTire.app/Contents/MacOS/wiretire</string>
    <string>daemon</string>
    <string>--mode</string>
    <string>system</string>
    <string>--config-dir</string>
    <string>/Library/Application Support/WireTire/client</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/log/wiretire-daemon.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/wiretire-daemon.log</string>
</dict>
</plist>
EOF
chmod 0644 "${PAYLOAD_ROOT}/Library/LaunchDaemons/io.wiretire.daemon.plist"

# User GUI session LaunchAgent for menu-bar icon (runs as regular logged-in user without root/password)
cat >"${PAYLOAD_ROOT}/Library/LaunchAgents/io.wiretire.tray.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.wiretire.tray</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Applications/WireTire.app/Contents/MacOS/WireTireMacHost</string>
    <string>--tray-only</string>
  </array>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
</dict>
</plist>
EOF
chmod 0644 "${PAYLOAD_ROOT}/Library/LaunchAgents/io.wiretire.tray.plist"

# Convenience CLI symlinks in /usr/local/bin
ln -s /Applications/WireTire.app/Contents/MacOS/wiretire "${PAYLOAD_ROOT}/usr/local/bin/wiretire"
ln -s /Applications/WireTire.app/Contents/MacOS/wiretirectl "${PAYLOAD_ROOT}/usr/local/bin/wiretirectl"

# --- PKG preinstall (runs as root) ---
cat >"${SCRIPTS_DIR}/preinstall" <<'EOF'
#!/bin/sh
CONSOLE_USER="$(stat -f "%Su" /dev/console 2>/dev/null || true)"
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ] && [ "$CONSOLE_USER" != "_mbsetupuser" ]; then
  CONSOLE_UID="$(id -u "$CONSOLE_USER" 2>/dev/null || true)"
  CONSOLE_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  if [ -n "$CONSOLE_UID" ]; then
    launchctl bootout "gui/${CONSOLE_UID}/io.wiretire.tray" 2>/dev/null || true
    # Stop & remove legacy per-user daemon LaunchAgent so only the system LaunchDaemon runs
    launchctl bootout "gui/${CONSOLE_UID}/io.wiretire.agent" 2>/dev/null || true
  fi
  if [ -n "$CONSOLE_HOME" ] && [ -f "$CONSOLE_HOME/Library/LaunchAgents/io.wiretire.agent.plist" ]; then
    rm -f "$CONSOLE_HOME/Library/LaunchAgents/io.wiretire.agent.plist"
  fi
fi

killall WireTireMacHost 2>/dev/null || true
launchctl bootout system/io.wiretire.daemon 2>/dev/null || true
exit 0
EOF
chmod 0755 "${SCRIPTS_DIR}/preinstall"

# --- PKG postinstall (runs as root) ---
cat >"${SCRIPTS_DIR}/postinstall" <<'EOF'
#!/bin/sh
set -e

SYS_CFG="/Library/Application Support/WireTire/client"
mkdir -p "$SYS_CFG" /var/run/wiretire
chown root:wheel "$SYS_CFG" /var/run/wiretire
chmod 0700 "$SYS_CFG"
chmod 0755 /var/run/wiretire

CONSOLE_USER="$(stat -f "%Su" /dev/console 2>/dev/null || true)"
CONSOLE_UID=""
CONSOLE_HOME=""
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ] && [ "$CONSOLE_USER" != "_mbsetupuser" ]; then
  CONSOLE_UID="$(id -u "$CONSOLE_USER" 2>/dev/null || true)"
  CONSOLE_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
fi

# Seamless migration: if system daemon has no profile yet, migrate existing user profile automatically
if [ ! -f "$SYS_CFG/profile.json" ] && [ -n "$CONSOLE_HOME" ]; then
  for SRC in \
    "$CONSOLE_HOME/.config/wiretire/default" \
    "$CONSOLE_HOME/.wiretire/default" \
    "$CONSOLE_HOME/Library/Application Support/WireTire/default"; do
    if [ -f "$SRC/profile.json" ]; then
      cp -p "$SRC/"*.json "$SRC/"*.crt "$SRC/"*.key "$SYS_CFG/" 2>/dev/null || true
      chown root:wheel "$SYS_CFG/"* 2>/dev/null || true
      chmod 0600 "$SYS_CFG/"* 2>/dev/null || true
      break
    fi
  done
fi

chown root:wheel /Library/LaunchDaemons/io.wiretire.daemon.plist /Library/LaunchAgents/io.wiretire.tray.plist
chmod 0644 /Library/LaunchDaemons/io.wiretire.daemon.plist /Library/LaunchAgents/io.wiretire.tray.plist

# Start system LaunchDaemon
launchctl bootstrap system /Library/LaunchDaemons/io.wiretire.daemon.plist 2>/dev/null \
  || launchctl kickstart -k system/io.wiretire.daemon 2>/dev/null || true

# Start menu-bar tray & open WireTire.app inside the logged-in user's GUI session (without root privileges)
if [ -n "$CONSOLE_UID" ] && [ -n "$CONSOLE_USER" ]; then
  launchctl bootstrap "gui/${CONSOLE_UID}" /Library/LaunchAgents/io.wiretire.tray.plist 2>/dev/null || true
  launchctl asuser "${CONSOLE_UID}" sudo -u "${CONSOLE_USER}" open -a /Applications/WireTire.app >/dev/null 2>&1 || true
fi

exit 0
EOF
chmod 0755 "${SCRIPTS_DIR}/postinstall"

# --- Installer UI resources (Welcome & Conclusion HTML + Distribution.xml) ---
cat >"${RESOURCES_DIR}/welcome.html" <<EOF
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; font-size: 13px; line-height: 1.5; color: #1d1d1f; margin: 12px 16px; }
  @media (prefers-color-scheme: dark) { body { color: #f5f5f7; } code { background: rgba(255,255,255,0.12); } }
  h2 { font-size: 18px; font-weight: 600; margin-top: 4px; margin-bottom: 10px; }
  ul { padding-left: 20px; margin: 8px 0 12px; }
  li { margin-bottom: 6px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; padding: 1px 5px; border-radius: 4px; background: rgba(0,0,0,0.06); }
</style>
</head>
<body>
  <h2>Установка WireTire ${VERSION} для macOS</h2>
  <p>Установщик настроит на этом Mac полный комплект клиента WireTire:</p>
  <ul>
    <li><b>Приложение <code>/Applications/WireTire.app</code></b> — нативный интерфейс macOS и иконка в верхней строке меню (работает от вашего пользователя, без запроса пароля).</li>
    <li><b>Системная служба <code>io.wiretire.daemon</code></b> (<code>/Library/LaunchDaemons</code>) — стартует автоматически вместе с macOS, восстанавливает маршруты и позволяет включать как основной системный VPN всей ОС, так и локальные SOCKS5-туннели.</li>
    <li><b>Консольная утилита <code>wiretirectl</code></b> (<code>/usr/local/bin/wiretirectl</code>) — управление маршрутами через Unix-сокет.</li>
  </ul>
  <p>Пароль администратора macOS (или Touch ID) запрашивается <b>только один раз</b> во время установки системной службы.</p>
</body>
</html>
EOF

cat >"${RESOURCES_DIR}/conclusion.html" <<EOF
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; font-size: 13px; line-height: 1.5; color: #1d1d1f; margin: 12px 16px; }
  @media (prefers-color-scheme: dark) { body { color: #f5f5f7; } code { background: rgba(255,255,255,0.12); } }
  h2 { font-size: 18px; font-weight: 600; margin-top: 4px; margin-bottom: 10px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; padding: 1px 5px; border-radius: 4px; background: rgba(0,0,0,0.06); }
</style>
</head>
<body>
  <h2>WireTire ${VERSION} установлен и запущен</h2>
  <p>Системная служба <code>io.wiretire.daemon</code> активна, а приложение <code>WireTire.app</code> открыто и добавлено в верхнюю строку меню macOS.</p>
  <p>Для дальнейшего запуска <code>WireTire.app</code> и переключения маршрутов (включая основной VPN всей системы) пароль администратора больше не требуется.</p>
</body>
</html>
EOF

# Disable bundle relocation so Installer.app always installs into /Applications/WireTire.app
COMPONENT_PLIST="${WORK_DIR}/component.plist"
pkgbuild --analyze --root "${PAYLOAD_ROOT}" "${COMPONENT_PLIST}" >/dev/null
plutil -replace BundleIsRelocatable -bool NO "${COMPONENT_PLIST}" 2>/dev/null || \
  python3 -c "
import plistlib, sys
p = '${COMPONENT_PLIST}'
with open(p, 'rb') as f: data = plistlib.load(f)
for item in data:
    item['BundleIsRelocatable'] = False
with open(p, 'wb') as f: plistlib.dump(data, f)
"

echo "[macos-pkg] Building component package..."
pkgbuild \
  --root "${PAYLOAD_ROOT}" \
  --component-plist "${COMPONENT_PLIST}" \
  --scripts "${SCRIPTS_DIR}" \
  --identifier "io.wiretire.pkg.client" \
  --version "${VERSION}" \
  --install-location "/" \
  --ownership recommended \
  "${COMPONENT_PKG}" >/dev/null

DIST_XML="${WORK_DIR}/Distribution.xml"
cat >"${DIST_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>WireTire ${VERSION}</title>
  <options customize="never" require-scripts="true" rootVolumeOnly="true" hostArchitectures="${HOST_ARCH_ATTR}"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <welcome file="welcome.html" mime-type="text/html"/>
  <conclusion file="conclusion.html" mime-type="text/html"/>
  <choices-outline>
    <line choice="default">
      <line choice="io.wiretire.pkg.client"/>
    </line>
  </choices-outline>
  <choice id="default"/>
  <choice id="io.wiretire.pkg.client" visible="false">
    <pkg-ref id="io.wiretire.pkg.client"/>
  </choice>
  <pkg-ref id="io.wiretire.pkg.client" version="${VERSION}" onConclusion="none" auth="root">WireTireComponent.pkg</pkg-ref>
</installer-gui-script>
EOF

PKG_OUT="${OUT_DIR}/wiretire-macos-${VERSION}-${ARCH}.pkg"
rm -f "${PKG_OUT}"

echo "[macos-pkg] Assembling final macOS Installer ${PKG_OUT}..."
productbuild \
  --distribution "${DIST_XML}" \
  --resources "${RESOURCES_DIR}" \
  --package-path "${WORK_DIR}" \
  "${PKG_OUT}" >/dev/null

(cd "${OUT_DIR}" && shasum -a 256 *.pkg *.dmg 2>/dev/null > SHA256SUMS || shasum -a 256 *.pkg > SHA256SUMS)
ls -lh "${PKG_OUT}"
cat "${OUT_DIR}/SHA256SUMS"
