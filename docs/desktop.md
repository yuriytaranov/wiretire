# Настольные клиенты WireTire (macOS, Linux, Windows)

Единый клиент WireTire работает на **macOS**, **Linux** и **Windows**, поддерживая фоновую службу с автозапуском при старте ОС, подключение маршрутов в двух режимах (**основной маршрут всей ОС** и **локальные SOCKS5-прокси поверх туннеля AmneziaWG**), интеграцию с системным треем / панелями окружений и адаптивный интерфейс в зависимости от роли пользователя.

---

## 1. Архитектура клиента и режимы работы

### Служба и локальный IPC
Фоновая служба (`wiretire daemon`) владеет клиентскими ключами, контуром управления и активными туннелями AmneziaWG. Графический интерфейс (`wiretire-desktop`), виджеты рабочего стола и консольная утилита (`wiretirectl`) не хранят приватные ключи и общаются со службой через защищённый локальный канал IPC:

| ОС | Менеджер служб | Канал IPC (системный режим) | Канал IPC (пользовательский режим) |
|---|---|---|---|
| **Linux** | `systemd` (`wiretire.service` / `systemctl --user wiretire-daemon.service`) | Unix Domain Socket `/run/wiretire/daemon.sock` (`0660`, группа `wiretire`) | Unix Domain Socket `~/.config/wiretire/default/daemon.sock` (`0600`) |
| **macOS** | `launchd` (`/Library/LaunchDaemons/io.wiretire.daemon.plist` / `~/Library/LaunchAgents/io.wiretire.agent.plist`) | Unix Domain Socket `/var/run/wiretire/daemon.sock` (`0660`, группа `admin`/`staff`) | Unix Domain Socket `~/Library/Application Support/WireTire/default/daemon.sock` (`0600`) |
| **Windows** | `services.msc` (`WireTireService`, тип запуска `Automatic`) / реестр `HKCU\...\Run` | Windows Named Pipe `\\.\pipe\WireTireDaemon` (DACL: `SYSTEM`, `Administrators`, `Interactive Users`, запрет сетевых подключений) | Windows Named Pipe `\\.\pipe\WireTireDaemon-<hash>` (DACL владельца) |

### Два режима службы
1. **Системный режим (`--mode system`)** — служба стартует вместе с загрузкой ОС до входа пользователя в сессию, автоматически восстанавливает маршруты с флагом `autostart` и может поднимать как **основной системный VPN (TUN + маршруты ОС + DNS + защита от утечек)**, так и несколько локальных **SOCKS5-прокси**.
2. **Пользовательский режим (`--mode user`)** — работает от обычного пользователя без прав администратора. Поднимает полноценные зашифрованные туннели AmneziaWG от клиента до выбранного `Exit` и открывает локальные интерфейсы `SOCKS5` (`127.0.0.1:<порт>`). На Linux при включённом `wiretire-syshelper.service` пользовательский режим также может управлять системным VPN.

### Основной маршрут ОС и SOCKS5-интерфейс поверх туннеля
- **Основной маршрут (`--system`):** направляет весь трафик и DNS операционной системы в выбранный маршрут (`0` или `1` активный системный маршрут одновременно). Если маршрут назначен основным VPN в параметрах маршрута (`ⓘ`), он закрепляется отдельной карточкой в самом верху списка с кнопкой **«Подключить / Отключить»** и отображается самым первым пунктом в меню системного трея (если основной маршрут не назначен, этот блок и пункт меню скрыты).
- **SOCKS5 поверх туннеля (`--socks <port>`):** наружу в интернет идёт **только зашифрованный UDP-туннель AmneziaWG** через выбранную цепочку релеев (`relay-a → relay-b → exit-a`). `SOCKS5` открывается исключительно локально на `127.0.0.1:<порт>` (по умолчанию выбирается редкий свободный диапазон **`127.0.0.1:23480`**, `23481`, … вместо стандартного `1080`) как локальный интерфейс для браузеров и приложений. Несколько SOCKS5-маршрутов могут работать одновременно с основным системным VPN без вложенного туннелирования.

### Единый клиент для пользователя и владельца сети
Устанавливается один и тот же клиент:
- Если устройство зарегистрировано за **обычным пользователем**, отображаются только назначенные маршруты, диагностика и локальные настройки (кнопки и вкладка управления сетью полностью скрыты, а административные вызовы IPC отклоняются демоном с кодом `403 OWNER_REQUIRED`).
- Если устройство принадлежит **владельцу сети**, в GUI, меню трея и виджетах автоматически появляется раздел **«Управление сетью»** (состояние кластера и кворума, drain/удаление нод, выдача приглашений, подтверждение заявок по отпечатку ключа, управление пользователями, правами на маршруты и отзыв устройств).

---

## 2. Сборка и установка из исходного кода (`make install`)

Требования: **Go 1.26+** (на macOS для нативного хоста строки меню дополнительно используется системный `swiftc` из Command Line Tools).

```bash
# 1. Сборка бинарников под текущую ОС в ./bin
make build

# 2. Установка в /usr/local (или другой каталог через PREFIX=/opt/wiretire)
sudo make install

# Удаление установленных из исходников файлов
sudo make uninstall
```

После `sudo make install`:
- **Включить системную службу (автозапуск при старте ОС):**
  ```bash
  sudo wiretire service install --mode system
  ```
- **Или включить пользовательскую службу (без прав root/администратора):**
  ```bash
  wiretire service install --mode user
  ```
- **Запустить графический клиент и иконку в трее:**
  ```bash
  wiretire-desktop
  ```

---

## 3. Сборка установочных пакетов (`.pkg`, `.dmg`, `.deb`, `.msi`)

### macOS (`.pkg` и `.dmg`)
```bash
# Основной установщик macOS Installer (.pkg):
make build-macos-pkg
# Артефакт: dist/macos/wiretire-macos-<ver>-arm64.pkg

# Образ диска (.dmg):
make build-macos-dmg
# Артефакт: dist/macos/wiretire-macos-<ver>-arm64.dmg
```
Рекомендуемый способ установки на macOS — стандартный системный пакет **`wiretire-macos-<ver>-arm64.pkg`**:
1. Открывается стандартный мастер установки macOS (`Installer.app`), который **один раз** запрашивает пароль администратора / Touch ID.
2. Устанавливает и запускает системную службу `/Library/LaunchDaemons/io.wiretire.daemon.plist` (стартует при загрузке macOS, поддерживает основной системный VPN всей ОС и локальные `SOCKS5`-туннели; автоматически переносит ранее настроенный пользовательский профиль, если он был).
3. Устанавливает приложение `/Applications/WireTire.app` (100% нативное приложение на SwiftUI и AppKit по Apple HIG), автозапуск иконки в верхней строке меню (`/Library/LaunchAgents/io.wiretire.tray.plist`) и консольные ссылки `/usr/local/bin/wiretirectl` и `/usr/local/bin/wiretire`.
4. Для дальнейшего запуска `WireTire.app` и переключения маршрутов пароль администратора больше не требуется.

### Linux (`.deb`)
```bash
make build-linux-deb
# Артефакты:
#   dist/linux/wiretire-client_<ver>_amd64.deb
#   dist/linux/wiretire-client_<ver>_arm64.deb
#   dist/linux/wiretire-server_<ver>_amd64.deb
#   dist/linux/wiretire-server_<ver>_arm64.deb
```
Установка на Debian / Ubuntu одной командой:
```bash
sudo apt install ./wiretire-client_<ver>_amd64.deb
```
Пакет `.deb` автоматически создаёт системную группу `wiretire`, добавляет в неё текущего пользователя (`$SUDO_USER`), включает и запускает `wiretire.service` в `systemd` (сокет `/run/wiretire/daemon.sock` сразу готов к работе) и устанавливает интеграции рабочих столов:
- **KDE Plasma:** установлен нативный виджет `org.wiretire.plasma` (`/usr/share/plasma/plasmoids/org.wiretire.plasma`). Добавьте виджет **WireTire** на панель или рабочий стол Plasma.
- **GNOME:** установлено расширение верхней панели `wiretire@wiretire.io` (`/usr/share/gnome-shell/extensions/wiretire@wiretire.io`), работающее напрямую через Unix-сокет:
  ```bash
  gnome-extensions enable wiretire@wiretire.io
  ```
- **XFCE, LXDE, LXQt, MATE, Cinnamon:** автоматически запускается системный трей `wiretire-desktop` (`/etc/xdg/autostart/wiretire-tray.desktop`) с правым кликом по иконке (маршруты, настройки, выход).

Для остальных дистрибутивов Linux используется стандартная сборка из исходников (`make build && sudo make install`, раздел 2 выше).

#### Системный VPN в Linux

При активной защите WireTire оставляет доступ к напрямую подключённым частным IPv4-подсетям (RFC 1918) на интерфейсе основного маршрута. Это позволяет сохранить SSH к хосту виртуальной машины и доступ к домашнему роутеру даже при обрыве туннеля. При смене сети список обновляется. Трафик к таким адресам идёт вне VPN, в том числе в чужой сети Wi-Fi.

Запросы к локальным DNS по TCP и UDP на порту 53 блокируются. Для DNS туннеля в таблице WireTire есть отдельный маршрут. Разрешены широковещательные запросы DHCPv4 с порта 68 на порт 67.

Нестандартные UDP-порты AmneziaWG передаются службе `wiretire-syshelper` вместе с адресами входных узлов. Для этой функции обновите клиент и помощник вместе. Исключения для транспорта требуют метки WireTire и адреса из разрешённого списка.

### Windows (`.msi`)
```bash
make build-windows-msi
# Артефакт: dist/windows/wiretire-windows-<ver>-amd64.msi
```
Полноценный интерактивный мастер установки Windows Installer (`.msi`):
1. **Пошаговый мастер («Далее → Папка установки → Установить → Готово»):** приветственный экран, выбор папки установки (по умолчанию `C:\Program Files\WireTire\` с кнопкой `Browse...`), экран подтверждения с кнопкой **`Install`** со значком UAC (стандартный запрос прав администратора Windows) и финальный экран с галочкой запуска `WireTire`.
2. Устанавливает `wiretire.exe`, `wiretirectl.exe`, официальную WHQL-подписанную библиотеку туннеля **`wintun.dll` (`0.14.1`, `amd64`)** и **100% нативное C++17 приложение `wiretire-desktop.exe`** (`Win32 + Direct2D + DirectWrite + DWM`, Per-Monitor High-DPI v2, прямое подключение к `\\.\pipe\WireTireDaemon`).
3. Автоматически регистрирует и запускает системную службу **`WireTireService`** в `services.msc` (`LocalSystem`, автозапуск при старте Windows и автоперезапуск при сбоях).
4. Автоматически прописывает правила **Брандмауэра Защитника Windows** (`Windows Defender Firewall`) для `wiretire.exe` и `wiretire-desktop.exe` (и аккуратно удаляет их при деинсталляции пакета).
5. Добавляет автозапуск трея в `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` и ярлыки в меню «Пуск» и на Рабочий стол.

---

## 4. Управление через `wiretirectl` (Linux / macOS)

Утилита `wiretirectl` отправляет команды фоновой службе через локальный Unix-сокет (автоматически обнаруживая системный `/run/wiretire/daemon.sock` или пользовательский `~/.config/wiretire/default/daemon.sock`) и управляет `systemd`-юнитом:

```bash
# Статус службы, роли и маршрутов
wiretirectl status

# Управление systemd-юнитом (или --user для пользовательского юнита)
sudo wiretirectl --system unit enable
sudo wiretirectl --system unit status
sudo wiretirectl --system unit restart
sudo wiretirectl --system unit logs -n 50

# Подключить маршрут как основной для всей ОС с автовосстановлением при загрузке
wiretirectl connect work --system --autostart

# Подключить второй маршрут как локальный SOCKS5-прокси поверх AWG-туннеля
wiretirectl connect research --socks 23480 --autostart

# Проверить направленные переходы маршрута
wiretirectl check work

# Отключить маршрут
wiretirectl disconnect work
```
