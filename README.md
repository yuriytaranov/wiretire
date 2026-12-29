# WireTire

Личная многоузловая VPN-сеть на базе **AmneziaWG** с ручным конструктором маршрутов, единым серверным бинарником на Linux VPS, распределённым контуром управления (**HashiCorp Raft** + **gRPC / mTLS**) и клиентами для **macOS**, **Linux**, **Windows** и **Android**.

## Ключевые возможности

- **Сквозной туннель AmneziaWG через цепочку UDP-релеев:** транзитные узлы (`Relay`) пересылают только зашифрованные UDP-пакеты и не имеют ключей расшифрования клиентской сессии; расшифрование и DNS выполняются только на выбранном `Exit`.
- **Ручной конструктор и контроль маршрутов:** пользователь сам задаёт цепочку узлов (`Relay 1 → Relay 2 → Exit`), сохраняет именованный маршрут и видит состояние каждого направленного перехода. Автоматической подмены выхода или обходного узла без решения пользователя нет.
- **Единый серверный узел (`wiretire-server`):** любая Linux-нода может совмещать роли входного узла, транзитного релея, выходного узла (`Exit`) и контроллера Raft. Управление доступно через любую присоединённую ноду.
- **Изоляция ключей и управление доступом:** закрытый ключ корневого центра сертификации (`ca.key`) хранится только у владельца сети (с зашифрованным резервным экспортом Argon2id + AES-256-GCM) и никогда не реплицируется в Raft. Новые узлы и устройства подключаются по одноразовым приглашениям с подтверждением отпечатка и независимым отзывом.
- **Одновременная работа режимов на клиенте:**
  - **Настольные ОС (`macOS`, `Windows`, `Linux`):** системная или пользовательская служба (`launchd` / `services.msc` / `systemd`), утилита `wiretirectl` и нативные клиенты (`SwiftUI` + `MenuBarExtra` на macOS, нативный `C++17 / Direct2D / Win32` на Windows, треи и расширения `KDE Plasma` / `GNOME` на Linux). До одного основного системного VPN и нескольких независимых локальных `SOCKS5`-туннелей одновременно.
  - **Android (`android/`):** нативный клиент на Kotlin / Jetpack Compose с `VpnService`, автоподключением после загрузки ОС, общим Go-ядром (JNI, выравнивание ELF-сегментов `16 KiB`), хранением секретов в Android Keystore и политикой выбора приложений (`all` / `include` / `exclude`).

## Структура репозитория

```text
.
├── api/v1/                     # Protobuf / gRPC контракты контура управления
├── cmd/
│   ├── wiretire/               # Клиентская служба (launchd / systemd / services.msc) и CLI
│   ├── wiretirectl/            # Утилита управления службой через Unix-сокет и systemd
│   ├── wiretire-desktop/       # Единый GUI-клиент и системный трей (macOS / Windows / Linux)
│   ├── wiretire-server/        # Единый серверный узел (Controller + Relay + Exit)
│   ├── wiretire-syshelper/     # Привилегированный системный помощник Linux (узкий Unix IPC)
│   ├── wiretire-android-bridge/# C-shared мост клиентского Go-ядра для Android JNI
│   └── wiretire-lab-tool/      # Вспомогательные утилиты стенда и нагрузочных проверок
├── internal/                   # Пакеты Go: Raft/FSM, PKI/mTLS, AWG, Relay, SOCKS5, IPC, Desktop UI
├── android/                    # Нативное Android-приложение (Kotlin, Jetpack Compose, JNI)
├── packaging/
│   ├── icons/                  # Генерация векторной и растровой символики для всех платформ
│   ├── macos/                  # Нативный SwiftUI/AppKit клиент и сборка .pkg / .dmg
│   ├── windows/                # Нативный C++17 Win32/Direct2D клиент и сборка .msi
│   ├── linux/                  # Сборка .deb, виджет KDE Plasma, расширение GNOME и трей XDG
│   └── android/build-bridge.sh # Кросс-компиляция Go/JNI библиотек (.so, 16 KiB page-aligned)
├── examples/                   # Синтетические примеры модели сети и клиентских привязок
├── test/                       # Локальные проверки и изолированный сетевой стенд (netns / Lima)
└── docs/                       # Архитектура, модель доверия, контракты и эксплуатационный регламент
```

## Быстрый старт и сборка

Требования для сборки Go-компонентов: **Go 1.26+**.

```bash
# Модульные тесты с детектором гонок
make test-unit

# Сборка бинарников под текущую ОС в ./bin и установка в /usr/local
make build
sudo make install

# Сборка установочных пакетов (версия читается из ./VERSION)
make build-macos-pkg      # dist/macos/wiretire-macos-<ver>-arm64.pkg (системная служба + WireTire.app)
make build-macos-dmg      # dist/macos/wiretire-macos-<ver>-arm64.dmg
make build-linux-deb      # dist/linux/wiretire-{client,server}_<ver>_{amd64,arm64}.deb
make build-windows-msi    # dist/windows/wiretire-windows-<ver>-amd64.msi
make build-android-apk    # dist/android/wiretire-android-<ver>.apk (подписанный release APK)
make release-manifest     # dist/SHA256SUMS.txt + docs/release.json для GitHub Pages
make apt-repo             # dist/apt/ из четырёх уже собранных .deb и локального ключа

# Кросс-компиляция серверных и клиентских бинарников для Linux
make build-linux-amd64
make build-linux-arm64

# Проверка отсутствия приватных ключей и секретов в дереве исходников
make check-secrets
```

### Пакеты Debian / Ubuntu (`.deb`)

**Установка через APT для amd64 и arm64.** Источник заработает после публикации открытого ключа на GitHub Pages и первого релиза с `InRelease`. В релизе `v1.0.0` индекса ещё нет.

Скачайте ключ и сверьте его полный отпечаток с отпечатком, полученным от владельца по доверенному каналу. Для этих команд нужны `curl` и `gpg`.

```bash
curl -fsSLo wiretire.asc https://yuriytaranov.github.io/wiretire/wiretire.asc
gpg --show-keys --fingerprint wiretire.asc
```

Если отпечаток совпал, привяжите ключ к источнику WireTire.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo install -m 0644 wiretire.asc /etc/apt/keyrings/wiretire.asc
sudo tee /etc/apt/sources.list.d/wiretire.sources >/dev/null <<'EOF'
Types: deb
URIs: https://github.com/yuriytaranov/wiretire/releases/
Suites: latest/download/
Signed-By: /etc/apt/keyrings/wiretire.asc
EOF
sudo apt update
sudo apt install wiretire-client   # на компьютере
# sudo apt install wiretire-server # на сервере
```

Дальнейшие версии приходят через `sudo apt update` и `sudo apt upgrade`. APT читает индекс из последнего релиза, а сами пакеты скачивает по путям с конкретным тегом, например `download/v1.0.1/wiretire-client_1.0.1_amd64.deb`.

При обновлении `wiretire-server` до более новой версии пакет перезапускает работающую службу через systemd, если это разрешает `policy-rc.d`. Первая установка оставляет службу выключенной. Остановленная нода остаётся остановленной. Обновляйте по одной ноде командой `sudo apt install --only-upgrade wiretire-server`. Перед следующей проверьте состояние службы и кворум Raft. На время перезапуска маршруты через эту ноду могут прерваться.

**Сборка и публикация для владельца.** На Mac установите GnuPG (`brew install gnupg`). Команда `make apt-keygen` создаёт отдельный ключ подписи в `~/.config/wiretire-release/apt-gnupg` (учитывает `XDG_CONFIG_HOME`). Задайте пароль, сохраните защищённую резервную копию и сообщите пользователям отпечаток. Добавьте в Git только открытый ключ `docs/wiretire.asc` и дождитесь публикации Pages. Повторный запуск сохраняет тот же ключ.

```bash
make apt-keygen       # один раз на машине сборки
make build-release    # собирает все платформы, подписывает индекс и обновляет release.json
```

Для отдельной сборки Linux выполните `make build-linux-deb`, затем `make apt-repo`. На Mac индекс строится в запущенной Lima VM (`make lab-up`), подпись создаётся на Mac. На Debian/Ubuntu можно запустить `make apt-repo` с готовыми пакетами в `dist/linux/`. Обычная сборка `.deb` ключа не требует.

Перед публикацией **каждого Latest** приложите к черновику релиза `v<версия из VERSION>` все четыре `.deb` этой версии и три файла из `dist/apt/` (`InRelease`, `Packages`, `Packages.gz`) под исходными именами. Публикуйте их вместе с остальными артефактами после успешной сборки. Релиз без индекса, помеченный как Latest, сломает обновления APT. Сохраняйте старые теги и пакеты для клиентов с закешированным индексом.

Проверка на Linux без `sudo` — `make test-apt`. Нужны Python 3, GnuPG, APT и dpkg. Тест использует временные ключи, локальный HTTP-сервер и отдельную базу dpkg.

### Android APK

Требования: **JDK 17+**, **Android SDK**, **Android NDK r27+** и постоянный релизный ключ подписи вне репозитория (`~/.config/wiretire-release/`).

```bash
# Однократная генерация 60-летнего релизного ключа подписи вне репозитория:
make android-release-keygen

# Сборка подписанного release APK (dist/android/wiretire-android-<ver>.apk):
make build-android-apk
```

Скрипт `packaging/android/build-bridge.sh` собирает `libwiretire_go.so` и `libwiretire_jni.so` для `arm64-v8a` и `x86_64` с проверкой выравнивания сегментов `LOAD` по границе `16 KiB` (`0x4000`), после чего Gradle выполняет модульные тесты и собирает подписанный релизный APK.

### Проверка обновлений (`release.json`)

Клиенты для **Android**, **macOS** и **Windows** периодически проверяют статический манифест `release.json` на GitHub Pages (с контрольными суммами `SHA-256` и прямыми HTTPS-ссылками на `.apk`, `.pkg`, `.msi`) и при выходе новой версии показывают ненавязчивую нижнюю плашку с кнопками **«Отложить»** и **«Скачать»** (без фоновых push-служб и сторонних SDK). На **Linux** встроенная проверка отключена в пользу пакетов `.deb`. Источник обновлений можно переопределить как при сборке форка (`WIRETIRE_UPDATE_URL=https://<fork>.github.io/wiretire/release.json`), так и прямо в настройках устройства внутри приложения.

## Инициализация сети (пример)

1. Инициализация первой серверной ноды:
   ```bash
   wiretire-server --init \
     --data-dir /var/lib/wiretire \
     --network-id my-net \
     --node-id entry-1 \
     --label "Entry 1" \
     --listen <public-ip>:7443 \
     --endpoint <public-ip>:7443 \
     --raft-listen <public-ip>:7444 \
     --raft-addr <public-ip>:7444 \
     --bootstrap-out /root/bootstrap.uri
   ```
2. Регистрация владельца на административной машине и резервная копия CA:
   ```bash
   wiretire bootstrap --config-dir ~/.wiretire/owner --owner owner --device admin-1 < bootstrap.uri
   rm -f bootstrap.uri
   wiretire ca backup export --config-dir ~/.wiretire/owner --out ~/ca-backup.json
   ```

Полный порядок добавления узлов, публикации маршрутов, запуска системного VPN и локальных `SOCKS5`, ротации сертификатов и аварийного восстановления описан в [`docs/runbook.md`](docs/runbook.md).

## Документация

- [Архитектура и жизненный цикл маршрута](docs/architecture.md)
- [Модель доверия, права и отзыв доступа](docs/trust.md)
- [Контракты API, состояние и CLI](docs/contracts.md)
- [Поведение клиентов](docs/clients.md)
- [Настольные клиенты: macOS, Linux, Windows, сборка и установка](docs/desktop.md)
- [Эксплуатационный регламент (Runbook)](docs/runbook.md)
