# WireTire

Личная многоузловая VPN-сеть на базе **AmneziaWG** с ручным конструктором маршрутов, единым серверным бинарником на Linux VPS, распределённым контуром управления (**HashiCorp Raft** + **gRPC / mTLS**) и клиентами для **Linux CLI** и **Android**.

## Ключевые возможности

- **Сквозной туннель AmneziaWG через цепочку UDP-релеев:** транзитные узлы (`Relay`) пересылают только зашифрованные UDP-пакеты и не имеют ключей расшифрования клиентской сессии; расшифрование и DNS выполняются только на выбранном `Exit`.
- **Ручной конструктор и контроль маршрутов:** пользователь сам задаёт цепочку узлов (`Relay 1 → Relay 2 → Exit`), сохраняет именованный маршрут и видит состояние каждого направленного перехода. Автоматической подмены выхода или обходного узла без решения пользователя нет.
- **Единый серверный узел (`wiretire-server`):** любая Linux-нода может совмещать роли входного узла, транзитного релея, выходного узла (`Exit`) и контроллера Raft. Управление доступно через любую присоединённую ноду.
- **Изоляция ключей и управление доступом:** закрытый ключ корневого центра сертификации (`ca.key`) хранится только у владельца сети (с зашифрованным резервным экспортом Argon2id + AES-256-GCM) и никогда не реплицируется в Raft. Новые узлы и устройства подключаются по одноразовым приглашениям с подтверждением отпечатка и независимым отзывом.
- **Одновременная работа режимов на клиенте:**
  - **Linux CLI (`wiretire` + `wiretire-syshelper`):** до одного системного VPN (TUN, policy routing, `nftables` kill-switch, защита от утечек DNS/IPv6) и нескольких независимых локальных `SOCKS5`-прокси на закреплённых портах одновременно.
  - **Android (`android/`):** нативный клиент на Kotlin / Jetpack Compose с `VpnService`, общим Go-ядром (JNI, выравнивание ELF-сегментов `16 KiB`), хранением секретов в Android Keystore и общей политикой выбора приложений (`all` / `include` / `exclude`).

## Структура репозитория

```text
.
├── api/v1/                     # Protobuf / gRPC контракты контура управления
├── cmd/
│   ├── wiretire/               # Клиентский CLI и локальный демон
│   ├── wiretire-server/        # Единый серверный узел (Controller + Relay + Exit)
│   ├── wiretire-syshelper/     # Привилегированный системный помощник Linux (узкий Unix IPC)
│   ├── wiretire-android-bridge/# C-shared мост клиентского Go-ядра для Android JNI
│   └── wiretire-lab-tool/      # Вспомогательные утилиты стенда и нагрузочных проверок
├── internal/                   # Пакеты Go: Raft/FSM, PKI/mTLS, AWG, Relay, SOCKS5, IPC, диагностика
├── android/                    # Нативное Android-приложение (Kotlin, Jetpack Compose, JNI)
├── packaging/
│   ├── linux/build-deb.sh      # Сборка пакетов wiretire-client и wiretire-server (.deb)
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

# Сборка бинарников под текущую ОС в ./bin
make build

# Кросс-компиляция серверных и клиентских бинарников для Linux
make build-linux-amd64
make build-linux-arm64

# Проверка отсутствия приватных ключей и секретов в дереве исходников
make check-secrets
```

### Пакеты Debian / Ubuntu (`.deb`)

Сборка отдельных пакетов `wiretire-client` и `wiretire-server` (`amd64` и `arm64`) с единицами `systemd` (при наличии `dpkg-deb` или изолированной Lima VM):

```bash
make build-linux-deb
```

### Android APK

Требования: **JDK 17**, **Android SDK** и **Android NDK r27+**.

```bash
make build-android-apk
```

Скрипт `packaging/android/build-bridge.sh` собирает `libwiretire_go.so` и `libwiretire_jni.so` для `arm64-v8a` и `x86_64` с проверкой выравнивания сегментов `LOAD` по границе `16 KiB` (`0x4000`), после чего Gradle выполняет модульные тесты и собирает APK.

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
- [Эксплуатационный регламент (Runbook)](docs/runbook.md)
