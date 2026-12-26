# WireTire · Эксплуатационный регламент (Runbook)

Данный регламент описывает запуск, наблюдение, ротацию сертификатов, добавление/вывод узлов, отзыв доступа, резервное копирование, аварийное восстановление из снимка при необратимой потере кворума, сбор обезличенной диагностики и отмену неудачного развёртывания.

> [!IMPORTANT]
> **Ключевое правило безопасности.** Никогда не храните `ca.key`, закрытые ключи устройств и закрытые ключи AWG в журнале Raft, на серверах VPS, в снимках кластера, в диагностических архивах или в отчётах. Приватный ключ CA (`ca.key`) находится только на административной машине владельца и в отдельной зашифрованной резервной копии (`wiretire ca backup export`).

---

## 1. Запуск сети и проверка состояния

### 1.1. Первичная инициализация первой ноды
```bash
wiretire-server --init \
  --data-dir /var/lib/wiretire \
  --network-id <net-id> \
  --node-id <node-id> \
  --label "<label>" \
  --listen <public-ip>:7443 \
  --endpoint <public-ip>:7443 \
  --raft-listen <public-ip>:7444 \
  --raft-addr <public-ip>:7444 \
  --bootstrap-out /root/bootstrap.uri

# Запуск службы (для VPS 512 MiB в роли Exit рекомендуется GOMEMLIMIT=128MiB):
GOMEMLIMIT=128MiB wiretire-server \
  --data-dir /var/lib/wiretire \
  --listen <public-ip>:7443 \
  --raft-listen <public-ip>:7444 \
  --raft-addr <public-ip>:7444 \
  --enable-dataplane \
  --relay-bind-ip <public-ip> \
  [--enable-exit --exit-interface awg0 --exit-listen-port 51820 --exit-tunnel-cidr 10.99.0.1/16 --exit-dns <dns-ip>]
```

На административной машине владельца:
```bash
wiretire bootstrap --config-dir ~/.wiretire/owner --owner owner --device admin-1 < bootstrap.uri
rm -f bootstrap.uri
# Сразу создайте отдельную зашифрованную копию CA (Argon2id + AES-256-GCM):
wiretire ca backup export --config-dir ~/.wiretire/owner --out /offline-vault/ca-backup.json
```

### 1.2. Проверка голосов, кворума и отставания реплик
```bash
wiretire cluster status --config-dir ~/.wiretire/owner --json
wiretire nodes --config-dir ~/.wiretire/owner
wiretire topology --config-dir ~/.wiretire/owner
```
Что контролировать:
- `has_quorum == true`, задан `leader_id`, `recovery_lockdown == false`.
- `voters` соответствует ожидаемому числу голосующих узлов (`N`), `non_voters == 0` в установившемся режиме.
- Отставание каждой реплики: `commit_index - applied_index == 0` (проверить через `--endpoint <node-ip>:7443`).
- Срок действия сертификатов нод: `wiretire-server --cert-check --data-dir /var/lib/wiretire --warn-within 168h` (код возврата `3` — пора ротировать).

---

## 2. Добавление, временное отключение и вывод узла

### 2.1. Добавление нового узла
1. Создать одноразовое приглашение:
   ```bash
   wiretire invite create --config-dir ~/.wiretire/owner --kind node --ttl 5m --out /tmp/inv-node.uri
   ```
2. На новом сервере отправить CSR и зафиксировать отпечаток:
   ```bash
   wiretire-server --join <entry-ip>:7443 --join-prepare-only --json \
     --data-dir /var/lib/wiretire --node-id <new-id> --label "<label>" \
     --listen <new-ip>:7443 --endpoint <new-ip>:7443 \
     --raft-listen <new-ip>:7444 --raft-addr <new-ip>:7444 \
     --invite-file /tmp/inv-node.uri
   ```
3. Сверить `public_key_fingerprint` по независимому каналу и одобрить на машине владельца:
   ```bash
   wiretire approve --config-dir ~/.wiretire/owner --enrollment <enr-id> --fingerprint <sha256-fp>
   ```
4. Запустить `wiretire-server --join <entry-ip>:7443 ...` — узел сначала синхронизируется как non-voter и только после синхронизации повышается до `voter`. Удалить `/tmp/inv-node.uri`.

### 2.2. Временное исключение из трафика (без потери голоса)
```bash
wiretire node set-enabled --config-dir ~/.wiretire/owner --node <node-id> --enabled=false
```
- Выведет список затронутых маршрутов (`impacted_route_ids`).
- Узел сохраняет право голоса в Raft и службу контроллера.

### 2.3. Вывод узла из кластера (НЕОБРАТИМО для членства Raft)

> [!WARNING]
> **Проверки ДО выполнения `node remove` (остановитесь при любом нарушении!):**
> 1. Выполните `wiretire cluster status --config-dir ~/.wiretire/owner --json` и проверьте, что `has_quorum == true` и **все оставшиеся** `N - 1` голосующих онлайн.
> 2. Убедитесь, что для 2 голосующих после удаления останется 1 (потеря отказоустойчивости) или заранее переключите затронутые маршруты (`wiretire routes`).
> 3. **ОСТАНОВИТЕСЬ**, если в кластере из 3 узлов уже недоступен другой узел (удаление приведёт к потере кворума) или если активные маршруты зависят только от удаляемого Exit без согласованной замены.

```bash
wiretire node remove --config-dir ~/.wiretire/owner --node <node-id> --confirm-quorum-impact
```

---

## 3. Ротация удостоверений и отзыв доступа

### 3.1. Ротация сертификата устройства и ноды
```bash
# Проверка срока:
wiretire cert check --cert ~/.wiretire/dev/device.crt --warn-within 168h
# Ротация устройства (старый сертификат мгновенно становится недействительным):
wiretire device renew --config-dir ~/.wiretire/owner --device-dir ~/.wiretire/dev --ttl 720h
# Ротация ноды (после ротации перезапустите службу wiretire-server на этой ноде):
wiretire node rotate-cert --config-dir ~/.wiretire/owner --node-dir /var/lib/wiretire --ttl 2160h
```
При недоступности подписанта (`ca.key` оффлайн): действующие валидные сертификаты и активные туннели продолжают работать до истечения срока, выпуск новых и продление сертификатов отклоняются.

### 3.2. Отзыв устройства (с внешним подтверждением для аварийного восстановления)
```bash
wiretire device revoke \
  --config-dir ~/.wiretire/owner \
  --device <device-id> \
  --reason "compromised or lost" \
  --receipt-out /offline-vault/revoke-<device-id>.json
```
- Закрывает все открытые стримы устройства на всех репликах, удаляет все AWG-пиры на доступных Exit и сохраняет подписанный CA файл подтверждения вне кластера (`--receipt-out`).
- Если какой-либо Exit временно изолирован, старый пир на нём завершится не позже исходного `valid_until`, а после возврата связи будет удалён при синхронизации.

### 3.3. Потеря всех административных устройств владельца (T20)
1. На новой доверенной машине восстановите CA из зашифрованной резервной копии:
   ```bash
   wiretire ca backup restore --in /offline-vault/ca-backup.json --config-dir ~/.wiretire/owner-recovered
   ```
2. Выпустите новое административное удостоверение и отзовите утраченные устройства одной операцией:
   ```bash
   wiretire owner recover \
     --config-dir ~/.wiretire/owner-recovered \
     --endpoint <entry-ip>:7443 \
     --owner owner \
     --device owner-new \
     --revoke-device owner-lost-1,owner-lost-2
   ```
3. Проверьте, что старый сертификат отклонён (`Unauthenticated`), а активные потоки утраченного устройства разорваны.

**Граница невосстановимости:**
- При утрате `ca.key` И всех его зашифрованных копий существующие действующие сертификаты и маршруты продолжают работать до истечения их срока, но выпуск новых устройств/нод, ротация и подпись восстановления владельца невозможны — потребуется плановая миграция в новую сеть с новым корнем доверия.
- При одновременной утрате и кворума кластера, и всех снимков S, и всех копий CA сеть невосстановима — требуется развёртывание новой сети с нуля.

---

## 4. Резервное копирование и восстановление при необратимой потере большинства (T19)

### 4.1. Снятие и проверка подтверждённого снимка S
```bash
wiretire cluster snapshot export --config-dir ~/.wiretire/owner --out /offline-vault/snap-S.json
wiretire cluster snapshot verify --file /offline-vault/snap-S.json --json
```
Снимок S содержит `network_id`, `generation_id`, `config_revision`, `schema_version`, `software_version`, `exported_at`, состояние и `bundle_sha256`. Приватные ключи CA, устройств, нод и AWG в снимок не попадают.

### 4.2. Восстановление в новое поколение (НЕОБРАТИМО)

> [!CAUTION]
> **Обязательные проверки ДО создания нового поколения (при любом сбое ОСТАНОВИТЕСЬ!):**
> 1. **Подтвердите необратимую потерю большинства.** Если большинство узлов просто временно разделено (2+1), дождитесь восстановления связи — НЕ создавайте второе поколение!
> 2. **Подтвердите изоляцию старого кластера** от клиентов и от сегмента нового поколения (остановите старые процессы `wiretire-server`, закройте старые порты 7443/7444/51820/20000-29999 или перенесите новое поколение на отдельные адреса/фаервол). **До подтверждения изоляции восстановление с выдачей доступа запрещено.**
> 3. Проверьте целостность снимка `wiretire cluster snapshot verify --file snap-S.json`. Если контрольная сумма не сходится — **ОСТАНОВИТЕСЬ** и возьмите предыдущую проверенную копию.
> 4. Соберите все внешние подтверждения отзывов (`--revocation-receipt`), сделанные после `exported_at` снимка S. Если список изменений после S неполон — оставьте `--require-reauth=true` и `--lockdown=true` (по умолчанию!).

```bash
# 1. Инициализировать чистый каталог первого узла НОВОГО поколения (с новым корнем доверия CA!):
wiretire-server --restore-snapshot /offline-vault/snap-S.json \
  --new-generation gen-2 \
  --data-dir /var/lib/wiretire-gen2 \
  --owner-out-dir ~/.wiretire/owner-gen2 \
  --node-id relay-a --label "Узел A" \
  --listen <ip>:7443 --endpoint <ip>:7443 \
  --raft-listen <ip>:7444 --raft-addr <ip>:7444 \
  --revocation-receipt /offline-vault/revoke-dev-a.json \
  --require-reauth=true \
  --lockdown=true

# 2. Запустить восстановленный узел и присоединить остальные узлы нового поколения:
wiretire-server --data-dir /var/lib/wiretire-gen2 --listen <ip>:7443 --raft-listen <ip>:7444 --raft-addr <ip>:7444 --enable-dataplane --relay-bind-ip <ip>

# 3. Проверить состояние ДО допуска пользователей (recovery_lockdown == true!):
wiretire cluster status --config-dir ~/.wiretire/owner-gen2 --json
wiretire devices --config-dir ~/.wiretire/owner-gen2

# 4. Сверить и явно повторно авторизовать доверенные устройства (например, dev-b), заново подготовить маршруты:
wiretire device reauthorize --config-dir ~/.wiretire/owner-gen2 --device dev-b --user owner --device-dir ~/.wiretire/dev-b-gen2
wiretire route prepare --config-dir ~/.wiretire/owner-gen2 --id <route> --revision <rev>
wiretire route publish --config-dir ~/.wiretire/owner-gen2 --id <route> --revision <rev>

# 5. Снять блокировку только после сверки всех отзывов и маршрутов:
wiretire cluster recovery unlock --config-dir ~/.wiretire/owner-gen2
```

---

## 5. Диагностика без раскрытия секретов

```bash
# Клиентский диагностический архив (.tar.gz, автоматически вычищает ключи, токены, URL и домены):
wiretire diag bundle --config-dir ~/.wiretire/owner --out /tmp/client-diag.tar.gz --extra-log /tmp/crash.log

# Серверный диагностический архив:
wiretire-server --data-dir /var/lib/wiretire --diag-bundle /tmp/server-diag.tar.gz --diag-logs /var/log/wiretire.log
```

---

## 6. Отмена неудачного развёртывания и возврат сети

> [!WARNING]
> **Никогда не выполняйте глобальный сброс firewall (`nft flush ruleset`, `iptables -F`) или перезапись `/etc/resolv.conf` чужих сервисов!** Удаляйте только собственные объекты WireTire.

### 6.1. На сервере (отмена развёртывания VPS)
1. Остановите службу: `systemctl stop wiretire-server` (или `SIGTERM` процессу `wiretire-server`).
2. Проверьте, что интерфейс `awg0` исчез, а порты `7443/7444/51820/20000-29999` освобождены (`ss -tulnp`).
3. Удалите только правила, добавленные для WireTire (если использовались отдельные цепочки/правила для `awg0`), не затрагивая существующий SSH/VPN/firewall сервера.
4. Удалите или перенесите в карантин каталог `--data-dir` (например, `/var/lib/wiretire`).
5. Сверьте снимок сети (`ip link`, `ip addr`, `ip route`, `iptables-save` / `nft list ruleset`) с исходным снимком до развёртывания.

### 6.2. На Linux-клиенте (системный VPN)
1. Штатно выполните `wiretire disconnect <system-route> --config-dir <dir>` — помощник удалит только `table inet wiretire_sysvpn`, правила `priority 1000 lookup 51820`, таблицу `51820`, `wt0` и восстановит DNS (не затирая внешние обновления сети).
2. Аварийный откат из локальной консоли (если и демон, и помощник недоступны):
   ```bash
   sudo nft delete table inet wiretire_sysvpn 2>/dev/null || true
   sudo ip -4 rule del priority 1000 table 51820 2>/dev/null || true
   sudo ip -6 rule del priority 1000 table 51820 2>/dev/null || true
   sudo ip -4 route flush table 51820 2>/dev/null || true
   sudo ip -6 route flush table 51820 2>/dev/null || true
   sudo ip link del dev wt0 2>/dev/null || true
   ```

---

## 7. Чек-лист пилотного развёртывания на внешних VPS

Перед первым развёртыванием на реальных VPS выполните следующие меры предосторожности:
1. **Подтверждение ролей и адресов:**
   - Определите публичные IPv4/FQDN входного узла (Relay+Controller) и выходного узла (Exit+Controller), а также свободные порты (TCP `7443` control, TCP `7444` Raft mTLS, UDP `51820` AWG Exit, UDP `20000-20099` Relay) без пересечения с существующими службами.
   - Учтите особенность кластера из **2 голосующих**: при потере одного узла кворум недоступен (новые изменения и продления запрещены), а действующая сессия на сохранившемся физическом пути продолжает работать строго до истечения текущего `valid_until` (по умолчанию `1h`). Для отказоустойчивости кворума к потере 1 узла требуется 3-й голосующий.
2. **Независимый консольный доступ и возврат настроек:**
   - Проверьте доступ по SSH с отдельным резервным ключом + Out-of-Band консоль провайдера (VNC/serial console) до любых сетевых изменений.
   - Снимите исходные снимки `ip link`, `ip addr`, `ip route`, `nft list ruleset`, `iptables-save`, `ss -tulnp`, `/etc/resolv.conf` в `/root/pre-wiretire-snapshot.txt`.
   - Запускайте `wiretire-server` под `systemd` с `GOMEMLIMIT=128MiB` (для 512 MiB VPS) и ограниченными правами; на клиенте начинайте проверку в режиме **только локальный SOCKS5 при выключенном системном VPN** для отдельного тестового пользователя.
3. **Порядок отмены пилота:**
   - Отзовите тестовое устройство, остановите `wiretire-server`, удалите только добавленные правила `awg0`, сравните сетевой снимок с `/root/pre-wiretire-snapshot.txt`.
