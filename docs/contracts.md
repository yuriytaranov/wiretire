# Контракты управления и клиентского ядра

Рабочий эскиз для M02. Названия и формат примеров можно адаптировать к существующему репозиторию. В проекте единственным источником сетевого контракта станет версионированный `.proto` с генерируемыми типами.

## Модель

| Сущность | Минимальные поля | Инвариант |
|---|---|---|
| Network | network_id, schema_version, config_revision, trust_roots | Сеть и поколения восстановления различимы. |
| Node | node_id, label, endpoints, enabled, capabilities, identity_ref | ID не меняется при переименовании. Членство и право голоса подтверждает Raft. |
| User | user_id, role, enabled | Отдельная учётная запись владельца, доступ может быть отозван. |
| Device | device_id, user_id, public_identity, expiry, state | Сертификат одного устройства, без закрытого ключа в реестре. |
| Route | route_id, name, owner_id, active_revision, latest_revision | Имя можно поменять без потери локального порта. |
| RouteRevision | route_id, revision, relays[], exit_id, protocol, awg_profile_ref | Порядок важен. Протокол AWG, Exit один, повторов узлов нет. |
| Grant | principal_id, route_id, permissions, expires_at | Право пользоваться маршрутом и право менять его независимы. |
| Binding | route_id, revision, node_id, listen_udp, expected_upstream, next_endpoint | Адрес назначения зафиксирован конфигурацией. Вход допускает согласованный набор источников. |
| Peer | device_id, session_slot, exit_id, public_awg_key, tunnel_address, valid_until | Для одновременно активных пиров на одном Exit ключ и адрес различны. |
| ApplyStatus | route_id, revision, node_id, result, reason, applied_at | Отдельно от желаемого состояния. |
| LinkObservation | source, destination, transport, target_endpoint, result, reason, observed_at, ttl, rtt, sequence | Нельзя зеркально присваивать обратному направлению. |
| LocalBinding | device_id, route_id, mode, socks_port, autostart, pinned_revision | В пределах устройства не более одного system, порт сохраняется в off. |
| AndroidPolicy | device_id, mode, packages[] | В ключе нет route_id. |

Не хранить в журнале Raft каждую сессию, RTT, потерю пакета или сокет. Регистрировать устойчивые права и публичные привязки при подготовке. Отдельное подключение ранее подготовленного пользователя при действующем допуске не требует новой записи.

## Предложение для API v1

| Сервис | Операции | Что проверить |
|---|---|---|
| Enrollment | BootstrapOwner, CreateInvite, SubmitCSR, Approve, GetResult | Начальная привязка, истечение, повтор, одобрение конкретного ключа. |
| Devices | ListOwn, ListByUser, RevokeDevice, RenewIdentity | Изоляция пользователей и закрытие длительных потоков. |
| Nodes | ListNodes, GetNode, SetEnabled, Join, Remove | Права Owner, предупреждение о зависимых маршрутах, кворум и синхронизация. |
| Routes | ListRoutes, GetRevision, Validate, Save, Prepare, Publish, Grant, Retire | Валидация, контроль версии, отдельная готовность каждого участника. |
| Connections | GetPreparedProfile, ReportStatus | Авторизация и публичные параметры для устройства. Запуск VPN и SOCKS выполняет клиент локально. |
| Topology | GetGraph, CheckEdge, WatchChanges | Актуальность, разрешённые узлы, повторная синхронизация. |
| Cluster, внутренний | ApplyReport, PublishObservation, LeaderChannel | Только доверенная нода. Отдельный протокол библиотеки Raft для журнала и голосования. |

Рекомендуемые поля записи — `network_id`, `request_id`, `expected_revision` и тело команды. Личность берётся из проверенного соединения. Ответ включает `request_id`, `committed_revision` и состояние применения. Для чтения вернуть `as_of`, `source_node_id` и признак устаревания. Не выдавать чтение с отставшей реплики за подтверждение отзыва.

- Повтор изменяющего вызова после таймаута возможен по тому же ID. Сначала ищи результат в контексте автора и команды. После смены лидера дубликат не меняет версию второй раз. Определи срок хранения результатов и поведение после него.
- Для каждого RPC задать дедлайн. При проксировании передавать оставшееся время. Ограничить размер запроса, очереди, число одновременных подписок. Для Watch использовать курсор, снимок при пропуске и независимую свежесть наблюдений.
- Ошибки возвращать машинным кодом и безопасным пояснением. Неавторизованное устройство — `UNAUTHENTICATED`. Действительный сертификат без прав — `PERMISSION_DENIED`. Ошибка пути — `INVALID_ARGUMENT`. Старая версия — `ABORTED`. Кворум недоступен — `UNAVAILABLE`. Неподготовленный маршрут — `FAILED_PRECONDITION`. Перегрузка — `RESOURCE_EXHAUSTED`.
- Отдельные причины для UI — `EDGE_TIMEOUT`, `EXIT_UNREACHABLE`, `STALE_OBSERVATION`, `LOCAL_PORT_IN_USE`, `ROUTE_NOT_READY`, `GRANT_EXPIRED`, `REVISION_CONFLICT`, `DEVICE_REVOKED`. Сам таймаут не доказывает блокировку провайдером.
- Новые поля Protobuf добавлять без переиспользования номеров. Удалённые имена и номера резервировать. Версия протокола AWG, схема хранения и версия API независимы.

## Состояния

| Объект | Нормальный путь | Ошибки и выход |
|---|---|---|
| Узел | приглашён → синхронизируется → принят → участвует | Выключен для маршрутов, временно недоступен и удалён из Raft — разные статусы. |
| Версия маршрута | черновик → сохранена → подготовка → готова → опубликована | Ошибка подготовки оставляет прежнюю опубликованную версию. Отзыв прекращает запуск. |
| Запуск клиента | выключен → подключение → проверка → подключён | Повтор того же пути, недоступен, требуется вход или ручная остановка. |
| Переход | неизвестно → доступен / ухудшен / недоступен | Истёк TTL → неизвестно. Административно отключён отображается отдельно. |

## Ориентир для CLI

Команды ниже станут контрактными примерами после M07. Сейчас это спецификация. Не считай их существующими утилитами.

```bash
wiretire-server --init
wiretire-server --join entry.lab:7443
wiretire-server

wiretire join
wiretire nodes
wiretire topology --from relay-a
wiretire routes
wiretire route create work --name "Работа" --via relay-a,relay-b --exit exit-a
wiretire route check work
wiretire route show work
wiretire connect work --socks 1081
wiretire connect daily --system
wiretire status --json
wiretire disconnect work
```

Приглашение получать через защищённый ввод. `--init` и `--join` можно сохранить как совместимые варианты для бинарника с рабочим именем `server`. CLI должен поддерживать машинный вывод, отмену, предсказуемые коды возврата и справку по подкомандам.

## Клиентское ядро

Предлагаемый интерфейс — `Enroll`, `ListRoutes`, `EditDraft`, `CheckEdge`, `SaveRevision`, `Connect`, `Disconnect`, `SetAutostart`, `SetDevicePolicy`, `WatchState`, `Shutdown`. Граница платформы — виртуальный интерфейс, управление маршрутами и DNS ОС, защищённое хранение, уведомления и реакция на смену сети. Для десктопа CLI и UI должны обращаться к одному владельцу состояния через локальный защищённый IPC. Не выставлять административный API во внешнюю сеть по умолчанию.
