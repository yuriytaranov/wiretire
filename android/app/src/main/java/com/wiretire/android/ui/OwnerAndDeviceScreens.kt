package com.wiretire.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wiretire.android.bridge.DeviceItem
import com.wiretire.android.bridge.NodeItem

private enum class OwnerSheet {
    NODES,
    NODE_DETAIL,
    HEALTH,
    DEVICES,
    USERS,
    INVITES,
    CREATE_INVITE,
    RIGHTS,
    DIAGNOSTICS
}

@Composable
internal fun OwnerNetworkScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val core = state.core
    var activeSheet by remember { mutableStateOf<OwnerSheet?>(null) }
    var selectedNodeId by remember { mutableStateOf<String?>(null) }
    var pendingRevokeDevice by remember { mutableStateOf<DeviceItem?>(null) }

    // Safety guard: if owner rights are lost or device revoked, immediately clear & close
    LaunchedEffect(state.isOwner, state.isRevoked) {
        if (!state.isOwner || state.isRevoked) {
            activeSheet = null
            pendingRevokeDevice = null
            actions.onCloseOwnerScreen()
        }
    }

    BackHandler(enabled = true) {
        when {
            pendingRevokeDevice != null -> pendingRevokeDevice = null
            activeSheet == OwnerSheet.NODE_DETAIL -> activeSheet = OwnerSheet.NODES
            activeSheet == OwnerSheet.CREATE_INVITE -> activeSheet = OwnerSheet.INVITES
            activeSheet != null -> activeSheet = null
            else -> actions.onCloseOwnerScreen()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        // Back header matching mockup 3rd phone
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp)
                .padding(start = 4.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = actions.onCloseOwnerScreen,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "К списку маршрутов",
                    tint = WtTextPrimary
                )
            }
            Spacer(Modifier.width(4.dp))
            Text(
                text = "Управление сетью",
                color = WtTextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp)
        ) {
            // Section 1: Сеть
            SectionLabel("Сеть")
            PanelContainer {
                PanelActionRow(
                    title = "Ноды",
                    leadingIcon = Icons.Outlined.Hub,
                    trailingText = core.nodes.size.toString(),
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.NODES }
                )
                PanelDivider()
                PanelActionRow(
                    title = "Состояние сети",
                    leadingIcon = Icons.Outlined.MonitorHeart,
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.HEALTH }
                )
            }

            Spacer(Modifier.height(22.dp))

            // Section 2: Доступ
            SectionLabel("Доступ")
            PanelContainer {
                PanelActionRow(
                    title = "Устройства",
                    leadingIcon = Icons.Outlined.Smartphone,
                    trailingText = core.devices.size.toString(),
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.DEVICES }
                )
                PanelDivider()
                PanelActionRow(
                    title = "Пользователи",
                    leadingIcon = Icons.Outlined.Group,
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.USERS }
                )
                PanelDivider()
                PanelActionRow(
                    title = "Приглашения",
                    leadingIcon = Icons.Outlined.PersonAddAlt,
                    trailingText = core.pendingEnrollments.size.takeIf { it > 0 }?.toString(),
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.INVITES }
                )
            }

            Spacer(Modifier.height(22.dp))

            // Section 3: Дополнительно
            SectionLabel("Дополнительно")
            PanelContainer {
                PanelActionRow(
                    title = "Права доступа",
                    leadingIcon = Icons.Outlined.VerifiedUser,
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.RIGHTS }
                )
                PanelDivider()
                PanelActionRow(
                    title = "Диагностика",
                    leadingIcon = Icons.Outlined.Info,
                    showChevron = true,
                    onClick = { activeSheet = OwnerSheet.DIAGNOSTICS }
                )
            }

            Spacer(Modifier.height(24.dp))
        }
    }

    // --- Owner Sheets ---
    when (activeSheet) {
        OwnerSheet.NODES -> {
            WireTireBottomSheet(title = "Ноды", onDismiss = { activeSheet = null }) {
                if (core.nodes.isEmpty()) {
                    Text("Ноды не найдены.", color = WtTextSecondary, fontSize = 14.sp)
                } else {
                    PanelContainer(inSheet = true) {
                        core.nodes.forEachIndexed { idx, node ->
                            if (idx > 0) PanelDivider()
                            val displayName = node.label.ifBlank { node.nodeId }
                            val sub = if (node.enabled) {
                                nodeRolesSummary(node)
                            } else {
                                "Отключена · ${nodeRolesSummary(node)}"
                            }
                            PanelActionRow(
                                title = displayName,
                                subtitle = sub,
                                subtitleColor = if (node.enabled) WtTextSecondary else WtWarnAmber,
                                showChevron = true,
                                onClick = {
                                    selectedNodeId = node.nodeId
                                    activeSheet = OwnerSheet.NODE_DETAIL
                                }
                            )
                        }
                    }
                }
            }
        }

        OwnerSheet.NODE_DETAIL -> {
            val node = core.nodes.firstOrNull { it.nodeId == selectedNodeId }
            if (node != null) {
                WireTireBottomSheet(
                    title = node.label.ifBlank { node.nodeId },
                    onDismiss = { activeSheet = null }
                ) {
                    KeyValueRow("Идентификатор", node.nodeId)
                    KeyValueRow(
                        "Состояние",
                        if (node.enabled) "Доступна" else "Отключена",
                        valueColor = if (node.enabled) WtOkMint else WtWarnAmber
                    )
                    KeyValueRow("Роли", nodeRolesSummary(node))
                    KeyValueRow("Голос в Raft", if (node.raftVoter) "Да" else "Нет")
                    if (node.endpoints.isNotEmpty()) {
                        KeyValueRow("Адреса", node.endpoints.joinToString("\n"))
                    }
                    if (node.exitTunnelCidr.isNotBlank()) {
                        KeyValueRow("Подсеть выхода", node.exitTunnelCidr)
                    }
                    if (node.exitDns.isNotBlank()) {
                        KeyValueRow("DNS выхода", node.exitDns)
                    }
                    Spacer(Modifier.height(16.dp))
                    WireTireGhostButton(
                        text = "К списку нод",
                        onClick = { activeSheet = OwnerSheet.NODES }
                    )
                }
            }
        }

        OwnerSheet.HEALTH -> {
            val nodesById = remember(core.nodes) { core.nodes.associateBy { it.nodeId } }
            val leaderDisplay = if (core.leaderId.isBlank()) "—" else RouteEditorLogic.nodeDisplayName(core.leaderId, nodesById)
            WireTireBottomSheet(title = "Состояние сети", onDismiss = { activeSheet = null }) {
                KeyValueRow(
                    "Управление",
                    controlStateTitleRu(core.controlState),
                    valueColor = controlStateColor(core.controlState)
                )
                KeyValueRow("Сеть", core.networkId.ifBlank { "—" })
                KeyValueRow("Точка входа", core.endpoint.ifBlank { "—" })
                KeyValueRow("Ревизия конфигурации", core.configRevision.toString())
                KeyValueRow("Лидер", leaderDisplay)
                KeyValueRow(
                    "Кворум",
                    if (core.hasQuorum) "Есть" else "Нет",
                    valueColor = if (core.hasQuorum) WtOkMint else WtWarnAmber
                )
                KeyValueRow(
                    "Подписант",
                    if (core.hasLocalCa) "На устройстве" else "Внешний"
                )
                Spacer(Modifier.height(16.dp))
                WireTireGhostButton(text = "Обновить", onClick = actions.onRefresh)
            }
        }

        OwnerSheet.DEVICES -> {
            WireTireBottomSheet(title = "Устройства", onDismiss = { activeSheet = null }) {
                if (core.devices.isEmpty()) {
                    Text("Список устройств пуст.", color = WtTextSecondary, fontSize = 14.sp)
                } else {
                    PanelContainer(inSheet = true) {
                        core.devices.forEachIndexed { idx, dev ->
                            if (idx > 0) PanelDivider()
                            val isSelf = dev.deviceId == core.deviceId
                            val statusText = when {
                                isSelf -> "Это устройство · ${deviceStateRu(dev.state)}"
                                else -> "${dev.userId} · ${deviceStateRu(dev.state)}"
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 56.dp)
                                    .padding(horizontal = 16.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Smartphone,
                                    contentDescription = null,
                                    tint = if (dev.state == "active") WtAccent else WtErrCoral,
                                    modifier = Modifier.size(21.dp)
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(dev.deviceId, color = WtTextPrimary, fontSize = 15.sp)
                                    Text(
                                        statusText,
                                        color = if (dev.state == "active") WtTextSecondary else WtErrCoral,
                                        fontSize = 13.sp
                                    )
                                    if (dev.expiresAt.isNotBlank()) {
                                        Text("До: ${dev.expiresAt}", color = WtTextFaint, fontSize = 12.sp)
                                    }
                                }
                                if (dev.state == "active" && !isSelf) {
                                    TextButton(
                                        onClick = { pendingRevokeDevice = dev },
                                        modifier = Modifier.heightIn(min = 48.dp)
                                    ) {
                                        Text("Отозвать", color = WtErrCoral, fontSize = 14.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        OwnerSheet.USERS -> {
            val grouped = remember(core.devices, core.userId, core.role) {
                val map = LinkedHashMap<String, Int>()
                if (core.userId.isNotBlank()) {
                    map[core.userId] = 0
                }
                core.devices.forEach { dev ->
                    val uid = dev.userId.ifBlank { "unknown" }
                    map[uid] = (map[uid] ?: 0) + 1
                }
                map.entries.toList()
            }
            WireTireBottomSheet(title = "Пользователи", onDismiss = { activeSheet = null }) {
                if (grouped.isEmpty()) {
                    Text("Данные о пользователях недоступны.", color = WtTextSecondary, fontSize = 14.sp)
                } else {
                    PanelContainer(inSheet = true) {
                        grouped.forEachIndexed { idx, (uid, count) ->
                            if (idx > 0) PanelDivider()
                            val isCurrent = uid == core.userId
                            PanelActionRow(
                                title = uid,
                                subtitle = buildString {
                                    if (isCurrent) append("Владелец · ")
                                    append("Устройств: $count")
                                },
                                leadingIcon = if (isCurrent) Icons.Outlined.VerifiedUser else Icons.Outlined.Person
                            )
                        }
                    }
                }
            }
        }

        OwnerSheet.INVITES -> {
            WireTireBottomSheet(title = "Приглашения", onDismiss = { activeSheet = null }) {
                if (core.pendingEnrollments.isEmpty()) {
                    Text(
                        "Ожидающих заявок нет.",
                        color = WtTextSecondary,
                        fontSize = 14.sp
                    )
                } else {
                    SectionLabel("Заявки на одобрение")
                    PanelContainer(inSheet = true) {
                        core.pendingEnrollments.forEachIndexed { idx, pe ->
                            if (idx > 0) PanelDivider()
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    "${pe.applicantId} (${pe.targetUserId.ifBlank { pe.kind }})",
                                    color = WtTextPrimary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    "Отпечаток ключа (SHA-256):",
                                    color = WtTextSecondary,
                                    fontSize = 12.sp
                                )
                                Text(
                                    pe.publicKeyFingerprint,
                                    color = WtAccent,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                                if (core.hasLocalCa) {
                                    Spacer(Modifier.height(4.dp))
                                    WireTirePrimaryButton(
                                        text = "Одобрить",
                                        onClick = {
                                            actions.onApproveEnrollment(pe.enrollmentId, pe.publicKeyFingerprint)
                                        }
                                    )
                                } else {
                                    Text(
                                        "Ожидает одобрения отдельным подписантом CA (ключ подписи не хранится на телефоне).",
                                        color = WtWarnAmber,
                                        fontSize = 12.sp
                                    )
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Создать приглашение",
                    onClick = {
                        actions.onClearGeneratedInvite()
                        activeSheet = OwnerSheet.CREATE_INVITE
                    }
                )
            }
        }

        OwnerSheet.CREATE_INVITE -> {
            var inviteUser by remember { mutableStateOf(core.userId.ifBlank { "owner" }) }
            val clipboard = LocalClipboardManager.current
            WireTireBottomSheet(title = "Новое приглашение", onDismiss = { activeSheet = null }) {
                Text(
                    "Одноразовое приглашение для подключения нового устройства (действует 5 минут).",
                    color = WtTextSecondary,
                    fontSize = 14.sp
                )
                Spacer(Modifier.height(14.dp))
                SectionLabel("Пользователь")
                OutlinedTextField(
                    value = inviteUser,
                    onValueChange = { inviteUser = it },
                    singleLine = true,
                    placeholder = { Text("owner", color = WtTextFaint) },
                    shape = RoundedCornerShape(15.dp),
                    colors = wireTireFieldColors(inSheet = true),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Создать",
                    enabled = inviteUser.isNotBlank() && state.busyMessage == null,
                    onClick = { actions.onCreateInvite(inviteUser, "device") }
                )
                state.generatedInviteUri?.let { uri ->
                    Spacer(Modifier.height(16.dp))
                    PanelContainer(inSheet = true) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text("Приглашение готово", color = WtOkMint, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(
                                uri,
                                color = WtTextSecondary,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 4,
                                overflow = TextOverflow.Ellipsis
                            )
                            WireTireGhostButton(
                                text = "Скопировать приглашение",
                                onClick = {
                                    clipboard.setText(AnnotatedString(uri))
                                    actions.onShowToast("Приглашение скопировано")
                                }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                WireTireGhostButton(
                    text = "Назад к приглашениям",
                    onClick = { activeSheet = OwnerSheet.INVITES }
                )
            }
        }

        OwnerSheet.RIGHTS -> {
            WireTireBottomSheet(title = "Права доступа", onDismiss = { activeSheet = null }) {
                PanelContainer(inSheet = true) {
                    PanelActionRow(
                        title = "Владелец (${core.userId.ifBlank { "owner" }})",
                        subtitle = "Все маршруты (${core.routes.size}) и управление сетью",
                        leadingIcon = Icons.Outlined.VerifiedUser
                    )
                    PanelDivider()
                    PanelActionRow(
                        title = "Обычный пользователь",
                        subtitle = "Только назначенные маршруты, без изменения сети",
                        leadingIcon = Icons.Outlined.Person
                    )
                }
            }
        }

        OwnerSheet.DIAGNOSTICS -> {
            val nodesById = remember(core.nodes) { core.nodes.associateBy { it.nodeId } }
            val udpObs = remember(core.observations) {
                core.observations.filter { it.channel.equals("udp", ignoreCase = true) }
            }
            WireTireBottomSheet(title = "Диагностика", onDismiss = { activeSheet = null }) {
                KeyValueRow("Управление", controlStateTitleRu(core.controlState), valueColor = controlStateColor(core.controlState))
                KeyValueRow("Нод в сети", core.nodes.size.toString())
                if (core.controlObservedAt.isNotBlank()) {
                    KeyValueRow("Последняя проверка", core.controlObservedAt)
                }
                if (udpObs.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    SectionLabel("Связи между нодами (UDP)")
                    PanelContainer(inSheet = true) {
                        udpObs.forEachIndexed { idx, ob ->
                            if (idx > 0) PanelDivider()
                            val edge = RouteEditorLogic.evaluateEdge(ob.source, ob.destination, core.observations)
                            val fromName = RouteEditorLogic.nodeDisplayName(ob.source, nodesById)
                            val toName = RouteEditorLogic.nodeDisplayName(ob.destination, nodesById)
                            val (statusText, statusColor) = when (edge.health) {
                                EdgeHealth.AVAILABLE -> "Доступно · ${String.format("%.0f", ob.rttMs)} мс" to WtOkMint
                                EdgeHealth.UNREACHABLE -> "Нет связи" to WtErrCoral
                                EdgeHealth.NO_DATA -> "Нет данных" to WtWarnAmber
                            }
                            PanelActionRow(
                                title = "$fromName → $toName",
                                subtitle = statusText,
                                subtitleColor = statusColor
                            )
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                WireTireGhostButton(text = "Повторить проверку", onClick = actions.onRefresh)
            }
        }

        null -> Unit
    }

    // Explicit revoke confirmation dialog
    pendingRevokeDevice?.let { dev ->
        AlertDialog(
            onDismissRequest = { pendingRevokeDevice = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Отозвать устройство?") },
            text = {
                Text("Устройство «${dev.deviceId}» (${dev.userId}) потеряет доступ к сети и его активные туннели будут закрыты. Остальные устройства продолжат работать.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingRevokeDevice = null
                        actions.onRevokeDevice(dev.deviceId)
                    }
                ) {
                    Text("Отозвать", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRevokeDevice = null }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }
}

@Composable
internal fun DeviceProfileSheet(
    state: UiState,
    actions: WireTireUiActions,
    onDismiss: () -> Unit
) {
    val core = state.core
    var confirmReset by remember { mutableStateOf(false) }

    WireTireBottomSheet(title = "Устройство", onDismiss = onDismiss) {
        KeyValueRow("Устройство", core.deviceId.ifBlank { "—" })
        KeyValueRow("Роль", if (core.role == "owner") "Владелец" else "Пользователь")
        KeyValueRow("Пользователь", core.userId.ifBlank { "—" })
        KeyValueRow("Сеть", core.networkId.ifBlank { "—" })
        KeyValueRow("Точка входа", core.endpoint.ifBlank { "—" })
        KeyValueRow("Хранилище ключей", if (state.keystoreBacked) "Android Keystore" else "Локальное")
        if (state.lastSyncAt.isNotBlank()) {
            KeyValueRow("Обновлено", state.lastSyncAt)
        }
        Spacer(Modifier.height(16.dp))
        WireTireGhostButton(
            text = "Обновить данные",
            onClick = {
                actions.onRefresh()
                onDismiss()
            }
        )
        Spacer(Modifier.height(10.dp))
        WireTireDangerButton(
            text = "Сменить сеть / Сбросить профиль",
            onClick = { confirmReset = true }
        )
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Сбросить профиль сети?") },
            text = {
                Text("Туннель будет отключён, а локальные ключи текущего устройства удалены. Список приложений на телефоне сохранится.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmReset = false
                        onDismiss()
                        actions.onResetProfile()
                    }
                ) {
                    Text("Сбросить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }
}

private fun nodeRolesSummary(node: NodeItem): String {
    return buildList {
        if (node.canRelay) add("Вход/Релей")
        if (node.canExit) add("Выход")
        if (node.canController) add("Контроллер")
    }.joinToString(", ").ifBlank { "—" }
}

private fun deviceStateRu(state: String): String = when (state.lowercase()) {
    "active" -> "Доступ разрешён"
    "revoked" -> "Отозвано"
    else -> state.ifBlank { "—" }
}

internal fun controlStateTitleRu(state: String): String = when (state.lowercase()) {
    "connected" -> "Доступно"
    "degraded" -> "Ограничено (без кворума)"
    "revoked" -> "Доступ отозван"
    else -> "Недоступно"
}

internal fun controlStateColor(state: String) = when (state.lowercase()) {
    "connected" -> WtOkMint
    "degraded" -> WtWarnAmber
    "revoked" -> WtErrCoral
    else -> WtWarnAmber
}

@Composable
internal fun wireTireFieldColors(inSheet: Boolean = false) = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = if (inSheet) WtInset else WtPanel,
    unfocusedContainerColor = if (inSheet) WtInset else WtPanel,
    disabledContainerColor = if (inSheet) WtInset else WtPanel,
    focusedBorderColor = WtAccent,
    unfocusedBorderColor = androidx.compose.ui.graphics.Color.Transparent,
    cursorColor = WtAccent,
    focusedTextColor = WtTextPrimary,
    unfocusedTextColor = WtTextPrimary
)
