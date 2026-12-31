package com.wiretire.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wiretire.android.bridge.DeviceItem
import com.wiretire.android.bridge.NodeItem
import com.wiretire.android.bridge.UserItem

private enum class OwnerSheet {
    NODES,
    NODE_DETAIL,
    HEALTH,
    USERS,
    USER_DETAIL,
    CREATE_USER,
    INVITES,
    CREATE_INVITE,
    IMPORT_CA,
    RIGHTS,
    DIAGNOSTICS
}

@Composable
internal fun MyDevicesScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val core = state.core
    val clipboard = LocalClipboardManager.current
    var pendingRevokeDevice by remember { mutableStateOf<DeviceItem?>(null) }
    var pendingDeleteDevice by remember { mutableStateOf<DeviceItem?>(null) }

    val ownDevices = remember(core.devices, core.userId, core.deviceId) {
        val filtered = core.devices.filter { dev ->
            core.userId.isBlank() || dev.userId == core.userId
        }
        val list = if (filtered.isEmpty() && core.deviceId.isNotBlank()) {
            listOf(
                DeviceItem(
                    deviceId = core.deviceId,
                    userId = core.userId,
                    state = "active",
                    publicIdentity = "",
                    expiresAt = ""
                )
            )
        } else {
            filtered
        }
        list.sortedWith(
            compareByDescending<DeviceItem> { it.deviceId == core.deviceId }
                .thenBy { it.deviceId }
        )
    }
    val activeOwnDevices = remember(ownDevices) { ownDevices.filter { it.state == "active" } }
    val revokedOwnDevices = remember(ownDevices) { ownDevices.filter { it.state != "active" } }

    val ownPendingEnrollments = remember(core.pendingEnrollments, core.userId) {
        if (core.userId.isBlank()) emptyList()
        else core.pendingEnrollments.filter { it.targetUserId == core.userId }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp)
                .padding(start = 20.dp, end = 8.dp, top = 6.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Устройства",
                color = WtTextPrimary,
                fontSize = 27.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.5).sp
            )
            IconButton(
                onClick = actions.onRefresh,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = "Обновить",
                    tint = WtTextSecondary
                )
            }
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (state.isControlOffline || state.isQuorumDegraded) {
                NoticeBanner(
                    text = if (state.isControlOffline) {
                        "Управление недоступно · показаны сохранённые устройства."
                    } else {
                        "Управление без кворума Raft · добавление устройств временно ограничено."
                    },
                    icon = Icons.Outlined.Schedule,
                    isError = false
                )
            }

            if (state.isOwner && ownPendingEnrollments.isNotEmpty()) {
                Column {
                    SectionLabel("Заявки на добавление ваших устройств")
                    PanelContainer {
                        ownPendingEnrollments.forEachIndexed { idx, pe ->
                            if (idx > 0) PanelDivider()
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    pe.applicantId,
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
                                        enabled = state.busyMessage == null,
                                        onClick = {
                                            actions.onApproveEnrollment(pe.enrollmentId, pe.publicKeyFingerprint)
                                        }
                                    )
                                } else {
                                    Text(
                                        "Одобрите заявку на устройстве с ключом подписи CA (или импортируйте ключ CA в «Управление сетью»).",
                                        color = WtWarnAmber,
                                        fontSize = 12.5.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Column {
                SectionLabel("Мои устройства (${activeOwnDevices.size})")
                if (activeOwnDevices.isEmpty()) {
                    PanelContainer {
                        Text(
                            text = "Нет активных устройств.",
                            color = WtTextSecondary,
                            fontSize = 14.sp,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                } else {
                    PanelContainer {
                        activeOwnDevices.forEachIndexed { idx, dev ->
                            if (idx > 0) PanelDivider()
                            val isSelf = dev.deviceId == core.deviceId
                            val statusText = if (isSelf) {
                                "Это устройство · ${deviceStateRu(dev.state)}"
                            } else {
                                deviceStateRu(dev.state)
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 58.dp)
                                    .padding(horizontal = 16.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Smartphone,
                                    contentDescription = null,
                                    tint = if (isSelf) WtOkMint else WtAccent,
                                    modifier = Modifier.size(21.dp)
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = dev.deviceId,
                                        color = WtTextPrimary,
                                        fontSize = 15.sp,
                                        fontWeight = if (isSelf) FontWeight.SemiBold else FontWeight.Normal
                                    )
                                    Text(
                                        text = statusText,
                                        color = if (isSelf) WtOkMint else WtTextSecondary,
                                        fontSize = 13.sp
                                    )
                                    if (dev.expiresAt.isNotBlank()) {
                                        Text("До: ${dev.expiresAt}", color = WtTextFaint, fontSize = 12.sp)
                                    }
                                }
                                if (state.isOwner && !isSelf) {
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

            WireTirePrimaryButton(
                text = "Добавить моё устройство",
                enabled = state.busyMessage == null,
                onClick = {
                    actions.onClearGeneratedInvite()
                    actions.onCreateInvite(core.userId.ifBlank { "user" }, "device")
                }
            )

            state.generatedInviteUri?.let { uri ->
                val reconnectTarget = state.generatedInviteTargetDevice
                PanelContainer {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (!reconnectTarget.isNullOrBlank()) {
                                    "Переподключение · $reconnectTarget"
                                } else {
                                    "Приглашение готово"
                                },
                                color = WtOkMint,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium
                            )
                            TextButton(onClick = actions.onClearGeneratedInvite) {
                                Text("Скрыть", color = WtTextSecondary, fontSize = 13.sp)
                            }
                        }
                        InviteQrImage(
                            uri = uri,
                            modifier = Modifier.align(Alignment.CenterHorizontally)
                        )
                        Text(
                            text = uri,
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
                        Text(
                            text = when {
                                !state.isOwner -> "Отсканируйте QR-код на устройстве. После регистрации заявка поступит владельцу сети на одобрение."
                                core.hasLocalCa -> "Отсканируйте QR-код на устройстве, затем нажмите «Обновить» и одобрите заявку."
                                else -> "Отсканируйте QR-код на устройстве, затем одобрите заявку на устройстве с ключом подписи CA."
                            },
                            color = if (!state.isOwner || !core.hasLocalCa) WtWarnAmber else WtTextSecondary,
                            fontSize = 12.5.sp,
                            lineHeight = 18.sp
                        )
                    }
                }
            }

            if (revokedOwnDevices.isNotEmpty()) {
                Column {
                    SectionLabel("Отозванные устройства (${revokedOwnDevices.size})")
                    PanelContainer {
                        revokedOwnDevices.forEachIndexed { idx, dev ->
                            if (idx > 0) PanelDivider()
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Smartphone,
                                        contentDescription = null,
                                        tint = WtErrCoral,
                                        modifier = Modifier.size(21.dp)
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = dev.deviceId,
                                            color = WtTextPrimary,
                                            fontSize = 15.sp
                                        )
                                        Text(
                                            text = "Доступ отозван",
                                            color = WtErrCoral,
                                            fontSize = 13.sp
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    WireTireGhostButton(
                                        text = "Переподключить",
                                        modifier = Modifier.weight(1f),
                                        enabled = state.busyMessage == null,
                                        onClick = {
                                            actions.onClearGeneratedInvite()
                                            actions.onReconnectDevice(
                                                core.userId.ifBlank { dev.userId.ifBlank { "user" } },
                                                dev.deviceId
                                            )
                                        }
                                    )
                                    WireTireDangerButton(
                                        text = "Удалить",
                                        modifier = Modifier.weight(1f),
                                        enabled = state.busyMessage == null,
                                        onClick = { pendingDeleteDevice = dev }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pendingRevokeDevice?.let { dev ->
        AlertDialog(
            onDismissRequest = { pendingRevokeDevice = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Отозвать устройство?") },
            text = {
                Text("Устройство «${dev.deviceId}» потеряет доступ к сети и его активные туннели будут закрыты. Остальные ваши устройства продолжат работать.")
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

    pendingDeleteDevice?.let { dev ->
        AlertDialog(
            onDismissRequest = { pendingDeleteDevice = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Удалить запись об устройстве?") },
            text = {
                Text("Отозванное устройство «${dev.deviceId}» будет окончательно удалено из списка устройств.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDeleteDevice = null
                        actions.onDeleteDevice(dev.deviceId)
                    }
                ) {
                    Text("Удалить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteDevice = null }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun OwnerNetworkScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val core = state.core
    var activeSheet by remember { mutableStateOf<OwnerSheet?>(null) }
    var previousSheet by remember { mutableStateOf<OwnerSheet?>(null) }
    var selectedNodeId by remember { mutableStateOf<String?>(null) }
    var selectedUserId by remember { mutableStateOf<String?>(null) }
    var invitePresetUser by remember { mutableStateOf("") }
    var invitePresetDevice by remember { mutableStateOf("") }
    var pendingRevokeDevice by remember { mutableStateOf<DeviceItem?>(null) }
    var pendingDeleteDevice by remember { mutableStateOf<DeviceItem?>(null) }
    var confirmRemoveCa by remember { mutableStateOf(false) }

    val effectiveUsers = remember(core.users, core.devices, core.userId, core.role) {
        val byId = LinkedHashMap<String, UserItem>()
        for (u in core.users) {
            if (u.userId.isNotBlank()) {
                byId[u.userId] = u
            }
        }
        if (core.userId.isNotBlank() && core.userId !in byId) {
            byId[core.userId] = UserItem(
                userId = core.userId,
                role = core.role.ifBlank { "owner" },
                enabled = true
            )
        }
        for (d in core.devices) {
            if (d.userId.isNotBlank() && d.userId !in byId) {
                byId[d.userId] = UserItem(userId = d.userId, role = "user", enabled = true)
            }
        }
        byId.values.toList()
    }

    val managedUsers = remember(effectiveUsers, core.userId) {
        effectiveUsers.filter { it.userId != core.userId }
    }

    val devicesByUser = remember(core.devices) {
        core.devices.groupBy { it.userId }
    }

    val deviceCountByUser = remember(core.devices) {
        core.devices.groupingBy { it.userId }.eachCount()
    }

    val grantedRoutesByUser = remember(core.grants) {
        val map = LinkedHashMap<String, MutableSet<String>>()
        for (g in core.grants) {
            if (g.principalId.isNotBlank() && g.routeId.isNotBlank()) {
                map.getOrPut(g.principalId) { LinkedHashSet() }.add(g.routeId)
            }
        }
        map
    }

    // Safety guard: if owner rights are lost or device revoked, immediately clear & close
    LaunchedEffect(state.isOwner, state.isRevoked) {
        if (!state.isOwner || state.isRevoked) {
            activeSheet = null
            pendingRevokeDevice = null
            pendingDeleteDevice = null
            actions.onCloseOwnerScreen()
        }
    }

    BackHandler(enabled = true) {
        when {
            pendingRevokeDevice != null -> pendingRevokeDevice = null
            pendingDeleteDevice != null -> pendingDeleteDevice = null
            confirmRemoveCa -> confirmRemoveCa = false
            activeSheet == OwnerSheet.NODE_DETAIL -> activeSheet = OwnerSheet.NODES
            activeSheet == OwnerSheet.USER_DETAIL -> activeSheet = OwnerSheet.USERS
            activeSheet == OwnerSheet.CREATE_USER -> activeSheet = OwnerSheet.USERS
            activeSheet == OwnerSheet.IMPORT_CA -> activeSheet = previousSheet ?: OwnerSheet.INVITES
            activeSheet == OwnerSheet.CREATE_INVITE -> activeSheet = previousSheet ?: OwnerSheet.INVITES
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
        // Back header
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
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = actions.onRefresh,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = "Обновить",
                    tint = WtTextSecondary
                )
            }
        }

        if (state.bannerError != null) {
            NoticeBanner(
                text = state.bannerError,
                icon = Icons.Outlined.ErrorOutline,
                isError = true,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                onDismiss = actions.onClearBanners
            )
        } else if (state.isControlOffline || state.isQuorumDegraded) {
            NoticeBanner(
                text = if (state.isControlOffline) {
                    "Управление недоступно · показаны сохранённые данные. При необходимости смените точку входа в разделе «Устройство»."
                } else {
                    "Управление без кворума Raft · чтение доступно, изменения временно ограничены."
                },
                icon = Icons.Outlined.Schedule,
                isError = false,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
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
                    title = "Пользователи и устройства",
                    leadingIcon = Icons.Outlined.Group,
                    trailingText = managedUsers.size.toString(),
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
                    val firstEp = node.endpoints.firstOrNull()
                    if (!firstEp.isNullOrBlank() && firstEp != core.endpoint) {
                        Spacer(Modifier.height(14.dp))
                        WireTireGhostButton(
                            text = "Сделать точкой входа для телефона",
                            onClick = {
                                actions.onSetControlEndpoint(firstEp)
                                activeSheet = null
                            }
                        )
                    }
                    Spacer(Modifier.height(12.dp))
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
                    "Подписант CA",
                    if (core.hasLocalCa) "На этом телефоне (Keystore)" else "На внешнем устройстве",
                    valueColor = if (core.hasLocalCa) WtOkMint else WtTextPrimary
                )
                Spacer(Modifier.height(14.dp))
                if (!core.hasLocalCa) {
                    WireTirePrimaryButton(
                        text = "Импортировать ключ подписи CA",
                        onClick = {
                            previousSheet = OwnerSheet.HEALTH
                            activeSheet = OwnerSheet.IMPORT_CA
                        }
                    )
                } else {
                    WireTireDangerButton(
                        text = "Удалить ключ подписи CA с телефона",
                        onClick = { confirmRemoveCa = true }
                    )
                }
                Spacer(Modifier.height(10.dp))
                WireTireGhostButton(text = "Обновить", onClick = actions.onRefresh)
            }
        }

        OwnerSheet.USERS -> {
            WireTireBottomSheet(title = "Пользователи и устройства", onDismiss = { activeSheet = null }) {
                if (managedUsers.isEmpty()) {
                    Text(
                        "Других пользователей пока нет. Свои устройства вы можете добавлять во вкладке «Устройства».",
                        color = WtTextSecondary,
                        fontSize = 14.sp
                    )
                } else {
                    PanelContainer(inSheet = true) {
                        managedUsers.forEachIndexed { idx, user ->
                            if (idx > 0) PanelDivider()
                            val isOwnerRole = user.role.equals("owner", ignoreCase = true)
                            val userDevs = devicesByUser[user.userId].orEmpty()
                            val activeDevs = userDevs.filter { it.state == "active" }
                            val revokedCount = userDevs.size - activeDevs.size
                            val grantCount = grantedRoutesByUser[user.userId]?.size ?: 0
                            val devNames = activeDevs.joinToString(", ") { it.deviceId }
                            val subtitle = buildString {
                                append(if (isOwnerRole) "Владелец" else "Пользователь")
                                if (!user.enabled) append(" · Отключён")
                                append(" · Устройств: ${activeDevs.size}")
                                if (devNames.isNotBlank()) append(" ($devNames)")
                                if (revokedCount > 0) append(" · Отозвано: $revokedCount")
                                if (!isOwnerRole) {
                                    append(" · Маршрутов: $grantCount")
                                }
                            }
                            PanelActionRow(
                                title = user.userId,
                                subtitle = subtitle,
                                subtitleColor = if (user.enabled) WtTextSecondary else WtWarnAmber,
                                leadingIcon = if (isOwnerRole) Icons.Outlined.VerifiedUser else Icons.Outlined.Person,
                                showChevron = true,
                                onClick = {
                                    selectedUserId = user.userId
                                    activeSheet = OwnerSheet.USER_DETAIL
                                }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Добавить пользователя",
                    enabled = state.busyMessage == null,
                    onClick = { activeSheet = OwnerSheet.CREATE_USER }
                )
            }
        }

        OwnerSheet.CREATE_USER -> {
            var newUserId by remember { mutableStateOf("") }
            var selectedRole by remember { mutableStateOf("user") }
            var selectedRoutes by remember {
                mutableStateOf(core.routes.map { it.routeId }.toSet())
            }
            val cleanUserId = newUserId.trim()
            val isSelfOwner = cleanUserId.isNotEmpty() && cleanUserId.equals(core.userId, ignoreCase = true)
            val alreadyExists = !isSelfOwner && effectiveUsers.any { it.userId.equals(cleanUserId, ignoreCase = true) }

            WireTireBottomSheet(title = "Новый пользователь", onDismiss = { activeSheet = null }) {
                SectionLabel("Имя пользователя (ID)")
                OutlinedTextField(
                    value = newUserId,
                    onValueChange = { newUserId = it },
                    singleLine = true,
                    placeholder = { Text("Например: family или colleague", color = WtTextFaint) },
                    shape = RoundedCornerShape(15.dp),
                    colors = wireTireFieldColors(inSheet = true),
                    modifier = Modifier.fillMaxWidth()
                )
                if (isSelfOwner) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Это ваш собственный аккаунт владельца — управлять вашими устройствами можно во вкладке «Устройства».",
                        color = WtErrCoral,
                        fontSize = 12.5.sp
                    )
                } else if (alreadyExists) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Пользователь «$cleanUserId» уже существует — откройте его карточку в списке пользователей или обновите настройки ниже.",
                        color = WtWarnAmber,
                        fontSize = 12.5.sp
                    )
                }

                Spacer(Modifier.height(14.dp))
                SectionLabel("Роль")
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = selectedRole == "user",
                        onClick = { selectedRole = "user" },
                        label = { Text("Пользователь") }
                    )
                    FilterChip(
                        selected = selectedRole == "owner",
                        onClick = { selectedRole = "owner" },
                        label = { Text("Владелец") }
                    )
                }

                if (selectedRole == "user" && core.routes.isNotEmpty()) {
                    Spacer(Modifier.height(14.dp))
                    SectionLabel("Доступные маршруты")
                    PanelContainer(inSheet = true) {
                        core.routes.forEachIndexed { idx, route ->
                            if (idx > 0) PanelDivider()
                            val checked = route.routeId in selectedRoutes
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 52.dp)
                                    .clickable {
                                        val next = selectedRoutes.toMutableSet()
                                        if (checked) next.remove(route.routeId) else next.add(route.routeId)
                                        selectedRoutes = next
                                    }
                                    .padding(horizontal = 16.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = null,
                                    colors = CheckboxDefaults.colors(
                                        checkedColor = WtAccent,
                                        uncheckedColor = WtTextSecondary,
                                        checkmarkColor = WtOnAccent
                                    )
                                )
                                Text(
                                    text = route.name.ifBlank { route.routeId },
                                    color = WtTextPrimary,
                                    fontSize = 15.sp,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Сохранить и создать приглашение",
                    enabled = cleanUserId.isNotEmpty() && !isSelfOwner && state.busyMessage == null,
                    onClick = {
                        actions.onCreateUser(cleanUserId, selectedRole, selectedRoutes.toList())
                        actions.onClearGeneratedInvite()
                        invitePresetUser = cleanUserId
                        invitePresetDevice = ""
                        previousSheet = OwnerSheet.USERS
                        activeSheet = OwnerSheet.CREATE_INVITE
                    }
                )
                Spacer(Modifier.height(10.dp))
                WireTireGhostButton(
                    text = "Только сохранить пользователя",
                    enabled = cleanUserId.isNotEmpty() && !isSelfOwner && state.busyMessage == null,
                    onClick = {
                        actions.onCreateUser(cleanUserId, selectedRole, selectedRoutes.toList())
                        activeSheet = OwnerSheet.USERS
                    }
                )
            }
        }

        OwnerSheet.USER_DETAIL -> {
            val user = effectiveUsers.firstOrNull { it.userId == selectedUserId }
            if (user != null) {
                val isOwnerRole = user.role.equals("owner", ignoreCase = true)
                val isSelfUser = user.userId == core.userId
                val userGrants = grantedRoutesByUser[user.userId].orEmpty()
                val userDevices = remember(core.devices, user.userId) {
                    core.devices.filter { it.userId == user.userId }
                }
                val activeUserDevices = remember(userDevices) {
                    userDevices.filter { it.state == "active" }
                }
                val revokedUserDevices = remember(userDevices) {
                    userDevices.filter { it.state != "active" }
                }

                WireTireBottomSheet(title = user.userId, onDismiss = { activeSheet = null }) {
                    KeyValueRow("Роль", if (isOwnerRole) "Владелец" else "Пользователь")
                    KeyValueRow(
                        "Статус",
                        if (user.enabled) "Активен" else "Отключён",
                        valueColor = if (user.enabled) WtOkMint else WtWarnAmber
                    )
                    KeyValueRow("Устройств", activeUserDevices.size.toString())
                    if (revokedUserDevices.isNotEmpty()) {
                        KeyValueRow("Отозвано", revokedUserDevices.size.toString(), valueColor = WtWarnAmber)
                    }

                    Spacer(Modifier.height(14.dp))
                    SectionLabel("Устройства пользователя")
                    if (activeUserDevices.isEmpty()) {
                        Text(
                            "У пользователя нет активных устройств.",
                            color = WtTextSecondary,
                            fontSize = 13.5.sp
                        )
                    } else {
                        PanelContainer(inSheet = true) {
                            activeUserDevices.forEachIndexed { idx, dev ->
                                if (idx > 0) PanelDivider()
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 54.dp)
                                        .padding(horizontal = 16.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Smartphone,
                                        contentDescription = null,
                                        tint = WtAccent,
                                        modifier = Modifier.size(20.dp)
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(dev.deviceId, color = WtTextPrimary, fontSize = 15.sp)
                                        Text(
                                            deviceStateRu(dev.state),
                                            color = WtTextSecondary,
                                            fontSize = 13.sp
                                        )
                                        if (dev.expiresAt.isNotBlank()) {
                                            Text("До: ${dev.expiresAt}", color = WtTextFaint, fontSize = 12.sp)
                                        }
                                    }
                                    if (dev.deviceId != core.deviceId) {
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

                    if (revokedUserDevices.isNotEmpty()) {
                        Spacer(Modifier.height(14.dp))
                        SectionLabel("Отозванные устройства (${revokedUserDevices.size})")
                        PanelContainer(inSheet = true) {
                            revokedUserDevices.forEachIndexed { idx, dev ->
                                if (idx > 0) PanelDivider()
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 16.dp, vertical = 12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Smartphone,
                                            contentDescription = null,
                                            tint = WtErrCoral,
                                            modifier = Modifier.size(20.dp)
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(dev.deviceId, color = WtTextPrimary, fontSize = 15.sp)
                                            Text("Доступ отозван", color = WtErrCoral, fontSize = 13.sp)
                                        }
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        WireTireGhostButton(
                                            text = "Переподключить",
                                            modifier = Modifier.weight(1f),
                                            enabled = user.enabled && state.busyMessage == null,
                                            onClick = {
                                                actions.onClearGeneratedInvite()
                                                invitePresetUser = user.userId
                                                invitePresetDevice = dev.deviceId
                                                previousSheet = OwnerSheet.USER_DETAIL
                                                activeSheet = OwnerSheet.CREATE_INVITE
                                                actions.onReconnectDevice(user.userId, dev.deviceId)
                                            }
                                        )
                                        WireTireDangerButton(
                                            text = "Удалить",
                                            modifier = Modifier.weight(1f),
                                            enabled = state.busyMessage == null,
                                            onClick = { pendingDeleteDevice = dev }
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (!isOwnerRole && core.routes.isNotEmpty()) {
                        Spacer(Modifier.height(14.dp))
                        SectionLabel("Назначенные маршруты")
                        PanelContainer(inSheet = true) {
                            core.routes.forEachIndexed { idx, route ->
                                if (idx > 0) PanelDivider()
                                val isGranted = route.routeId in userGrants
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 52.dp)
                                        .clickable(enabled = state.busyMessage == null) {
                                            actions.onSetUserRouteGrant(user.userId, route.routeId, !isGranted)
                                        }
                                        .padding(horizontal = 16.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    Checkbox(
                                        checked = isGranted,
                                        onCheckedChange = null,
                                        colors = CheckboxDefaults.colors(
                                            checkedColor = WtAccent,
                                            uncheckedColor = WtTextSecondary,
                                            checkmarkColor = WtOnAccent
                                        )
                                    )
                                    Text(
                                        text = route.name.ifBlank { route.routeId },
                                        color = WtTextPrimary,
                                        fontSize = 15.sp,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(16.dp))
                    WireTirePrimaryButton(
                        text = "Добавить устройство пользователю",
                        enabled = user.enabled && state.busyMessage == null,
                        onClick = {
                            actions.onClearGeneratedInvite()
                            invitePresetUser = user.userId
                            invitePresetDevice = ""
                            previousSheet = OwnerSheet.USER_DETAIL
                            activeSheet = OwnerSheet.CREATE_INVITE
                        }
                    )

                    if (!isSelfUser) {
                        Spacer(Modifier.height(10.dp))
                        if (user.enabled) {
                            WireTireDangerButton(
                                text = "Отключить пользователя",
                                enabled = state.busyMessage == null,
                                onClick = {
                                    actions.onSetUserEnabled(user.userId, user.role, false)
                                }
                            )
                        } else {
                            WireTireGhostButton(
                                text = "Включить пользователя",
                                enabled = state.busyMessage == null,
                                onClick = {
                                    actions.onSetUserEnabled(user.userId, user.role, true)
                                }
                            )
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    WireTireGhostButton(
                        text = "К списку пользователей",
                        onClick = { activeSheet = OwnerSheet.USERS }
                    )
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
                                        enabled = state.busyMessage == null,
                                        onClick = {
                                            actions.onApproveEnrollment(pe.enrollmentId, pe.publicKeyFingerprint)
                                        }
                                    )
                                } else {
                                    Text(
                                        "Для одобрения с телефона загрузите резервную копию ключа подписи CA (или одобрите с компьютера подписанта).",
                                        color = WtWarnAmber,
                                        fontSize = 12.5.sp
                                    )
                                }
                            }
                        }
                    }
                }
                if (!core.hasLocalCa) {
                    Spacer(Modifier.height(12.dp))
                    WireTireGhostButton(
                        text = "Импортировать ключ подписи CA",
                        onClick = {
                            previousSheet = OwnerSheet.INVITES
                            activeSheet = OwnerSheet.IMPORT_CA
                        }
                    )
                }
                Spacer(Modifier.height(12.dp))
                WireTirePrimaryButton(
                    text = "Создать приглашение",
                    onClick = {
                        actions.onClearGeneratedInvite()
                        invitePresetUser = managedUsers.firstOrNull()?.userId.orEmpty()
                        invitePresetDevice = ""
                        previousSheet = OwnerSheet.INVITES
                        activeSheet = OwnerSheet.CREATE_INVITE
                    }
                )
            }
        }

        OwnerSheet.CREATE_INVITE -> {
            var inviteUser by remember(invitePresetUser) {
                mutableStateOf(invitePresetUser)
            }
            val activeNodeCount = remember(core.nodes) {
                core.nodes.count { it.enabled && it.endpoints.isNotEmpty() }.coerceAtMost(10)
            }
            val clipboard = LocalClipboardManager.current

            WireTireBottomSheet(
                title = if (invitePresetDevice.isNotBlank()) "Переподключение · $invitePresetDevice" else "Новое приглашение",
                onDismiss = { activeSheet = null }
            ) {
                Text(
                    if (invitePresetDevice.isNotBlank()) {
                        "Одноразовое приглашение для выпуска нового ключа отозванному устройству «$invitePresetDevice» (действует 15 минут)."
                    } else {
                        "Одноразовое приглашение для подключения нового устройства (действует 15 минут). Если ввести новое имя пользователя, он будет создан автоматически со всеми маршрутами."
                    },
                    color = WtTextSecondary,
                    fontSize = 14.sp
                )
                Spacer(Modifier.height(14.dp))
                SectionLabel("Пользователь")
                if (managedUsers.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(bottom = 8.dp)
                    ) {
                        managedUsers.forEach { u ->
                            FilterChip(
                                selected = inviteUser.trim() == u.userId,
                                onClick = { inviteUser = u.userId },
                                label = { Text(u.userId) }
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = inviteUser,
                    onValueChange = { inviteUser = it },
                    singleLine = true,
                    placeholder = { Text("Имя пользователя (например: family)", color = WtTextFaint) },
                    shape = RoundedCornerShape(15.dp),
                    colors = wireTireFieldColors(inSheet = true),
                    modifier = Modifier.fillMaxWidth()
                )

                if (activeNodeCount > 0) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "В приглашение автоматически включаются все активные ноды сети ($activeNodeCount из макс. 10) — устройство само подключится к любой доступной.",
                        color = WtTextSecondary,
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp
                    )
                }

                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Создать приглашение",
                    enabled = inviteUser.isNotBlank() && state.busyMessage == null,
                    onClick = {
                        if (invitePresetDevice.isNotBlank()) {
                            actions.onReconnectDevice(inviteUser.trim(), invitePresetDevice)
                        } else {
                            actions.onCreateInvite(inviteUser.trim(), "device")
                        }
                    }
                )
                state.generatedInviteUri?.let { uri ->
                    Spacer(Modifier.height(16.dp))
                    PanelContainer(inSheet = true) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text("Приглашение готово", color = WtOkMint, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            InviteQrImage(
                                uri = uri,
                                modifier = Modifier.align(Alignment.CenterHorizontally)
                            )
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
                            if (!core.hasLocalCa) {
                                Text(
                                    "После ввода приглашения на новом устройстве одобрите заявку в разделе «Приглашения» (потребуется ключ подписи CA).",
                                    color = WtWarnAmber,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                WireTireGhostButton(
                    text = "Назад",
                    onClick = { activeSheet = previousSheet ?: OwnerSheet.INVITES }
                )
            }
        }

        OwnerSheet.IMPORT_CA -> {
            var passphrase by remember { mutableStateOf("") }
            val rawText = state.stagedCaBackupContent
            val looksEncryptedJson = rawText.trimStart().startsWith("{")

            WireTireBottomSheet(
                title = "Импорт ключа подписи CA",
                onDismiss = { activeSheet = null }
            ) {
                Text(
                    "Импортируйте зашифрованную резервную копию CA (`wiretire ca backup export`) или PEM-ключ `ca.key`, чтобы одобрять новые устройства прямо с телефона. Ключ шифруется в Android Keystore и никогда не передаётся в сеть.",
                    color = WtTextSecondary,
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp
                )
                Spacer(Modifier.height(14.dp))
                WireTireGhostButton(
                    text = "Выбрать файл резервной копии CA",
                    onClick = actions.onRequestImportCaFile
                )
                Spacer(Modifier.height(12.dp))
                SectionLabel("Содержимое резервной копии или PEM-ключа")
                OutlinedTextField(
                    value = rawText,
                    onValueChange = actions.onUpdateStagedCaContent,
                    minLines = 3,
                    maxLines = 5,
                    placeholder = { Text("JSON резервной копии CA или PEM-ключ ca.key", color = WtTextFaint) },
                    shape = RoundedCornerShape(15.dp),
                    colors = wireTireFieldColors(inSheet = true),
                    modifier = Modifier.fillMaxWidth()
                )
                if (looksEncryptedJson || rawText.isBlank()) {
                    Spacer(Modifier.height(12.dp))
                    SectionLabel("Пароль резервной копии CA")
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        placeholder = { Text("Пароль от wiretire ca backup export", color = WtTextFaint) },
                        shape = RoundedCornerShape(15.dp),
                        colors = wireTireFieldColors(inSheet = true),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Spacer(Modifier.height(16.dp))
                WireTirePrimaryButton(
                    text = "Импортировать в Android Keystore",
                    enabled = rawText.isNotBlank() &&
                        (!looksEncryptedJson || passphrase.length >= 8) &&
                        state.busyMessage == null,
                    onClick = {
                        actions.onImportCaKey(rawText, passphrase)
                        activeSheet = previousSheet ?: OwnerSheet.INVITES
                    }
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
                        subtitle = "Только назначенные маршруты (настраивается в разделе «Пользователи»)",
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
                if (core.controlLastError.isNotBlank()) {
                    KeyValueRow("Последняя ошибка", core.controlLastError, valueColor = WtWarnAmber)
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

    pendingDeleteDevice?.let { dev ->
        AlertDialog(
            onDismissRequest = { pendingDeleteDevice = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Удалить запись об устройстве?") },
            text = {
                Text("Отозванное устройство «${dev.deviceId}» (${dev.userId}) будет окончательно удалено из списка устройств.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDeleteDevice = null
                        actions.onDeleteDevice(dev.deviceId)
                    }
                ) {
                    Text("Удалить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteDevice = null }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }

    if (confirmRemoveCa) {
        AlertDialog(
            onDismissRequest = { confirmRemoveCa = false },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Удалить ключ подписи CA с телефона?") },
            text = {
                Text("Локальная копия ключа подписи CA будет удалена из Android Keystore на этом телефоне. Текущий профиль устройства и VPN продолжат работать.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmRemoveCa = false
                        actions.onRemoveLocalCa()
                    }
                ) {
                    Text("Удалить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemoveCa = false }) {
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
    val clipboard = LocalClipboardManager.current
    var confirmReset by remember { mutableStateOf(false) }
    var showVpnLogs by remember { mutableStateOf(false) }
    var editingEndpoint by remember { mutableStateOf(false) }
    var customEndpoint by remember(core.endpoint) { mutableStateOf(core.endpoint) }
    var editingUpdateSource by remember { mutableStateOf(false) }
    var customUpdateSource by remember(state.update.sourceUrl) { mutableStateOf(state.update.sourceUrl) }

    val knownEndpoints = remember(core.nodes) {
        val list = mutableListOf<Pair<String, String>>()
        for (n in core.nodes) {
            if (!n.canController && n.endpoints.isEmpty()) continue
            for (ep in n.endpoints) {
                if (ep.isNotBlank() && list.none { it.second == ep }) {
                    list.add(n.label.ifBlank { n.nodeId } to ep)
                }
            }
        }
        list
    }

    WireTireBottomSheet(title = "Устройство", onDismiss = onDismiss) {
        KeyValueRow("Устройство", core.deviceId.ifBlank { "—" })
        KeyValueRow("Роль", if (core.role == "owner") "Владелец" else "Пользователь")
        KeyValueRow("Пользователь", core.userId.ifBlank { "—" })
        KeyValueRow("Сеть", core.networkId.ifBlank { "—" })
        KeyValueRow("Точка входа", core.endpoint.ifBlank { "—" })
        KeyValueRow("Хранилище ключей", if (state.keystoreBacked) "Android Keystore" else "Локальное")
        KeyValueRow("Версия приложения", "v${state.update.currentVersion}")
        if (state.update.available && state.update.latestVersion.isNotBlank()) {
            KeyValueRow("Доступно обновление", "v${state.update.latestVersion}", valueColor = WtOkMint)
        }
        if (state.lastSyncAt.isNotBlank()) {
            KeyValueRow("Обновлено", state.lastSyncAt)
        }

        Spacer(Modifier.height(14.dp))
        if (!editingEndpoint) {
            WireTireGhostButton(
                text = "Сменить точку входа",
                onClick = { editingEndpoint = true }
            )
        } else {
            SectionLabel("Точка входа управления (доступная без VPN)")
            if (knownEndpoints.isNotEmpty()) {
                PanelContainer(inSheet = true) {
                    knownEndpoints.forEachIndexed { idx, (label, ep) ->
                        if (idx > 0) PanelDivider()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 50.dp)
                                .clickable { customEndpoint = ep }
                                .padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            RadioButton(
                                selected = customEndpoint.trim() == ep,
                                onClick = null,
                                colors = RadioButtonDefaults.colors(
                                    selectedColor = WtAccent,
                                    unselectedColor = WtTextSecondary
                                )
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(label, color = WtTextPrimary, fontSize = 14.sp)
                                Text(ep, color = WtTextSecondary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
            }
            OutlinedTextField(
                value = customEndpoint,
                onValueChange = { customEndpoint = it },
                singleLine = true,
                placeholder = { Text("host:7443", color = WtTextFaint) },
                shape = RoundedCornerShape(15.dp),
                colors = wireTireFieldColors(inSheet = true),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                WireTireGhostButton(
                    text = "Отмена",
                    modifier = Modifier.weight(1f),
                    onClick = {
                        customEndpoint = core.endpoint
                        editingEndpoint = false
                    }
                )
                WireTirePrimaryButton(
                    text = "Применить",
                    modifier = Modifier.weight(1f),
                    enabled = customEndpoint.isNotBlank() && state.busyMessage == null,
                    onClick = {
                        actions.onSetControlEndpoint(customEndpoint.trim())
                        editingEndpoint = false
                    }
                )
            }
        }

        Spacer(Modifier.height(10.dp))
        PanelContainer(inSheet = true) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 58.dp)
                    .clickable { actions.onSetAutoReconnectOnBoot(!state.autoReconnectOnBoot) }
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Автоподключение после загрузки",
                        color = WtTextPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = "Запускать маршрут по умолчанию с ОС, если был активен",
                        color = WtTextSecondary,
                        fontSize = 12.5.sp
                    )
                }
                WireTireSwitch(
                    checked = state.autoReconnectOnBoot,
                    onCheckedChange = { actions.onSetAutoReconnectOnBoot(!state.autoReconnectOnBoot) },
                    routeLabel = "Автоподключение после загрузки",
                    enabled = true
                )
            }
        }

        Spacer(Modifier.height(10.dp))
        if (state.update.available && state.update.downloadUrl.isNotBlank()) {
            WireTirePrimaryButton(
                text = "Скачать обновление v${state.update.latestVersion}",
                onClick = actions.onOpenUpdateDownload
            )
            if (state.update.sha256.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "SHA-256: ${state.update.sha256}",
                    color = WtTextSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(10.dp))
        }

        if (!editingUpdateSource) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                WireTireGhostButton(
                    text = if (state.update.checking) "Проверка…" else "Проверить обновления",
                    modifier = Modifier.weight(1f),
                    onClick = actions.onCheckUpdates
                )
                WireTireGhostButton(
                    text = if (state.update.isCustomSource) "Источник (свой)" else "Источник обновлений",
                    modifier = Modifier.weight(1f),
                    onClick = { editingUpdateSource = true }
                )
            }
        } else {
            SectionLabel("Источник обновлений (release.json)")
            OutlinedTextField(
                value = customUpdateSource,
                onValueChange = { customUpdateSource = it },
                singleLine = true,
                placeholder = { Text(state.update.defaultSourceUrl, color = WtTextFaint) },
                shape = RoundedCornerShape(15.dp),
                colors = wireTireFieldColors(inSheet = true),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                WireTireGhostButton(
                    text = "Отмена",
                    modifier = Modifier.weight(1f),
                    onClick = {
                        customUpdateSource = state.update.sourceUrl
                        editingUpdateSource = false
                    }
                )
                if (state.update.isCustomSource) {
                    WireTireGhostButton(
                        text = "По умолчанию",
                        modifier = Modifier.weight(1f),
                        onClick = {
                            customUpdateSource = state.update.defaultSourceUrl
                            actions.onSetUpdateSourceUrl("")
                            editingUpdateSource = false
                        }
                    )
                }
                WireTirePrimaryButton(
                    text = "Сохранить",
                    modifier = Modifier.weight(1f),
                    enabled = customUpdateSource.isNotBlank() && !state.update.checking,
                    onClick = {
                        actions.onSetUpdateSourceUrl(customUpdateSource.trim())
                        editingUpdateSource = false
                    }
                )
            }
        }

        Spacer(Modifier.height(10.dp))
        KeyValueRow(
            "Фоновый режим",
            if (state.batteryOptimizationIgnored) "Без ограничений" else "Ограничен (Doze)",
            valueColor = if (state.batteryOptimizationIgnored) WtOkMint else WtWarnAmber
        )
        if (!state.batteryOptimizationIgnored) {
            Spacer(Modifier.height(8.dp))
            WireTirePrimaryButton(
                text = "Разрешить работу VPN в фоне",
                onClick = actions.onRequestIgnoreBatteryOptimizations
            )
        }

        Spacer(Modifier.height(10.dp))
        WireTireGhostButton(
            text = if (showVpnLogs) "Скрыть журнал VPN (${core.recentLogs.size})" else "Журнал VPN (${core.recentLogs.size})",
            onClick = { showVpnLogs = !showVpnLogs }
        )
        if (showVpnLogs) {
            Spacer(Modifier.height(8.dp))
            PanelContainer(inSheet = true) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (core.recentLogs.isEmpty()) {
                        Text(
                            text = "Событий туннеля пока нет.",
                            color = WtTextSecondary,
                            fontSize = 12.5.sp
                        )
                    } else {
                        val logText = remember(core.recentLogs) {
                            core.recentLogs.takeLast(40).joinToString("\n")
                        }
                        Text(
                            text = logText,
                            color = WtTextSecondary,
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            fontFamily = FontFamily.Monospace
                        )
                        WireTireGhostButton(
                            text = "Скопировать журнал",
                            onClick = {
                                clipboard.setText(AnnotatedString(core.recentLogs.joinToString("\n")))
                                actions.onShowToast("Журнал VPN скопирован")
                            }
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(10.dp))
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
