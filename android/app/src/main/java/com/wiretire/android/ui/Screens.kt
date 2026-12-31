package com.wiretire.android.ui

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wiretire.android.bridge.RouteItem
import kotlinx.coroutines.delay

/**
 * Callback surface decoupling Compose UI from [WireTireController] so UI screens are directly
 * testable with deterministic states while production code uses only real service data.
 */
data class WireTireUiActions(
    val onSelectTab: (AppTab) -> Unit = {},
    val onOpenOwnerScreen: () -> Unit = {},
    val onCloseOwnerScreen: () -> Unit = {},
    val onRefresh: () -> Unit = {},
    val onConnectRoute: (routeId: String, revision: Long) -> Unit = { _, _ -> },
    val onDisconnectRoute: (routeId: String) -> Unit = {},
    val onCheckRoute: (routeId: String, revision: Long) -> Unit = { _, _ -> },
    val onDismissRouteCheck: () -> Unit = {},
    val onNewDraft: () -> Unit = {},
    val onLoadRouteInEditor: (routeId: String) -> Unit = {},
    val onUpdateDraft: ((RouteDraft) -> RouteDraft) -> Unit = {},
    val onSaveDraft: ((() -> Unit)?) -> Unit = {},
    val onDeleteRoute: (routeId: String) -> Unit = {},
    val onDismissApplyPrompt: () -> Unit = {},
    val onSetStagedMode: (com.wiretire.android.policy.AppPolicyMode) -> Unit = {},
    val onToggleStagedPackage: (String) -> Unit = {},
    val onApplyStagedPolicy: () -> Unit = {},
    val onExportAppPolicy: () -> Unit = {},
    val onImportAppPolicy: () -> Unit = {},
    val onConfirmImportPolicy: (replaceExisting: Boolean) -> Unit = {},
    val onDismissPendingImport: () -> Unit = {},
    val onPreviewInvite: (String) -> Unit = {},
    val onClearInvitePreview: () -> Unit = {},
    val onSubmitEnrollment: (uri: String, deviceId: String) -> Unit = { _, _ -> },
    val onCheckEnrollmentApproval: () -> Unit = {},
    val onCreateUser: (userId: String, role: String, routeIds: List<String>) -> Unit = { _, _, _ -> },
    val onSetUserEnabled: (userId: String, role: String, enabled: Boolean) -> Unit = { _, _, _ -> },
    val onSetUserRouteGrant: (userId: String, routeId: String, granted: Boolean) -> Unit = { _, _, _ -> },
    val onCreateInvite: (userId: String, kind: String) -> Unit = { _, _ -> },
    val onCreateInviteWithEndpoint: (userId: String, kind: String, endpointOverride: String) -> Unit = { _, _, _ -> },
    val onReconnectDevice: (userId: String, deviceId: String) -> Unit = { _, _ -> },
    val onReconnectDeviceWithEndpoint: (userId: String, deviceId: String, endpointOverride: String) -> Unit = { _, _, _ -> },
    val onClearGeneratedInvite: () -> Unit = {},
    val onRequestImportCaFile: () -> Unit = {},
    val onUpdateStagedCaContent: (String) -> Unit = {},
    val onImportCaKey: (rawContent: String, passphrase: String) -> Unit = { _, _ -> },
    val onRemoveLocalCa: () -> Unit = {},
    val onSetControlEndpoint: (String) -> Unit = {},
    val onSetDefaultRoute: (String) -> Unit = {},
    val onSetAutoReconnectOnBoot: (Boolean) -> Unit = {},
    val onApproveEnrollment: (enrollmentId: String, fingerprint: String) -> Unit = { _, _ -> },
    val onRevokeDevice: (deviceId: String) -> Unit = {},
    val onDeleteDevice: (deviceId: String) -> Unit = {},
    val onResetProfile: () -> Unit = {},
    val onCheckUpdates: () -> Unit = {},
    val onPostponeUpdate: (Boolean) -> Unit = {},
    val onSetUpdateSourceUrl: (String) -> Unit = {},
    val onOpenUpdateDownload: () -> Unit = {},
    val onRequestIgnoreBatteryOptimizations: () -> Unit = {},
    val onClearBanners: () -> Unit = {},
    val onClearToast: () -> Unit = {},
    val onShowToast: (String) -> Unit = {}
)

@Composable
fun WireTireApp(
    controller: WireTireController,
    onRequestConnect: (routeId: String, revision: Long) -> Unit,
    onExportAppPolicy: () -> Unit = {},
    onImportAppPolicy: () -> Unit = {},
    onImportCaBackupFile: () -> Unit = {},
    onRequestIgnoreBatteryOptimizations: () -> Unit = {}
) {
    val state by controller.ui.collectAsState()
    val actions = remember(controller, onRequestConnect, onExportAppPolicy, onImportAppPolicy, onImportCaBackupFile, onRequestIgnoreBatteryOptimizations) {
        WireTireUiActions(
            onSelectTab = controller::selectTab,
            onOpenOwnerScreen = controller::openOwnerScreen,
            onCloseOwnerScreen = controller::closeOwnerScreen,
            onRefresh = controller::refreshAll,
            onConnectRoute = { routeId, rev ->
                if (controller.beginConnectRequest(routeId)) {
                    onRequestConnect(routeId, rev)
                }
            },
            onDisconnectRoute = { routeId -> controller.disconnect(routeId) },
            onCheckRoute = controller::checkRoute,
            onDismissRouteCheck = controller::dismissRouteCheck,
            onNewDraft = controller::openEditorNew,
            onLoadRouteInEditor = controller::openEditorFor,
            onUpdateDraft = controller::updateDraft,
            onSaveDraft = controller::saveCurrentDraft,
            onDeleteRoute = controller::deleteRoute,
            onDismissApplyPrompt = controller::dismissApplyPrompt,
            onSetStagedMode = controller::setStagedMode,
            onToggleStagedPackage = controller::toggleStagedPackage,
            onApplyStagedPolicy = controller::applyStagedPolicy,
            onExportAppPolicy = onExportAppPolicy,
            onImportAppPolicy = onImportAppPolicy,
            onConfirmImportPolicy = controller::confirmImportPolicy,
            onDismissPendingImport = controller::dismissPendingImport,
            onPreviewInvite = controller::previewInvite,
            onClearInvitePreview = controller::clearInvitePreview,
            onSubmitEnrollment = controller::submitEnrollment,
            onCheckEnrollmentApproval = controller::checkEnrollmentApproval,
            onCreateUser = controller::createUser,
            onSetUserEnabled = controller::setUserEnabled,
            onSetUserRouteGrant = controller::setUserRouteGrant,
            onCreateInvite = { uid, kind -> controller.createInvite(uid, kind, "") },
            onCreateInviteWithEndpoint = { uid, kind, ep -> controller.createInvite(uid, kind, ep) },
            onReconnectDevice = { uid, devId -> controller.createInvite(uid, "device", "", devId) },
            onReconnectDeviceWithEndpoint = { uid, devId, ep -> controller.createInvite(uid, "device", ep, devId) },
            onClearGeneratedInvite = controller::clearGeneratedInvite,
            onRequestImportCaFile = onImportCaBackupFile,
            onUpdateStagedCaContent = controller::updateStagedCaBackupContent,
            onImportCaKey = controller::importCaKey,
            onRemoveLocalCa = controller::removeLocalCaKey,
            onSetControlEndpoint = controller::setControlEndpoint,
            onSetDefaultRoute = controller::setDefaultRoute,
            onSetAutoReconnectOnBoot = controller::setAutoReconnectOnBoot,
            onApproveEnrollment = controller::approveEnrollment,
            onRevokeDevice = controller::revokeDevice,
            onDeleteDevice = controller::deleteDevice,
            onResetProfile = controller::resetNetworkProfile,
            onCheckUpdates = { controller.checkForUpdates(manual = true) },
            onPostponeUpdate = controller::setUpdatePostponed,
            onSetUpdateSourceUrl = controller::setUpdateSourceUrl,
            onOpenUpdateDownload = controller::openUpdateDownloadInBrowser,
            onRequestIgnoreBatteryOptimizations = onRequestIgnoreBatteryOptimizations,
            onClearBanners = controller::clearBanners,
            onClearToast = controller::clearToast,
            onShowToast = controller::showToast
        )
    }

    WireTireContent(state = state, actions = actions)
}

@Composable
fun WireTireContent(
    state: UiState,
    actions: WireTireUiActions
) {
    // Auto-dismiss transient toast
    LaunchedEffect(state.toastMessage) {
        if (state.toastMessage != null) {
            delay(2400L)
            actions.onClearToast()
        }
    }

    MaterialTheme(colorScheme = WireTireColorScheme) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = WtBgDark
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                when {
                    !state.core.enrolled -> {
                        EnrollmentScreen(state = state, actions = actions)
                    }
                    state.ownerScreenOpen && state.isOwner -> {
                        OwnerNetworkScreen(state = state, actions = actions)
                    }
                    else -> {
                        MainTabbedScaffold(state = state, actions = actions)
                    }
                }

                // Busy progress bar at top when a background RPC is running
                if (state.busyMessage != null) {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .statusBarsPadding()
                            .align(Alignment.TopCenter),
                        color = WtAccent,
                        trackColor = WtBgDark
                    )
                }

                // Floating bottom update banner ("Доступно обновление" + галка "Отложить" + кнопка "Скачать")
                val hasBottomNav = state.core.enrolled && !state.ownerScreenOpen && !state.isRevoked
                if (state.update.showBanner && state.update.latestVersion.isNotBlank()) {
                    UpdateAvailableBottomBar(
                        update = state.update,
                        onPostpone = { actions.onPostponeUpdate(true) },
                        onDownload = actions.onOpenUpdateDownload,
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .navigationBarsPadding()
                            .padding(
                                start = 12.dp,
                                end = 12.dp,
                                bottom = if (hasBottomNav) 78.dp else 14.dp
                            )
                    )
                }

                // Floating toast pill above bottom navigation
                state.toastMessage?.let { msg ->
                    val extraUpdatePad = if (state.update.showBanner) 78.dp else 0.dp
                    FloatingToastBanner(
                        message = msg,
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .navigationBarsPadding()
                            .padding(bottom = (if (hasBottomNav) 84.dp else 20.dp) + extraUpdatePad)
                    )
                }
            }
        }
    }
}

@Composable
private fun MainTabbedScaffold(
    state: UiState,
    actions: WireTireUiActions
) {
    val visibleTabs = remember(state.canCreateRoutes, state.isRevoked) {
        if (state.isRevoked) {
            emptyList()
        } else if (state.canCreateRoutes) {
            listOf(AppTab.ROUTES, AppTab.EDITOR, AppTab.DEVICES, AppTab.APPS)
        } else {
            listOf(AppTab.ROUTES, AppTab.DEVICES, AppTab.APPS)
        }
    }

    val effectiveTab = if (state.activeTab in visibleTabs) state.activeTab else AppTab.ROUTES

    // Pressing Back from non-home tab returns to Маршруты
    BackHandler(enabled = effectiveTab != AppTab.ROUTES) {
        actions.onSelectTab(AppTab.ROUTES)
    }

    Scaffold(
        containerColor = WtBgDark,
        bottomBar = {
            if (visibleTabs.isNotEmpty()) {
                WireTireBottomNavBar(
                    tabs = visibleTabs,
                    selected = effectiveTab,
                    onSelect = actions.onSelectTab
                )
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (state.bannerError != null) {
                NoticeBanner(
                    text = state.bannerError,
                    icon = Icons.Outlined.ErrorOutline,
                    isError = true,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                    onDismiss = actions.onClearBanners
                )
            }

            Box(modifier = Modifier.weight(1f)) {
                when (effectiveTab) {
                    AppTab.ROUTES -> RoutesScreen(state = state, actions = actions)
                    AppTab.EDITOR -> RouteEditorScreen(state = state, actions = actions)
                    AppTab.DEVICES -> MyDevicesScreen(state = state, actions = actions)
                    AppTab.APPS -> AppsScreen(state = state, actions = actions)
                }
            }
        }
    }
}

@Composable
private fun WireTireBottomNavBar(
    tabs: List<AppTab>,
    selected: AppTab,
    onSelect: (AppTab) -> Unit
) {
    Surface(
        color = WtNavBar,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .heightIn(min = 70.dp)
                .padding(horizontal = 4.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            tabs.forEach { tab ->
                val isSelected = tab == selected
                val icon = when (tab) {
                    AppTab.ROUTES -> Icons.Outlined.Route
                    AppTab.EDITOR -> Icons.Outlined.Edit
                    AppTab.DEVICES -> Icons.Outlined.Smartphone
                    AppTab.APPS -> Icons.Outlined.GridView
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 56.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .clickable { onSelect(tab) }
                        .padding(vertical = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .width(56.dp)
                            .height(32.dp)
                            .clip(RoundedCornerShape(24.dp))
                            .background(if (isSelected) WtNavPill else Color.Transparent),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = icon,
                            contentDescription = null,
                            tint = if (isSelected) WtAccent else WtTextSecondary,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Text(
                        text = tab.titleRu,
                        color = if (isSelected) WtAccent else WtTextSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

// =========================================================================
// 1. FIRST LAUNCH / ENROLLMENT SCREEN (Two-step flow per Section 4)
// =========================================================================

@Composable
private fun EnrollmentScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    var inviteInput by remember { mutableStateOf(state.stagedInviteUri) }
    var showQrScanner by remember { mutableStateOf(false) }
    var deviceIdInput by remember {
        val rawModel = Build.MODEL?.lowercase()?.replace(Regex("[^a-z0-9]+"), "-")?.trim('-').orEmpty()
        mutableStateOf(if (rawModel.isNotBlank()) "android-$rawModel" else "android-device")
    }
    var fingerprintConfirmed by remember { mutableStateOf(false) }

    LaunchedEffect(state.stagedInviteUri) {
        if (state.stagedInviteUri.isNotBlank()) {
            inviteInput = state.stagedInviteUri
        }
    }

    // Reset explicit confirmation whenever preview disappears or changes
    LaunchedEffect(state.invitePreview?.inviteId, state.invitePreview?.serverFingerprint) {
        fingerprintConfirmed = false
    }

    LaunchedEffect(state.invitePreview?.inviteId, state.invitePreview?.targetDeviceId) {
        val presetDev = state.invitePreview?.targetDeviceId?.trim().orEmpty()
        if (presetDev.isNotEmpty()) {
            deviceIdInput = presetDev
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Подключение устройства",
            color = WtTextPrimary,
            fontSize = 26.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp)
        )

        if (state.bannerError != null) {
            NoticeBanner(
                text = state.bannerError,
                icon = Icons.Outlined.ErrorOutline,
                isError = true,
                onDismiss = actions.onClearBanners
            )
        }

        // Pending approval card if enrollment already submitted
        val pending = state.core.pendingEnrollment
        if (pending != null) {
            PanelContainer {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Ожидается одобрение владельцем",
                        color = WtWarnAmber,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    KeyValueRow("Заявка", pending.enrollmentId)
                    KeyValueRow("Сеть", pending.networkId)
                    KeyValueRow("Вход", pending.endpoint)
                    KeyValueRow("Устройство", pending.deviceId)
                    Text(
                        "Отпечаток ключа устройства (SHA-256):",
                        color = WtTextSecondary,
                        fontSize = 12.sp
                    )
                    Text(
                        pending.publicKeyFingerprint,
                        color = WtAccent,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(Modifier.height(6.dp))
                    WireTirePrimaryButton(
                        text = "Проверить одобрение",
                        enabled = state.busyMessage == null,
                        onClick = actions.onCheckEnrollmentApproval
                    )
                }
            }
        }

        val preview = state.invitePreview
        if (preview == null) {
            // STEP 1: QR scan OR Invite text input + "Проверить"
            Text(
                text = "Отсканируйте QR-код приглашения с экрана компьютера или вставьте код вручную.",
                color = WtTextSecondary,
                fontSize = 14.sp,
                lineHeight = 20.sp,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
            WireTireGhostButton(
                text = "Сканировать QR-код",
                enabled = state.busyMessage == null,
                onClick = { showQrScanner = true }
            )
            SectionLabel("Или код приглашения")
            OutlinedTextField(
                value = inviteInput,
                onValueChange = {
                    inviteInput = it
                    fingerprintConfirmed = false
                },
                placeholder = { Text("wiretire-invite://…", color = WtTextFaint) },
                minLines = 3,
                maxLines = 5,
                shape = RoundedCornerShape(15.dp),
                colors = wireTireFieldColors(inSheet = false),
                modifier = Modifier.fillMaxWidth()
            )
            WireTirePrimaryButton(
                text = "Проверить",
                enabled = inviteInput.isNotBlank() && state.busyMessage == null,
                onClick = { actions.onPreviewInvite(inviteInput) }
            )
        } else {
            // STEP 2: Hide long invite token; show network verification, full fingerprint, explicit confirm & device name
            PanelContainer {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            "Сверка параметров сети",
                            color = WtAccent,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        TextButton(
                            onClick = {
                                fingerprintConfirmed = false
                                actions.onClearInvitePreview()
                            },
                            modifier = Modifier.heightIn(min = 48.dp)
                        ) {
                            Text("Заменить", color = WtTextSecondary, fontSize = 14.sp)
                        }
                    }

                    KeyValueRow("Сеть", preview.networkId)
                    KeyValueRow("Пользователь", preview.targetUserId.ifBlank { "—" })
                    if (preview.targetDeviceId.isNotBlank()) {
                        KeyValueRow("Переподключение", preview.targetDeviceId, valueColor = WtAccent)
                    }
                    val epLabel = if (preview.endpoints.size > 1) {
                        "${preview.endpoint} (+${preview.endpoints.size - 1})"
                    } else {
                        preview.endpoint
                    }
                    KeyValueRow("Точка входа", epLabel)
                    KeyValueRow(
                        "Действует до",
                        preview.expiresAt,
                        valueColor = if (preview.expired) WtErrCoral else WtTextPrimary
                    )
                    if (preview.expired) {
                        Text(
                            "Срок действия приглашения истёк. Запросите новое у владельца.",
                            color = WtErrCoral,
                            fontSize = 13.sp
                        )
                    }

                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Полный отпечаток сервера (SHA-256):",
                        color = WtTextSecondary,
                        fontSize = 12.5.sp
                    )
                    Surface(
                        color = WtInset,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = preview.serverFingerprint,
                            color = WtOkMint,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(12.dp)
                        )
                    }

                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { fingerprintConfirmed = !fingerprintConfirmed }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Checkbox(
                            checked = fingerprintConfirmed,
                            onCheckedChange = null,
                            colors = CheckboxDefaults.colors(
                                checkedColor = WtAccent,
                                uncheckedColor = WtTextSecondary,
                                checkmarkColor = WtOnAccent
                            )
                        )
                        Text(
                            text = "Подтверждаю отпечаток сервера этой сети",
                            color = WtTextPrimary,
                            fontSize = 14.sp
                        )
                    }
                }
            }

            SectionLabel("Имя устройства")
            OutlinedTextField(
                value = deviceIdInput,
                onValueChange = { deviceIdInput = it },
                singleLine = true,
                placeholder = { Text("android-1", color = WtTextFaint) },
                shape = RoundedCornerShape(15.dp),
                colors = wireTireFieldColors(inSheet = false),
                modifier = Modifier.fillMaxWidth()
            )

            WireTirePrimaryButton(
                text = "Зарегистрировать устройство",
                enabled = fingerprintConfirmed &&
                    !preview.expired &&
                    deviceIdInput.isNotBlank() &&
                    state.busyMessage == null,
                onClick = { actions.onSubmitEnrollment(inviteInput, deviceIdInput) }
            )
        }

        // Pre-enrollment version & custom update source card (useful for fork builds before joining a network)
        EnrollmentUpdateSettingsSection(state = state, actions = actions)
        if (state.update.showBanner) {
            Spacer(Modifier.height(78.dp))
        }
    }

    if (showQrScanner) {
        QrScannerDialog(
            onScanned = { scannedUri ->
                showQrScanner = false
                inviteInput = scannedUri
                fingerprintConfirmed = false
                actions.onPreviewInvite(scannedUri)
            },
            onDismiss = { showQrScanner = false }
        )
    }
}

@Composable
private fun UpdateAvailableBottomBar(
    update: com.wiretire.android.update.UpdateStatusState,
    onPostpone: () -> Unit,
    onDownload: () -> Unit,
    modifier: Modifier = Modifier
) {
    var checked by remember(update.latestVersion) { mutableStateOf(false) }
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, WtOkMint.copy(alpha = 0.45f), RoundedCornerShape(18.dp)),
        shape = RoundedCornerShape(18.dp),
        color = WtPanel,
        shadowElevation = 8.dp
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Доступно обновление v${update.latestVersion}",
                    color = WtTextPrimary,
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val sub = buildString {
                    if (update.filename.isNotBlank()) append(update.filename)
                    if (update.sha256.length >= 10) {
                        if (isNotEmpty()) append(" · ")
                        append("sha256: ").append(update.sha256.take(10)).append("…")
                    }
                }
                if (sub.isNotBlank()) {
                    Text(
                        text = sub,
                        color = WtTextSecondary,
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .clickable {
                        checked = true
                        onPostpone()
                    }
                    .padding(horizontal = 4.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Checkbox(
                    checked = checked,
                    onCheckedChange = { isOn ->
                        checked = isOn
                        if (isOn) onPostpone()
                    },
                    colors = CheckboxDefaults.colors(
                        checkedColor = WtAccent,
                        uncheckedColor = WtTextSecondary,
                        checkmarkColor = WtOnAccent
                    ),
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.width(4.dp))
                Text(
                    text = "Отложить",
                    color = WtTextSecondary,
                    fontSize = 12.5.sp
                )
            }

            Button(
                onClick = onDownload,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = WtOkMint,
                    contentColor = WtOnAccent
                )
            ) {
                Text("Скачать", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun EnrollmentUpdateSettingsSection(
    state: UiState,
    actions: WireTireUiActions
) {
    var expanded by remember { mutableStateOf(false) }
    var srcInput by remember(state.update.sourceUrl) { mutableStateOf(state.update.sourceUrl) }

    Spacer(Modifier.height(4.dp))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable { expanded = !expanded }
            .padding(horizontal = 6.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = "Версия v${state.update.currentVersion} · Обновления",
            color = WtTextSecondary,
            fontSize = 12.5.sp
        )
        Text(
            text = if (expanded) "Скрыть" else "Настроить",
            color = WtAccent,
            fontSize = 12.5.sp
        )
    }

    if (expanded) {
        PanelContainer {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Источник обновлений (release.json)",
                    color = WtTextSecondary,
                    fontSize = 12.5.sp
                )
                OutlinedTextField(
                    value = srcInput,
                    onValueChange = { srcInput = it },
                    singleLine = true,
                    placeholder = { Text(state.update.defaultSourceUrl, color = WtTextFaint) },
                    shape = RoundedCornerShape(14.dp),
                    colors = wireTireFieldColors(inSheet = false),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (state.update.isCustomSource) {
                        WireTireGhostButton(
                            text = "Сбросить",
                            modifier = Modifier.weight(1f),
                            onClick = {
                                srcInput = state.update.defaultSourceUrl
                                actions.onSetUpdateSourceUrl("")
                            }
                        )
                    }
                    WireTireGhostButton(
                        text = if (state.update.checking) "Проверка…" else "Проверить",
                        modifier = Modifier.weight(1f),
                        onClick = actions.onCheckUpdates
                    )
                    WireTirePrimaryButton(
                        text = "Сохранить",
                        modifier = Modifier.weight(1f),
                        enabled = srcInput.isNotBlank() && !state.update.checking,
                        onClick = { actions.onSetUpdateSourceUrl(srcInput.trim()) }
                    )
                }
            }
        }
    }
}

// =========================================================================
// 2. ROUTES SCREEN (Main Screen per Section 1 & Section 5)
// =========================================================================

private enum class RouteSheetMode {
    OVERVIEW,
    CHECK,
    TECH
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RoutesScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val core = state.core
    val vpn = state.vpn
    val nodesById = remember(core.nodes) { core.nodes.associateBy { it.nodeId } }

    var menuExpanded by remember { mutableStateOf(false) }
    var deviceSheetOpen by remember { mutableStateOf(false) }
    var infoRouteId by remember { mutableStateOf<String?>(null) }
    var infoSheetMode by remember { mutableStateOf(RouteSheetMode.OVERVIEW) }

    // If user tries to edit a route while editor has unsaved changes, confirm before replacing draft
    var pendingEditRouteId by remember { mutableStateOf<String?>(null) }
    var pendingDeleteRoute by remember { mutableStateOf<RouteItem?>(null) }

    // Default route separation + long-press drag & drop state
    val defaultRoute = remember(core.routes, state.defaultRouteId) {
        if (state.defaultRouteId.isBlank()) null
        else core.routes.firstOrNull { it.routeId == state.defaultRouteId }
    }
    val regularRoutes = remember(core.routes, defaultRoute?.routeId) {
        if (defaultRoute == null) core.routes
        else core.routes.filter { it.routeId != defaultRoute.routeId }
    }

    val haptics = LocalHapticFeedback.current
    val density = LocalDensity.current
    var draggingRoute by remember { mutableStateOf<RouteItem?>(null) }
    var dragPointerInRoot by remember { mutableStateOf(Offset.Zero) }
    var listTopInRoot by remember { mutableFloatStateOf(0f) }
    var defaultCardBottomInRoot by remember { mutableFloatStateOf(0f) }

    val dropZoneHeightPx = with(density) { 108.dp.toPx() }
    val topDropThresholdY = if (defaultRoute != null && defaultCardBottomInRoot > listTopInRoot) {
        defaultCardBottomInRoot + with(density) { 18.dp.toPx() }
    } else {
        listTopInRoot + dropZoneHeightPx
    }
    val isDraggingNonDefault = draggingRoute != null && draggingRoute?.routeId != defaultRoute?.routeId
    val isDraggingDefault = draggingRoute != null && draggingRoute?.routeId == defaultRoute?.routeId
    val hoveringPromoteZone = isDraggingNonDefault && dragPointerInRoot.y <= topDropThresholdY
    val hoveringDemoteZone = isDraggingDefault && dragPointerInRoot.y > (topDropThresholdY + with(density) { 24.dp.toPx() })

    @Composable
    fun RenderSingleRouteRow(route: RouteItem) {
        val isActive = vpn.active && vpn.routeId == route.routeId
        val isDisconnecting = state.disconnectingRouteId == route.routeId
        val isConnecting = state.pendingConnectRouteId == route.routeId ||
            (vpn.connecting && vpn.connectingRouteId == route.routeId)
        val isPending = isConnecting || isDisconnecting
        val displayRev = if (isActive) vpn.revision else route.activeRevision
        val brokenHop = RouteEditorLogic.findBrokenHopForRoute(
            route = route,
            revision = displayRev,
            observations = core.observations,
            routeCheck = state.routeCheck
        )
        val activeTunnelFailing = isActive && (
            core.tunnel.state == "retrying" ||
                core.tunnel.lastErrorCode == "EXIT_UNREACHABLE"
            )
        val dispRevObj = route.revisions.firstOrNull { it.revision == displayRev } ?: route.activeOrLatest()
        val entryNodeId = dispRevObj?.let { it.relays.firstOrNull() ?: it.exitId }.orEmpty()
        val entryNodeBlocked = !isActive && entryNodeId.isNotEmpty() && (nodesById[entryNodeId]?.entryUnreachable == true)
        val isBroken = brokenHop != null || activeTunnelFailing || entryNodeBlocked
        val hasNewerPublished = isActive && route.activeRevision > vpn.revision

        val subLine: String? = when {
            state.disconnectingRouteId == route.routeId -> "Отключение…"
            isPending -> "Подключение…"
            brokenHop != null -> {
                val fromName = RouteEditorLogic.nodeDisplayName(brokenHop.from, nodesById)
                val toName = RouteEditorLogic.nodeDisplayName(brokenHop.to, nodesById)
                "Нет связи · $fromName → $toName"
            }
            activeTunnelFailing -> "Нет связи"
            entryNodeBlocked -> "Недоступна для входа · ${RouteEditorLogic.nodeDisplayName(entryNodeId, nodesById)}"
            hasNewerPublished -> "Есть изменения"
            else -> null
        }

        RouteListRow(
            route = route,
            isActive = isActive,
            isPending = isPending,
            isBroken = isBroken,
            isBeingDragged = draggingRoute?.routeId == route.routeId,
            subLine = subLine,
            toggleEnabled = when {
                isActive -> !state.isTunnelTransitioning
                state.isTunnelTransitioning -> false
                route.activeRevision <= 0 -> false
                else -> true
            },
            onOpenInfo = {
                infoRouteId = route.routeId
                infoSheetMode = RouteSheetMode.OVERVIEW
            },
            onToggle = {
                if (isActive) {
                    actions.onDisconnectRoute(route.routeId)
                } else {
                    actions.onConnectRoute(route.routeId, route.activeRevision)
                }
            },
            onLongPressDragStart = { startInRoot ->
                draggingRoute = route
                dragPointerInRoot = startInRoot
                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
            },
            onLongPressDragBy = { delta ->
                dragPointerInRoot += delta
            },
            onLongPressDragEnd = {
                val dragged = draggingRoute
                if (dragged != null) {
                    if (dragged.routeId != defaultRoute?.routeId && dragPointerInRoot.y <= topDropThresholdY) {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        actions.onSetDefaultRoute(dragged.routeId)
                    } else if (dragged.routeId == defaultRoute?.routeId &&
                        dragPointerInRoot.y > (topDropThresholdY + with(density) { 24.dp.toPx() })
                    ) {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        actions.onSetDefaultRoute("")
                    }
                }
                draggingRoute = null
            },
            onLongPressDragCancel = {
                draggingRoute = null
            }
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // Header: "Маршруты" + ⋮
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp)
                .padding(start = 20.dp, end = 8.dp, top = 6.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Маршруты",
                color = WtTextPrimary,
                fontSize = 27.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.5).sp
            )
            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.MoreVert,
                        contentDescription = "Меню",
                        tint = WtTextPrimary
                    )
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                    containerColor = WtMenuBg,
                    shape = RoundedCornerShape(16.dp)
                ) {
                    if (state.isOwner) {
                        DropdownMenuItem(
                            text = { Text("Управление сетью", color = WtTextPrimary, fontSize = 15.sp) },
                            leadingIcon = { Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = WtAccent) },
                            onClick = {
                                menuExpanded = false
                                actions.onOpenOwnerScreen()
                            }
                        )
                    }
                    DropdownMenuItem(
                        text = { Text("Устройство", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Outlined.Smartphone, contentDescription = null, tint = WtAccent) },
                        onClick = {
                            menuExpanded = false
                            deviceSheetOpen = true
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Обновить", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Default.Refresh, contentDescription = null, tint = WtTextSecondary) },
                        onClick = {
                            menuExpanded = false
                            actions.onRefresh()
                        }
                    )
                }
            }
        }

        // Pull-to-refresh list body
        PullToRefreshBox(
            isRefreshing = state.loading,
            onRefresh = actions.onRefresh,
            modifier = Modifier
                .weight(1f)
                .onGloballyPositioned { coords ->
                    listTopInRoot = coords.positionInRoot().y
                }
        ) {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                userScrollEnabled = draggingRoute == null,
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // PRIORITY 1: Confirmed access revocation (overrides prior diagnostics per Section 5)
                if (state.isRevoked) {
                    item(key = "revoked_view") {
                        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            NoticeBanner(
                                text = "Доступ к сети отозван",
                                icon = Icons.Outlined.GppBad,
                                isError = true
                            )
                            val stoppingNow = state.revocationStoppingVpn || vpn.active || vpn.connecting
                            if (stoppingNow) {
                                Text(
                                    text = "Остановка активного VPN…",
                                    color = WtWarnAmber,
                                    fontSize = 14.sp,
                                    modifier = Modifier.padding(horizontal = 4.dp)
                                )
                                WireTireGhostButton(
                                    text = "Отключить VPN",
                                    onClick = { actions.onDisconnectRoute(vpn.routeId) }
                                )
                            } else {
                                Text(
                                    text = "VPN отключён. Запросите новое приглашение у владельца сети, чтобы подключиться снова.",
                                    color = WtTextSecondary,
                                    fontSize = 14.sp,
                                    lineHeight = 20.sp,
                                    modifier = Modifier.padding(horizontal = 4.dp)
                                )
                                WireTirePrimaryButton(
                                    text = "Ввести новое приглашение",
                                    onClick = actions.onResetProfile
                                )
                            }
                        }
                    }
                    return@LazyColumn
                }

                // PRIORITY 2: Control unavailable / stale data (never hides active VPN or clears list!)
                if (state.isControlOffline || state.dataStale) {
                    item(key = "offline_banner") {
                        val bannerText = when {
                            state.isControlOffline && vpn.active && state.isTrafficKnownWorking ->
                                "Управление недоступно. VPN работает."
                            state.isControlOffline && vpn.active ->
                                "Управление недоступно."
                            state.isControlOffline ->
                                "Управление недоступно. Показаны сохранённые данные."
                            else ->
                                "Данные могут быть устаревшими (управление без кворума)."
                        }
                        NoticeBanner(
                            text = bannerText,
                            icon = Icons.Outlined.Schedule,
                            isError = false
                        )
                    }
                }

                // PRIORITY 3: VpnService error (e.g. policy empty / OS revoked VPN consent / handshake failure)
                if (vpn.lastError.isNotBlank() && vpn.lastError != state.bannerError) {
                    item(key = "vpn_error_banner") {
                        NoticeBanner(
                            text = vpn.lastError,
                            icon = Icons.Outlined.WarningAmber,
                            isError = false
                        )
                    }
                }

                // PRIORITY 4: Android Doze / Battery optimization restriction warning
                if (!state.batteryOptimizationIgnored) {
                    item(key = "battery_doze_banner") {
                        PanelContainer {
                            Column(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.BatteryAlert,
                                        contentDescription = null,
                                        tint = WtWarnAmber,
                                        modifier = Modifier.size(20.dp)
                                    )
                                    Text(
                                        text = "Энергосбережение Android ограничивает VPN в фоне при выключенном экране.",
                                        color = WtTextPrimary,
                                        fontSize = 13.5.sp,
                                        lineHeight = 18.sp,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                                WireTireGhostButton(
                                    text = "Разрешить работу в фоне",
                                    onClick = actions.onRequestIgnoreBatteryOptimizations
                                )
                            }
                        }
                    }
                }

                // Routes Panel or Empty State
                if (core.routes.isEmpty()) {
                    item(key = "empty_routes") {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 4.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(14.dp)
                        ) {
                            Text(
                                text = if (state.canCreateRoutes) {
                                    "Сохранённых маршрутов пока нет."
                                } else {
                                    "Вам пока не назначены маршруты"
                                },
                                color = WtTextSecondary,
                                fontSize = 15.sp
                            )
                            if (state.canCreateRoutes && !state.isControlOffline) {
                                WireTirePrimaryButton(
                                    text = "Создать маршрут",
                                    onClick = actions.onNewDraft
                                )
                            }
                        }
                    }
                } else {
                    if (defaultRoute != null) {
                        item(key = "default_route_section") {
                            Column(
                                modifier = Modifier.onGloballyPositioned { coords ->
                                    defaultCardBottomInRoot = coords.positionInRoot().y + coords.size.height
                                }
                            ) {
                                SectionLabel("Маршрут по умолчанию")
                                Surface(
                                    color = WtPanel,
                                    shape = RoundedCornerShape(18.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(
                                            width = if (hoveringPromoteZone) 1.8.dp else 1.dp,
                                            color = if (hoveringPromoteZone) WtOkMint else WtAccent.copy(alpha = 0.36f),
                                            shape = RoundedCornerShape(18.dp)
                                        )
                                ) {
                                    RenderSingleRouteRow(defaultRoute)
                                }
                            }
                        }
                    }

                    if (regularRoutes.isNotEmpty()) {
                        item(key = "routes_panel") {
                            Column {
                                if (defaultRoute != null) {
                                    SectionLabel(
                                        if (hoveringDemoteZone) "Отпустите, чтобы убрать из маршрута по умолчанию"
                                        else "Все маршруты"
                                    )
                                }
                                PanelContainer {
                                    regularRoutes.forEachIndexed { idx, route ->
                                        if (idx > 0) PanelDivider()
                                        RenderSingleRouteRow(route)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Overlay top drop target when dragging a non-default route and no top card is pinned yet
            if (isDraggingNonDefault && defaultRoute == null) {
                Surface(
                    color = WtPanel.copy(alpha = 0.96f),
                    shape = RoundedCornerShape(18.dp),
                    shadowElevation = 8.dp,
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp)
                        .heightIn(min = 76.dp)
                        .border(
                            width = if (hoveringPromoteZone) 2.dp else 1.2.dp,
                            color = if (hoveringPromoteZone) WtOkMint else WtAccent.copy(alpha = 0.55f),
                            shape = RoundedCornerShape(18.dp)
                        )
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 18.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.PushPin,
                            contentDescription = null,
                            tint = if (hoveringPromoteZone) WtOkMint else WtAccent,
                            modifier = Modifier.size(20.dp)
                        )
                        Column {
                            Text(
                                text = "Маршрут по умолчанию",
                                color = if (hoveringPromoteZone) WtOkMint else WtTextPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (hoveringPromoteZone) {
                                    "Отпустите, чтобы закрепить вверху и запускать с ОС"
                                } else {
                                    "Перетащите маршрут сюда"
                                },
                                color = WtTextSecondary,
                                fontSize = 12.5.sp
                            )
                        }
                    }
                }
            }

            // Floating dragged route card following finger
            draggingRoute?.let { dragged ->
                val floatY = (dragPointerInRoot.y - listTopInRoot - with(density) { 28.dp.toPx() })
                    .coerceAtLeast(0f)
                Surface(
                    color = WtMenuBg,
                    shape = RoundedCornerShape(16.dp),
                    shadowElevation = 12.dp,
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .fillMaxWidth()
                        .padding(horizontal = 22.dp)
                        .graphicsLayer {
                            translationY = floatY
                        }
                        .border(1.2.dp, WtAccent, RoundedCornerShape(16.dp))
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = dragged.name.ifBlank { dragged.routeId },
                            color = WtTextPrimary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = when {
                                hoveringPromoteZone -> "В маршрут по умолчанию"
                                hoveringDemoteZone -> "Убрать по умолчанию"
                                else -> "Перетащите вверх"
                            },
                            color = if (hoveringPromoteZone) WtOkMint else WtAccent,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
        }
    }

    // Route Info / Check / Technical Data Bottom Sheet (ⓘ)
    val selectedRoute = infoRouteId?.let { id -> core.routes.firstOrNull { it.routeId == id } }
    if (selectedRoute != null) {
        RouteDetailsBottomSheet(
            route = selectedRoute,
            mode = infoSheetMode,
            state = state,
            nodesById = nodesById,
            onModeChange = { infoSheetMode = it },
            onDismiss = {
                infoRouteId = null
                infoSheetMode = RouteSheetMode.OVERVIEW
            },
            onCheck = { rev ->
                infoSheetMode = RouteSheetMode.CHECK
                actions.onCheckRoute(selectedRoute.routeId, rev)
            },
            onEdit = {
                infoRouteId = null
                infoSheetMode = RouteSheetMode.OVERVIEW
                if (state.editorDraft.isDirty && state.editorDraft.routeId != selectedRoute.routeId) {
                    pendingEditRouteId = selectedRoute.routeId
                } else {
                    actions.onLoadRouteInEditor(selectedRoute.routeId)
                }
            },
            onApplyUpdatedRevision = {
                infoRouteId = null
                infoSheetMode = RouteSheetMode.OVERVIEW
                actions.onConnectRoute(selectedRoute.routeId, selectedRoute.activeRevision)
            },
            onToggleDefault = { makeDefault ->
                actions.onSetDefaultRoute(if (makeDefault) selectedRoute.routeId else "")
            },
            onDelete = {
                infoRouteId = null
                infoSheetMode = RouteSheetMode.OVERVIEW
                pendingDeleteRoute = selectedRoute
            }
        )
    }

    // Confirm route deletion dialog
    pendingDeleteRoute?.let { delRoute ->
        val isActiveDel = vpn.active && vpn.routeId == delRoute.routeId
        AlertDialog(
            onDismissRequest = { pendingDeleteRoute = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Удалить маршрут?") },
            text = {
                val baseText = "Маршрут «${delRoute.name.ifBlank { delRoute.routeId }}» будет удалён из сети."
                Text(if (isActiveDel) "$baseText Активное подключение по нему будет остановлено." else baseText)
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val id = delRoute.routeId
                        pendingDeleteRoute = null
                        actions.onDeleteRoute(id)
                    }
                ) {
                    Text("Удалить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteRoute = null }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }

    // Apply Changes Prompt after saving & publishing the currently active route
    val promptRouteId = state.applyPromptRouteId
    if (promptRouteId != null && state.applyPromptRevision > 0) {
        WireTireBottomSheet(
            title = "Маршрут сохранён",
            onDismiss = actions.onDismissApplyPrompt
        ) {
            Text(
                text = "Применить изменения к текущему подключению?",
                color = WtTextSecondary,
                fontSize = 14.5.sp,
                lineHeight = 20.sp
            )
            Spacer(Modifier.height(18.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                WireTireGhostButton(
                    text = "Позже",
                    modifier = Modifier.weight(1f),
                    onClick = actions.onDismissApplyPrompt
                )
                WireTirePrimaryButton(
                    text = "Применить",
                    modifier = Modifier.weight(1f),
                    onClick = {
                        val rid = promptRouteId
                        val rev = state.applyPromptRevision
                        actions.onDismissApplyPrompt()
                        actions.onConnectRoute(rid, rev)
                    }
                )
            }
        }
    }

    // Device Profile Sheet (⋮ → Устройство)
    if (deviceSheetOpen) {
        DeviceProfileSheet(
            state = state,
            actions = actions,
            onDismiss = { deviceSheetOpen = false }
        )
    }

    // Unsaved draft dialog when entering editor from ⓘ → Редактировать
    pendingEditRouteId?.let { targetId ->
        AlertDialog(
            onDismissRequest = { pendingEditRouteId = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Сохранить черновик?") },
            text = { Text("В редакторе есть несохранённые изменения. Сохранить их перед открытием другого маршрута?") },
            confirmButton = {
                TextButton(
                    enabled = state.editorDraft.isComplete() && !state.isControlOffline,
                    onClick = {
                        val id = targetId
                        pendingEditRouteId = null
                        actions.onSaveDraft { actions.onLoadRouteInEditor(id) }
                    }
                ) {
                    Text("Сохранить", color = WtAccent)
                }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { pendingEditRouteId = null }) {
                        Text("Остаться", color = WtTextSecondary)
                    }
                    TextButton(
                        onClick = {
                            val id = targetId
                            pendingEditRouteId = null
                            actions.onLoadRouteInEditor(id)
                        }
                    ) {
                        Text("Отменить изменения", color = WtErrCoral)
                    }
                }
            }
        )
    }
}

@Composable
private fun RouteListRow(
    route: RouteItem,
    isActive: Boolean,
    isPending: Boolean,
    isBroken: Boolean,
    isBeingDragged: Boolean = false,
    subLine: String?,
    toggleEnabled: Boolean,
    onOpenInfo: () -> Unit,
    onToggle: () -> Unit,
    onLongPressDragStart: (Offset) -> Unit = {},
    onLongPressDragBy: (Offset) -> Unit = {},
    onLongPressDragEnd: () -> Unit = {},
    onLongPressDragCancel: () -> Unit = {}
) {
    val displayTitle = route.name.ifBlank { route.routeId }
    val titleColor = when {
        isBroken -> WtWarnAmber
        isActive -> WtAccent
        else -> WtTextPrimary
    }
    val titleWeight = when {
        isActive -> FontWeight.SemiBold
        isBroken -> FontWeight.Medium
        else -> FontWeight.Normal
    }
    var rowOriginInRoot by remember { mutableStateOf(Offset.Zero) }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .graphicsLayer { alpha = if (isBeingDragged) 0.38f else 1f }
            .onGloballyPositioned { coords ->
                rowOriginInRoot = coords.positionInRoot()
            }
            .pointerInput(route.routeId) {
                detectDragGesturesAfterLongPress(
                    onDragStart = { localOffset ->
                        onLongPressDragStart(rowOriginInRoot + localOffset)
                    },
                    onDrag = { change, dragAmount ->
                        change.consume()
                        onLongPressDragBy(dragAmount)
                    },
                    onDragEnd = onLongPressDragEnd,
                    onDragCancel = onLongPressDragCancel
                )
            }
            .padding(start = 16.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        // Title area: remaining width, ellipsized, opens ⓘ details
        Column(
            modifier = Modifier
                .weight(1f)
                .heightIn(min = 56.dp)
                .clickable(onClick = onOpenInfo)
                .semantics { contentDescription = "О маршруте $displayTitle" }
                .padding(vertical = 8.dp),
            verticalArrangement = Arrangement.Center
        ) {
            Text(
                text = displayTitle,
                color = titleColor,
                fontSize = 16.sp,
                fontWeight = titleWeight,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (!subLine.isNullOrBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subLine,
                    color = WtWarnAmber,
                    fontSize = 13.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        // ⓘ Info button: 20dp icon inside 48x48dp non-overlapping touch target
        IconButton(
            onClick = onOpenInfo,
            modifier = Modifier.size(48.dp)
        ) {
            Icon(
                imageVector = Icons.Outlined.Info,
                contentDescription = "Сведения о маршруте $displayTitle",
                tint = WtTextSecondary,
                modifier = Modifier.size(20.dp)
            )
        }

        // Toggle switch (or spinner while connecting/disconnecting)
        WireTireSwitch(
            checked = isActive,
            onCheckedChange = onToggle,
            routeLabel = displayTitle,
            enabled = toggleEnabled,
            broken = isBroken,
            loading = isPending
        )
    }
}

@Composable
private fun RouteDetailsBottomSheet(
    route: RouteItem,
    mode: RouteSheetMode,
    state: UiState,
    nodesById: Map<String, com.wiretire.android.bridge.NodeItem>,
    onModeChange: (RouteSheetMode) -> Unit,
    onDismiss: () -> Unit,
    onCheck: (Long) -> Unit,
    onEdit: () -> Unit,
    onApplyUpdatedRevision: () -> Unit,
    onToggleDefault: (Boolean) -> Unit,
    onDelete: () -> Unit
) {
    val vpn = state.vpn
    val core = state.core
    val isActive = vpn.active && vpn.routeId == route.routeId
    val activeRevNum = if (isActive) vpn.revision else route.activeRevision
    val displayRevObj = route.revisions.firstOrNull { it.revision == activeRevNum } ?: route.activeOrLatest()
    val path = displayRevObj?.let { it.relays + it.exitId } ?: emptyList()

    val brokenHop = RouteEditorLogic.findBrokenHopForRoute(
        route = route,
        revision = activeRevNum,
        observations = core.observations,
        routeCheck = state.routeCheck
    )
    val activeTunnelFailing = isActive && (
        core.tunnel.state == "retrying" || core.tunnel.lastErrorCode == "EXIT_UNREACHABLE"
        )
    val isBroken = brokenHop != null || activeTunnelFailing
    val hasNewerPublished = isActive && route.activeRevision > vpn.revision

    val sheetTitle = when (mode) {
        RouteSheetMode.OVERVIEW -> route.name.ifBlank { route.routeId }
        RouteSheetMode.CHECK -> "Проверка маршрута"
        RouteSheetMode.TECH -> "Технические данные"
    }

    WireTireBottomSheet(title = sheetTitle, onDismiss = onDismiss) {
        when (mode) {
            RouteSheetMode.OVERVIEW -> {
                // Status line (no green confirmation when broken!)
                val (statusText, statusColor, showCheck) = when {
                    brokenHop != null -> Triple(
                        "Нет связи · ${RouteEditorLogic.nodeDisplayName(brokenHop.from, nodesById)} → ${RouteEditorLogic.nodeDisplayName(brokenHop.to, nodesById)}",
                        WtErrCoral,
                        false
                    )
                    activeTunnelFailing -> Triple("Нет связи", WtErrCoral, false)
                    isActive -> Triple("Подключено", WtOkMint, true)
                    vpn.connecting && vpn.connectingRouteId == route.routeId -> Triple("Подключение…", WtWarnAmber, false)
                    else -> Triple("Отключено", WtTextSecondary, false)
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (showCheck) {
                        Icon(
                            imageVector = Icons.Default.Check,
                            contentDescription = null,
                            tint = statusColor,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Text(text = statusText, color = statusColor, fontSize = 14.5.sp)
                }

                // Real path lane with highlighted exit
                if (path.isNotEmpty()) {
                    Spacer(Modifier.height(16.dp))
                    RoutePathLane(path = path, nodesById = nodesById)
                }

                // Pending revision update CTA (when user previously chose "Позже")
                if (hasNewerPublished && !state.isControlOffline && !state.isRevoked) {
                    Spacer(Modifier.height(14.dp))
                    WireTirePrimaryButton(
                        text = "Применить изменения",
                        onClick = onApplyUpdatedRevision
                    )
                }

                // Default VPN route toggle ("Маршрут по умолчанию")
                val isDefaultRoute = state.defaultRouteId == route.routeId
                Spacer(Modifier.height(14.dp))
                PanelContainer(inSheet = true) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onToggleDefault(!isDefaultRoute) }
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Маршрут по умолчанию",
                                color = WtTextPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Закрепляется вверху и стартует с ОС, если был активен",
                                color = WtTextSecondary,
                                fontSize = 12.5.sp
                            )
                        }
                        WireTireSwitch(
                            checked = isDefaultRoute,
                            onCheckedChange = { onToggleDefault(!isDefaultRoute) },
                            routeLabel = "Маршрут по умолчанию",
                            enabled = true
                        )
                    }
                }

                Spacer(Modifier.height(14.dp))
                PanelContainer(inSheet = true) {
                    var hasPrev = false
                    if (!state.isControlOffline && !state.isRevoked) {
                        PanelActionRow(
                            title = "Проверить маршрут",
                            leadingIcon = Icons.Outlined.MonitorHeart,
                            showChevron = true,
                            onClick = { onCheck(activeRevNum) }
                        )
                        hasPrev = true
                    }
                    if (state.canEditRoute(route)) {
                        if (hasPrev) PanelDivider()
                        PanelActionRow(
                            title = "Редактировать",
                            leadingIcon = Icons.Outlined.Edit,
                            showChevron = true,
                            onClick = onEdit
                        )
                        hasPrev = true
                    }
                    if (hasPrev) PanelDivider()
                    PanelActionRow(
                        title = "Технические данные",
                        leadingIcon = Icons.Outlined.Info,
                        showChevron = true,
                        onClick = { onModeChange(RouteSheetMode.TECH) }
                    )
                    if (state.canEditRoute(route)) {
                        PanelDivider()
                        PanelActionRow(
                            title = "Удалить маршрут",
                            titleColor = WtErrCoral,
                            leadingIcon = Icons.Outlined.Delete,
                            leadingTint = WtErrCoral,
                            onClick = onDelete
                        )
                    }
                }
            }

            RouteSheetMode.CHECK -> {
                val rc = state.routeCheck?.takeIf { it.routeId == route.routeId }
                if (state.busyMessage != null) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 20.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(22.dp),
                            strokeWidth = 2.dp,
                            color = WtAccent
                        )
                        Spacer(Modifier.width(12.dp))
                        Text("Проверка переходов…", color = WtTextSecondary, fontSize = 14.sp)
                    }
                } else if (rc == null) {
                    Text("Нет данных проверки.", color = WtTextSecondary, fontSize = 14.sp)
                } else {
                    PanelContainer(inSheet = true) {
                        if (rc.hops.isEmpty()) {
                            PanelActionRow(title = "Прямой маршрут (без промежуточных переходов)")
                        } else {
                            rc.hops.forEachIndexed { idx, hop ->
                                if (idx > 0) PanelDivider()
                                val fromName = RouteEditorLogic.nodeDisplayName(hop.from, nodesById)
                                val toName = RouteEditorLogic.nodeDisplayName(hop.to, nodesById)
                                val (icon, tint, sub) = when (hop.udpResult) {
                                    "available" -> Triple(
                                        Icons.Default.Check,
                                        WtOkMint,
                                        "Доступно · ${String.format("%.0f", hop.udpRttMs)} мс"
                                    )
                                    "unreachable" -> Triple(
                                        Icons.Default.Close,
                                        WtErrCoral,
                                        "Нет связи"
                                    )
                                    else -> Triple(
                                        Icons.AutoMirrored.Outlined.HelpOutline,
                                        WtWarnAmber,
                                        "Нет данных"
                                    )
                                }
                                PanelActionRow(
                                    title = "$fromName → $toName",
                                    subtitle = sub,
                                    subtitleColor = tint,
                                    leadingIcon = icon,
                                    leadingTint = tint
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    WireTireGhostButton(
                        text = "Повторить",
                        modifier = Modifier.weight(1f),
                        enabled = !state.isControlOffline && state.busyMessage == null,
                        onClick = { onCheck(activeRevNum) }
                    )
                    WireTirePrimaryButton(
                        text = "Готово",
                        modifier = Modifier.weight(1f),
                        onClick = { onModeChange(RouteSheetMode.OVERVIEW) }
                    )
                }
            }

            RouteSheetMode.TECH -> {
                KeyValueRow("ID маршрута", route.routeId)
                if (isActive && route.activeRevision != vpn.revision) {
                    KeyValueRow("Активная версия", "v${vpn.revision}", valueColor = WtWarnAmber)
                    KeyValueRow("Сохранённая версия", "v${route.activeRevision}", valueColor = WtAccent)
                } else {
                    KeyValueRow("Версия", "v${activeRevNum.coerceAtLeast(route.latestRevision)}")
                }
                if (path.size == 1) {
                    KeyValueRow("Узел (вход / выход)", RouteEditorLogic.nodeDisplayName(path.first(), nodesById))
                } else if (path.size > 1) {
                    KeyValueRow("Вход", RouteEditorLogic.nodeDisplayName(path.first(), nodesById))
                    KeyValueRow("Выход", RouteEditorLogic.nodeDisplayName(path.last(), nodesById))
                }
                if (isActive) {
                    if (vpn.tunnelAddress.isNotBlank()) {
                        KeyValueRow("Адрес в VPN", vpn.tunnelAddress)
                    }
                    if (vpn.dnsServer.isNotBlank()) {
                        KeyValueRow("DNS", vpn.dnsServer)
                    }
                }
                val observedTime = core.tunnel.observedAt.ifBlank { core.controlObservedAt }.ifBlank { state.lastSyncAt }
                if (observedTime.isNotBlank()) {
                    KeyValueRow("Время проверки", observedTime)
                }
                KeyValueRow(
                    "Управление",
                    controlStateTitleRu(core.controlState),
                    valueColor = controlStateColor(core.controlState)
                )
                val safeError = listOf(core.tunnel.lastError, vpn.lastError, core.controlLastError)
                    .firstOrNull { it.isNotBlank() }
                if (!safeError.isNullOrBlank()) {
                    KeyValueRow("Ошибка", safeError, valueColor = WtWarnAmber)
                }

                Spacer(Modifier.height(16.dp))
                WireTireGhostButton(
                    text = "К маршруту",
                    onClick = { onModeChange(RouteSheetMode.OVERVIEW) }
                )
            }
        }
    }
}

@Composable
private fun RoutePathLane(
    path: List<String>,
    nodesById: Map<String, com.wiretire.android.bridge.NodeItem>
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .drawBehind {
                if (path.size > 1) {
                    val x = 6.dp.toPx()
                    val topY = 18.dp.toPx()
                    val bottomY = (size.height - 18.dp.toPx()).coerceAtLeast(topY)
                    drawLine(
                        color = WtLineLane,
                        start = Offset(x, topY),
                        end = Offset(x, bottomY),
                        strokeWidth = 2.dp.toPx()
                    )
                }
            }
    ) {
        path.forEachIndexed { idx, nodeId ->
            val isFirst = idx == 0
            val isLast = idx == path.lastIndex
            val roleLabel = when {
                isFirst && isLast -> "Вход / Выход"
                isFirst -> "Вход"
                isLast -> "Выход"
                else -> "Релей"
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 38.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .clip(CircleShape)
                        .background(if (isLast) WtAccent else WtPanel)
                        .border(2.dp, WtAccent, CircleShape)
                )
                Text(
                    text = RouteEditorLogic.nodeDisplayName(nodeId, nodesById),
                    color = if (isLast) WtAccent else WtTextPrimary,
                    fontSize = 15.5.sp,
                    fontWeight = if (isLast) FontWeight.SemiBold else FontWeight.Medium,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = roleLabel,
                    color = WtTextSecondary,
                    fontSize = 13.sp
                )
            }
        }
    }
}
