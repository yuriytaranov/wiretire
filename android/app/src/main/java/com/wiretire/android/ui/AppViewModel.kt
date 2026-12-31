package com.wiretire.android.ui

import android.content.Context
import android.net.VpnService
import android.os.PowerManager
import com.wiretire.android.bridge.CoreStateSnapshot
import com.wiretire.android.bridge.GoBridge
import com.wiretire.android.bridge.InvitePreview
import com.wiretire.android.bridge.JoinSubmitResult
import com.wiretire.android.bridge.RouteCheckResult
import com.wiretire.android.bridge.RouteItem
import com.wiretire.android.bridge.parseJoinSubmit
import com.wiretire.android.bridge.parseStateSnapshot
import com.wiretire.android.policy.AppPolicyEvaluator
import com.wiretire.android.policy.AppPolicyMode
import com.wiretire.android.policy.AppPolicyStore
import com.wiretire.android.policy.AppPolicyTransfer
import com.wiretire.android.policy.DeviceAppPolicy
import com.wiretire.android.policy.ImportedAppPolicy
import com.wiretire.android.policy.InstalledAppEntry
import com.wiretire.android.policy.PolicyEvaluation
import com.wiretire.android.security.KeystoreVault
import com.wiretire.android.update.ReleaseManifestParser
import com.wiretire.android.update.ReleaseUpdateStore
import com.wiretire.android.update.UpdateStatusState
import com.wiretire.android.vpn.VpnRuntimeState
import com.wiretire.android.vpn.WireTireVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

enum class AppTab(val titleRu: String) {
    ROUTES("Маршруты"),
    EDITOR("Редактор"),
    DEVICES("Устройства"),
    APPS("Приложения")
}

data class UiState(
    val loading: Boolean = false,
    val busyMessage: String? = null,
    val bannerError: String? = null,
    val toastMessage: String? = null,
    val activeTab: AppTab = AppTab.ROUTES,
    val ownerScreenOpen: Boolean = false,
    val core: CoreStateSnapshot = CoreStateSnapshot(),
    val vpn: VpnRuntimeState = VpnRuntimeState(),
    val dataStale: Boolean = false,
    val lastSyncAt: String = "",
    val pendingConnectRouteId: String? = null,
    val disconnectingRouteId: String? = null,
    val revocationStoppingVpn: Boolean = false,
    val invitePreview: InvitePreview? = null,
    val stagedInviteUri: String = "",
    val routeCheck: RouteCheckResult? = null,
    val editorDraft: RouteDraft = RouteDraft.empty(),
    val applyPromptRouteId: String? = null,
    val applyPromptRevision: Long = 0L,
    val savedPolicy: DeviceAppPolicy = DeviceAppPolicy(),
    val stagedPolicy: DeviceAppPolicy = DeviceAppPolicy(),
    val pendingImport: ImportedAppPolicy? = null,
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val packageVisibilityRestricted: Boolean = false,
    val lastRouteId: String = "",
    val lastRouteRevision: Long = 0,
    val defaultRouteId: String = "",
    val autoReconnectOnBoot: Boolean = true,
    val generatedInviteUri: String? = null,
    val generatedInviteTargetDevice: String? = null,
    val stagedCaBackupContent: String = "",
    val vpnPermissionRefused: Boolean = false,
    val keystoreBacked: Boolean = false,
    val batteryOptimizationIgnored: Boolean = true,
    val update: UpdateStatusState = UpdateStatusState()
) {
    val isRevoked: Boolean
        get() = core.controlState == "revoked"

    val isControlOffline: Boolean
        get() = core.controlState == "unreachable"

    val isQuorumDegraded: Boolean
        get() = core.controlState == "degraded"

    val isOwner: Boolean
        get() = core.role == "owner" && !isRevoked

    val canCreateRoutes: Boolean
        get() = isOwner

    fun canEditRoute(route: RouteItem): Boolean =
        isOwner && !isControlOffline && route.routeId.isNotBlank()

    val hasUnappliedPolicyChanges: Boolean
        get() = savedPolicy != stagedPolicy

    val isTunnelTransitioning: Boolean
        get() = pendingConnectRouteId != null || disconnectingRouteId != null || vpn.connecting

    val isTrafficKnownWorking: Boolean
        get() {
            if (!vpn.active) return false
            val tState = core.tunnel.state
            return tState == "connected" || (tState == "off" && vpn.lastError.isBlank())
        }
}

/**
 * Pure state reducer for control-plane snapshots, permission changes, stale refreshes,
 * revocation, and VPN runtime updates. Unit-testable without Android dependencies.
 */
object CoreSnapshotMerger {
    /**
     * Loads local profile.json + ui_state_cache.json synchronously from disk in <1ms before the
     * first Compose frame so enrolled devices open directly on Маршруты without flashing
     * the initial "Подключение устройства" screen.
     */
    fun loadInitialCoreFromDisk(cfgDir: File, hasSealedCa: Boolean = false): CoreStateSnapshot {
        val profileFile = File(cfgDir, "profile.json")
        val hasLocalCa = hasSealedCa || File(cfgDir, "ca.key").exists()
        if (!profileFile.exists()) {
            val pendingFile = File(cfgDir, "pending_enrollment.json")
            val pending: JoinSubmitResult? = runCatching {
                if (pendingFile.exists()) {
                    val pj = JSONObject(pendingFile.readText(Charsets.UTF_8))
                    val eid = pj.optString("enrollment_id")
                    if (eid.isNotBlank()) {
                        JoinSubmitResult(
                            enrollmentId = eid,
                            networkId = pj.optString("network_id"),
                            deviceId = pj.optString("device_id"),
                            endpoint = pj.optString("endpoint"),
                            publicKeyFingerprint = pj.optString("public_key_fingerprint"),
                            status = "pending_approval"
                        )
                    } else null
                } else null
            }.getOrNull()
            return CoreStateSnapshot(
                enrolled = false,
                pendingEnrollment = pending,
                hasLocalCa = hasLocalCa
            )
        }

        val profObj = runCatching { JSONObject(profileFile.readText(Charsets.UTF_8)) }.getOrNull()
        val netId = profObj?.optString("network_id").orEmpty()
        val userId = profObj?.optString("user_id").orEmpty()
        val devId = profObj?.optString("device_id").orEmpty()
        val endpoint = profObj?.optString("endpoint").orEmpty()
        val profHasCa = profObj?.optBoolean("has_ca", false) == true

        val cacheFile = File(cfgDir, "ui_state_cache.json")
        if (cacheFile.exists()) {
            val cached = runCatching {
                parseStateSnapshot(JSONObject(cacheFile.readText(Charsets.UTF_8)))
            }.getOrNull()
            if (cached != null && (netId.isBlank() || cached.networkId == netId)) {
                return cached.copy(
                    enrolled = true,
                    hasLocalCa = hasLocalCa || cached.hasLocalCa,
                    networkId = netId.ifBlank { cached.networkId },
                    userId = userId.ifBlank { cached.userId },
                    deviceId = devId.ifBlank { cached.deviceId },
                    endpoint = endpoint.ifBlank { cached.endpoint },
                    controlState = "unknown"
                )
            }
        }

        return CoreStateSnapshot(
            enrolled = true,
            hasLocalCa = hasLocalCa || profHasCa,
            networkId = netId,
            userId = userId,
            role = if (hasLocalCa || profHasCa) "owner" else "",
            deviceId = devId,
            endpoint = endpoint,
            controlState = "unknown"
        )
    }

    fun mergeCoreSnapshot(prev: UiState, incoming: CoreStateSnapshot): UiState {
        if (!incoming.enrolled) {
            return prev.copy(
                loading = false,
                core = incoming,
                dataStale = false,
                ownerScreenOpen = false,
                activeTab = AppTab.ROUTES,
                editorDraft = RouteDraft.empty(),
                generatedInviteUri = null,
                generatedInviteTargetDevice = null,
                applyPromptRouteId = null,
                applyPromptRevision = 0L,
                revocationStoppingVpn = false
            )
        }

        if (incoming.controlState == "revoked") {
            val cleanedCore = prev.core.copy(
                enrolled = true,
                networkId = incoming.networkId.ifBlank { prev.core.networkId },
                userId = incoming.userId.ifBlank { prev.core.userId },
                deviceId = incoming.deviceId.ifBlank { prev.core.deviceId },
                endpoint = incoming.endpoint.ifBlank { prev.core.endpoint },
                controlState = "revoked",
                controlLastError = incoming.controlLastError,
                controlObservedAt = incoming.controlObservedAt,
                tunnel = incoming.tunnel,
                pendingEnrollments = emptyList(),
                devices = emptyList()
            )
            return prev.copy(
                loading = false,
                core = cleanedCore,
                dataStale = false,
                ownerScreenOpen = false,
                activeTab = if (prev.activeTab == AppTab.EDITOR) AppTab.ROUTES else prev.activeTab,
                editorDraft = RouteDraft.empty(),
                generatedInviteUri = null,
                generatedInviteTargetDevice = null,
                routeCheck = null,
                applyPromptRouteId = null,
                applyPromptRevision = 0L,
                pendingConnectRouteId = null,
                revocationStoppingVpn = prev.vpn.active || prev.vpn.connecting
            )
        }

        if (incoming.controlState == "unreachable" && prev.core.enrolled) {
            // Preserve previously known routes, nodes, observations, and role!
            // Never replace a temporary control outage with an empty list, revocation, or role drop.
            val preservedCore = prev.core.copy(
                enrolled = true,
                networkId = incoming.networkId.ifBlank { prev.core.networkId },
                userId = incoming.userId.ifBlank { prev.core.userId },
                deviceId = incoming.deviceId.ifBlank { prev.core.deviceId },
                endpoint = incoming.endpoint.ifBlank { prev.core.endpoint },
                controlState = "unreachable",
                controlLastError = incoming.controlLastError,
                controlObservedAt = incoming.controlObservedAt,
                tunnel = incoming.tunnel,
                recentLogs = incoming.recentLogs.ifEmpty { prev.core.recentLogs }
            )
            return prev.copy(
                loading = false,
                core = preservedCore,
                dataStale = true
            )
        }

        // Connected or degraded (control plane answered)
        val lostOwnerRights = prev.core.role == "owner" && incoming.role != "owner"
        val isNowOwner = incoming.role == "owner"
        return prev.copy(
            loading = false,
            core = incoming,
            dataStale = incoming.controlState == "degraded",
            lastSyncAt = incoming.controlObservedAt.ifBlank { prev.lastSyncAt },
            revocationStoppingVpn = false,
            ownerScreenOpen = if (isNowOwner) prev.ownerScreenOpen else false,
            activeTab = if (!isNowOwner && prev.activeTab == AppTab.EDITOR) AppTab.ROUTES else prev.activeTab,
            editorDraft = if (isNowOwner) prev.editorDraft else RouteDraft.empty(),
            generatedInviteUri = if (!lostOwnerRights) prev.generatedInviteUri else null,
            generatedInviteTargetDevice = if (!lostOwnerRights) prev.generatedInviteTargetDevice else null,
            applyPromptRouteId = if (isNowOwner) prev.applyPromptRouteId else null,
            applyPromptRevision = if (isNowOwner) prev.applyPromptRevision else 0L,
            toastMessage = if (lostOwnerRights) "Права владельца сняты. Экран управления закрыт." else prev.toastMessage
        )
    }

    fun mergeRefreshFailure(prev: UiState, errorMessage: String): UiState {
        if (!prev.core.enrolled) {
            return prev.copy(
                loading = false,
                bannerError = "Ошибка чтения состояния: $errorMessage"
            )
        }
        val nextControlState = if (prev.core.controlState == "revoked") "revoked" else "unreachable"
        return prev.copy(
            loading = false,
            dataStale = true,
            core = prev.core.copy(
                controlState = nextControlState,
                controlLastError = errorMessage
            )
        )
    }

    fun mergeVpnRuntime(prev: UiState, rt: VpnRuntimeState): UiState {
        val clearPending = !rt.connecting
        val clearDisconnecting = !rt.active && !rt.connecting
        val stillStoppingRevoked = prev.revocationStoppingVpn && (rt.active || rt.connecting)
        return prev.copy(
            vpn = rt,
            pendingConnectRouteId = if (clearPending) null else prev.pendingConnectRouteId,
            disconnectingRouteId = if (clearDisconnecting) null else prev.disconnectingRouteId,
            revocationStoppingVpn = stillStoppingRevoked
        )
    }
}

class WireTireController(private val appContext: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val policyStore = AppPolicyStore(appContext)
    private val updateStore = ReleaseUpdateStore(appContext)
    private val cfgDirFile: File = KeystoreVault.runtimeConfigDir(appContext)
    private val cfgDir: String = cfgDirFile.absolutePath

    private val _ui = MutableStateFlow(
        run {
            val hasSealedCa = File(appContext.filesDir, "wiretire_vault/ca.key.enc").exists()
            val initialCore = CoreSnapshotMerger.loadInitialCoreFromDisk(cfgDirFile, hasSealedCa)
            UiState(
                loading = initialCore.enrolled,
                core = initialCore,
                savedPolicy = policyStore.loadPolicy(),
                stagedPolicy = policyStore.loadPolicy(),
                lastRouteId = policyStore.loadLastRoute().first,
                lastRouteRevision = policyStore.loadLastRoute().second,
                defaultRouteId = policyStore.loadDefaultRouteId(),
                autoReconnectOnBoot = policyStore.loadAutoReconnectOnBoot(),
                keystoreBacked = KeystoreVault.isVaultBacked(appContext),
                batteryOptimizationIgnored = isBatteryOptimizationIgnored(appContext),
                update = updateStore.loadStatus()
            )
        }
    )
    val ui: StateFlow<UiState> = _ui.asStateFlow()

    init {
        scope.launch {
            WireTireVpnService.runtimeState.collect { rt ->
                _ui.value = CoreSnapshotMerger.mergeVpnRuntime(_ui.value, rt)
            }
        }
        refreshAll()
        maybeAutoCheckUpdates()
    }

    fun selectTab(tab: AppTab) {
        val cur = _ui.value
        if (cur.isRevoked) return
        if (tab == AppTab.EDITOR && !cur.canCreateRoutes) return
        _ui.value = cur.copy(
            activeTab = tab,
            ownerScreenOpen = false,
            bannerError = null
        )
        if (tab == AppTab.APPS && cur.installedApps.isEmpty()) {
            refreshInstalledApps()
        }
    }

    fun openOwnerScreen() {
        val cur = _ui.value
        if (!cur.isOwner) return
        _ui.value = cur.copy(ownerScreenOpen = true, bannerError = null)
    }

    fun closeOwnerScreen() {
        _ui.value = _ui.value.copy(ownerScreenOpen = false)
    }

    fun openEditorNew() {
        val cur = _ui.value
        if (!cur.canCreateRoutes) return
        _ui.value = cur.copy(
            activeTab = AppTab.EDITOR,
            ownerScreenOpen = false,
            editorDraft = RouteDraft.empty(),
            routeCheck = null,
            bannerError = null
        )
    }

    fun openEditorFor(routeId: String?) {
        val cur = _ui.value
        if (!cur.canCreateRoutes) return
        val target = routeId?.let { id -> cur.core.routes.firstOrNull { it.routeId == id } }
        val draft = if (target != null) RouteDraft.fromRoute(target) else RouteDraft.empty()
        _ui.value = cur.copy(
            activeTab = AppTab.EDITOR,
            ownerScreenOpen = false,
            editorDraft = draft,
            routeCheck = null,
            bannerError = null
        )
    }

    fun updateDraft(transform: (RouteDraft) -> RouteDraft) {
        val cur = _ui.value
        if (!cur.canCreateRoutes) return
        _ui.value = cur.copy(editorDraft = transform(cur.editorDraft), bannerError = null)
    }

    fun clearBanners() {
        _ui.value = _ui.value.copy(bannerError = null, toastMessage = null)
    }

    fun clearToast() {
        _ui.value = _ui.value.copy(toastMessage = null)
    }

    fun showToast(message: String) {
        _ui.value = _ui.value.copy(toastMessage = message)
    }

    fun dismissApplyPrompt() {
        _ui.value = _ui.value.copy(applyPromptRouteId = null, applyPromptRevision = 0L)
    }

    fun clearInvitePreview() {
        _ui.value = _ui.value.copy(invitePreview = null, stagedInviteUri = "", bannerError = null)
    }

    fun onVpnPermissionRefused() {
        _ui.value = _ui.value.copy(
            pendingConnectRouteId = null,
            vpnPermissionRefused = true,
            bannerError = "Разрешение на системный VPN отклонено. Подключение не выполнено."
        )
    }

    fun refreshAll() {
        scope.launch {
            _ui.value = _ui.value.copy(loading = true)
            val snap = withContext(Dispatchers.IO) {
                runCatching {
                    KeystoreVault.unsealSecretsIfNeeded(appContext)
                    GoBridge.init(cfgDir)
                    GoBridge.getState(cfgDir)
                }
            }
            val saved = policyStore.loadPolicy()
            val last = policyStore.loadLastRoute()
            var defRouteId = policyStore.loadDefaultRouteId()
            snap.onSuccess { s ->
                if (s.controlState == "connected" && defRouteId.isNotBlank() && s.routes.none { it.routeId == defRouteId }) {
                    defRouteId = ""
                    policyStore.saveDefaultRouteId("")
                }
                val merged = CoreSnapshotMerger.mergeCoreSnapshot(_ui.value, s)
                _ui.value = merged.copy(
                    savedPolicy = saved,
                    stagedPolicy = if (merged.hasUnappliedPolicyChanges) merged.stagedPolicy else saved,
                    lastRouteId = last.first,
                    lastRouteRevision = last.second,
                    defaultRouteId = defRouteId,
                    keystoreBacked = KeystoreVault.isVaultBacked(appContext),
                    batteryOptimizationIgnored = isBatteryOptimizationIgnored(appContext),
                    update = updateStore.loadStatus(checking = _ui.value.update.checking)
                )
                maybeAutoCheckUpdates()
                // If access revocation was confirmed while VPN is active, initiate clean stop immediately.
                if (s.controlState == "revoked" && (_ui.value.vpn.active || _ui.value.vpn.connecting)) {
                    WireTireVpnService.disconnect(appContext)
                }
            }.onFailure { err ->
                _ui.value = CoreSnapshotMerger.mergeRefreshFailure(_ui.value, err.message ?: "неизвестная ошибка")
                    .copy(batteryOptimizationIgnored = isBatteryOptimizationIgnored(appContext))
            }
            refreshInstalledApps()
        }
    }

    fun refreshInstalledApps() {
        scope.launch {
            val savedPkgs = _ui.value.stagedPolicy.packages + _ui.value.savedPolicy.packages
            val (apps, restricted) = withContext(Dispatchers.IO) {
                AppPolicyEvaluator.loadInstalledApps(appContext, savedPkgs)
            }
            _ui.value = _ui.value.copy(
                installedApps = apps,
                packageVisibilityRestricted = restricted
            )
        }
    }

    fun previewInvite(rawUri: String) {
        val trimmed = rawUri.trim()
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Проверка приглашения…", stagedInviteUri = trimmed, bannerError = null)
            val res = withContext(Dispatchers.IO) { runCatching { GoBridge.parseInvite(trimmed) } }
            res.onSuccess { p ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    invitePreview = p,
                    stagedInviteUri = trimmed,
                    bannerError = null
                )
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    invitePreview = null,
                    bannerError = "Некорректное приглашение: ${err.message}"
                )
            }
        }
    }

    fun submitEnrollment(rawUri: String, deviceId: String) {
        val effectiveUri = rawUri.trim().ifBlank { _ui.value.stagedInviteUri }
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Регистрация устройства…", bannerError = null, toastMessage = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    GoBridge.init(cfgDir)
                    val r = GoBridge.joinSubmit(cfgDir, effectiveUri, deviceId)
                    KeystoreVault.sealSecrets(appContext)
                    r
                }
            }
            res.onSuccess { r ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    invitePreview = null,
                    stagedInviteUri = "",
                    keystoreBacked = KeystoreVault.isVaultBacked(appContext),
                    toastMessage = "Заявка ${r.enrollmentId} отправлена"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = "Ошибка регистрации: ${err.message}")
            }
        }
    }

    fun checkEnrollmentApproval() {
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Проверка одобрения…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    KeystoreVault.unsealSecretsIfNeeded(appContext)
                    val r = GoBridge.joinComplete(cfgDir)
                    KeystoreVault.sealSecrets(appContext)
                    r
                }
            }
            res.onSuccess { r ->
                if (r.status == "approved") {
                    _ui.value = _ui.value.copy(
                        busyMessage = null,
                        toastMessage = "Устройство ${r.deviceId} активировано"
                    )
                    refreshAll()
                } else {
                    _ui.value = _ui.value.copy(
                        busyMessage = null,
                        toastMessage = "Ожидается одобрение владельцем"
                    )
                }
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = "Проверка одобрения: ${err.message}")
            }
        }
    }

    /**
     * Pre-checks state and policy before MainActivity launches VpnService.prepare / startConnect.
     * Prevents duplicate concurrent switches and blocks invalid policies immediately.
     */
    fun beginConnectRequest(routeId: String): Boolean {
        val cur = _ui.value
        if (cur.isRevoked) {
            _ui.value = cur.copy(bannerError = "Доступ к сети отозван. Запуск VPN невозможен.")
            return false
        }
        if (cur.isTunnelTransitioning) {
            return false
        }
        val eval = AppPolicyEvaluator.evaluateOnDevice(appContext, policyStore.loadPolicy())
        if (eval is PolicyEvaluation.Blocked) {
            _ui.value = cur.copy(bannerError = eval.reason)
            return false
        }
        _ui.value = cur.copy(
            pendingConnectRouteId = routeId,
            vpnPermissionRefused = false,
            bannerError = null,
            applyPromptRouteId = null,
            applyPromptRevision = 0L
        )
        return true
    }

    fun startConnect(routeId: String, revision: Long = 0L) {
        val cur = _ui.value
        if (cur.isRevoked) {
            _ui.value = cur.copy(pendingConnectRouteId = null, bannerError = "Доступ к сети отозван.")
            return
        }
        val eval = AppPolicyEvaluator.evaluateOnDevice(appContext, policyStore.loadPolicy())
        if (eval is PolicyEvaluation.Blocked) {
            _ui.value = cur.copy(pendingConnectRouteId = null, bannerError = eval.reason)
            return
        }
        val routeName = cur.core.routes.firstOrNull { it.routeId == routeId }?.name.orEmpty()
        _ui.value = cur.copy(
            pendingConnectRouteId = routeId,
            vpnPermissionRefused = false,
            bannerError = null,
            applyPromptRouteId = null,
            applyPromptRevision = 0L
        )
        WireTireVpnService.startConnect(appContext, routeId, revision, routeName)
    }

    fun disconnect(routeId: String? = null) {
        val cur = _ui.value
        if (cur.disconnectingRouteId != null) return
        _ui.value = cur.copy(
            disconnectingRouteId = routeId ?: cur.vpn.routeId.ifBlank { "active" },
            pendingConnectRouteId = null
        )
        WireTireVpnService.disconnect(appContext)
    }

    fun checkRoute(routeId: String, revision: Long = 0L) {
        val cur = _ui.value
        if (cur.isRevoked || cur.isControlOffline) {
            _ui.value = cur.copy(toastMessage = "Проверка недоступна без связи с управлением")
            return
        }
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Проверка маршрута…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.routeCheck(cfgDir, routeId, revision) }
            }
            res.onSuccess { rc ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    routeCheck = rc
                )
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Ошибка проверки маршрута: ${err.message}"
                )
            }
        }
    }

    /**
     * Saves, prepares, and publishes the current editor draft.
     * On error or version conflict, preserves BOTH the editor draft and the running VPN.
     * On success for the currently active route, prompts the user ("Позже" / "Применить").
     */
    fun saveCurrentDraft(onSaved: (() -> Unit)? = null) {
        val cur = _ui.value
        val draft = cur.editorDraft
        if (!cur.isOwner || cur.isControlOffline) {
            _ui.value = cur.copy(bannerError = "Сохранение недоступно.")
            return
        }
        val cleanName = draft.title.trim()
        if (cleanName.isEmpty() || !draft.isComplete()) {
            _ui.value = cur.copy(bannerError = "Заполните название и выберите ноду маршрута без повторов.")
            return
        }
        val duplicateName = cur.core.routes.any {
            it.routeId != draft.routeId && it.name.trim().equals(cleanName, ignoreCase = true)
        }
        if (duplicateName) {
            _ui.value = cur.copy(toastMessage = "Выберите другое название")
            return
        }

        val existingRoute = draft.routeId?.let { id -> cur.core.routes.firstOrNull { it.routeId == id } }
        val existingRev = existingRoute?.revisions?.maxByOrNull { it.revision }
        val unchangedAndPublished = existingRoute != null &&
            existingRoute.name.trim() == cleanName &&
            existingRev != null &&
            existingRev.relays == draft.fullRelays &&
            existingRev.exitId == draft.exitId &&
            existingRoute.activeRevision == existingRoute.latestRevision &&
            existingRoute.activeRevision > 0

        if (unchangedAndPublished) {
            _ui.value = cur.copy(
                editorDraft = RouteDraft.empty(),
                activeTab = AppTab.ROUTES,
                bannerError = null
            )
            onSaved?.invoke()
            return
        }

        val targetRouteId = if (draft.isNew || draft.routeId.isNullOrBlank()) {
            RouteEditorLogic.generateRouteId(cleanName, cur.core.routes.map { it.routeId }.toSet())
        } else {
            draft.routeId
        }
        val relays = draft.fullRelays
        val exitId = draft.exitId!!
        val allowDirect = relays.isEmpty()

        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Сохранение и публикация маршрута…", bannerError = null)
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val savedRev = GoBridge.routeSave(cfgDir, targetRouteId, cleanName, relays, exitId, allowDirect)
                    GoBridge.routePreparePublish(cfgDir, targetRouteId, savedRev)
                    savedRev
                }
            }
            result.onSuccess { publishedRev ->
                val isCurrentlyActive = _ui.value.vpn.active && _ui.value.vpn.routeId == targetRouteId
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    editorDraft = RouteDraft.empty(),
                    activeTab = AppTab.ROUTES,
                    bannerError = null,
                    applyPromptRouteId = if (isCurrentlyActive) targetRouteId else null,
                    applyPromptRevision = if (isCurrentlyActive) publishedRev else 0L,
                    toastMessage = if (isCurrentlyActive) null else "Маршрут сохранён"
                )
                refreshAll()
                onSaved?.invoke()
            }.onFailure { err ->
                // Preserve draft AND existing active tunnel!
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Не удалось сохранить маршрут: ${err.message}"
                )
            }
        }
    }

    fun deleteRoute(routeId: String) {
        val cur = _ui.value
        if (!cur.isOwner || cur.isControlOffline || routeId.isBlank()) {
            _ui.value = cur.copy(bannerError = "Удаление маршрута недоступно.")
            return
        }
        val wasActive = cur.vpn.active && cur.vpn.routeId == routeId
        if (wasActive) {
            WireTireVpnService.disconnect(appContext)
        }
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Удаление маршрута…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.routeDelete(cfgDir, routeId) }
            }
            res.onSuccess {
                val curAfter = _ui.value
                val clearDraft = curAfter.editorDraft.routeId == routeId
                val clearedDefault = if (curAfter.defaultRouteId == routeId) {
                    policyStore.saveDefaultRouteId("")
                    ""
                } else {
                    curAfter.defaultRouteId
                }
                _ui.value = curAfter.copy(
                    busyMessage = null,
                    defaultRouteId = clearedDefault,
                    editorDraft = if (clearDraft) RouteDraft.empty() else curAfter.editorDraft,
                    activeTab = if (clearDraft && curAfter.activeTab == AppTab.EDITOR) AppTab.ROUTES else curAfter.activeTab,
                    applyPromptRouteId = if (curAfter.applyPromptRouteId == routeId) null else curAfter.applyPromptRouteId,
                    applyPromptRevision = if (curAfter.applyPromptRouteId == routeId) 0L else curAfter.applyPromptRevision,
                    routeCheck = if (curAfter.routeCheck?.routeId == routeId) null else curAfter.routeCheck,
                    toastMessage = "Маршрут удалён"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Не удалось удалить маршрут: ${err.message}"
                )
            }
        }
    }

    // --- Device-wide App Policy staging, controlled apply & Import/Export ---

    fun setStagedMode(mode: AppPolicyMode) {
        // Switching mode NEVER clears selected packages (M12.2)!
        val cur = _ui.value.stagedPolicy
        _ui.value = _ui.value.copy(stagedPolicy = cur.copy(mode = mode), bannerError = null)
    }

    fun toggleStagedPackage(packageName: String) {
        val cur = _ui.value.stagedPolicy
        val next = cur.packages.toMutableSet()
        if (packageName in next) next.remove(packageName) else next.add(packageName)
        _ui.value = _ui.value.copy(stagedPolicy = cur.copy(packages = next), bannerError = null)
    }

    fun applyStagedPolicy() {
        val candidate = _ui.value.stagedPolicy
        val eval = AppPolicyEvaluator.evaluateOnDevice(appContext, candidate)
        if (eval is PolicyEvaluation.Blocked) {
            _ui.value = _ui.value.copy(bannerError = eval.reason)
            return
        }
        policyStore.savePolicy(candidate)
        val vpnActive = _ui.value.vpn.active
        _ui.value = _ui.value.copy(
            savedPolicy = candidate,
            bannerError = null,
            toastMessage = if (vpnActive) {
                "Выбор сохранён · переподключение VPN"
            } else {
                "Выбор сохранён"
            }
        )
        if (vpnActive) {
            WireTireVpnService.reapplyPolicy(appContext)
        }
    }

    fun buildExportAppPolicyJson(): String {
        return AppPolicyTransfer.exportJson(
            policy = _ui.value.stagedPolicy,
            selfPackage = appContext.packageName
        )
    }

    fun onAppPolicyExported(success: Boolean, errorMessage: String? = null) {
        if (success) {
            val count = _ui.value.stagedPolicy.packages.size
            _ui.value = _ui.value.copy(
                bannerError = null,
                toastMessage = "Список приложений сохранён ($count)"
            )
        } else if (!errorMessage.isNullOrBlank()) {
            _ui.value = _ui.value.copy(bannerError = "Ошибка экспорта списка: $errorMessage")
        }
    }

    fun onAppPolicyImportContent(rawText: String) {
        val parsed = AppPolicyTransfer.parseImport(rawText, appContext.packageName)
        parsed.onSuccess { imported ->
            _ui.value = _ui.value.copy(
                pendingImport = imported,
                bannerError = null
            )
        }.onFailure { err ->
            _ui.value = _ui.value.copy(
                pendingImport = null,
                bannerError = "Ошибка импорта: ${err.message}"
            )
        }
    }

    fun onAppPolicyImportError(errorMessage: String) {
        _ui.value = _ui.value.copy(
            pendingImport = null,
            bannerError = "Ошибка импорта: $errorMessage"
        )
    }

    fun confirmImportPolicy(replaceExisting: Boolean) {
        val imported = _ui.value.pendingImport ?: return
        val nextPolicy = AppPolicyTransfer.applyImported(
            current = _ui.value.stagedPolicy,
            imported = imported,
            replaceExisting = replaceExisting
        )
        _ui.value = _ui.value.copy(
            stagedPolicy = nextPolicy,
            pendingImport = null,
            bannerError = null,
            toastMessage = "Импортировано ${imported.packages.size}. Нажмите «Применить»."
        )
        refreshInstalledApps()
    }

    fun dismissPendingImport() {
        _ui.value = _ui.value.copy(pendingImport = null)
    }

    // --- Owner Network, User, CA Signer & Device management ---

    fun createUser(userId: String, role: String = "user", initialRouteIds: List<String> = emptyList()) {
        val cur = _ui.value
        val cleanId = userId.trim()
        if (!cur.isOwner || cleanId.isEmpty()) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Добавление пользователя $cleanId…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    GoBridge.userUpsert(cfgDir, cleanId, role, true)
                    if (!role.equals("owner", ignoreCase = true)) {
                        for (rid in initialRouteIds) {
                            GoBridge.routeSetGrant(cfgDir, cleanId, rid, true)
                        }
                    }
                }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    toastMessage = "Пользователь $cleanId сохранён"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Не удалось сохранить пользователя: ${err.message}"
                )
            }
        }
    }

    fun setUserEnabled(userId: String, role: String, enabled: Boolean) {
        val cur = _ui.value
        val cleanId = userId.trim()
        if (!cur.isOwner || cleanId.isEmpty()) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Обновление пользователя $cleanId…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.userUpsert(cfgDir, cleanId, role, enabled) }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    toastMessage = if (enabled) "Пользователь $cleanId включён" else "Пользователь $cleanId отключён"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Ошибка обновления пользователя: ${err.message}"
                )
            }
        }
    }

    fun setUserRouteGrant(userId: String, routeId: String, granted: Boolean) {
        val cur = _ui.value
        if (!cur.isOwner || userId.isBlank() || routeId.isBlank()) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Обновление доступа к маршруту…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.routeSetGrant(cfgDir, userId.trim(), routeId.trim(), granted) }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    toastMessage = if (granted) "Доступ к маршруту выдан" else "Доступ к маршруту снят"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Не удалось изменить доступ: ${err.message}"
                )
            }
        }
    }

    fun createInvite(
        userId: String,
        kind: String = "device",
        endpointOverride: String = "",
        targetDeviceId: String = ""
    ) {
        val cur = _ui.value
        if (cur.isRevoked) return
        val cleanUser = userId.trim().ifBlank { cur.core.userId.trim() }
        val cleanTargetDevice = targetDeviceId.trim()
        if (cleanUser.isEmpty()) return
        val isSelfDeviceInvite = kind == "device" && cleanUser == cur.core.userId
        if (!cur.isOwner && !isSelfDeviceInvite) return
        val knownUsers = cur.core.users.map { it.userId }.toSet()
        val shouldEnsureUser = cur.isOwner && kind == "device" && cleanUser != cur.core.userId && cleanUser !in knownUsers
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Создание приглашения…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    if (shouldEnsureUser) {
                        GoBridge.userUpsert(cfgDir, cleanUser, "user", true)
                    }
                    GoBridge.inviteCreate(cfgDir, cleanUser, kind, 900L, endpointOverride.trim(), cleanTargetDevice)
                }
            }
            res.onSuccess { uri ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    generatedInviteUri = uri,
                    generatedInviteTargetDevice = cleanTargetDevice.ifBlank { null },
                    toastMessage = if (cleanTargetDevice.isNotEmpty()) {
                        "Приглашение для переподключения $cleanTargetDevice создано"
                    } else {
                        "Приглашение создано (действует 15 мин)"
                    }
                )
                if (shouldEnsureUser) {
                    refreshAll()
                }
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = "Создание приглашения: ${err.message}")
            }
        }
    }

    fun clearGeneratedInvite() {
        _ui.value = _ui.value.copy(generatedInviteUri = null, generatedInviteTargetDevice = null)
    }

    fun onCaBackupFileLoaded(content: String) {
        _ui.value = _ui.value.copy(
            stagedCaBackupContent = content,
            bannerError = null,
            toastMessage = "Файл загружен. Введите пароль резервной копии (если файл зашифрован) и нажмите «Импортировать»."
        )
    }

    fun onCaBackupFileError(errorMessage: String) {
        _ui.value = _ui.value.copy(bannerError = "Чтение файла CA: $errorMessage")
    }

    fun updateStagedCaBackupContent(content: String) {
        _ui.value = _ui.value.copy(stagedCaBackupContent = content, bannerError = null)
    }

    fun importCaKey(rawContent: String, passphrase: String) {
        val cur = _ui.value
        if (!cur.isOwner) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Проверка и сохранение ключа CA в Keystore…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    KeystoreVault.unsealSecretsIfNeeded(appContext)
                    GoBridge.importCa(cfgDir, rawContent, passphrase)
                    KeystoreVault.sealSecrets(appContext)
                }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    stagedCaBackupContent = "",
                    keystoreBacked = KeystoreVault.isVaultBacked(appContext),
                    toastMessage = "Ключ подписи CA сохранён в Android Keystore"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Импорт ключа CA: ${err.message}"
                )
            }
        }
    }

    fun removeLocalCaKey() {
        val cur = _ui.value
        if (!cur.isOwner) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Удаление ключа подписи CA с устройства…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    GoBridge.removeLocalCa(cfgDir)
                    KeystoreVault.removeLocalCaSecret(appContext)
                }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    toastMessage = "Ключ подписи CA удалён с телефона"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Удаление ключа CA: ${err.message}"
                )
            }
        }
    }

    fun setControlEndpoint(newEndpoint: String) {
        val clean = newEndpoint.trim()
        if (clean.isEmpty()) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Переключение точки входа…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    KeystoreVault.unsealSecretsIfNeeded(appContext)
                    GoBridge.setControlEndpoint(cfgDir, clean)
                    KeystoreVault.sealSecrets(appContext)
                }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    core = _ui.value.core.copy(endpoint = clean),
                    toastMessage = "Точка входа изменена на $clean"
                )
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(
                    busyMessage = null,
                    bannerError = "Смена точки входа: ${err.message}"
                )
            }
        }
    }

    fun approveEnrollment(enrollmentId: String, fingerprint: String) {
        val cur = _ui.value
        if (!cur.isOwner) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Одобрение заявки…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    KeystoreVault.unsealSecretsIfNeeded(appContext)
                    GoBridge.approveEnrollment(cfgDir, enrollmentId, fingerprint)
                    KeystoreVault.sealSecrets(appContext)
                }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(busyMessage = null, toastMessage = "Заявка одобрена")
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = err.message ?: "Ошибка одобрения")
            }
        }
    }

    fun revokeDevice(deviceId: String) {
        val cur = _ui.value
        if (!cur.isOwner) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Отзыв устройства $deviceId…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.revokeDevice(cfgDir, deviceId, "revoked from Android UI") }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(busyMessage = null, toastMessage = "Устройство $deviceId отозвано")
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = "Отзыв устройства: ${err.message}")
            }
        }
    }

    fun deleteDevice(deviceId: String) {
        val cur = _ui.value
        val cleanId = deviceId.trim()
        if (cur.isRevoked || cleanId.isEmpty()) return
        val targetDev = cur.core.devices.firstOrNull { it.deviceId == cleanId }
        if (!cur.isOwner && (targetDev == null || targetDev.userId != cur.core.userId)) return
        scope.launch {
            _ui.value = _ui.value.copy(busyMessage = "Удаление записи об устройстве $cleanId…", bannerError = null)
            val res = withContext(Dispatchers.IO) {
                runCatching { GoBridge.deleteDevice(cfgDir, cleanId) }
            }
            res.onSuccess {
                _ui.value = _ui.value.copy(busyMessage = null, toastMessage = "Устройство $cleanId удалено")
                refreshAll()
            }.onFailure { err ->
                _ui.value = _ui.value.copy(busyMessage = null, bannerError = "Удаление устройства: ${err.message}")
            }
        }
    }

    fun prepareVpnIntent(): android.content.Intent? = VpnService.prepare(appContext)

    fun refreshBatteryOptimizationState() {
        _ui.value = _ui.value.copy(
            batteryOptimizationIgnored = isBatteryOptimizationIgnored(appContext)
        )
    }

    companion object {
        fun isBatteryOptimizationIgnored(context: Context): Boolean {
            return runCatching {
                val pm = context.getSystemService(PowerManager::class.java)
                pm?.isIgnoringBatteryOptimizations(context.packageName) ?: true
            }.getOrDefault(true)
        }
    }

    fun setDefaultRoute(routeId: String) {
        val clean = routeId.trim()
        policyStore.saveDefaultRouteId(clean)
        val routeName = _ui.value.core.routes
            .firstOrNull { it.routeId == clean }
            ?.name
            ?.ifBlank { clean }
            ?: clean
        _ui.value = _ui.value.copy(
            defaultRouteId = clean,
            toastMessage = if (clean.isNotEmpty()) {
                "Маршрут по умолчанию: $routeName"
            } else {
                "Маршрут по умолчанию снят"
            }
        )
    }

    fun setAutoReconnectOnBoot(enabled: Boolean) {
        policyStore.saveAutoReconnectOnBoot(enabled)
        _ui.value = _ui.value.copy(
            autoReconnectOnBoot = enabled,
            toastMessage = if (enabled) {
                "Автоподключение после загрузки включено"
            } else {
                "Автоподключение после загрузки отключено"
            }
        )
    }

    fun dismissRouteCheck() {
        _ui.value = _ui.value.copy(routeCheck = null)
    }

    fun resetNetworkProfile() {
        WireTireVpnService.disconnect(appContext)
        scope.launch {
            withContext(Dispatchers.IO) {
                KeystoreVault.clearProfile(appContext)
                GoBridge.init(cfgDir)
            }
            policyStore.saveLastRoute("", 0L, "", desiredActive = false)
            policyStore.saveDefaultRouteId("")
            _ui.value = _ui.value.copy(
                activeTab = AppTab.ROUTES,
                ownerScreenOpen = false,
                defaultRouteId = "",
                editorDraft = RouteDraft.empty(),
                routeCheck = null,
                invitePreview = null,
                generatedInviteUri = null,
                generatedInviteTargetDevice = null,
                applyPromptRouteId = null,
                applyPromptRevision = 0L,
                pendingConnectRouteId = null,
                disconnectingRouteId = null,
                revocationStoppingVpn = false,
                dataStale = false,
                bannerError = null,
                toastMessage = "Профиль сброшен"
            )
            refreshAll()
        }
    }

    private fun maybeAutoCheckUpdates() {
        if (_ui.value.update.checking || !updateStore.shouldAutoCheck()) return
        checkForUpdates(manual = false)
    }

    fun checkForUpdates(manual: Boolean = true) {
        if (_ui.value.update.checking) return
        scope.launch {
            _ui.value = _ui.value.copy(update = updateStore.loadStatus(checking = true))
            val res = withContext(Dispatchers.IO) {
                runCatching { updateStore.checkOverNetwork(clearPostpone = manual) }
            }
            res.onSuccess { st ->
                val toast = if (manual) {
                    if (st.available) "Доступно обновление v${st.latestVersion}"
                    else "Установлена актуальная версия (${st.currentVersion})"
                } else _ui.value.toastMessage
                _ui.value = _ui.value.copy(update = st, toastMessage = toast)
            }.onFailure { err ->
                val st = updateStore.loadStatus(checking = false, lastError = err.message.orEmpty())
                _ui.value = _ui.value.copy(
                    update = st,
                    bannerError = if (manual) "Проверка обновлений: ${err.message}" else _ui.value.bannerError
                )
            }
        }
    }

    fun setUpdatePostponed(postponed: Boolean) {
        val next = updateStore.setPostponed(postponed)
        _ui.value = _ui.value.copy(update = next)
    }

    fun setUpdateSourceUrl(rawUrl: String) {
        runCatching { updateStore.setSourceUrl(rawUrl) }
            .onSuccess { st ->
                _ui.value = _ui.value.copy(
                    update = st,
                    toastMessage = if (rawUrl.trim().isEmpty()) {
                        "Восстановлен стандартный источник обновлений"
                    } else {
                        "Источник обновлений сохранён"
                    }
                )
                checkForUpdates(manual = true)
            }
            .onFailure { err ->
                _ui.value = _ui.value.copy(bannerError = err.message ?: "Некорректный URL источника обновлений")
            }
    }

    fun openUpdateDownloadInBrowser() {
        val raw = _ui.value.update.downloadUrl.ifBlank { _ui.value.update.releasePageUrl }
        val validUrl = runCatching {
            ReleaseManifestParser.validateHttpsOrLoopbackUrl(raw, allowLoopbackHttp = true).first
        }.getOrElse { err ->
            _ui.value = _ui.value.copy(bannerError = err.message ?: "Некорректная ссылка на обновление")
            return
        }
        runCatching {
            val intent = android.content.Intent(
                android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse(validUrl)
            ).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            appContext.startActivity(intent)
        }.onFailure { err ->
            _ui.value = _ui.value.copy(bannerError = "Не удалось открыть браузер: ${err.message}")
        }
    }
}
