package com.wiretire.android.bridge

import org.json.JSONObject
import java.util.concurrent.atomic.AtomicReference

/**
 * Narrow Kotlin <-> Go JNI boundary.
 * Go owns routes, grants, diagnostics, control plane, and AmneziaWG.
 * Android owns VpnService, TUN ParcelFileDescriptor, protect(fd), notifications, and local app policy.
 */
object GoBridge {
    init {
        System.loadLibrary("wiretire_go")
        System.loadLibrary("wiretire_jni")
    }

    private val protectorRef = AtomicReference<((Int) -> Boolean)?>(null)

    fun setSocketProtector(fn: ((Int) -> Boolean)?) {
        protectorRef.set(fn)
    }

    /**
     * Invoked directly from C/Go BEFORE connect() or bind() on every external AWG UDP
     * and gRPC control-plane TCP socket.
     */
    @JvmStatic
    fun protectSocketFromNative(fd: Int): Boolean {
        val fn = protectorRef.get() ?: return true
        return try {
            fn(fd)
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic private external fun nativeInit(configDir: String, allowedEntriesCsv: String): String
    @JvmStatic private external fun nativeParseInvite(uri: String): String
    @JvmStatic private external fun nativeJoinSubmit(configDir: String, uri: String, deviceId: String): String
    @JvmStatic private external fun nativeJoinComplete(configDir: String): String
    @JvmStatic private external fun nativeGetState(configDir: String): String
    @JvmStatic private external fun nativeGetCachedState(configDir: String): String
    @JvmStatic private external fun nativePrepareTunnel(configDir: String, routeId: String, revision: Long): String
    @JvmStatic private external fun nativeStartTunnel(configDir: String, routeId: String, revision: Long, tunFd: Int): String
    @JvmStatic private external fun nativeStopTunnel(reason: String): String
    @JvmStatic private external fun nativeTunnelStats(): String
    @JvmStatic private external fun nativeNotifyNetworkChanged(): String
    @JvmStatic private external fun nativePokeWatchdog(): String
    @JvmStatic private external fun nativeRouteCheck(configDir: String, routeId: String, revision: Long): String
    @JvmStatic private external fun nativeRouteSave(configDir: String, routeId: String, name: String, relaysCsv: String, exitId: String, allowDirect: Boolean): String
    @JvmStatic private external fun nativeRoutePreparePublish(configDir: String, routeId: String, revision: Long): String
    @JvmStatic private external fun nativeRouteDelete(configDir: String, routeId: String): String
    @JvmStatic private external fun nativeInviteCreate(configDir: String, userId: String, kind: String, ttlSec: Long, endpointOverride: String, targetDeviceId: String): String
    @JvmStatic private external fun nativeApproveEnrollment(configDir: String, enrollmentId: String, fingerprint: String): String
    @JvmStatic private external fun nativeRevokeDevice(configDir: String, deviceId: String, reason: String): String
    @JvmStatic private external fun nativeDeleteDevice(configDir: String, deviceId: String): String
    @JvmStatic private external fun nativeUserUpsert(configDir: String, userId: String, role: String, enabled: Boolean): String
    @JvmStatic private external fun nativeRouteSetGrant(configDir: String, userId: String, routeId: String, granted: Boolean): String
    @JvmStatic private external fun nativeImportCA(configDir: String, rawContent: String, passphrase: String): String
    @JvmStatic private external fun nativeRemoveLocalCA(configDir: String): String
    @JvmStatic private external fun nativeSetControlEndpoint(configDir: String, endpoint: String): String

    private fun unwrap(rawJson: String): JSONObject {
        val root = JSONObject(rawJson)
        if (!root.optBoolean("ok", false)) {
            throw IllegalStateException(root.optString("error", "Unknown Go core error"))
        }
        return root.optJSONObject("data") ?: JSONObject()
    }

    fun init(configDir: String, allowedEntriesCsv: String = "") {
        unwrap(nativeInit(configDir, allowedEntriesCsv))
    }

    fun parseInvite(uri: String): InvitePreview =
        parseInvitePreview(unwrap(nativeParseInvite(uri)))

    fun joinSubmit(configDir: String, uri: String, deviceId: String): JoinSubmitResult =
        parseJoinSubmit(unwrap(nativeJoinSubmit(configDir, uri, deviceId)))

    fun joinComplete(configDir: String): JoinCompleteResult =
        parseJoinComplete(unwrap(nativeJoinComplete(configDir)))

    fun getState(configDir: String): CoreStateSnapshot =
        parseStateSnapshot(unwrap(nativeGetState(configDir)))

    fun getCachedState(configDir: String): CoreStateSnapshot =
        parseStateSnapshot(unwrap(nativeGetCachedState(configDir)))

    fun prepareTunnel(configDir: String, routeId: String, revision: Long = 0L): PreparedTunnel =
        parsePreparedTunnel(unwrap(nativePrepareTunnel(configDir, routeId, revision)))

    fun startTunnel(configDir: String, routeId: String, revision: Long, tunFd: Int): TunnelSnapshot =
        parseTunnelSnapshot(unwrap(nativeStartTunnel(configDir, routeId, revision, tunFd)))

    fun stopTunnel(reason: String = "manual") {
        runCatching { unwrap(nativeStopTunnel(reason)) }
    }

    data class TunnelTrafficStats(
        val active: Boolean,
        val state: String = "",
        val rxBytes: Long,
        val txBytes: Long,
        val needsReestablish: Boolean = false,
        val terminalError: Boolean = false,
        val lastError: String = "",
        val lastErrorCode: String = ""
    )

    fun tunnelStats(): TunnelTrafficStats {
        val data = unwrap(nativeTunnelStats())
        return TunnelTrafficStats(
            active = data.optBoolean("active", false),
            state = data.optString("state", ""),
            rxBytes = data.optLong("rx_bytes", 0L),
            txBytes = data.optLong("tx_bytes", 0L),
            needsReestablish = data.optBoolean("needs_reestablish", false),
            terminalError = data.optBoolean("terminal_error", false),
            lastError = data.optString("last_error", ""),
            lastErrorCode = data.optString("last_error_code", "")
        )
    }

    fun notifyNetworkChanged() {
        runCatching { unwrap(nativeNotifyNetworkChanged()) }
    }

    fun pokeWatchdog() {
        runCatching { unwrap(nativePokeWatchdog()) }
    }

    fun routeCheck(configDir: String, routeId: String, revision: Long = 0L): RouteCheckResult =
        parseRouteCheck(unwrap(nativeRouteCheck(configDir, routeId, revision)))

    fun routeSave(configDir: String, routeId: String, name: String, relays: List<String>, exitId: String, allowDirect: Boolean = false): Long {
        val data = unwrap(nativeRouteSave(configDir, routeId, name, relays.joinToString(","), exitId, allowDirect))
        return data.optLong("saved_revision", 0L)
    }

    fun routePreparePublish(configDir: String, routeId: String, revision: Long) {
        unwrap(nativeRoutePreparePublish(configDir, routeId, revision))
    }

    fun routeDelete(configDir: String, routeId: String) {
        unwrap(nativeRouteDelete(configDir, routeId))
    }

    fun inviteCreate(configDir: String, userId: String, kind: String = "device", ttlSec: Long = 900L, endpointOverride: String = "", targetDeviceId: String = ""): String {
        val data = unwrap(nativeInviteCreate(configDir, userId, kind, ttlSec, endpointOverride, targetDeviceId))
        return data.optString("invite_uri")
    }

    fun approveEnrollment(configDir: String, enrollmentId: String, fingerprint: String) {
        unwrap(nativeApproveEnrollment(configDir, enrollmentId, fingerprint))
    }

    fun revokeDevice(configDir: String, deviceId: String, reason: String) {
        unwrap(nativeRevokeDevice(configDir, deviceId, reason))
    }

    fun deleteDevice(configDir: String, deviceId: String) {
        unwrap(nativeDeleteDevice(configDir, deviceId))
    }

    fun userUpsert(configDir: String, userId: String, role: String = "user", enabled: Boolean = true) {
        unwrap(nativeUserUpsert(configDir, userId, role, enabled))
    }

    fun routeSetGrant(configDir: String, userId: String, routeId: String, granted: Boolean) {
        unwrap(nativeRouteSetGrant(configDir, userId, routeId, granted))
    }

    fun importCa(configDir: String, rawContent: String, passphrase: String = "") {
        unwrap(nativeImportCA(configDir, rawContent, passphrase))
    }

    fun removeLocalCa(configDir: String) {
        unwrap(nativeRemoveLocalCA(configDir))
    }

    fun setControlEndpoint(configDir: String, endpoint: String) {
        unwrap(nativeSetControlEndpoint(configDir, endpoint))
    }
}
