package com.wiretire.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.wiretire.android.MainActivity
import com.wiretire.android.R
import com.wiretire.android.bridge.GoBridge
import com.wiretire.android.policy.AppPolicyEvaluator
import com.wiretire.android.policy.AppPolicyMode
import com.wiretire.android.policy.AppPolicyStore
import com.wiretire.android.policy.DeviceAppPolicy
import com.wiretire.android.policy.PolicyEvaluation
import com.wiretire.android.security.KeystoreVault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

data class VpnRuntimeState(
    val active: Boolean = false,
    val connecting: Boolean = false,
    val connectingRouteId: String = "",
    val routeId: String = "",
    val routeName: String = "",
    val revision: Long = 0,
    val exitId: String = "",
    val entryEndpoint: String = "",
    val tunnelAddress: String = "",
    val dnsServer: String = "",
    val validUntil: String = "",
    val appliedPolicyMode: AppPolicyMode = AppPolicyMode.ALL,
    val appliedPackages: List<String> = emptyList(),
    val lockdownEnabled: Boolean = false,
    val revokedBySystem: Boolean = false,
    val lastError: String = ""
)

/**
 * Native Android VpnService backed by WireTire's shared Go core and AmneziaWG.
 *
 * FD ownership contract:
 * - [tunPfd] is owned exclusively by [WireTireVpnService] and closed on disconnect, re-establish,
 *   [onRevoke], or [onDestroy].
 * - [GoBridge.startTunnel] duplicates [tunPfd.fd] via unix.Dup() so Go exclusively owns its duped fd
 *   and closes it in [GoBridge.stopTunnel].
 * - Every external Go socket (control gRPC TCP + AWG UDP) calls [VpnService.protect] BEFORE
 *   connect()/bind() via [GoBridge.setSocketProtector].
 */
class WireTireVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private var tunPfd: ParcelFileDescriptor? = null
    private var networkCallbackRegistered = false
    private var pkgReceiverRegistered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (tunPfd != null) {
                Log.i(TAG, "Underlying network available; rebinding protected WireTire sockets")
                scope.launch { GoBridge.notifyNetworkChanged() }
            }
        }

        override fun onLost(network: Network) {
            if (tunPfd != null) {
                Log.i(TAG, "Underlying network lost; refreshing protected WireTire sockets")
                scope.launch { GoBridge.notifyNetworkChanged() }
            }
        }
    }

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            if (action != Intent.ACTION_PACKAGE_REMOVED && action != Intent.ACTION_PACKAGE_ADDED) return
            val changedPkg = intent.data?.schemeSpecificPart ?: return
            if (tunPfd == null) return

            scope.launch {
                opMutex.withLock {
                    val store = AppPolicyStore(this@WireTireVpnService)
                    val policy = store.loadPolicy()
                    if (changedPkg in policy.packages) {
                        Log.i(TAG, "Policy-referenced package changed ($action): $changedPkg; re-evaluating policy")
                        val eval = AppPolicyEvaluator.evaluateOnDevice(this@WireTireVpnService, policy)
                        if (eval is PolicyEvaluation.Blocked) {
                            // M12.3: Last selected package disappeared in include mode -> STOP tunnel immediately,
                            // NEVER allow OS to broaden VPN to all apps!
                            Log.w(TAG, "Blocking tunnel because include policy became empty: ${eval.reason}")
                            teardownTunnelLocked(
                                reason = "policy_empty",
                                errorMessage = eval.reason,
                                stopServiceAfter = true
                            )
                        } else if (eval is PolicyEvaluation.Valid && tunPfd != null) {
                            val cur = _runtimeState.value
                            if (cur.active && cur.routeId.isNotEmpty()) {
                                connectInternalLocked(cur.routeId, cur.revision, policy)
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        GoBridge.setSocketProtector { fd -> protect(fd) }
        registerNetworkAndPackageWatchers()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_CONNECT
        when (action) {
            ACTION_DISCONNECT, ACTION_STOP_FROM_NOTIFICATION -> {
                scope.launch {
                    opMutex.withLock {
                        teardownTunnelLocked(reason = "manual", errorMessage = "", stopServiceAfter = true)
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_REAPPLY_POLICY -> {
                val cur = _runtimeState.value
                if (!cur.active || cur.routeId.isEmpty()) {
                    return START_NOT_STICKY
                }
                startForegroundCompat("Переприменение политики…", "Маршрут ${cur.routeName}")
                scope.launch {
                    opMutex.withLock {
                        val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                        connectInternalLocked(cur.routeId, cur.revision, policy)
                    }
                }
                return START_STICKY
            }

            ACTION_CONNECT -> {
                val routeId = intent?.getStringExtra(EXTRA_ROUTE_ID)
                    ?: AppPolicyStore(this).loadLastRoute().first
                val revision = intent?.getLongExtra(EXTRA_REVISION, 0L)
                    ?: AppPolicyStore(this).loadLastRoute().second
                if (routeId.isBlank()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForegroundCompat("Подключение WireTire…", "Маршрут $routeId")
                scope.launch {
                    opMutex.withLock {
                        val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                        connectInternalLocked(routeId, revision, policy)
                    }
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun connectInternalLocked(routeId: String, revision: Long, policy: DeviceAppPolicy) {
        val lockdown = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) isLockdownEnabled else false

        // 1. Strictly evaluate local device-wide app policy BEFORE touching any existing active tunnel!
        val eval = AppPolicyEvaluator.evaluateOnDevice(this, policy)
        if (eval is PolicyEvaluation.Blocked) {
            Log.w(TAG, "Refusing connect/reapply due to invalid app policy: ${eval.reason}")
            val prev = _runtimeState.value
            _runtimeState.value = prev.copy(
                connecting = false,
                connectingRouteId = "",
                lockdownEnabled = lockdown,
                lastError = eval.reason
            )
            if (!prev.active) {
                stopForegroundCompat()
                stopSelf()
            } else {
                // Previous working tunnel & actual policy stay preserved!
                updateNotification(
                    "WireTire · ${prev.routeName.ifBlank { prev.routeId }}",
                    "Выход: ${prev.exitId} · ${prev.appliedPolicyMode.titleRu} (ошибка новой политики)"
                )
            }
            return
        }
        val validPolicy = eval as PolicyEvaluation.Valid

        val prev = _runtimeState.value
        _runtimeState.value = prev.copy(
            connecting = true,
            connectingRouteId = routeId,
            revokedBySystem = false,
            lockdownEnabled = lockdown,
            lastError = ""
        )

        try {
            KeystoreVault.unsealSecretsIfNeeded(this)
            val cfgDir = KeystoreVault.runtimeConfigDir(this).absolutePath
            GoBridge.init(cfgDir)
            GoBridge.setSocketProtector { fd -> protect(fd) }

            // 2. Fetch prepared profile from Go core (strictly via protected socket & entry node).
            val prep = GoBridge.prepareTunnel(cfgDir, routeId, revision)
            KeystoreVault.sealSecrets(this)

            // 3. Configure Android VpnService.Builder with single policy list & IPv6 leak capture.
            val builder = Builder()
                .setSession("WireTire · ${prep.routeName.ifBlank { prep.routeId }}")
                .setMtu(prep.mtu.coerceIn(1200, 1500))

            val addrParts = prep.tunnelAddress.split("/")
            val tunIp = addrParts[0]
            val tunPrefix = addrParts.getOrNull(1)?.toIntOrNull() ?: 32
            builder.addAddress(tunIp, tunPrefix)
            builder.addRoute("0.0.0.0", 0)
            // Capture IPv6 into TUN as well so protected apps cannot leak IPv6 directly outside VPN.
            builder.addAddress("fd00:7774::2", 128)
            builder.addRoute("::", 0)

            if (prep.dnsServer.isNotBlank()) {
                builder.addDnsServer(prep.dnsServer)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Apply AT MOST ONE list type per Builder!
            when (validPolicy.mode) {
                AppPolicyMode.ALL -> {
                    // No allow/disallow list; own external sockets are protected via VpnService.protect().
                }
                AppPolicyMode.INCLUDE -> {
                    for (pkg in validPolicy.effectivePackages) {
                        builder.addAllowedApplication(pkg)
                    }
                }
                AppPolicyMode.EXCLUDE -> {
                    for (pkg in validPolicy.effectivePackages) {
                        builder.addDisallowedApplication(pkg)
                    }
                }
            }

            // Tear down previous Go tunnel before establishing replacement interface in one controlled reconnect.
            GoBridge.stopTunnel("reconnecting")
            val oldPfd = tunPfd
            val newPfd = builder.establish()
            if (newPfd == null) {
                oldPfd?.close()
                tunPfd = null
                throw IllegalStateException("Системное разрешение VPN не выдано или отозвано ОС")
            }
            oldPfd?.close()
            tunPfd = newPfd

            // 4. Start real AmneziaWG over duplicated TUN fd and verify real tunnel DNS before marking active!
            val tunSnap = GoBridge.startTunnel(cfgDir, prep.routeId, prep.revision, newPfd.fd)
            if (tunSnap.state != "connected") {
                throw IllegalStateException(tunSnap.lastError.ifBlank { "Туннель не прошёл проверку DNS через выход" })
            }

            AppPolicyStore(this).saveLastRoute(prep.routeId, prep.revision)

            val displayName = prep.routeName.ifBlank { prep.routeId }
            val policyLabel = when (validPolicy.mode) {
                AppPolicyMode.ALL -> "Все приложения"
                AppPolicyMode.INCLUDE -> "Только выбранные (${validPolicy.effectivePackages.size})"
                AppPolicyMode.EXCLUDE -> "Кроме выбранных (${validPolicy.effectivePackages.size})"
            }
            updateNotification("WireTire · $displayName (v${prep.revision})", "Выход: ${prep.exitId} · $policyLabel")

            _runtimeState.value = VpnRuntimeState(
                active = true,
                connecting = false,
                connectingRouteId = "",
                routeId = prep.routeId,
                routeName = displayName,
                revision = prep.revision,
                exitId = prep.exitId,
                entryEndpoint = prep.entryEndpoint,
                tunnelAddress = prep.tunnelAddress,
                dnsServer = prep.dnsServer,
                validUntil = prep.validUntil,
                appliedPolicyMode = validPolicy.mode,
                appliedPackages = validPolicy.effectivePackages,
                lockdownEnabled = lockdown,
                revokedBySystem = false,
                lastError = ""
            )
            Log.i(TAG, "WireTire VPN connected: route=${prep.routeId} rev=${prep.revision} tun=${prep.tunnelAddress} dns=${prep.dnsServer} policy=${validPolicy.mode.wireName}(${validPolicy.effectivePackages.size})")
        } catch (t: Throwable) {
            Log.e(TAG, "WireTire VPN connect failed: ${t.message}", t)
            GoBridge.stopTunnel("connect_failed")
            runCatching { tunPfd?.close() }
            tunPfd = null
            _runtimeState.value = VpnRuntimeState(
                active = false,
                connecting = false,
                connectingRouteId = "",
                routeId = "",
                revision = 0,
                appliedPolicyMode = validPolicy.mode,
                appliedPackages = validPolicy.effectivePackages,
                lockdownEnabled = lockdown,
                revokedBySystem = false,
                lastError = t.message ?: "Ошибка подключения VPN"
            )
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun teardownTunnelLocked(reason: String, errorMessage: String, stopServiceAfter: Boolean, revokedByOs: Boolean = false) {
        GoBridge.stopTunnel(reason)
        runCatching { tunPfd?.close() }
        tunPfd = null
        val prev = _runtimeState.value
        _runtimeState.value = prev.copy(
            active = false,
            connecting = false,
            connectingRouteId = "",
            routeId = "",
            routeName = "",
            revision = 0,
            exitId = "",
            entryEndpoint = "",
            tunnelAddress = "",
            dnsServer = "",
            validUntil = "",
            revokedBySystem = revokedByOs,
            lastError = errorMessage
        )
        if (stopServiceAfter) {
            stopForegroundCompat()
            stopSelf()
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VpnService.onRevoke() called by Android OS")
        scope.launch {
            opMutex.withLock {
                teardownTunnelLocked(
                    reason = "revoked_by_os",
                    errorMessage = "Системное разрешение VPN отозвано Android (возможно, включён другой VPN). Нажмите «Подключить», чтобы выдать разрешение заново.",
                    stopServiceAfter = true,
                    revokedByOs = true
                )
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkAndPackageWatchers()
        GoBridge.stopTunnel("service_destroyed")
        GoBridge.setSocketProtector(null)
        runCatching { tunPfd?.close() }
        tunPfd = null
        _runtimeState.value = _runtimeState.value.copy(
            active = false,
            connecting = false,
            connectingRouteId = "",
            routeId = ""
        )
        scope.cancel()
        super.onDestroy()
    }

    private fun registerNetworkAndPackageWatchers() {
        val cm = getSystemService(ConnectivityManager::class.java)
        if (cm != null && !networkCallbackRegistered) {
            runCatching {
                cm.registerDefaultNetworkCallback(networkCallback)
                networkCallbackRegistered = true
            }
        }
        if (!pkgReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addDataScheme("package")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(packageReceiver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(packageReceiver, filter)
            }
            pkgReceiverRegistered = true
        }
    }

    private fun unregisterNetworkAndPackageWatchers() {
        if (networkCallbackRegistered) {
            val cm = getSystemService(ConnectivityManager::class.java)
            runCatching { cm?.unregisterNetworkCallback(networkCallback) }
            networkCallbackRegistered = false
        }
        if (pkgReceiverRegistered) {
            runCatching { unregisterReceiver(packageReceiver) }
            pkgReceiverRegistered = false
        }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(
            CHANNEL_ID,
            "WireTire VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Состояние активного туннеля WireTire"
            setShowBadge(false)
        }
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, WireTireVpnService::class.java).setAction(ACTION_STOP_FROM_NOTIFICATION),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_wiretire_launcher)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Отключить", stopIntent)
            .build()
    }

    private fun startForegroundCompat(title: String, text: String) {
        val notif = buildNotification(title, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(title: String, text: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    companion object {
        private const val TAG = "WireTireVpnService"
        private const val CHANNEL_ID = "wiretire_vpn_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_CONNECT = "com.wiretire.android.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.wiretire.android.ACTION_DISCONNECT"
        const val ACTION_REAPPLY_POLICY = "com.wiretire.android.ACTION_REAPPLY_POLICY"
        const val ACTION_STOP_FROM_NOTIFICATION = "com.wiretire.android.ACTION_STOP_FROM_NOTIFICATION"
        const val EXTRA_ROUTE_ID = "route_id"
        const val EXTRA_REVISION = "revision"

        private val _runtimeState = MutableStateFlow(VpnRuntimeState())
        val runtimeState: StateFlow<VpnRuntimeState> = _runtimeState.asStateFlow()

        fun startConnect(context: Context, routeId: String, revision: Long = 0L) {
            val intent = Intent(context, WireTireVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_ROUTE_ID, routeId)
                putExtra(EXTRA_REVISION, revision)
            }
            context.startForegroundService(intent)
        }

        fun disconnect(context: Context) {
            val intent = Intent(context, WireTireVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }

        fun reapplyPolicy(context: Context) {
            val intent = Intent(context, WireTireVpnService::class.java).apply {
                action = ACTION_REAPPLY_POLICY
            }
            context.startForegroundService(intent)
        }
    }
}
