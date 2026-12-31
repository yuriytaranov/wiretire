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
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale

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

internal data class UnderlyingNetCandidate<Id>(
    val id: Id,
    val validated: Boolean,
    val isWifiOrEthernet: Boolean,
    val isCellular: Boolean,
    val linkAddrsSignature: String = ""
)

internal object UnderlyingNetworkSelector {
    /**
     * Ranks physical non-VPN networks for VpnService.setUnderlyingNetworks and UDP socket handover:
     * prefers VALIDATED networks first (avoiding unvalidated captive Wi-Fi while LTE works),
     * then Wi-Fi/Ethernet over Cellular.
     */
    fun <Id> rankCandidates(candidates: Collection<UnderlyingNetCandidate<Id>>): List<UnderlyingNetCandidate<Id>> {
        return candidates.sortedWith(
            compareByDescending<UnderlyingNetCandidate<Id>> { it.validated }
                .thenByDescending { it.isWifiOrEthernet }
                .thenByDescending { it.isCellular }
        )
    }
}

/**
 * Native Android VpnService backed by WireTire's shared Go core and AmneziaWG.
 *
 * FD ownership contract:
 * - [tunPfd] is owned exclusively by [WireTireVpnService] and closed on disconnect, re-establish,
 *   [onRevoke], or [onDestroy].
 * - [GoBridge.startTunnel] duplicates [tunPfd.fd] via unix.Dup() so Go exclusively owns its duped fd
 *   and closes it in [GoBridge.stopTunnel].
 * - Every external Go socket (control gRPC TCP + AWG UDP) calls [VpnService.protect] BEFORE
 *   connect()/bind() via [GoBridge.setSocketProtector], and [com.wiretire.android] itself is also
 *   excluded from TUN in ALL/EXCLUDE/INCLUDE modes so its own DNS and update checks always use
 *   the physical underlay directly.
 */
class WireTireVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private var tunPfd: ParcelFileDescriptor? = null
    private var trafficMonitorJob: Job? = null
    private var bootRestoreJob: Job? = null
    private val netReadySignal = Channel<Unit>(Channel.CONFLATED)
    private var networkCallbackRegistered = false
    private var pkgReceiverRegistered = false
    private var powerReceiverRegistered = false

    private val underlyingLock = Any()
    private val underlyingCaps = LinkedHashMap<Network, NetworkCapabilities>()
    private val underlyingAddrs = LinkedHashMap<Network, String>()
    private var lastOrderedUnderlying: List<Network> = emptyList()
    private var lastPrimaryNetwork: Network? = null
    private var lastPrimaryAddrSig: String = ""

    @Volatile private var lastNotifTitle: String? = null
    @Volatile private var lastNotifText: String? = null

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val cm = getSystemService(ConnectivityManager::class.java)
            val caps = runCatching { cm?.getNetworkCapabilities(network) }.getOrNull()
            val lp = runCatching { cm?.getLinkProperties(network) }.getOrNull()
            onPhysicalNetworkStateUpdated(network, caps, lp, removed = false)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            onPhysicalNetworkStateUpdated(network, networkCapabilities, null, removed = false)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            onPhysicalNetworkStateUpdated(network, null, linkProperties, removed = false)
        }

        override fun onLost(network: Network) {
            onPhysicalNetworkStateUpdated(network, null, null, removed = true)
        }
    }

    private fun onPhysicalNetworkStateUpdated(
        network: Network,
        caps: NetworkCapabilities?,
        lp: LinkProperties?,
        removed: Boolean
    ) {
        var orderedNetworks: List<Network> = emptyList()
        var underlyingListChanged = false
        var shouldRebindSockets = false
        var hasAnyNetwork = false

        synchronized(underlyingLock) {
            if (removed) {
                underlyingCaps.remove(network)
                underlyingAddrs.remove(network)
            } else {
                if (caps != null) {
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        return
                    }
                    underlyingCaps[network] = caps
                } else if (network !in underlyingCaps) {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val fetched = runCatching { cm?.getNetworkCapabilities(network) }.getOrNull()
                    if (fetched != null) {
                        if (!fetched.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                            return
                        }
                        underlyingCaps[network] = fetched
                    }
                }
                if (lp != null) {
                    val sig = lp.linkAddresses
                        .mapNotNull { it.address?.hostAddress }
                        .sorted()
                        .joinToString(",")
                    underlyingAddrs[network] = sig
                } else if (network !in underlyingAddrs) {
                    underlyingAddrs[network] = ""
                }
            }

            val candidates = underlyingCaps.entries.map { (net, nc) ->
                val validated = nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                val wifiOrEth = nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                val cell = nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                UnderlyingNetCandidate(
                    id = net,
                    validated = validated,
                    isWifiOrEthernet = wifiOrEth,
                    isCellular = cell,
                    linkAddrsSignature = underlyingAddrs[net].orEmpty()
                )
            }
            val ranked = UnderlyingNetworkSelector.rankCandidates(candidates)
            orderedNetworks = ranked.map { it.id }
            if (orderedNetworks != lastOrderedUnderlying) {
                lastOrderedUnderlying = orderedNetworks
                underlyingListChanged = true
            }

            val primary = ranked.firstOrNull()
            hasAnyNetwork = primary != null
            if (primary == null) {
                lastPrimaryNetwork = null
                lastPrimaryAddrSig = ""
            } else {
                val prevNet = lastPrimaryNetwork
                val prevSig = lastPrimaryAddrSig
                val addrChanged = prevNet == primary.id &&
                    prevSig.isNotEmpty() &&
                    primary.linkAddrsSignature.isNotEmpty() &&
                    prevSig != primary.linkAddrsSignature
                if (prevNet != primary.id || addrChanged) {
                    lastPrimaryNetwork = primary.id
                    lastPrimaryAddrSig = primary.linkAddrsSignature
                    if (tunPfd != null) {
                        shouldRebindSockets = true
                    }
                } else if (prevSig.isEmpty() && primary.linkAddrsSignature.isNotEmpty()) {
                    lastPrimaryAddrSig = primary.linkAddrsSignature
                }
            }
        }

        if (hasAnyNetwork) {
            netReadySignal.trySend(Unit)
        }
        if (tunPfd != null && underlyingListChanged) {
            runCatching {
                setUnderlyingNetworks(if (orderedNetworks.isEmpty()) emptyArray() else orderedNetworks.toTypedArray())
            }
        }
        if (tunPfd != null && shouldRebindSockets) {
            Log.i(TAG, "Physical underlying network changed (count=${orderedNetworks.size}); rebinding protected WireTire sockets")
            scope.launch { GoBridge.notifyNetworkChanged() }
        }
    }

    private fun applyCurrentUnderlyingNetworksToVpn() {
        val nets = synchronized(underlyingLock) { lastOrderedUnderlying }
        if (nets.isNotEmpty()) {
            runCatching { setUnderlyingNetworks(nets.toTypedArray()) }
        }
    }

    private val powerStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            if (tunPfd == null) return
            when (action) {
                Intent.ACTION_SCREEN_ON -> {
                    scope.launch { GoBridge.pokeWatchdog() }
                }
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                    val pm = getSystemService(PowerManager::class.java)
                    if (pm != null && !pm.isDeviceIdleMode) {
                        Log.i(TAG, "Device exited Doze idle mode; waking WireTire tunnel supervisor")
                        scope.launch { GoBridge.pokeWatchdog() }
                    }
                }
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
                bootRestoreJob?.cancel()
                bootRestoreJob = null
                AppPolicyStore(this).setDesiredActive(false)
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
                startForegroundCompat(notificationTitleFor(cur.routeName.ifBlank { cur.routeId }))
                scope.launch {
                    opMutex.withLock {
                        val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                        connectInternalLocked(cur.routeId, cur.revision, policy, cur.routeName)
                    }
                }
                return START_STICKY
            }

            ACTION_BOOT_RESTORE, VpnService.SERVICE_INTERFACE -> {
                val store = AppPolicyStore(this)
                val (savedId, savedRev) = store.loadLastRoute()
                val defaultId = store.loadDefaultRouteId()
                val fallbackId = if (action == VpnService.SERVICE_INTERFACE && defaultId.isNotBlank()) defaultId else savedId
                val routeId = intent?.getStringExtra(EXTRA_ROUTE_ID)?.ifBlank { fallbackId } ?: fallbackId
                val revision = intent?.getLongExtra(EXTRA_REVISION, if (routeId == savedId) savedRev else 0L)
                    ?: if (routeId == savedId) savedRev else 0L
                val routeNameHint = intent?.getStringExtra(EXTRA_ROUTE_NAME)
                    ?.ifBlank { store.loadLastRouteName() }
                    ?: store.loadLastRouteName()
                if (routeId.isBlank() || VpnService.prepare(this) != null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                store.setDesiredActive(true)
                startForegroundCompat(
                    notificationTitleFor(routeNameHint.ifBlank { routeId }),
                    "Ожидание сети…"
                )
                startResilientBootConnect(routeId, revision, routeNameHint)
                return START_STICKY
            }

            ACTION_CONNECT -> {
                bootRestoreJob?.cancel()
                bootRestoreJob = null
                val store = AppPolicyStore(this)
                val routeId = intent?.getStringExtra(EXTRA_ROUTE_ID)
                    ?: store.loadLastRoute().first
                val revision = intent?.getLongExtra(EXTRA_REVISION, 0L)
                    ?: store.loadLastRoute().second
                val routeNameHint = intent?.getStringExtra(EXTRA_ROUTE_NAME)
                    ?.ifBlank { store.loadLastRouteName() }
                    ?: store.loadLastRouteName()
                if (routeId.isBlank()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                store.saveLastRoute(routeId, revision, routeNameHint, desiredActive = true)
                startForegroundCompat(notificationTitleFor(routeNameHint.ifBlank { routeId }))
                scope.launch {
                    opMutex.withLock {
                        val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                        connectInternalLocked(routeId, revision, policy, routeNameHint)
                    }
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    /**
     * Retries connecting after OS boot / Always-On VPN startup while Wi-Fi or cellular data is
     * still associating, waking immediately as soon as [networkCallback] reports an online network.
     */
    private fun startResilientBootConnect(routeId: String, revision: Long, routeNameHint: String) {
        bootRestoreJob?.cancel()
        bootRestoreJob = scope.launch {
            val backoffsMs = longArrayOf(1500L, 2500L, 4000L, 6000L, 10000L, 15000L)
            var attempt = 0
            while (isActive) {
                val keepTrying = opMutex.withLock {
                    if (_runtimeState.value.active && _runtimeState.value.routeId == routeId) {
                        return@withLock false
                    }
                    val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                    connectInternalLocked(
                        routeId = routeId,
                        revision = revision,
                        policy = policy,
                        routeNameHint = routeNameHint,
                        keepAliveOnTransientFailure = attempt < 18
                    )
                }
                if (!keepTrying || _runtimeState.value.active) {
                    break
                }
                val waitMs = backoffsMs[attempt.coerceAtMost(backoffsMs.lastIndex)]
                attempt++
                withTimeoutOrNull(waitMs) {
                    netReadySignal.receive()
                }
            }
        }
    }

    /**
     * @return true if caller should keep retrying (only when [keepAliveOnTransientFailure] is true
     *         and the failure was a transient early-boot network error rather than policy/revoke).
     */
    private fun connectInternalLocked(
        routeId: String,
        revision: Long,
        policy: DeviceAppPolicy,
        routeNameHint: String = "",
        keepAliveOnTransientFailure: Boolean = false
    ): Boolean {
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
                updateNotification(notificationTitleFor(prev.routeName.ifBlank { prev.routeId }))
            }
            return false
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

            // 3. Configure Android VpnService.Builder with single policy list & IPv6 leak capture
            // (Go immediately replies ICMPv6 Administratively Prohibited to captured IPv6 packets
            // so client apps fail over to IPv4 in <1ms without hanging in TCP_SYN_SENT).
            val builder = Builder()
                .setSession("WireTire · ${prep.routeName.ifBlank { prep.routeId }}")
                .setMtu(prep.mtu.coerceIn(1200, 1500))

            val addrParts = prep.tunnelAddress.split("/")
            val tunIp = addrParts[0]
            val tunPrefix = addrParts.getOrNull(1)?.toIntOrNull() ?: 32
            builder.addAddress(tunIp, tunPrefix)
            builder.addRoute("0.0.0.0", 0)
            builder.addAddress("fd00:7774::2", 128)
            builder.addRoute("::", 0)

            if (prep.dnsServer.isNotBlank()) {
                builder.addDnsServer(prep.dnsServer)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Apply AT MOST ONE list type per Builder, always keeping WireTire itself outside TUN
            // so its own DNS resolution, gRPC control channel, and update checks use the physical network!
            when (validPolicy.mode) {
                AppPolicyMode.ALL -> {
                    runCatching { builder.addDisallowedApplication(packageName) }
                }
                AppPolicyMode.INCLUDE -> {
                    for (pkg in validPolicy.effectivePackages) {
                        if (pkg != packageName) {
                            builder.addAllowedApplication(pkg)
                        }
                    }
                }
                AppPolicyMode.EXCLUDE -> {
                    runCatching { builder.addDisallowedApplication(packageName) }
                    for (pkg in validPolicy.effectivePackages) {
                        if (pkg != packageName) {
                            builder.addDisallowedApplication(pkg)
                        }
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
            applyCurrentUnderlyingNetworksToVpn()

            // 4. Start real AmneziaWG over duplicated TUN fd and verify end-to-end AWG handshake before marking active!
            val tunSnap = GoBridge.startTunnel(cfgDir, prep.routeId, prep.revision, newPfd.fd)
            if (tunSnap.state != "connected") {
                throw IllegalStateException(tunSnap.lastError.ifBlank { "Туннель не установил рукопожатие с выходом" })
            }

            val displayName = prep.routeName.ifBlank { routeNameHint.ifBlank { prep.routeId } }
            AppPolicyStore(this).saveLastRoute(prep.routeId, prep.revision, displayName, desiredActive = true)
            updateNotification(notificationTitleFor(displayName), notificationTrafficTextFor(0L, 0L))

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
            startTrafficMonitorLoop(displayName)
            Log.i(TAG, "WireTire VPN connected: route=${prep.routeId} rev=${prep.revision} tun=${prep.tunnelAddress} dns=${prep.dnsServer} policy=${validPolicy.mode.wireName}(${validPolicy.effectivePackages.size})")
            return false
        } catch (t: Throwable) {
            val msg = t.message ?: "Ошибка подключения VPN"
            val isPermanentReject = msg.contains("DEVICE_REVOKED", ignoreCase = true) ||
                msg.contains("Системное разрешение VPN", ignoreCase = true)
            if (isPermanentReject) {
                AppPolicyStore(this).setDesiredActive(false)
            }
            Log.e(TAG, "WireTire VPN connect failed (bootRetry=${keepAliveOnTransientFailure && !isPermanentReject}): $msg", t)
            stopTrafficMonitorLoop()
            GoBridge.stopTunnel("connect_failed")
            runCatching { tunPfd?.close() }
            tunPfd = null

            if (keepAliveOnTransientFailure && !isPermanentReject) {
                val fallbackTitle = notificationTitleFor(routeNameHint.ifBlank { routeId })
                updateNotification(fallbackTitle, "Ожидание сети…")
                _runtimeState.value = VpnRuntimeState(
                    active = false,
                    connecting = true,
                    connectingRouteId = routeId,
                    routeId = routeId,
                    routeName = routeNameHint,
                    revision = revision,
                    appliedPolicyMode = validPolicy.mode,
                    appliedPackages = validPolicy.effectivePackages,
                    lockdownEnabled = lockdown,
                    revokedBySystem = false,
                    lastError = ""
                )
                return true
            }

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
                lastError = msg
            )
            stopForegroundCompat()
            stopSelf()
            return false
        }
    }

    private fun teardownTunnelLocked(reason: String, errorMessage: String, stopServiceAfter: Boolean, revokedByOs: Boolean = false) {
        stopTrafficMonitorLoop()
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
        bootRestoreJob?.cancel()
        bootRestoreJob = null
        AppPolicyStore(this).setDesiredActive(false)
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
        bootRestoreJob?.cancel()
        bootRestoreJob = null
        stopTrafficMonitorLoop()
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
                // Watch ONLY physical non-VPN internet networks! registerDefaultNetworkCallback()
                // would bind to WireTire's own VpnService network once established and miss Wi-Fi <-> LTE switches.
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerNetworkCallback(request, networkCallback)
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
        if (!powerReceiverRegistered) {
            val powerFilter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(powerStateReceiver, powerFilter, RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(powerStateReceiver, powerFilter)
            }
            powerReceiverRegistered = true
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
        if (powerReceiverRegistered) {
            runCatching { unregisterReceiver(powerStateReceiver) }
            powerReceiverRegistered = false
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

    internal fun notificationTitleFor(connectionName: String): String {
        val clean = connectionName.trim()
        return clean.ifEmpty { "VPN" }
    }

    internal fun formatRateBytesPerSec(bytesPerSec: Long): String {
        val v = bytesPerSec.coerceAtLeast(0L)
        return when {
            v < 1024L -> "$v B/s"
            v < 100L * 1024L -> String.format(Locale.US, "%.1f KB/s", v / 1024.0)
            v < 1024L * 1024L -> "${v / 1024L} KB/s"
            v < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB/s", v / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB/s", v / (1024.0 * 1024.0 * 1024.0))
        }
    }

    internal fun notificationTrafficTextFor(rxBytesPerSec: Long, txBytesPerSec: Long): String {
        return "↓ ${formatRateBytesPerSec(rxBytesPerSec)}   ↑ ${formatRateBytesPerSec(txBytesPerSec)}"
    }

    private fun startTrafficMonitorLoop(initialRouteName: String) {
        trafficMonitorJob?.cancel()
        trafficMonitorJob = scope.launch {
            val initStats = runCatching { GoBridge.tunnelStats() }.getOrNull()
            var prevRx = initStats?.rxBytes ?: 0L
            var prevTx = initStats?.txBytes ?: 0L
            var prevTimeMs = SystemClock.elapsedRealtime()

            while (isActive && tunPfd != null) {
                delay(1500L)
                if (tunPfd == null) break
                val nowMs = SystemClock.elapsedRealtime()
                val dtMs = (nowMs - prevTimeMs).coerceAtLeast(1L)
                val cur = runCatching { GoBridge.tunnelStats() }.getOrNull() ?: continue

                if (cur.terminalError) {
                    Log.w(TAG, "Go tunnel reported permanent auth/grant error (${cur.lastErrorCode}): ${cur.lastError}; closing VpnService TUN")
                    AppPolicyStore(this@WireTireVpnService).setDesiredActive(false)
                    opMutex.withLock {
                        if (tunPfd != null) {
                            teardownTunnelLocked(
                                reason = cur.lastErrorCode.ifBlank { "terminal_error" },
                                errorMessage = cur.lastError.ifBlank { "Доступ к маршруту прекращён" },
                                stopServiceAfter = true
                            )
                        }
                    }
                    break
                }

                if (cur.needsReestablish) {
                    val rt = _runtimeState.value
                    if (rt.active && rt.routeId.isNotEmpty()) {
                        Log.i(TAG, "Go tunnel requested VpnService re-establish after lease renewal; rebuilding TUN")
                        opMutex.withLock {
                            if (tunPfd != null && _runtimeState.value.active) {
                                val policy = AppPolicyStore(this@WireTireVpnService).loadPolicy()
                                connectInternalLocked(rt.routeId, rt.revision, policy, rt.routeName)
                            }
                        }
                    }
                    break
                }

                val rt = _runtimeState.value
                if (!rt.active) continue
                val title = notificationTitleFor(rt.routeName.ifBlank { initialRouteName })

                if (cur.state == "retrying") {
                    prevTimeMs = nowMs
                    if (rt.lastError != cur.lastError && cur.lastError.isNotBlank()) {
                        _runtimeState.value = rt.copy(lastError = cur.lastError)
                    }
                    updateNotification(title, "Восстановление связи…")
                    continue
                }

                if (!cur.active) continue

                if (rt.lastError.isNotEmpty()) {
                    _runtimeState.value = rt.copy(lastError = "")
                }

                val rxRate = if (cur.rxBytes >= prevRx) ((cur.rxBytes - prevRx) * 1000L / dtMs) else 0L
                val txRate = if (cur.txBytes >= prevTx) ((cur.txBytes - prevTx) * 1000L / dtMs) else 0L
                prevRx = cur.rxBytes
                prevTx = cur.txBytes
                prevTimeMs = nowMs

                updateNotification(title, notificationTrafficTextFor(rxRate, txRate))
            }
        }
    }

    private fun stopTrafficMonitorLoop() {
        trafficMonitorJob?.cancel()
        trafficMonitorJob = null
    }

    private fun buildNotification(
        title: String,
        trafficText: String = notificationTrafficTextFor(0L, 0L)
    ): Notification {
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
            .setSmallIcon(R.drawable.ic_wiretire_notification)
            .setContentTitle(title)
            .setContentText(trafficText)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setSilent(true)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Отключить", stopIntent)
            .build()
    }

    private fun startForegroundCompat(
        title: String,
        trafficText: String = notificationTrafficTextFor(0L, 0L)
    ) {
        lastNotifTitle = title
        lastNotifText = trafficText
        val notif = buildNotification(title, trafficText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(
        title: String,
        trafficText: String = notificationTrafficTextFor(0L, 0L)
    ) {
        if (!shouldDispatchNotificationUpdate(lastNotifTitle, lastNotifText, title, trafficText)) {
            return
        }
        val nm = getSystemService(NotificationManager::class.java) ?: return
        lastNotifTitle = title
        lastNotifText = trafficText
        nm.notify(NOTIF_ID, buildNotification(title, trafficText))
    }

    private fun stopForegroundCompat() {
        lastNotifTitle = null
        lastNotifText = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    companion object {
        private const val TAG = "WireTireVpnService"
        private const val CHANNEL_ID = "wiretire_vpn_channel"
        private const val NOTIF_ID = 1001

        internal fun shouldDispatchNotificationUpdate(
            prevTitle: String?,
            prevText: String?,
            nextTitle: String,
            nextText: String
        ): Boolean {
            return prevTitle != nextTitle || prevText != nextText
        }

        const val ACTION_CONNECT = "com.wiretire.android.ACTION_CONNECT"
        const val ACTION_BOOT_RESTORE = "com.wiretire.android.ACTION_BOOT_RESTORE"
        const val ACTION_DISCONNECT = "com.wiretire.android.ACTION_DISCONNECT"
        const val ACTION_REAPPLY_POLICY = "com.wiretire.android.ACTION_REAPPLY_POLICY"
        const val ACTION_STOP_FROM_NOTIFICATION = "com.wiretire.android.ACTION_STOP_FROM_NOTIFICATION"
        const val EXTRA_ROUTE_ID = "route_id"
        const val EXTRA_REVISION = "revision"
        const val EXTRA_ROUTE_NAME = "route_name"

        private val _runtimeState = MutableStateFlow(VpnRuntimeState())
        val runtimeState: StateFlow<VpnRuntimeState> = _runtimeState.asStateFlow()

        fun startConnect(context: Context, routeId: String, revision: Long = 0L, routeName: String = "") {
            val intent = Intent(context, WireTireVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_ROUTE_ID, routeId)
                putExtra(EXTRA_REVISION, revision)
                if (routeName.isNotBlank()) {
                    putExtra(EXTRA_ROUTE_NAME, routeName)
                }
            }
            context.startForegroundService(intent)
        }

        fun startBootRestore(context: Context, routeId: String, revision: Long = 0L, routeName: String = "") {
            val intent = Intent(context, WireTireVpnService::class.java).apply {
                action = ACTION_BOOT_RESTORE
                putExtra(EXTRA_ROUTE_ID, routeId)
                putExtra(EXTRA_REVISION, revision)
                if (routeName.isNotBlank()) {
                    putExtra(EXTRA_ROUTE_NAME, routeName)
                }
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
