package com.wiretire.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.wiretire.android.policy.AppPolicyStore
import com.wiretire.android.security.KeystoreVault
import java.io.File

/**
 * Automatically restores the active WireTire VPN route after Android OS boot (phone / Android TV)
 * or in-place APK update without requiring the user to open the app, provided:
 * 1. "Автоподключение после загрузки" is enabled (true by default),
 * 2. A VPN route was active prior to reboot/update (not manually disconnected), and
 * 3. Android VpnService permission is already granted (`VpnService.prepare(context) == null`).
 */
class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (!shouldHandleBroadcastAction(action)) return

        val store = AppPolicyStore(context)
        val defaultRouteId = store.loadDefaultRouteId()
        val (routeId, revision) = store.loadLastRoute()
        val profileExists = File(KeystoreVault.runtimeConfigDir(context), "profile.json").exists()
        val vpnPermGranted = runCatching { VpnService.prepare(context) == null }.getOrDefault(false)

        if (!shouldAutoStartOnBoot(
                autoReconnectEnabled = store.loadAutoReconnectOnBoot(),
                defaultRouteId = defaultRouteId,
                desiredActive = store.isDesiredActive(),
                lastRouteId = routeId,
                profileEnrolled = profileExists,
                vpnPermissionGranted = vpnPermGranted
            )
        ) {
            return
        }

        val routeName = store.loadLastRouteName()
        Log.i(TAG, "Restoring default WireTire VPN on $action: route=$routeId rev=$revision")
        runCatching {
            WireTireVpnService.startBootRestore(
                context = context,
                routeId = routeId,
                revision = revision,
                routeName = routeName
            )
        }.onFailure { err ->
            Log.e(TAG, "Failed to start WireTireVpnService on $action: ${err.message}", err)
        }
    }

    companion object {
        private const val TAG = "WireTireBootReceiver"
        private const val ACTION_QUICKBOOT_POWERON = "android.intent.action.QUICKBOOT_POWERON"

        internal fun shouldHandleBroadcastAction(action: String): Boolean {
            return action == Intent.ACTION_BOOT_COMPLETED ||
                action == Intent.ACTION_MY_PACKAGE_REPLACED ||
                action == ACTION_QUICKBOOT_POWERON
        }

        internal fun shouldAutoStartOnBoot(
            autoReconnectEnabled: Boolean,
            defaultRouteId: String,
            desiredActive: Boolean,
            lastRouteId: String,
            profileEnrolled: Boolean,
            vpnPermissionGranted: Boolean
        ): Boolean {
            return autoReconnectEnabled &&
                defaultRouteId.isNotBlank() &&
                desiredActive &&
                lastRouteId == defaultRouteId &&
                profileEnrolled &&
                vpnPermissionGranted
        }
    }
}
