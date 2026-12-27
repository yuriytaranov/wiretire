package com.wiretire.android.policy

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable

/**
 * Device-wide Android per-app VPN routing policy (stored strictly locally; NEVER sent to Raft,
 * route profiles, telemetry, or diagnostics).
 *
 * Switching mode, route, route name, or revision NEVER clears [packages].
 */
enum class AppPolicyMode(val wireName: String, val titleRu: String) {
    ALL("all", "Все приложения"),
    INCLUDE("include", "Только выбранные"),
    EXCLUDE("exclude", "Все, кроме выбранных");

    companion object {
        fun fromWire(v: String?): AppPolicyMode =
            entries.firstOrNull { it.wireName == v } ?: ALL
    }
}

data class DeviceAppPolicy(
    val mode: AppPolicyMode = AppPolicyMode.ALL,
    val packages: Set<String> = emptySet()
)

data class InstalledAppEntry(
    val packageName: String,
    val label: String,
    val icon: Drawable?,
    val installed: Boolean,
    val visibilityLimited: Boolean = false
)

sealed class PolicyEvaluation {
    data class Valid(
        val mode: AppPolicyMode,
        val effectivePackages: List<String>,
        val missingPackages: List<String>,
        val visibilityRestricted: Boolean
    ) : PolicyEvaluation()

    data class Blocked(
        val reason: String,
        val missingPackages: List<String>,
        val visibilityRestricted: Boolean
    ) : PolicyEvaluation()
}

object AppPolicyEvaluator {
    /**
     * Pure evaluator testable in JVM unit tests without Android framework mocks.
     *
     * Invariants (M12.2 & M12.3):
     * - Mode ALL applies no allow/disallow list.
     * - Mode INCLUDE requires at least one actually installed package; an empty effective list
     *   MUST be rejected (NEVER falls back to ALL!).
     * - Mode EXCLUDE applies only actually installed excluded packages (never mixes with include).
     * - Missing or visibility-restricted saved packages are reported but NEVER erased from storage.
     */
    fun evaluate(
        policy: DeviceAppPolicy,
        selfPackage: String,
        installedPackages: Set<String>,
        visibilityRestricted: Boolean
    ): PolicyEvaluation {
        val sortedSaved = policy.packages.filter { it.isNotBlank() && it != selfPackage }.sorted()
        val present = sortedSaved.filter { it in installedPackages }
        val missing = sortedSaved.filter { it !in installedPackages }

        return when (policy.mode) {
            AppPolicyMode.ALL -> PolicyEvaluation.Valid(
                mode = AppPolicyMode.ALL,
                effectivePackages = emptyList(),
                missingPackages = missing,
                visibilityRestricted = visibilityRestricted
            )

            AppPolicyMode.INCLUDE -> {
                if (sortedSaved.isEmpty()) {
                    PolicyEvaluation.Blocked(
                        reason = "В режиме «Только выбранные» не выбрано ни одного приложения. Применение запрещено, чтобы VPN не расширился на весь телефон.",
                        missingPackages = emptyList(),
                        visibilityRestricted = visibilityRestricted
                    )
                } else if (present.isEmpty()) {
                    val hint = if (visibilityRestricted) {
                        "Выбранные пакеты не видны из-за ограничений видимости пакетов ОС или удалены (${missing.joinToString(", ")})."
                    } else {
                        "Ни одно из выбранных приложений не установлено (${missing.joinToString(", ")})."
                    }
                    PolicyEvaluation.Blocked(
                        reason = "$hint Применение в режиме «Только выбранные» остановлено: VPN не переключается на «Все приложения».",
                        missingPackages = missing,
                        visibilityRestricted = visibilityRestricted
                    )
                } else {
                    PolicyEvaluation.Valid(
                        mode = AppPolicyMode.INCLUDE,
                        effectivePackages = present,
                        missingPackages = missing,
                        visibilityRestricted = visibilityRestricted
                    )
                }
            }

            AppPolicyMode.EXCLUDE -> PolicyEvaluation.Valid(
                mode = AppPolicyMode.EXCLUDE,
                effectivePackages = present,
                missingPackages = missing,
                visibilityRestricted = visibilityRestricted
            )
        }
    }

    fun evaluateOnDevice(context: Context, policy: DeviceAppPolicy): PolicyEvaluation {
        val pm = context.packageManager
        val hasQueryAll = context.checkSelfPermission(Manifest.permission.QUERY_ALL_PACKAGES) ==
            PackageManager.PERMISSION_GRANTED
        val installed = mutableSetOf<String>()

        // Check every saved package directly via getPackageInfo so we distinguish installed vs missing/hidden.
        for (pkg in policy.packages) {
            if (isPackageInstalled(pm, pkg)) {
                installed += pkg
            }
        }
        return evaluate(
            policy = policy,
            selfPackage = context.packageName,
            installedPackages = installed,
            visibilityRestricted = !hasQueryAll
        )
    }

    fun isPackageInstalled(pm: PackageManager, pkg: String): Boolean {
        return try {
            pm.getPackageInfo(pkg, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        } catch (_: Throwable) {
            false
        }
    }

    fun loadInstalledApps(context: Context, savedPackages: Set<String>): Pair<List<InstalledAppEntry>, Boolean> {
        val pm = context.packageManager
        val hasQueryAll = context.checkSelfPermission(Manifest.permission.QUERY_ALL_PACKAGES) ==
            PackageManager.PERMISSION_GRANTED
        val selfPkg = context.packageName
        val map = LinkedHashMap<String, InstalledAppEntry>()

        val apps = try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (_: Throwable) {
            emptyList()
        }

        for (ai in apps) {
            if (ai.packageName == selfPkg) continue
            val isLaunchable = pm.getLaunchIntentForPackage(ai.packageName) != null
            val isWireTireProbe = ai.packageName.startsWith("com.wiretire.")
            val isSaved = ai.packageName in savedPackages
            val isUserApp = (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0
            if (!isLaunchable && !isWireTireProbe && !isSaved && !isUserApp) continue
            val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(ai.packageName)
            val icon = runCatching { pm.getApplicationIcon(ai) }.getOrNull()
            map[ai.packageName] = InstalledAppEntry(
                packageName = ai.packageName,
                label = label,
                icon = icon,
                installed = true,
                visibilityLimited = false
            )
        }

        // Preserve any saved packages that were uninstalled or hidden by OS package visibility!
        for (pkg in savedPackages) {
            if (pkg == selfPkg || pkg in map) continue
            val installedNow = isPackageInstalled(pm, pkg)
            map[pkg] = InstalledAppEntry(
                packageName = pkg,
                label = pkg,
                icon = null,
                installed = installedNow,
                visibilityLimited = !installedNow && !hasQueryAll
            )
        }

        val sorted = map.values.sortedWith(
            compareByDescending<InstalledAppEntry> { it.packageName in savedPackages }
                .thenBy { it.label.lowercase() }
        )
        return sorted to !hasQueryAll
    }
}

class AppPolicyStore(context: Context) {
    private val prefs = context.getSharedPreferences("wiretire_device_app_policy", Context.MODE_PRIVATE)

    fun loadPolicy(): DeviceAppPolicy {
        val mode = AppPolicyMode.fromWire(prefs.getString(KEY_MODE, AppPolicyMode.ALL.wireName))
        val pkgs = prefs.getStringSet(KEY_PACKAGES, emptySet())?.toSet() ?: emptySet()
        return DeviceAppPolicy(mode = mode, packages = pkgs)
    }

    fun savePolicy(policy: DeviceAppPolicy) {
        prefs.edit()
            .putString(KEY_MODE, policy.mode.wireName)
            .putStringSet(KEY_PACKAGES, HashSet(policy.packages))
            .apply()
    }

    fun loadLastRoute(): Pair<String, Long> {
        val id = prefs.getString(KEY_LAST_ROUTE_ID, "") ?: ""
        val rev = prefs.getLong(KEY_LAST_ROUTE_REV, 0L)
        return id to rev
    }

    fun loadLastRouteName(): String =
        prefs.getString(KEY_LAST_ROUTE_NAME, "") ?: ""

    fun saveLastRoute(
        routeId: String,
        revision: Long,
        routeName: String = "",
        desiredActive: Boolean = routeId.isNotBlank()
    ) {
        val editor = prefs.edit()
            .putString(KEY_LAST_ROUTE_ID, routeId)
            .putLong(KEY_LAST_ROUTE_REV, revision)
            .putBoolean(KEY_DESIRED_ACTIVE, desiredActive)
        if (routeName.isNotBlank() || routeId.isBlank()) {
            editor.putString(KEY_LAST_ROUTE_NAME, routeName)
        }
        editor.apply()
    }

    fun isDesiredActive(): Boolean =
        prefs.getBoolean(KEY_DESIRED_ACTIVE, false)

    fun setDesiredActive(active: Boolean) {
        prefs.edit().putBoolean(KEY_DESIRED_ACTIVE, active).apply()
    }

    fun loadAutoReconnectOnBoot(): Boolean =
        prefs.getBoolean(KEY_AUTO_RECONNECT_ON_BOOT, true)

    fun saveAutoReconnectOnBoot(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_RECONNECT_ON_BOOT, enabled).apply()
    }

    fun loadDefaultRouteId(): String =
        prefs.getString(KEY_DEFAULT_ROUTE_ID, "") ?: ""

    fun saveDefaultRouteId(routeId: String) {
        prefs.edit().putString(KEY_DEFAULT_ROUTE_ID, routeId.trim()).apply()
    }

    companion object {
        private const val KEY_MODE = "policy_mode"
        private const val KEY_PACKAGES = "policy_packages"
        private const val KEY_LAST_ROUTE_ID = "last_route_id"
        private const val KEY_LAST_ROUTE_REV = "last_route_revision"
        private const val KEY_LAST_ROUTE_NAME = "last_route_name"
        private const val KEY_DESIRED_ACTIVE = "vpn_desired_active"
        private const val KEY_AUTO_RECONNECT_ON_BOOT = "auto_reconnect_on_boot"
        private const val KEY_DEFAULT_ROUTE_ID = "default_route_id"
    }
}
