package com.wiretire.android.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPolicyEvaluatorTest {

    @Test
    fun modeAll_appliesNoListsAndPreservesSavedSelection() {
        val policy = DeviceAppPolicy(
            mode = AppPolicyMode.ALL,
            packages = setOf("com.wiretire.probe.a", "com.wiretire.probe.b")
        )
        val res = AppPolicyEvaluator.evaluate(
            policy = policy,
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.wiretire.probe.a", "com.wiretire.probe.b", "com.wiretire.probe.c"),
            visibilityRestricted = false
        )
        assertTrue(res is PolicyEvaluation.Valid)
        val valid = res as PolicyEvaluation.Valid
        assertEquals(AppPolicyMode.ALL, valid.mode)
        assertTrue(valid.effectivePackages.isEmpty())
    }

    @Test
    fun modeInclude_withInstalledApps_allowsOnlySelected() {
        val policy = DeviceAppPolicy(
            mode = AppPolicyMode.INCLUDE,
            packages = setOf("com.wiretire.probe.a", "com.wiretire.probe.b")
        )
        val res = AppPolicyEvaluator.evaluate(
            policy = policy,
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.wiretire.probe.a", "com.wiretire.probe.b", "com.wiretire.probe.c"),
            visibilityRestricted = false
        )
        assertTrue(res is PolicyEvaluation.Valid)
        val valid = res as PolicyEvaluation.Valid
        assertEquals(listOf("com.wiretire.probe.a", "com.wiretire.probe.b"), valid.effectivePackages)
    }

    @Test
    fun modeInclude_emptyOrLastSelectedUninstalled_MUSTBlockNeverBroadenToAll() {
        val empty = AppPolicyEvaluator.evaluate(
            policy = DeviceAppPolicy(mode = AppPolicyMode.INCLUDE, packages = emptySet()),
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.wiretire.probe.c"),
            visibilityRestricted = false
        )
        assertTrue("empty include must be blocked", empty is PolicyEvaluation.Blocked)

        val uninstalledLast = AppPolicyEvaluator.evaluate(
            policy = DeviceAppPolicy(mode = AppPolicyMode.INCLUDE, packages = setOf("com.wiretire.probe.a")),
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.wiretire.probe.c"),
            visibilityRestricted = false
        )
        assertTrue("uninstalled last selected package in include must be blocked", uninstalledLast is PolicyEvaluation.Blocked)
        assertEquals(listOf("com.wiretire.probe.a"), (uninstalledLast as PolicyEvaluation.Blocked).missingPackages)
    }

    @Test
    fun modeExclude_disallowsInstalledSelectedAndPreservesMissing() {
        val policy = DeviceAppPolicy(
            mode = AppPolicyMode.EXCLUDE,
            packages = setOf("com.wiretire.probe.a", "com.example.gone")
        )
        val res = AppPolicyEvaluator.evaluate(
            policy = policy,
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.wiretire.probe.a", "com.wiretire.probe.c"),
            visibilityRestricted = true
        )
        assertTrue(res is PolicyEvaluation.Valid)
        val valid = res as PolicyEvaluation.Valid
        assertEquals(listOf("com.wiretire.probe.a"), valid.effectivePackages)
        assertEquals(listOf("com.example.gone"), valid.missingPackages)
        assertTrue(valid.visibilityRestricted)
    }
}
