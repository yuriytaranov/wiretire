package com.wiretire.android.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPolicyTransferTest {

    @Test
    fun exportAndImportJson_roundTripsModeAndSortedPackagesWithoutSelf() {
        val original = DeviceAppPolicy(
            mode = AppPolicyMode.INCLUDE,
            packages = setOf(
                "com.wiretire.android", // must be excluded
                "org.telegram.messenger",
                "com.android.chrome",
                "invalid package!"
            )
        )
        val json = AppPolicyTransfer.exportJson(
            policy = original,
            selfPackage = "com.wiretire.android",
            exportedAtIso = "2026-12-25T14:20:00Z"
        )

        assertTrue(json.contains("\"format\": \"wiretire-android-app-policy\""))
        assertTrue(json.contains("\"version\": 1"))
        assertTrue(json.contains("\"mode\": \"include\""))
        assertFalse("self package must never be exported", json.contains("com.wiretire.android"))
        assertFalse("invalid package must not be exported", json.contains("invalid package"))

        val parsed = AppPolicyTransfer.parseImport(json, selfPackage = "com.wiretire.android")
        assertTrue(parsed.isSuccess)
        val imported = parsed.getOrThrow()
        assertEquals(AppPolicyMode.INCLUDE, imported.mode)
        assertEquals(setOf("com.android.chrome", "org.telegram.messenger"), imported.packages)
        assertEquals(0, imported.skippedInvalidCount)
    }

    @Test
    fun importPlainText_parsesLineByLineAndSkipsCommentsAndInvalid() {
        val raw = """
            # WireTire exported apps
            com.android.chrome
            
            org.mozilla.firefox
            com.wiretire.android
            not-a-package
        """.trimIndent()

        val parsed = AppPolicyTransfer.parseImport(raw, selfPackage = "com.wiretire.android")
        assertTrue(parsed.isSuccess)
        val imported = parsed.getOrThrow()
        assertNull(imported.mode)
        assertEquals(setOf("com.android.chrome", "org.mozilla.firefox"), imported.packages)
        assertEquals(1, imported.skippedInvalidCount)
    }

    @Test
    fun importRejectsCorruptUnknownVersionAndEmptyFiles() {
        assertTrue(AppPolicyTransfer.parseImport("", "com.wiretire.android").isFailure)
        assertTrue(AppPolicyTransfer.parseImport("{not-json", "com.wiretire.android").isFailure)
        assertTrue(
            AppPolicyTransfer.parseImport(
                """{"format":"other-app","version":1,"packages":["com.example.a"]}""",
                "com.wiretire.android"
            ).isFailure
        )
        assertTrue(
            AppPolicyTransfer.parseImport(
                """{"format":"wiretire-android-app-policy","version":99,"packages":["com.example.a"]}""",
                "com.wiretire.android"
            ).isFailure
        )
        assertTrue(
            AppPolicyTransfer.parseImport(
                """{"format":"wiretire-android-app-policy","version":1,"mode":"bogus","packages":["com.example.a"]}""",
                "com.wiretire.android"
            ).isFailure
        )
        assertTrue(
            AppPolicyTransfer.parseImport(
                """{"format":"wiretire-android-app-policy","version":1}""",
                "com.wiretire.android"
            ).isFailure
        )
    }

    @Test
    fun applyImported_mergeAndReplacePreserveM12SafetyInvariants() {
        val current = DeviceAppPolicy(
            mode = AppPolicyMode.EXCLUDE,
            packages = setOf("com.existing.app")
        )
        val imported = ImportedAppPolicy(
            mode = AppPolicyMode.INCLUDE,
            packages = setOf("com.other.device.only")
        )

        val merged = AppPolicyTransfer.applyImported(current, imported, replaceExisting = false)
        assertEquals(AppPolicyMode.INCLUDE, merged.mode)
        assertEquals(setOf("com.existing.app", "com.other.device.only"), merged.packages)

        val replaced = AppPolicyTransfer.applyImported(current, imported, replaceExisting = true)
        assertEquals(AppPolicyMode.INCLUDE, replaced.mode)
        assertEquals(setOf("com.other.device.only"), replaced.packages)

        // M12.3: Applying an imported INCLUDE list whose packages are not installed MUST remain blocked!
        val eval = AppPolicyEvaluator.evaluate(
            policy = replaced,
            selfPackage = "com.wiretire.android",
            installedPackages = setOf("com.existing.app"),
            visibilityRestricted = false
        )
        assertTrue("uninstalled imported INCLUDE list must stay blocked", eval is PolicyEvaluation.Blocked)
    }
}
