package com.wiretire.android.update

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class ReleaseUpdateCheckerTest {
    private val sampleSha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    @Test
    fun semVerComparisonFollowsSemVer2() {
        assertTrue(ReleaseSemVer.isNewer("0.3.0", "0.2.0"))
        assertTrue(ReleaseSemVer.isNewer("v0.2.1", "0.2.0"))
        assertFalse(ReleaseSemVer.isNewer("0.2.0", "0.2.0"))
        assertFalse(ReleaseSemVer.isNewer("0.1.9", "0.2.0"))
        assertTrue(ReleaseSemVer.isNewer("0.2.0", "0.2.0-rc.1"))
    }

    @Test
    fun detectsUpdatePostpones24hAndSupportsCustomForkUrl() {
        val ctx: Context = RuntimeEnvironment.getApplication()
        val prefs = ctx.getSharedPreferences("test_updater", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()

        var clockMs = 1_700_000_000_000L
        val store = ReleaseUpdateStore(
            prefs = prefs,
            currentVersion = "0.2.0",
            defaultSourceUrl = "https://example.test/wiretire/release.json",
            nowMs = { clockMs }
        )

        val manifestJson = """
            {
              "schema_version": 1,
              "version": "0.3.0",
              "tag": "v0.3.0",
              "published_at": "2026-12-28T18:00:00Z",
              "release_page_url": "https://example.test/wiretire/releases/tag/v0.3.0",
              "packages": {
                "android": {
                  "version": "0.3.0",
                  "filename": "wiretire-android-0.3.0.apk",
                  "url": "https://example.test/wiretire/releases/download/v0.3.0/wiretire-android-0.3.0.apk",
                  "sha256": "$sampleSha",
                  "size": 71234567
                }
              }
            }
        """.trimIndent()

        val st1 = store.applyFetchedManifest(manifestJson, clearPostpone = false)
        assertTrue(st1.available)
        assertTrue(st1.showBanner)
        assertEquals("0.3.0", st1.latestVersion)
        assertEquals("wiretire-android-0.3.0.apk", st1.filename)

        // Checking "Отложить" hides the bottom banner for 24h
        val st2 = store.setPostponed(true)
        assertTrue(st2.available)
        assertTrue(st2.postponed)
        assertFalse(st2.showBanner)

        // After 25h, banner reappears automatically
        clockMs += 25L * 60L * 60L * 1000L
        val st3 = store.loadStatus()
        assertTrue(st3.available)
        assertFalse(st3.postponed)
        assertTrue(st3.showBanner)

        // Rejects insecure remote plain HTTP source
        assertThrows(IllegalArgumentException::class.java) {
            store.setSourceUrl("http://evil.test/release.json")
        }

        // Accepts custom HTTPS fork URL and resets on empty string
        val stFork = store.setSourceUrl("https://fork.github.io/wiretire/release.json")
        assertTrue(stFork.isCustomSource)
        assertEquals("https://fork.github.io/wiretire/release.json", stFork.sourceUrl)

        val stReset = store.setSourceUrl("")
        assertFalse(stReset.isCustomSource)
        assertEquals("https://example.test/wiretire/release.json", stReset.sourceUrl)
    }
}
