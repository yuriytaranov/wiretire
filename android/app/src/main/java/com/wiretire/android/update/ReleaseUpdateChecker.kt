package com.wiretire.android.update

import android.content.Context
import android.content.SharedPreferences
import com.wiretire.android.BuildConfig
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

data class UpdateStatusState(
    val currentVersion: String = BuildConfig.VERSION_NAME,
    val defaultSourceUrl: String = BuildConfig.DEFAULT_UPDATE_URL,
    val sourceUrl: String = BuildConfig.DEFAULT_UPDATE_URL,
    val isCustomSource: Boolean = false,
    val available: Boolean = false,
    val postponed: Boolean = false,
    val showBanner: Boolean = false,
    val latestVersion: String = "",
    val filename: String = "",
    val downloadUrl: String = "",
    val releasePageUrl: String = "",
    val sha256: String = "",
    val sizeBytes: Long = 0L,
    val notes: String = "",
    val checking: Boolean = false,
    val lastError: String = ""
)

data class ParsedAndroidPackage(
    val manifestVersion: String,
    val packageVersion: String,
    val filename: String,
    val downloadUrl: String,
    val releasePageUrl: String,
    val sha256: String,
    val sizeBytes: Long,
    val notes: String
)

object ReleaseSemVer {
    data class SemVer(
        val major: Int,
        val minor: Int,
        val patch: Int,
        val preRelease: String
    )

    fun parse(raw: String): SemVer {
        var s = raw.trim().removePrefix("v").removePrefix("V")
        require(s.isNotEmpty()) { "Пустая версия" }
        val plusIdx = s.indexOf('+')
        if (plusIdx >= 0) s = s.substring(0, plusIdx)

        var pre = ""
        val dashIdx = s.indexOf('-')
        if (dashIdx >= 0) {
            pre = s.substring(dashIdx + 1)
            s = s.substring(0, dashIdx)
            require(pre.isNotEmpty()) { "Некорректный суффикс версии в '$raw'" }
        }
        val parts = s.split('.')
        require(parts.size == 3) { "Версия '$raw' должна иметь формат MAJOR.MINOR.PATCH" }
        return SemVer(
            major = parseNonNeg(parts[0]),
            minor = parseNonNeg(parts[1]),
            patch = parseNonNeg(parts[2]),
            preRelease = pre
        )
    }

    private fun parseNonNeg(part: String): Int {
        require(part.isNotEmpty()) { "Пустой компонент версии" }
        require(!(part.length > 1 && part[0] == '0')) { "Ведущий ноль в версии '$part'" }
        require(part.all { it in '0'..'9' }) { "Недопустимый символ в версии '$part'" }
        return part.toInt()
    }

    fun compare(a: String, b: String): Int {
        val va = parse(a)
        val vb = parse(b)
        if (va.major != vb.major) return va.major.compareTo(vb.major)
        if (va.minor != vb.minor) return va.minor.compareTo(vb.minor)
        if (va.patch != vb.patch) return va.patch.compareTo(vb.patch)
        if (va.preRelease.isEmpty() && vb.preRelease.isEmpty()) return 0
        if (va.preRelease.isEmpty()) return 1
        if (vb.preRelease.isEmpty()) return -1

        val pa = va.preRelease.split('.')
        val pb = vb.preRelease.split('.')
        val n = minOf(pa.size, pb.size)
        for (i in 0 until n) {
            val na = pa[i].toIntOrNull()
            val nb = pb[i].toIntOrNull()
            val cmp = when {
                na != null && nb != null -> na.compareTo(nb)
                na != null && nb == null -> -1
                na == null && nb != null -> 1
                else -> pa[i].compareTo(pb[i])
            }
            if (cmp != 0) return cmp
        }
        return pa.size.compareTo(pb.size)
    }

    fun isNewer(candidate: String, current: String): Boolean =
        runCatching { compare(candidate, current) > 0 }.getOrDefault(false)
}

object ReleaseManifestParser {
    private val HEX64 = Regex("^[0-9a-fA-F]{64}$")

    fun validateHttpsOrLoopbackUrl(raw: String, allowLoopbackHttp: Boolean = true): Pair<String, Boolean> {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty()) { "Пустой URL источника обновлений" }
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("Некорректный URL: ${e.message}")
        }
        require(uri.userInfo == null) { "URL не должен содержать логин или пароль" }
        val host = uri.host?.lowercase()?.trim('[', ']').orEmpty()
        require(host.isNotEmpty()) { "В URL отсутствует имя хоста" }
        val isLoopback = host == "localhost" || host == "127.0.0.1" || host == "::1"
        val scheme = uri.scheme?.lowercase().orEmpty()
        return when (scheme) {
            "https" -> uri.toString() to isLoopback
            "http" -> {
                require(allowLoopbackHttp && isLoopback) { "Источник обновлений должен использовать HTTPS" }
                uri.toString() to true
            }
            else -> throw IllegalArgumentException("Требуется ссылка https://")
        }
    }

    fun parseAndroidPackage(rawJson: String, allowLoopbackHttp: Boolean): ParsedAndroidPackage {
        val obj = JSONObject(rawJson)
        val mfVer = obj.optString("version").trim()
        require(mfVer.isNotEmpty()) { "В release.json отсутствует поле version" }
        ReleaseSemVer.parse(mfVer)

        var relPage = obj.optString("release_page_url").trim()
        if (relPage.isNotEmpty()) {
            relPage = validateHttpsOrLoopbackUrl(relPage, allowLoopbackHttp).first
        }

        val pkgs = obj.optJSONObject("packages")
            ?: throw IllegalArgumentException("В release.json отсутствует раздел packages")
        val androidObj = pkgs.optJSONObject("android")
            ?: throw IllegalArgumentException("В release.json нет сборки для android")

        val pkgVer = androidObj.optString("version").trim().ifEmpty { mfVer }
        ReleaseSemVer.parse(pkgVer)

        val dlUrl = validateHttpsOrLoopbackUrl(androidObj.optString("url"), allowLoopbackHttp).first
        val sha = androidObj.optString("sha256").trim().lowercase()
        require(HEX64.matches(sha)) { "Некорректная контрольная сумма SHA-256 в release.json" }

        return ParsedAndroidPackage(
            manifestVersion = mfVer,
            packageVersion = pkgVer,
            filename = androidObj.optString("filename").trim(),
            downloadUrl = dlUrl,
            releasePageUrl = relPage,
            sha256 = sha,
            sizeBytes = androidObj.optLong("size", 0L),
            notes = obj.optString("notes").trim()
        )
    }
}

class ReleaseUpdateStore(
    private val prefs: SharedPreferences,
    private val currentVersion: String = BuildConfig.VERSION_NAME,
    private val defaultSourceUrl: String = BuildConfig.DEFAULT_UPDATE_URL,
    private val nowMs: () -> Long = { System.currentTimeMillis() }
) {
    constructor(context: Context) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    )

    companion object {
        private const val PREFS_NAME = "wiretire_updater"
        private const val KEY_SOURCE_URL = "source_url"
        private const val KEY_CACHED_JSON = "cached_manifest_json"
        private const val KEY_POSTPONED_VER = "postponed_version"
        private const val KEY_POSTPONED_UNTIL = "postponed_until_ms"
        private const val KEY_LAST_CHECKED = "last_checked_ms"

        const val CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L
        const val POSTPONE_WINDOW_MS = 24L * 60L * 60L * 1000L
        const val MAX_MANIFEST_BYTES = 256 * 1024
        private const val HTTP_TIMEOUT_MS = 10_000
    }

    fun shouldAutoCheck(): Boolean {
        val last = prefs.getLong(KEY_LAST_CHECKED, 0L)
        return last <= 0L || (nowMs() - last) >= CHECK_INTERVAL_MS
    }

    fun loadStatus(checking: Boolean = false, lastError: String = ""): UpdateStatusState {
        val custom = prefs.getString(KEY_SOURCE_URL, "")?.trim().orEmpty()
        val isCustom = custom.isNotEmpty() && custom != defaultSourceUrl
        val effectiveSrc = if (isCustom) custom else defaultSourceUrl

        val base = UpdateStatusState(
            currentVersion = currentVersion,
            defaultSourceUrl = defaultSourceUrl,
            sourceUrl = effectiveSrc,
            isCustomSource = isCustom,
            checking = checking,
            lastError = lastError
        )

        val cachedRaw = prefs.getString(KEY_CACHED_JSON, "")?.trim().orEmpty()
        if (cachedRaw.isEmpty()) return base

        val srcLoopback = runCatching {
            ReleaseManifestParser.validateHttpsOrLoopbackUrl(effectiveSrc, true).second
        }.getOrDefault(false)

        val parsed = runCatching {
            ReleaseManifestParser.parseAndroidPackage(cachedRaw, srcLoopback)
        }.getOrNull() ?: return base

        val newer = ReleaseSemVer.isNewer(parsed.packageVersion, currentVersion)
        if (!newer) {
            return base.copy(latestVersion = parsed.packageVersion)
        }

        val postVer = prefs.getString(KEY_POSTPONED_VER, "").orEmpty()
        val postUntil = prefs.getLong(KEY_POSTPONED_UNTIL, 0L)
        val isPostponed = postVer == parsed.packageVersion && nowMs() < postUntil

        return base.copy(
            available = true,
            postponed = isPostponed,
            showBanner = !isPostponed,
            latestVersion = parsed.packageVersion,
            filename = parsed.filename,
            downloadUrl = parsed.downloadUrl,
            releasePageUrl = parsed.releasePageUrl,
            sha256 = parsed.sha256,
            sizeBytes = parsed.sizeBytes,
            notes = parsed.notes
        )
    }

    fun setSourceUrl(rawUrl: String): UpdateStatusState {
        val trimmed = rawUrl.trim()
        val normalized = if (trimmed.isNotEmpty() && trimmed != defaultSourceUrl) {
            ReleaseManifestParser.validateHttpsOrLoopbackUrl(trimmed, true).first
        } else {
            ""
        }
        prefs.edit()
            .putString(KEY_SOURCE_URL, normalized)
            .remove(KEY_CACHED_JSON)
            .remove(KEY_POSTPONED_VER)
            .remove(KEY_POSTPONED_UNTIL)
            .remove(KEY_LAST_CHECKED)
            .apply()
        return loadStatus()
    }

    fun setPostponed(postponed: Boolean): UpdateStatusState {
        val cur = loadStatus()
        val editor = prefs.edit()
        if (postponed && cur.latestVersion.isNotEmpty()) {
            editor.putString(KEY_POSTPONED_VER, cur.latestVersion)
            editor.putLong(KEY_POSTPONED_UNTIL, nowMs() + POSTPONE_WINDOW_MS)
        } else {
            editor.remove(KEY_POSTPONED_VER)
            editor.remove(KEY_POSTPONED_UNTIL)
        }
        editor.apply()
        return loadStatus()
    }

    fun applyFetchedManifest(rawJson: String, clearPostpone: Boolean): UpdateStatusState {
        val cur = loadStatus()
        val (_, srcLoopback) = ReleaseManifestParser.validateHttpsOrLoopbackUrl(cur.sourceUrl, true)
        ReleaseManifestParser.parseAndroidPackage(rawJson, srcLoopback)

        val editor = prefs.edit()
            .putString(KEY_CACHED_JSON, rawJson)
            .putLong(KEY_LAST_CHECKED, nowMs())
        if (clearPostpone) {
            editor.remove(KEY_POSTPONED_VER)
            editor.remove(KEY_POSTPONED_UNTIL)
        }
        editor.apply()
        return loadStatus()
    }

    fun checkOverNetwork(clearPostpone: Boolean): UpdateStatusState {
        val cur = loadStatus()
        val (validUrl, _) = ReleaseManifestParser.validateHttpsOrLoopbackUrl(cur.sourceUrl, true)
        val conn = (URL(validUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = HTTP_TIMEOUT_MS
            readTimeout = HTTP_TIMEOUT_MS
            useCaches = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-cache")
            setRequestProperty("User-Agent", "WireTire-Android/$currentVersion")
        }
        try {
            val code = conn.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                throw IllegalStateException("Сервер обновлений вернул HTTP $code")
            }
            val body = conn.inputStream.use { stream ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = stream.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_MANIFEST_BYTES) {
                        throw IllegalStateException("Файл release.json превышает 256 КиБ")
                    }
                    out.write(buf, 0, n)
                }
                out.toString("UTF-8")
            }
            return applyFetchedManifest(body, clearPostpone)
        } finally {
            conn.disconnect()
        }
    }
}
