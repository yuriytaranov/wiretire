package com.wiretire.android.policy

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/**
 * Local JSON/text import and export for Android's device-wide per-app VPN policy.
 *
 * Security & privacy guarantees:
 * - Exported payload contains ONLY schema version, timestamp, policy mode, and Android package IDs.
 * - NEVER includes private keys, tokens, network IDs, endpoints, or routes.
 * - Self package is always excluded.
 * - Uninstalled packages from another device are preserved safely when imported (M12.2), and
 *   applying an empty/uninstalled INCLUDE list remains blocked by [AppPolicyEvaluator] (M12.3).
 */
data class ImportedAppPolicy(
    val mode: AppPolicyMode?,
    val packages: Set<String>,
    val skippedInvalidCount: Int = 0
)

object AppPolicyTransfer {
    const val FORMAT = "wiretire-android-app-policy"
    const val VERSION = 1
    const val DEFAULT_FILENAME = "wiretire-apps.json"
    const val MAX_IMPORT_BYTES = 1024 * 1024 // 1 MiB

    private val PACKAGE_ID_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    fun isValidPackageId(value: String): Boolean = PACKAGE_ID_REGEX.matches(value)

    fun exportJson(
        policy: DeviceAppPolicy,
        selfPackage: String,
        exportedAtIso: String = Instant.now().toString()
    ): String {
        val sortedPackages = policy.packages
            .asSequence()
            .map { it.trim() }
            .filter { it.isNotBlank() && it != selfPackage && isValidPackageId(it) }
            .distinct()
            .sorted()
            .toList()

        val root = JSONObject()
        root.put("format", FORMAT)
        root.put("version", VERSION)
        root.put("exported_at", exportedAtIso)
        root.put("mode", policy.mode.wireName)
        val arr = JSONArray()
        sortedPackages.forEach { arr.put(it) }
        root.put("packages", arr)
        return root.toString(2) + "\n"
    }

    fun parseImport(rawText: String, selfPackage: String): Result<ImportedAppPolicy> {
        if (rawText.toByteArray(Charsets.UTF_8).size > MAX_IMPORT_BYTES) {
            return Result.failure(IllegalArgumentException("Файл слишком большой (максимум 1 МБ)."))
        }
        val trimmed = rawText.trim().removePrefix("\uFEFF")
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Файл пустой."))
        }
        return if (trimmed.startsWith("{")) {
            parseJsonImport(trimmed, selfPackage)
        } else {
            parsePlainTextImport(trimmed, selfPackage)
        }
    }

    private fun parseJsonImport(jsonText: String, selfPackage: String): Result<ImportedAppPolicy> {
        val obj = try {
            JSONObject(jsonText)
        } catch (e: Throwable) {
            return Result.failure(IllegalArgumentException("Некорректный JSON-файл списка приложений."))
        }

        val format = obj.optString("format", "")
        if (format.isNotBlank() && format != FORMAT) {
            return Result.failure(IllegalArgumentException("Неизвестный формат файла: $format."))
        }

        if (obj.has("version")) {
            val version = obj.optInt("version", -1)
            if (version != VERSION) {
                return Result.failure(IllegalArgumentException("Неподдерживаемая версия формата: $version."))
            }
        }

        val mode: AppPolicyMode? = if (obj.has("mode") && !obj.isNull("mode")) {
            val rawMode = obj.optString("mode", "").trim().lowercase()
            if (rawMode.isEmpty()) {
                null
            } else {
                AppPolicyMode.entries.firstOrNull { it.wireName == rawMode }
                    ?: return Result.failure(IllegalArgumentException("Неизвестный режим списка приложений: $rawMode."))
            }
        } else {
            null
        }

        val arr = obj.optJSONArray("packages")
            ?: return Result.failure(IllegalArgumentException("В файле отсутствует массив «packages»."))

        val valid = LinkedHashSet<String>()
        var skippedInvalid = 0
        for (i in 0 until arr.length()) {
            val raw = arr.optString(i, "").trim()
            if (raw.isEmpty() || raw == selfPackage) continue
            if (isValidPackageId(raw)) {
                valid += raw
            } else {
                skippedInvalid++
            }
        }

        return Result.success(
            ImportedAppPolicy(
                mode = mode,
                packages = valid,
                skippedInvalidCount = skippedInvalid
            )
        )
    }

    private fun parsePlainTextImport(text: String, selfPackage: String): Result<ImportedAppPolicy> {
        val valid = LinkedHashSet<String>()
        var skippedInvalid = 0
        for (line in text.lineSequence()) {
            val item = line.trim()
            if (item.isEmpty() || item.startsWith("#")) continue
            if (item == selfPackage) continue
            if (isValidPackageId(item)) {
                valid += item
            } else {
                skippedInvalid++
            }
        }
        if (valid.isEmpty()) {
            return Result.failure(IllegalArgumentException("Файл не содержит корректных идентификаторов пакетов."))
        }
        return Result.success(
            ImportedAppPolicy(
                mode = null,
                packages = valid,
                skippedInvalidCount = skippedInvalid
            )
        )
    }

    fun applyImported(
        current: DeviceAppPolicy,
        imported: ImportedAppPolicy,
        replaceExisting: Boolean
    ): DeviceAppPolicy {
        val nextMode = imported.mode ?: current.mode
        val nextPackages = if (replaceExisting) {
            imported.packages
        } else {
            current.packages + imported.packages
        }
        return DeviceAppPolicy(mode = nextMode, packages = nextPackages)
    }
}
