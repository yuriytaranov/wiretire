package com.wiretire.android

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.wiretire.android.policy.AppPolicyTransfer
import com.wiretire.android.ui.WireTireApp
import com.wiretire.android.ui.WireTireController
import java.io.ByteArrayOutputStream

class MainActivity : ComponentActivity() {
    private lateinit var controller: WireTireController
    private var pendingRouteId: String? = null
    private var pendingRevision: Long = 0L

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val rid = pendingRouteId
        val rev = pendingRevision
        pendingRouteId = null
        pendingRevision = 0L
        if (result.resultCode == Activity.RESULT_OK && !rid.isNullOrBlank()) {
            controller.startConnect(rid, rev)
        } else {
            controller.onVpnPermissionRefused()
        }
    }

    private val exportPolicyLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val payload = controller.buildExportAppPolicyJson()
            val out = contentResolver.openOutputStream(uri, "wt")
                ?: error("Не удалось открыть файл для записи")
            out.use { stream ->
                stream.write(payload.toByteArray(Charsets.UTF_8))
                stream.flush()
            }
        }.onSuccess {
            controller.onAppPolicyExported(true)
        }.onFailure { err ->
            controller.onAppPolicyExported(false, err.message ?: "не удалось сохранить файл")
        }
    }

    private val importPolicyLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val input = contentResolver.openInputStream(uri)
                ?: error("Не удалось открыть выбранный файл")
            val bytes = input.use { stream ->
                val buf = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var total = 0
                while (true) {
                    val read = stream.read(chunk)
                    if (read <= 0) break
                    total += read
                    if (total > AppPolicyTransfer.MAX_IMPORT_BYTES) {
                        error("Файл слишком большой (максимум 1 МБ)")
                    }
                    buf.write(chunk, 0, read)
                }
                buf.toByteArray()
            }
            bytes.toString(Charsets.UTF_8)
        }.onSuccess { content ->
            controller.onAppPolicyImportContent(content)
        }.onFailure { err ->
            controller.onAppPolicyImportError(err.message ?: "не удалось прочитать файл")
        }
    }

    private val importCaLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val input = contentResolver.openInputStream(uri)
                ?: error("Не удалось открыть файл ключа CA")
            val bytes = input.use { stream ->
                val buf = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var total = 0
                while (true) {
                    val read = stream.read(chunk)
                    if (read <= 0) break
                    total += read
                    if (total > 256 * 1024) {
                        error("Файл слишком большой для резервной копии ключа CA")
                    }
                    buf.write(chunk, 0, read)
                }
                buf.toByteArray()
            }
            bytes.toString(Charsets.UTF_8)
        }.onSuccess { content ->
            controller.onCaBackupFileLoaded(content)
        }.onFailure { err ->
            controller.onCaBackupFileError(err.message ?: "не удалось прочитать файл CA")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val batteryOptLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        if (::controller.isInitialized) {
            controller.refreshBatteryOptimizationState()
        }
    }

    @SuppressLint("BatteryLife")
    private fun launchIgnoreBatteryOptimizationsPrompt() {
        if (WireTireController.isBatteryOptimizationIgnored(this)) {
            controller.refreshBatteryOptimizationState()
            return
        }
        val directIntent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:$packageName")
        )
        runCatching {
            batteryOptLauncher.launch(directIntent)
        }.onFailure {
            runCatching {
                batteryOptLauncher.launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )
        super.onCreate(savedInstanceState)
        controller = WireTireController(applicationContext)
        handleInviteDeepLink(intent)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            WireTireApp(
                controller = controller,
                onRequestConnect = { routeId, revision ->
                    val prepIntent = controller.prepareVpnIntent()
                    if (prepIntent != null) {
                        pendingRouteId = routeId
                        pendingRevision = revision
                        vpnPermissionLauncher.launch(prepIntent)
                    } else {
                        controller.startConnect(routeId, revision)
                    }
                },
                onExportAppPolicy = {
                    exportPolicyLauncher.launch(AppPolicyTransfer.DEFAULT_FILENAME)
                },
                onImportAppPolicy = {
                    importPolicyLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                },
                onImportCaBackupFile = {
                    importCaLauncher.launch(arrayOf("application/json", "application/x-pem-file", "text/plain", "*/*"))
                },
                onRequestIgnoreBatteryOptimizations = {
                    launchIgnoreBatteryOptimizationsPrompt()
                }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleInviteDeepLink(intent)
    }

    override fun onResume() {
        super.onResume()
        controller.refreshAll()
    }

    private fun handleInviteDeepLink(intent: Intent?) {
        val dataStr = intent?.dataString?.trim().orEmpty()
        if (dataStr.startsWith("wiretire-invite://") || dataStr.startsWith("wiretire://")) {
            if (!controller.ui.value.core.enrolled) {
                controller.previewInvite(dataStr)
            }
        }
    }
}
