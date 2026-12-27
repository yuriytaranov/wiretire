package com.wiretire.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.EnumMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

internal object InviteQrCodec {
    fun extractInviteUri(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("wiretire-invite://") || trimmed.startsWith("wiretire://") || trimmed.startsWith("{")) {
            return trimmed
        }
        return null
    }

    fun encodeQrMatrix(payload: String, sizePx: Int = 560): Pair<Int, IntArray>? {
        if (payload.isBlank() || sizePx <= 0) return null
        return runCatching {
            val hints = EnumMap<EncodeHintType, Any>(EncodeHintType::class.java).apply {
                put(EncodeHintType.CHARACTER_SET, "UTF-8")
                put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.L)
                put(EncodeHintType.MARGIN, 2)
            }
            val bitMatrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
            val w = bitMatrix.width
            val h = bitMatrix.height
            val pixels = IntArray(w * h)
            val black = 0xFF000000.toInt()
            val white = 0xFFFFFFFF.toInt()
            for (y in 0 until h) {
                val offset = y * w
                for (x in 0 until w) {
                    pixels[offset + x] = if (bitMatrix.get(x, y)) black else white
                }
            }
            w to pixels
        }.getOrNull()
    }

    fun encodeQrBitmap(payload: String, sizePx: Int = 560): Bitmap? {
        val (dim, pixels) = encodeQrMatrix(payload, sizePx) ?: return null
        return Bitmap.createBitmap(pixels, dim, dim, Bitmap.Config.ARGB_8888)
    }

    fun decodeLuma(luma: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || luma.size < width * height) return null
        val reader = QRCodeReader()
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
            put(DecodeHintType.CHARACTER_SET, "UTF-8")
            put(DecodeHintType.TRY_HARDER, true)
        }
        val source = PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)
        return runCatching {
            reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        }.recoverCatching {
            reader.reset()
            reader.decode(BinaryBitmap(HybridBinarizer(source.invert())), hints).text
        }.getOrNull()
    }
}

@Composable
internal fun InviteQrImage(
    uri: String,
    modifier: Modifier = Modifier
) {
    val bmp = remember(uri) { InviteQrCodec.encodeQrBitmap(uri, 560) }
    if (bmp != null) {
        Box(
            modifier = modifier
                .clip(RoundedCornerShape(12.dp))
                .background(Color.White)
                .padding(8.dp),
            contentAlignment = Alignment.Center
        ) {
            Image(
                bitmap = bmp.asImageBitmap(),
                contentDescription = "QR-код приглашения WireTire",
                modifier = Modifier.size(220.dp)
            )
        }
    }
}

@Composable
internal fun QrScannerDialog(
    onScanned: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var hasCameraPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        )
    }
    var permRequested by remember { mutableStateOf(false) }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPerm = granted
        permRequested = true
    }

    LaunchedEffect(hasCameraPerm) {
        if (!hasCameraPerm && !permRequested) {
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            color = WtPanel,
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = "Сканирование QR-кода",
                    color = WtTextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold
                )

                if (!hasCameraPerm) {
                    Text(
                        text = "Разрешите доступ к камере для сканирования QR-кода приглашения или вставьте код вручную.",
                        color = WtTextSecondary,
                        fontSize = 14.sp
                    )
                    if (permRequested) {
                        WireTirePrimaryButton(
                            text = "Запросить доступ к камере",
                            onClick = { permLauncher.launch(Manifest.permission.CAMERA) }
                        )
                    }
                } else {
                    CameraQrPreviewBox(
                        onDecoded = onScanned,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(340.dp)
                            .clip(RoundedCornerShape(16.dp))
                    )
                    Text(
                        text = "Наведите камеру на QR-код приглашения на экране компьютера или другого устройства",
                        color = WtTextSecondary,
                        fontSize = 13.sp
                    )
                }

                WireTireGhostButton(
                    text = "Отмена",
                    onClick = onDismiss
                )
            }
        }
    }
}

@Composable
private fun CameraQrPreviewBox(
    onDecoded: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val delivered = remember { AtomicBoolean(false) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }

    DisposableEffect(Unit) {
        onDispose {
            analysisExecutor.shutdownNow()
        }
    }

    Box(modifier = modifier.background(Color.Black), contentAlignment = Alignment.Center) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx).apply {
                    implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                    scaleType = PreviewView.ScaleType.FILL_CENTER
                }
                val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                cameraProviderFuture.addListener({
                    val cameraProvider = runCatching { cameraProviderFuture.get() }.getOrNull() ?: return@addListener
                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }
                    @Suppress("DEPRECATION")
                    val analysis = ImageAnalysis.Builder()
                        .setTargetResolution(Size(1280, 720))
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()

                    analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                        try {
                            if (!delivered.get() && imageProxy.planes.isNotEmpty()) {
                                val plane = imageProxy.planes[0]
                                val buf = plane.buffer
                                val w = imageProxy.width
                                val h = imageProxy.height
                                val rowStride = plane.rowStride
                                val pixelStride = plane.pixelStride
                                val luma = ByteArray(w * h)
                                buf.rewind()
                                if (rowStride == w && pixelStride == 1) {
                                    buf.get(luma, 0, w * h)
                                } else {
                                    val rowBuf = ByteArray(rowStride)
                                    for (row in 0 until h) {
                                        val rowStart = row * rowStride
                                        if (rowStart >= buf.limit()) break
                                        buf.position(rowStart)
                                        val toRead = minOf(rowStride, buf.remaining())
                                        buf.get(rowBuf, 0, toRead)
                                        val outOffset = row * w
                                        if (pixelStride == 1) {
                                            System.arraycopy(rowBuf, 0, luma, outOffset, minOf(w, toRead))
                                        } else {
                                            var col = 0
                                            while (col < w && col * pixelStride < toRead) {
                                                luma[outOffset + col] = rowBuf[col * pixelStride]
                                                col++
                                            }
                                        }
                                    }
                                }
                                val rawText = InviteQrCodec.decodeLuma(luma, w, h)
                                val inviteUri = InviteQrCodec.extractInviteUri(rawText)
                                if (inviteUri != null && delivered.compareAndSet(false, true)) {
                                    previewView.post { onDecoded(inviteUri) }
                                }
                            }
                        } finally {
                            imageProxy.close()
                        }
                    }

                    runCatching {
                        cameraProvider.unbindAll()
                        cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                    }
                }, ContextCompat.getMainExecutor(ctx))
                previewView
            }
        )

        // Clean viewfinder reticle overlay
        Box(
            modifier = Modifier
                .size(220.dp)
                .border(2.dp, WtAccent, RoundedCornerShape(16.dp))
        )
    }
}
