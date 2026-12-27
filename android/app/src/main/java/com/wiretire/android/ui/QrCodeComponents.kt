package com.wiretire.android.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.util.Size
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.SurfaceOrientedMeteringPointFactory
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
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
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.EnumMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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

    /**
     * Encodes [payload] at exact 1-module logical resolution with an ISO 4-module quiet zone,
     * then expands each module by an exact integer pixel factor so black/white module edges
     * have zero subpixel jitter or uneven module widths on phone OLED displays.
     */
    fun encodeQrMatrix(payload: String, targetSizePx: Int = 640): Pair<Int, IntArray>? {
        if (payload.isBlank() || targetSizePx <= 0) return null
        return runCatching {
            val hints = EnumMap<EncodeHintType, Any>(EncodeHintType::class.java).apply {
                put(EncodeHintType.CHARACTER_SET, "UTF-8")
                put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.L)
                put(EncodeHintType.MARGIN, 4)
            }
            val rawMatrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 0, 0, hints)
            val mw = rawMatrix.width.coerceAtLeast(1)
            val mh = rawMatrix.height.coerceAtLeast(1)
            val scale = (targetSizePx / mw).coerceIn(4, 16)
            val outW = mw * scale
            val outH = mh * scale
            val pixels = IntArray(outW * outH)
            val black = 0xFF000000.toInt()
            val white = 0xFFFFFFFF.toInt()
            for (my in 0 until mh) {
                for (mx in 0 until mw) {
                    val color = if (rawMatrix.get(mx, my)) black else white
                    val startY = my * scale
                    val startX = mx * scale
                    for (dy in 0 until scale) {
                        val rowOff = (startY + dy) * outW + startX
                        for (dx in 0 until scale) {
                            pixels[rowOff + dx] = color
                        }
                    }
                }
            }
            outW to pixels
        }.getOrNull()
    }

    fun encodeQrBitmap(payload: String, sizePx: Int = 640): Bitmap? {
        val (dim, pixels) = encodeQrMatrix(payload, sizePx) ?: return null
        return Bitmap.createBitmap(pixels, dim, dim, Bitmap.Config.ARGB_8888)
    }

    /**
     * Robust multi-pass luma decoder optimized for screen-to-phone OLED scanning across
     * wide-angle main cameras: tests both full-frame and center 62% ROI crop using both
     * [HybridBinarizer] and [GlobalHistogramBinarizer] (which resists OLED screen moire).
     */
    fun decodeLuma(luma: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || luma.size < width * height) return null
        val reader = QRCodeReader()
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
            put(DecodeHintType.CHARACTER_SET, "UTF-8")
            put(DecodeHintType.TRY_HARDER, true)
        }

        val sources = mutableListOf<LuminanceSource>()
        // 1. Center 62% ROI first: eliminates background clutter when holding phone 20-30 cm away
        val cropDim = (minOf(width, height) * 62) / 100
        if (cropDim >= 160) {
            val left = (width - cropDim) / 2
            val top = (height - cropDim) / 2
            sources += PlanarYUVLuminanceSource(luma, width, height, left, top, cropDim, cropDim, false)
        }
        // 2. Full frame
        sources += PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)

        for (src in sources) {
            tryDecodeSource(reader, src, hints)?.let { return it }
            tryDecodeSource(reader, src.invert(), hints)?.let { return it }
        }
        return null
    }

    private fun tryDecodeSource(
        reader: QRCodeReader,
        src: LuminanceSource,
        hints: Map<DecodeHintType, Any>
    ): String? {
        runCatching {
            reader.reset()
            return reader.decode(BinaryBitmap(HybridBinarizer(src)), hints).text
        }
        runCatching {
            reader.reset()
            return reader.decode(BinaryBitmap(GlobalHistogramBinarizer(src)), hints).text
        }
        return null
    }
}

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}

@Composable
internal fun InviteQrImage(
    uri: String,
    modifier: Modifier = Modifier
) {
    val bmp = remember(uri) { InviteQrCodec.encodeQrBitmap(uri, 640) }
    var fullScreenOpen by remember { mutableStateOf(false) }

    if (bmp != null) {
        Column(
            modifier = modifier,
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color.White)
                    .clickable { fullScreenOpen = true }
                    .padding(10.dp),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = "QR-код приглашения WireTire",
                    filterQuality = FilterQuality.None,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(264.dp)
                )
            }
            Text(
                text = "Нажмите на QR-код, чтобы развернуть на весь экран",
                color = WtTextSecondary,
                fontSize = 11.5.sp
            )
        }

        if (fullScreenOpen) {
            val ctx = LocalContext.current
            DisposableEffect(ctx) {
                val win = ctx.findHostActivity()?.window
                val prevBrightness = win?.attributes?.screenBrightness
                if (win != null) {
                    val lp = win.attributes
                    lp.screenBrightness = WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_FULL
                    win.attributes = lp
                }
                onDispose {
                    if (win != null && prevBrightness != null) {
                        val lp = win.attributes
                        lp.screenBrightness = prevBrightness
                        win.attributes = lp
                    }
                }
            }

            Dialog(
                onDismissRequest = { fullScreenOpen = false },
                properties = DialogProperties(usePlatformDefaultWidth = false)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.White)
                        .clickable { fullScreenOpen = false }
                        .padding(20.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(18.dp)
                    ) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Полноэкранный QR-код приглашения",
                            filterQuality = FilterQuality.None,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(1f)
                        )
                        Text(
                            text = "Нажмите в любом месте, чтобы закрыть",
                            color = Color(0xFF334155),
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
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
                            .height(360.dp)
                            .clip(RoundedCornerShape(16.dp))
                    )
                    Text(
                        text = "Держите камеру на расстоянии 20–30 см от экрана (коснитесь кадра для фокуса)",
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
    var cameraRef by remember { mutableStateOf<Camera?>(null) }
    var zoomed2x by remember { mutableStateOf(false) }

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
                        .setTargetResolution(Size(1920, 1080))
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
                        val cam = cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                        cameraRef = cam

                        // Apply slight 1.4x zoom so wide-angle lenses (large-sensor main cameras with ~14cm
                        // minimum focus distance) stay crisply focused at a comfortable 20-30cm viewing distance.
                        val maxZoom = cam.cameraInfo.zoomState.value?.maxZoomRatio ?: 1f
                        if (maxZoom >= 1.4f) {
                            cam.cameraControl.setZoomRatio(1.4f)
                        }

                        // Center auto-focus + auto-exposure metering against bright OLED displays
                        val centerFactory = SurfaceOrientedMeteringPointFactory(1f, 1f)
                        val centerPt = centerFactory.createPoint(0.5f, 0.5f)
                        val focusAction = FocusMeteringAction.Builder(
                            centerPt,
                            FocusMeteringAction.FLAG_AF or FocusMeteringAction.FLAG_AE
                        )
                            .setAutoCancelDuration(3, TimeUnit.SECONDS)
                            .build()
                        cam.cameraControl.startFocusAndMetering(focusAction)

                        // Tap-to-focus support on viewfinder
                        previewView.setOnTouchListener { v, event ->
                            if (event.action == MotionEvent.ACTION_UP) {
                                v.performClick()
                                val factory = previewView.meteringPointFactory
                                val pt = factory.createPoint(event.x, event.y)
                                val tapFocus = FocusMeteringAction.Builder(
                                    pt,
                                    FocusMeteringAction.FLAG_AF or FocusMeteringAction.FLAG_AE
                                )
                                    .setAutoCancelDuration(3, TimeUnit.SECONDS)
                                    .build()
                                cam.cameraControl.startFocusAndMetering(tapFocus)
                            }
                            true
                        }
                    }
                }, ContextCompat.getMainExecutor(ctx))
                previewView
            }
        )

        // Clean viewfinder reticle overlay
        Box(
            modifier = Modifier
                .size(230.dp)
                .border(2.dp, WtAccent, RoundedCornerShape(16.dp))
        )

        // 1.4x / 2.2x zoom toggle for comfortable distance scanning
        Surface(
            color = Color(0xAA0D1520),
            shape = RoundedCornerShape(999.dp),
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(12.dp)
                .clickable {
                    val cam = cameraRef ?: return@clickable
                    val maxZ = cam.cameraInfo.zoomState.value?.maxZoomRatio ?: 1f
                    zoomed2x = !zoomed2x
                    val target = if (zoomed2x) minOf(2.2f, maxZ) else minOf(1.4f, maxZ)
                    cam.cameraControl.setZoomRatio(target)
                }
        ) {
            Text(
                text = if (zoomed2x) "2×" else "1.4×",
                color = Color.White,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
            )
        }
    }
}
