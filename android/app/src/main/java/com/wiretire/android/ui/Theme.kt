package com.wiretire.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Palette aligned with docs/ui/WireTire-Android-UI.md and WireTire-Android-UI.png
internal val WtBgDark = Color(0xFF0D131C)
internal val WtPanel = Color(0xFF19232F)
internal val WtInset = Color(0xFF111B27)
internal val WtNavBar = Color(0xFF131C27)
internal val WtMenuBg = Color(0xFF223040)
internal val WtDivider = Color(0xFF2B3543)
internal val WtLineFlow = Color(0xFF41586F)
internal val WtLineLane = Color(0xFF436C7E)
internal val WtTextPrimary = Color(0xFFF3F6FA)
internal val WtTextSecondary = Color(0xFFA2AFC2)
internal val WtTextFaint = Color(0xFF8392A7)
internal val WtAccent = Color(0xFF69D4FF)
internal val WtAccentSoft = Color(0xFF123B50)
internal val WtNavPill = Color(0xFF153D51)
internal val WtOnAccent = Color(0xFF032836)
internal val WtThumbDark = Color(0xFF072535)
internal val WtTrackOff = Color(0xFF394554)
internal val WtTrackBorderOff = Color(0xFF677585)
internal val WtThumbOff = Color(0xFFBBC6D5)
internal val WtOkMint = Color(0xFF60E1B8)
internal val WtWarnAmber = Color(0xFFFFCF84)
internal val WtWarnBg = Color(0xFF302B24)
internal val WtErrCoral = Color(0xFFFFAAA4)
internal val WtErrBg = Color(0xFF372029)
internal val WtGhostBg = Color(0xFF1C3446)
internal val WtDangerBg = Color(0xFF592C35)
internal val WtDangerText = Color(0xFFFFD3CF)
internal val WtGrip = Color(0xFF4F6071)
internal val WtQueryBg = Color(0xFF101B26)
internal val WtQueryBorder = Color(0xFF34404E)
internal val WtToastBg = Color(0xFFE0ECF7)
internal val WtToastText = Color(0xFF14212C)

internal val WireTireColorScheme = darkColorScheme(
    primary = WtAccent,
    onPrimary = WtOnAccent,
    secondary = WtOkMint,
    onSecondary = WtOnAccent,
    background = WtBgDark,
    onBackground = WtTextPrimary,
    surface = WtPanel,
    onSurface = WtTextPrimary,
    surfaceVariant = WtInset,
    onSurfaceVariant = WtTextSecondary,
    outline = WtDivider,
    error = WtErrCoral,
    onError = WtErrBg
)

@Composable
internal fun PanelContainer(
    modifier: Modifier = Modifier,
    inSheet: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val bg = if (inSheet) WtInset else WtPanel
    val radius = if (inSheet) 16.dp else 20.dp
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = bg,
        shape = RoundedCornerShape(radius)
    ) {
        Column(modifier = Modifier.fillMaxWidth(), content = content)
    }
}

@Composable
internal fun PanelDivider(horizontalPadding: androidx.compose.ui.unit.Dp = 16.dp) {
    HorizontalDivider(
        modifier = Modifier.padding(horizontal = horizontalPadding),
        thickness = 1.dp,
        color = WtDivider
    )
}

@Composable
internal fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = WtTextSecondary,
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
        modifier = modifier.padding(start = 4.dp, bottom = 7.dp)
    )
}

@Composable
internal fun NoticeBanner(
    text: String,
    icon: ImageVector,
    isError: Boolean = false,
    modifier: Modifier = Modifier,
    onDismiss: (() -> Unit)? = null
) {
    val bg = if (isError) WtErrBg else WtWarnBg
    val fg = if (isError) WtErrCoral else WtWarnAmber
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = bg,
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(20.dp))
            Text(
                text = text,
                color = fg,
                fontSize = 14.sp,
                lineHeight = 19.sp,
                modifier = Modifier.weight(1f)
            )
            if (onDismiss != null) {
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(36.dp)
                ) {
                    Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = fg, modifier = Modifier.size(18.dp))
                }
            }
        }
    }
}

/**
 * Route toggle switch matching the visual design: 48x48dp minimum touch target,
 * 44x26dp pill track, checkmark inside thumb when active, amber highlight when broken.
 */
@Composable
internal fun WireTireSwitch(
    checked: Boolean,
    onCheckedChange: () -> Unit,
    routeLabel: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    broken: Boolean = false,
    loading: Boolean = false
) {
    val trackColor by animateColorAsState(
        targetValue = when {
            checked && broken -> WtWarnAmber
            checked -> WtAccent
            else -> WtTrackOff
        },
        animationSpec = tween(160),
        label = "trackColor"
    )
    val thumbColor by animateColorAsState(
        targetValue = if (checked) WtThumbDark else WtThumbOff,
        animationSpec = tween(160),
        label = "thumbColor"
    )
    val thumbOffset by animateDpAsState(
        targetValue = if (checked) 18.dp else 0.dp,
        animationSpec = tween(160),
        label = "thumbOffset"
    )
    val checkTint = if (broken) WtWarnAmber else WtAccent
    val stateDesc = when {
        loading -> "Выполняется переключение"
        checked && broken -> "Включён, нет связи"
        checked -> "Включён"
        else -> "Выключен"
    }

    Box(
        modifier = modifier
            .sizeIn(minWidth = 52.dp, minHeight = 48.dp)
            .clip(RoundedCornerShape(24.dp))
            .semantics {
                contentDescription = "Маршрут $routeLabel"
                stateDescription = stateDesc
            }
            .clickable(
                enabled = enabled && !loading,
                role = Role.Switch,
                onClick = onCheckedChange
            )
            .alpha(if (enabled || loading) 1f else 0.42f),
        contentAlignment = Alignment.Center
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = WtAccent,
                trackColor = WtDivider
            )
        } else {
            Box(
                modifier = Modifier
                    .width(44.dp)
                    .height(26.dp)
                    .clip(CircleShape)
                    .background(trackColor)
                    .then(
                        if (!checked) Modifier.border(1.dp, WtTrackBorderOff, CircleShape)
                        else Modifier
                    )
                    .padding(horizontal = 4.dp),
                contentAlignment = Alignment.CenterStart
            ) {
                Box(
                    modifier = Modifier
                        .offset(x = thumbOffset)
                        .size(18.dp)
                        .clip(CircleShape)
                        .background(thumbColor),
                    contentAlignment = Alignment.Center
                ) {
                    if (checked) {
                        Icon(
                            imageVector = Icons.Default.Check,
                            contentDescription = null,
                            tint = checkTint,
                            modifier = Modifier.size(13.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun PanelActionRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    subtitleColor: Color = WtTextSecondary,
    leadingIcon: ImageVector? = null,
    leadingTint: Color = WtAccent,
    trailingText: String? = null,
    trailingTextColor: Color = WtTextSecondary,
    showChevron: Boolean = false,
    trailingIcon: ImageVector? = null,
    titleColor: Color = WtTextPrimary,
    enabled: Boolean = true,
    onClick: (() -> Unit)? = null
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .then(
                if (onClick != null) {
                    Modifier.clickable(enabled = enabled, onClick = onClick)
                } else {
                    Modifier
                }
            )
            .alpha(if (enabled) 1f else 0.45f)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(13.dp)
    ) {
        if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = leadingTint,
                modifier = Modifier.size(21.dp)
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = titleColor,
                fontSize = 15.5.sp,
                lineHeight = 20.sp
            )
            if (!subtitle.isNullOrBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    color = subtitleColor,
                    fontSize = 13.sp,
                    lineHeight = 17.sp
                )
            }
        }
        if (!trailingText.isNullOrBlank()) {
            Text(
                text = trailingText,
                color = trailingTextColor,
                fontSize = 14.sp
            )
        }
        when {
            trailingIcon != null -> Icon(
                imageVector = trailingIcon,
                contentDescription = null,
                tint = WtTextSecondary,
                modifier = Modifier.size(20.dp)
            )
            showChevron -> Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = WtTextSecondary,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

@Composable
internal fun WireTirePrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 50.dp),
        shape = RoundedCornerShape(30.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WtAccent,
            contentColor = WtOnAccent,
            disabledContainerColor = WtAccent.copy(alpha = 0.35f),
            disabledContentColor = WtOnAccent.copy(alpha = 0.65f)
        ),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp)
    ) {
        Text(
            text = text,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
internal fun WireTireGhostButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 50.dp),
        shape = RoundedCornerShape(30.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WtGhostBg,
            contentColor = WtAccent,
            disabledContainerColor = WtGhostBg.copy(alpha = 0.45f),
            disabledContentColor = WtAccent.copy(alpha = 0.45f)
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Text(
            text = text,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
internal fun WireTireDangerButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 50.dp),
        shape = RoundedCornerShape(30.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WtDangerBg,
            contentColor = WtDangerText,
            disabledContainerColor = WtDangerBg.copy(alpha = 0.45f),
            disabledContentColor = WtDangerText.copy(alpha = 0.45f)
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Text(
            text = text,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
internal fun KeyValueRow(
    label: String,
    value: String,
    valueColor: Color = WtTextPrimary,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 7.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            color = WtTextSecondary,
            fontSize = 14.sp,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = value,
            color = valueColor,
            fontSize = 14.sp,
            textAlign = TextAlign.End,
            modifier = Modifier.widthIn(max = 220.dp)
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WireTireBottomSheet(
    title: String,
    onDismiss: () -> Unit,
    content: @Composable ColumnScope.() -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = WtPanel,
        contentColor = WtTextPrimary,
        shape = RoundedCornerShape(topStart = 25.dp, topEnd = 25.dp),
        dragHandle = {
            Box(
                modifier = Modifier
                    .padding(top = 10.dp, bottom = 6.dp)
                    .width(34.dp)
                    .height(4.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(WtGrip)
            )
        }
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(start = 19.dp, end = 19.dp, bottom = 24.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = title,
                    color = WtTextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.SemiBold,
                    lineHeight = 27.sp,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Закрыть",
                        tint = WtTextSecondary
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
internal fun FloatingToastBanner(
    message: String,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp),
        color = WtToastBg,
        shape = RoundedCornerShape(13.dp),
        shadowElevation = 6.dp
    ) {
        Text(
            text = message,
            color = WtToastText,
            fontSize = 14.sp,
            lineHeight = 19.sp,
            modifier = Modifier.padding(horizontal = 15.dp, vertical = 12.dp)
        )
    }
}
