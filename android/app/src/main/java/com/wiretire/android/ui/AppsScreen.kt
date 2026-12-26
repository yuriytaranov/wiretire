package com.wiretire.android.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wiretire.android.policy.AppPolicyMode
import com.wiretire.android.policy.InstalledAppEntry

@Composable
internal fun AppsScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val staged = state.stagedPolicy
    var search by remember { mutableStateOf("") }
    var searchFocused by remember { mutableStateOf(false) }
    var showPackageIds by remember { mutableStateOf(false) }
    var menuExpanded by remember { mutableStateOf(false) }
    var modeSheetOpen by remember { mutableStateOf(false) }
    var infoSheetOpen by remember { mutableStateOf(false) }

    // Detect duplicate app names so technical package ID is shown automatically when labels collide
    val duplicateLabels = remember(state.installedApps) {
        state.installedApps
            .groupingBy { it.label.trim().lowercase() }
            .eachCount()
            .filterValues { it > 1 }
            .keys
    }

    val filtered = remember(state.installedApps, search) {
        val q = search.trim().lowercase()
        if (q.isEmpty()) {
            state.installedApps
        } else {
            state.installedApps.filter { app ->
                app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q)
            }
        }
    }

    val installedSelectedCount = remember(state.installedApps, staged.packages) {
        state.installedApps.count { it.installed && it.packageName in staged.packages }
    }
    val includeBlockedReason: String? = when {
        staged.mode != AppPolicyMode.INCLUDE -> null
        staged.packages.isEmpty() -> "Выберите хотя бы одно приложение."
        state.installedApps.isNotEmpty() && installedSelectedCount == 0 ->
            "Ни одно из выбранных приложений сейчас не установлено. Применение заблокировано, чтобы VPN не расширился на весь телефон."
        else -> null
    }
    val showApplyBar = state.hasUnappliedPolicyChanges || includeBlockedReason != null

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
    ) {
        // Header: "Приложения" + ⋮ (Export / Import / Show IDs / About)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp)
                .padding(start = 20.dp, end = 8.dp, top = 6.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Приложения",
                color = WtTextPrimary,
                fontSize = 27.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.5).sp
            )
            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.MoreVert,
                        contentDescription = "Меню списка приложений",
                        tint = WtTextPrimary
                    )
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                    containerColor = WtMenuBg,
                    shape = RoundedCornerShape(16.dp)
                ) {
                    DropdownMenuItem(
                        text = { Text("Экспортировать список", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Outlined.FileUpload, contentDescription = null, tint = WtAccent) },
                        onClick = {
                            menuExpanded = false
                            actions.onExportAppPolicy()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Импортировать список", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Outlined.FileDownload, contentDescription = null, tint = WtAccent) },
                        onClick = {
                            menuExpanded = false
                            actions.onImportAppPolicy()
                        }
                    )
                    HorizontalDivider(color = WtDivider)
                    DropdownMenuItem(
                        text = { Text("Показывать ID пакетов", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = {
                            Icon(
                                imageVector = if (showPackageIds) Icons.Default.Check else Icons.Outlined.Code,
                                contentDescription = null,
                                tint = if (showPackageIds) WtAccent else WtTextSecondary
                            )
                        },
                        onClick = {
                            menuExpanded = false
                            showPackageIds = !showPackageIds
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("О списке приложений", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Outlined.Info, contentDescription = null, tint = WtTextSecondary) },
                        onClick = {
                            menuExpanded = false
                            infoSheetOpen = true
                        }
                    )
                }
            }
        }

        // Scrollable body
        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 18.dp)
        ) {
            // Mode selector panel row
            item(key = "mode_selector") {
                PanelContainer {
                    PanelActionRow(
                        title = staged.mode.titleRu,
                        trailingText = if (staged.mode == AppPolicyMode.ALL) null else staged.packages.size.toString(),
                        trailingIcon = Icons.Default.KeyboardArrowDown,
                        onClick = { modeSheetOpen = true }
                    )
                }
            }

            // Contextual warnings right below mode selector
            if (includeBlockedReason != null) {
                item(key = "include_blocked") {
                    Text(
                        text = includeBlockedReason,
                        color = WtWarnAmber,
                        fontSize = 14.sp,
                        lineHeight = 19.sp,
                        modifier = Modifier.padding(top = 10.dp, start = 4.dp, end = 4.dp)
                    )
                }
            }
            if (state.vpn.lockdownEnabled && staged.mode == AppPolicyMode.EXCLUDE) {
                item(key = "lockdown_warn") {
                    Spacer(Modifier.height(10.dp))
                    NoticeBanner(
                        text = "В Android включена блокировка соединений вне VPN — исключённые приложения могут остаться без сети.",
                        icon = Icons.Outlined.WarningAmber
                    )
                }
            }
            if (state.packageVisibilityRestricted) {
                item(key = "visibility_warn") {
                    Text(
                        text = "Видимость пакетов ограничена ОС. Сохранённые пакеты не удаляются автоматически.",
                        color = WtTextSecondary,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(top = 8.dp, start = 4.dp, end = 4.dp)
                    )
                }
            }

            // Search bar
            item(key = "search_bar") {
                Spacer(Modifier.height(14.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(15.dp))
                        .background(WtQueryBg)
                        .border(
                            width = 1.dp,
                            color = if (searchFocused) WtAccent else WtQueryBorder,
                            shape = RoundedCornerShape(15.dp)
                        )
                        .padding(start = 13.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.Search,
                        contentDescription = null,
                        tint = WtTextSecondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .padding(vertical = 12.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        if (search.isEmpty()) {
                            Text("Поиск", color = WtTextFaint, fontSize = 15.sp)
                        }
                        BasicTextField(
                            value = search,
                            onValueChange = { search = it },
                            singleLine = true,
                            textStyle = TextStyle(color = WtTextPrimary, fontSize = 15.sp),
                            cursorBrush = SolidColor(WtAccent),
                            modifier = Modifier
                                .fillMaxWidth()
                                .onFocusChanged { searchFocused = it.isFocused }
                                .semantics { contentDescription = "Поиск приложений" }
                        )
                    }
                    if (search.isNotEmpty()) {
                        IconButton(
                            onClick = { search = "" },
                            modifier = Modifier.size(40.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "Очистить поиск",
                                tint = WtTextSecondary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
            }

            if (filtered.isEmpty()) {
                item(key = "empty_apps") {
                    Text(
                        text = if (search.isBlank()) "Список приложений загружается…" else "Ничего не найдено",
                        color = WtTextSecondary,
                        fontSize = 14.sp,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 8.dp)
                    )
                }
            } else {
                itemsIndexed(filtered, key = { _, app -> app.packageName }) { index, app ->
                    val isFirst = index == 0
                    val isLast = index == filtered.lastIndex
                    val shape = RoundedCornerShape(
                        topStart = if (isFirst) 20.dp else 0.dp,
                        topEnd = if (isFirst) 20.dp else 0.dp,
                        bottomStart = if (isLast) 20.dp else 0.dp,
                        bottomEnd = if (isLast) 20.dp else 0.dp
                    )
                    val query = search.trim().lowercase()
                    val matchedByPackage = query.isNotEmpty() && !app.label.lowercase().contains(query)
                    val showTechName = showPackageIds ||
                        matchedByPackage ||
                        !app.installed ||
                        app.label.trim().lowercase() in duplicateLabels

                    Surface(
                        color = WtPanel,
                        shape = shape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            if (!isFirst) {
                                PanelDivider()
                            }
                            AppListRow(
                                app = app,
                                checked = app.packageName in staged.packages,
                                enabled = staged.mode != AppPolicyMode.ALL,
                                showPackageName = showTechName,
                                onToggle = { actions.onToggleStagedPackage(app.packageName) }
                            )
                        }
                    }
                }
            }
        }

        // Single Apply button when there are unapplied changes or blocked include
        if (showApplyBar) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(WtBgDark)
                    .padding(horizontal = 16.dp, vertical = 12.dp)
            ) {
                WireTirePrimaryButton(
                    text = "Применить",
                    enabled = includeBlockedReason == null && state.hasUnappliedPolicyChanges,
                    onClick = actions.onApplyStagedPolicy
                )
            }
        }
    }

    // Mode Selection Bottom Sheet ("Через VPN")
    if (modeSheetOpen) {
        WireTireBottomSheet(title = "Через VPN", onDismiss = { modeSheetOpen = false }) {
            PanelContainer(inSheet = true) {
                AppPolicyMode.entries.forEachIndexed { idx, mode ->
                    if (idx > 0) PanelDivider()
                    val selected = staged.mode == mode
                    PanelActionRow(
                        title = mode.titleRu,
                        leadingIcon = if (selected) Icons.Default.Check else null,
                        leadingTint = WtAccent,
                        titleColor = if (selected) WtAccent else WtTextPrimary,
                        onClick = {
                            actions.onSetStagedMode(mode)
                            modeSheetOpen = false
                        }
                    )
                }
            }
        }
    }

    // About App List Sheet (also surfaces quick Export / Import actions)
    if (infoSheetOpen) {
        WireTireBottomSheet(title = "Приложения", onDismiss = { infoSheetOpen = false }) {
            Text(
                "Один локальный список для всех маршрутов на этом телефоне. Список не отправляется на сервер и сохраняется при смене маршрута и режима. Если VPN включён, при применении он переподключится один раз.",
                color = WtTextSecondary,
                fontSize = 14.sp,
                lineHeight = 20.sp
            )
            Spacer(Modifier.height(16.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                WireTireGhostButton(
                    text = "Экспорт",
                    modifier = Modifier.weight(1f),
                    onClick = {
                        infoSheetOpen = false
                        actions.onExportAppPolicy()
                    }
                )
                WireTireGhostButton(
                    text = "Импорт",
                    modifier = Modifier.weight(1f),
                    onClick = {
                        infoSheetOpen = false
                        actions.onImportAppPolicy()
                    }
                )
            }
        }
    }

    // Import Preview Sheet (confirm Merge vs Replace)
    state.pendingImport?.let { imported ->
        val installedSet = remember(state.installedApps) {
            state.installedApps.filter { it.installed }.map { it.packageName }.toSet()
        }
        val installedCount = imported.packages.count { it in installedSet }
        val missingCount = imported.packages.size - installedCount

        WireTireBottomSheet(
            title = "Импорт списка",
            onDismiss = actions.onDismissPendingImport
        ) {
            KeyValueRow("Режим в файле", imported.mode?.titleRu ?: "Сохранить текущий")
            KeyValueRow("Всего приложений", imported.packages.size.toString())
            KeyValueRow("Установлено на телефоне", installedCount.toString(), valueColor = WtOkMint)
            if (missingCount > 0) {
                KeyValueRow("Не установлено (будут сохранены)", missingCount.toString(), valueColor = WtWarnAmber)
            }
            if (imported.skippedInvalidCount > 0) {
                KeyValueRow("Пропущено некорректных строк", imported.skippedInvalidCount.toString(), valueColor = WtWarnAmber)
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "После импорта изменения попадут в черновик списка. Нажмите «Применить», чтобы обновить политику VPN.",
                color = WtTextSecondary,
                fontSize = 13.5.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(16.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                WireTireGhostButton(
                    text = "Добавить",
                    modifier = Modifier.weight(1f),
                    onClick = { actions.onConfirmImportPolicy(false) }
                )
                WireTirePrimaryButton(
                    text = "Заменить",
                    modifier = Modifier.weight(1f),
                    onClick = { actions.onConfirmImportPolicy(true) }
                )
            }
        }
    }
}

@Composable
private fun AppListRow(
    app: InstalledAppEntry,
    checked: Boolean,
    enabled: Boolean,
    showPackageName: Boolean,
    onToggle: () -> Unit
) {
    val bmp = remember(app.packageName, app.icon) { app.icon?.toSmallBitmap(72) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clickable(
                enabled = enabled,
                role = Role.Checkbox,
                onClick = onToggle
            )
            .alpha(if (enabled) 1f else 0.58f)
            .padding(start = 14.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (bmp != null) {
            Image(
                bitmap = bmp.asImageBitmap(),
                contentDescription = null,
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
            )
        } else {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(WtInset),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Outlined.Apps,
                    contentDescription = null,
                    tint = WtTextSecondary,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = app.label,
                color = WtTextPrimary,
                fontSize = 15.5.sp,
                lineHeight = 20.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (showPackageName) {
                Text(
                    text = app.packageName,
                    color = WtTextSecondary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (!app.installed) {
                Text(
                    text = if (app.visibilityLimited) "Скрыто ОС или удалено" else "Не установлено (сохранено в списке)",
                    color = WtWarnAmber,
                    fontSize = 11.5.sp
                )
            }
        }

        Checkbox(
            checked = checked,
            onCheckedChange = null, // Row handles 48dp+ toggle target cleanly without overlapping targets
            enabled = enabled,
            colors = CheckboxDefaults.colors(
                checkedColor = WtAccent,
                uncheckedColor = WtTextSecondary,
                checkmarkColor = WtOnAccent,
                disabledCheckedColor = WtAccent.copy(alpha = 0.5f),
                disabledUncheckedColor = WtTextSecondary.copy(alpha = 0.5f)
            ),
            modifier = Modifier.size(48.dp)
        )
    }
}

private fun Drawable.toSmallBitmap(sizePx: Int): Bitmap? {
    return runCatching {
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        setBounds(0, 0, canvas.width, canvas.height)
        draw(canvas)
        bmp
    }.getOrNull()
}
