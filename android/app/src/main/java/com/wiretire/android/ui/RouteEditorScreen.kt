package com.wiretire.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex

private sealed class PendingDraftReplacement {
    data object NewRoute : PendingDraftReplacement()
    data class OpenRoute(val routeId: String) : PendingDraftReplacement()
}

@Composable
internal fun RouteEditorScreen(
    state: UiState,
    actions: WireTireUiActions
) {
    val draft = state.editorDraft
    val nodesById = remember(state.core.nodes) { state.core.nodes.associateBy { it.nodeId } }

    var menuExpanded by remember { mutableStateOf(false) }
    var openRouteSheet by remember { mutableStateOf(false) }
    var pickerTarget by remember { mutableStateOf<NodePickerTarget?>(null) }
    var pendingReplacement by remember { mutableStateOf<PendingDraftReplacement?>(null) }
    var confirmDeleteCurrent by remember { mutableStateOf(false) }

    fun requestReplacement(target: PendingDraftReplacement) {
        if (draft.isDirty) {
            pendingReplacement = target
        } else {
            when (target) {
                PendingDraftReplacement.NewRoute -> actions.onNewDraft()
                is PendingDraftReplacement.OpenRoute -> actions.onLoadRouteInEditor(target.routeId)
            }
        }
    }

    val fullPath = draft.fullPath
    val pathEdges = remember(fullPath, state.core.observations, state.routeCheck) {
        RouteEditorLogic.evaluatePathEdges(fullPath, state.core.observations, state.routeCheck)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
    ) {
        // Header: "Редактор" + ⋮
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 68.dp)
                .padding(start = 20.dp, end = 8.dp, top = 6.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Редактор",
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
                        contentDescription = "Меню редактора",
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
                        text = { Text("Новый маршрут", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Default.Add, contentDescription = null, tint = WtAccent) },
                        onClick = {
                            menuExpanded = false
                            requestReplacement(PendingDraftReplacement.NewRoute)
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Открыть маршрут", color = WtTextPrimary, fontSize = 15.sp) },
                        leadingIcon = { Icon(Icons.Outlined.Route, contentDescription = null, tint = WtAccent) },
                        onClick = {
                            menuExpanded = false
                            openRouteSheet = true
                        }
                    )
                    if (!draft.isNew && !draft.routeId.isNullOrBlank() && !state.isControlOffline) {
                        HorizontalDivider(color = WtDivider)
                        DropdownMenuItem(
                            text = { Text("Удалить маршрут", color = WtErrCoral, fontSize = 15.sp) },
                            leadingIcon = { Icon(Icons.Outlined.Delete, contentDescription = null, tint = WtErrCoral) },
                            onClick = {
                                menuExpanded = false
                                confirmDeleteCurrent = true
                            }
                        )
                    }
                }
            }
        }

        // Scrollable editor form
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp)
        ) {
            if (state.isControlOffline) {
                NoticeBanner(
                    text = "Управление недоступно. Сохранение станет доступно после восстановления связи.",
                    icon = Icons.Outlined.Schedule,
                    modifier = Modifier.padding(bottom = 14.dp)
                )
            }

            // Single top input: "Название"
            SectionLabel("Название")
            OutlinedTextField(
                value = draft.title,
                onValueChange = { v ->
                    actions.onUpdateDraft { RouteEditorLogic.updateManualTitle(it, v) }
                },
                placeholder = { Text("Название маршрута", color = WtTextFaint, fontSize = 16.sp) },
                singleLine = true,
                shape = RoundedCornerShape(15.dp),
                colors = wireTireFieldColors(inSheet = false),
                textStyle = LocalTextStyle.current.copy(fontSize = 17.sp, color = WtTextPrimary),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 54.dp)
            )

            Spacer(Modifier.height(22.dp))

            // Unified vertical timeline with long-press drag-and-drop reordering:
            //   1 node:  (+ Добавить ноду) -> [Вход / Выход]
            //   2 nodes: [Вход] -> (+ Добавить ноду) -> [Выход]
            //   3+ nodes:[Вход] -> [Релей ...] -> (+ Добавить ноду) -> [Выход]
            val isSingleNode = draft.relays.isEmpty()
            val haptic = LocalHapticFeedback.current
            val latestDraft by rememberUpdatedState(draft)
            val latestNodesById by rememberUpdatedState(nodesById)
            val latestActions by rememberUpdatedState(actions)

            var draggingNodeId by remember { mutableStateOf<String?>(null) }
            var dragOffsetY by remember { mutableFloatStateOf(0f) }
            var roleBlockNotified by remember { mutableStateOf(false) }
            val nodeVerticalCenter = remember { mutableStateMapOf<String, Float>() }

            fun handleDragDelta(nodeId: String, deltaY: Float) {
                dragOffsetY += deltaY
                val curDraft = latestDraft
                val path = curDraft.fullPath
                val curIdx = path.indexOf(nodeId)
                if (curIdx == -1) return
                val curCenter = nodeVerticalCenter[nodeId] ?: return
                val visualCenter = curCenter + dragOffsetY

                val neighborIdx = when {
                    curIdx > 0 -> {
                        val aboveCenter = nodeVerticalCenter[path[curIdx - 1]]
                        if (aboveCenter != null && visualCenter < aboveCenter) curIdx - 1 else -1
                    }
                    else -> -1
                }.let { upIdx ->
                    if (upIdx != -1) upIdx
                    else if (curIdx < path.lastIndex) {
                        val belowCenter = nodeVerticalCenter[path[curIdx + 1]]
                        if (belowCenter != null && visualCenter > belowCenter) curIdx + 1 else -1
                    } else -1
                }

                if (neighborIdx != -1) {
                    val neighborId = path[neighborIdx]
                    if (RouteEditorLogic.canSwapPositions(curDraft, curIdx, neighborIdx, latestNodesById)) {
                        val neighborCenter = nodeVerticalCenter[neighborId] ?: curCenter
                        dragOffsetY -= (neighborCenter - curCenter)
                        latestActions.onUpdateDraft { d ->
                            val livePath = d.fullPath
                            val liveFrom = livePath.indexOf(nodeId)
                            val liveTo = livePath.indexOf(neighborId)
                            if (liveFrom != -1 && liveTo != -1) {
                                RouteEditorLogic.swapPositions(d, liveFrom, liveTo, latestNodesById)
                            } else d
                        }
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        roleBlockNotified = false
                    } else if (!roleBlockNotified) {
                        roleBlockNotified = true
                        val nodeName = RouteEditorLogic.nodeDisplayName(nodeId, latestNodesById)
                        latestActions.onShowToast("Роль ноды «$nodeName» не позволяет перенести её сюда")
                    }
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .drawBehind {
                        val lineX = 16.dp.toPx()
                        val topY = if (isSingleNode) 26.dp.toPx() else 33.dp.toPx()
                        val bottomY = (size.height - 33.dp.toPx()).coerceAtLeast(topY)
                        drawLine(
                            color = WtLineFlow,
                            start = Offset(lineX, topY),
                            end = Offset(lineX, bottomY),
                            strokeWidth = 2.dp.toPx()
                        )
                    },
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // 1. Entry (index 0) and intermediate relays (index 1..k)
                draft.relays.forEachIndexed { idx, relayId ->
                    key("node:$relayId") {
                        val roleLabel = if (idx == 0) "Вход" else "Релей"
                        val pinStyle = if (idx == 0) TimelinePinStyle.ENTRY else TimelinePinStyle.MID
                        val isDragging = draggingNodeId == relayId
                        val canDrag = fullPath.size >= 2
                        val baseNodeLabel = RouteEditorLogic.nodeDisplayName(relayId, nodesById)
                        val entryWarn = idx == 0 && (nodesById[relayId]?.entryUnreachable == true)
                        EditorNodeRow(
                            roleLabel = roleLabel,
                            nodeLabel = if (entryWarn) "$baseNodeLabel · Недоступна для входа" else baseNodeLabel,
                            pinStyle = pinStyle,
                            isDragging = isDragging,
                            dragOffsetY = if (isDragging) dragOffsetY else 0f,
                            rowModifier = Modifier.onGloballyPositioned { coords ->
                                nodeVerticalCenter[relayId] = coords.positionInParent().y + coords.size.height / 2f
                            },
                            cardPointerModifier = if (canDrag) {
                                Modifier.pointerInput(relayId) {
                                    detectDragGesturesAfterLongPress(
                                        onDragStart = {
                                            draggingNodeId = relayId
                                            dragOffsetY = 0f
                                            roleBlockNotified = false
                                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                        },
                                        onDrag = { change, dragAmount ->
                                            change.consume()
                                            handleDragDelta(relayId, dragAmount.y)
                                        },
                                        onDragEnd = {
                                            draggingNodeId = null
                                            dragOffsetY = 0f
                                            roleBlockNotified = false
                                        },
                                        onDragCancel = {
                                            draggingNodeId = null
                                            dragOffsetY = 0f
                                            roleBlockNotified = false
                                        }
                                    )
                                }
                            } else Modifier,
                            onClick = { pickerTarget = NodePickerTarget(PickerTargetKind.RELAY_REPLACE, idx) }
                        )
                    }
                    val nextId = draft.relays.getOrNull(idx + 1) ?: draft.exitId
                    if (nextId != null && draggingNodeId == null) {
                        val edge = pathEdges.firstOrNull { it.from == relayId && it.to == nextId }
                        if (edge != null && edge.health != EdgeHealth.AVAILABLE) {
                            key("edge:$relayId:$nextId") {
                                TimelineEdgeStatusChip(
                                    edge = edge,
                                    nodesById = nodesById,
                                    onRetry = actions.onRefresh
                                )
                            }
                        }
                    }
                }

                // 2. "+ Добавить ноду" immediately before Exit (for 1, 2, 3, ... N nodes!)
                key("add_node") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { pickerTarget = NodePickerTarget(PickerTargetKind.RELAY_INSERT) }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(32.dp)
                                .clip(CircleShape)
                                .background(WtBgDark)
                                .padding(2.dp)
                                .clip(CircleShape)
                                .background(WtAccentSoft),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Default.Add,
                                contentDescription = null,
                                tint = WtAccent,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                        Text(
                            text = "Добавить ноду",
                            color = WtAccent,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }

                // 3. Exit node (labeled "Вход / Выход" when it is the only node, "Выход" when relays exist)
                val exitId = draft.exitId
                val exitBaseLabel = exitId?.let { RouteEditorLogic.nodeDisplayName(it, nodesById) }
                val exitLabel = if (isSingleNode && exitId != null && exitBaseLabel != null && (nodesById[exitId]?.entryUnreachable == true)) {
                    "$exitBaseLabel · Недоступна для входа"
                } else {
                    exitBaseLabel
                }
                key(if (exitId != null) "node:$exitId" else "exit_placeholder") {
                    val isDragging = exitId != null && draggingNodeId == exitId
                    val canDragExit = exitId != null && fullPath.size >= 2
                    EditorNodeRow(
                        roleLabel = if (isSingleNode) "Вход / Выход" else "Выход",
                        nodeLabel = exitLabel,
                        pinStyle = TimelinePinStyle.EXIT,
                        isDragging = isDragging,
                        dragOffsetY = if (isDragging) dragOffsetY else 0f,
                        rowModifier = if (exitId != null) {
                            Modifier.onGloballyPositioned { coords ->
                                nodeVerticalCenter[exitId] = coords.positionInParent().y + coords.size.height / 2f
                            }
                        } else Modifier,
                        cardPointerModifier = if (exitId != null && canDragExit) {
                            Modifier.pointerInput(exitId) {
                                detectDragGesturesAfterLongPress(
                                    onDragStart = {
                                        draggingNodeId = exitId
                                        dragOffsetY = 0f
                                        roleBlockNotified = false
                                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    },
                                    onDrag = { change, dragAmount ->
                                        change.consume()
                                        handleDragDelta(exitId, dragAmount.y)
                                    },
                                    onDragEnd = {
                                        draggingNodeId = null
                                        dragOffsetY = 0f
                                        roleBlockNotified = false
                                    },
                                    onDragCancel = {
                                        draggingNodeId = null
                                        dragOffsetY = 0f
                                        roleBlockNotified = false
                                    }
                                )
                            }
                        } else Modifier,
                        onClick = { pickerTarget = NodePickerTarget(PickerTargetKind.EXIT) }
                    )
                }
            }

            if (fullPath.size >= 2) {
                Text(
                    text = "Удерживайте ноду, чтобы изменить порядок",
                    color = WtTextFaint,
                    fontSize = 12.5.sp,
                    modifier = Modifier.padding(start = 42.dp, top = 12.dp)
                )
            }

            Spacer(Modifier.height(16.dp))
        }

        // Single primary CTA at bottom: "Сохранить"
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(WtBgDark)
                .padding(horizontal = 16.dp, vertical = 12.dp)
        ) {
            WireTirePrimaryButton(
                text = "Сохранить",
                enabled = draft.isComplete() && !state.isControlOffline && state.busyMessage == null,
                onClick = { actions.onSaveDraft(null) }
            )
        }
    }

    // Node Picker Bottom Sheet (Add / Replace + Move Up/Down & Remove for any relay)
    pickerTarget?.let { target ->
        val candidates = remember(draft, target, state.core.nodes, state.core.observations, state.routeCheck) {
            RouteEditorLogic.candidateOptions(
                draft = draft,
                target = target,
                nodes = state.core.nodes,
                observations = state.core.observations,
                routeCheck = state.routeCheck
            )
        }
        val sheetTitle = when (target.kind) {
            PickerTargetKind.RELAY_INSERT -> "Добавить ноду"
            PickerTargetKind.RELAY_REPLACE -> if (target.relayIndex == 0) "Вход" else "Релей"
            PickerTargetKind.EXIT -> if (draft.relays.isEmpty()) "Вход / Выход" else "Выход"
        }

        WireTireBottomSheet(title = sheetTitle, onDismiss = { pickerTarget = null }) {
            if (candidates.isEmpty()) {
                Text(
                    "Свободных нод нет.",
                    color = WtTextSecondary,
                    fontSize = 14.sp,
                    modifier = Modifier.padding(bottom = 12.dp)
                )
            } else {
                PanelContainer(inSheet = true) {
                    candidates.forEachIndexed { idx, opt ->
                        if (idx > 0) PanelDivider()
                        val displayName = opt.node.label.ifBlank { opt.node.nodeId }
                        val isEntrySlot = (target.kind == PickerTargetKind.RELAY_REPLACE && target.relayIndex == 0) ||
                            (target.kind == PickerTargetKind.EXIT && draft.relays.isEmpty()) ||
                            (target.kind == PickerTargetKind.RELAY_INSERT && draft.relays.isEmpty())
                        val (baseSubText, baseSubColor) = formatCandidateDirections(opt, nodesById)
                        val (subText, subColor) = if (isEntrySlot && opt.node.entryUnreachable) {
                            "Недоступна для входа с текущей сети" to WtErrCoral
                        } else {
                            baseSubText to baseSubColor
                        }
                        PanelActionRow(
                            title = displayName,
                            subtitle = subText,
                            subtitleColor = subColor,
                            trailingText = if (opt.isCurrentSelection) "Выбрано" else null,
                            trailingTextColor = WtAccent,
                            onClick = {
                                actions.onUpdateDraft { RouteEditorLogic.replaceNode(it, target, opt.node.nodeId, nodesById) }
                                pickerTarget = null
                            }
                        )
                    }
                }
            }

            // Re-check link observations action
            if (candidates.any { it.hasMissingData || it.hasConfirmedBreak }) {
                Spacer(Modifier.height(10.dp))
                WireTireGhostButton(
                    text = "Повторить проверку связей",
                    onClick = actions.onRefresh
                )
            }

            // For any relay slot (Entry or Relay): Move Up / Move Down (when applicable) / Remove
            if (target.kind == PickerTargetKind.RELAY_REPLACE && target.relayIndex in draft.relays.indices) {
                val canMoveUp = target.relayIndex > 0
                val canMoveDown = target.relayIndex < draft.relays.lastIndex
                Spacer(Modifier.height(14.dp))
                PanelContainer(inSheet = true) {
                    var needsDivider = false
                    if (canMoveUp) {
                        PanelActionRow(
                            title = "Выше",
                            leadingIcon = Icons.Default.ArrowUpward,
                            onClick = {
                                actions.onUpdateDraft { RouteEditorLogic.moveRelay(it, target.relayIndex, -1, nodesById) }
                                pickerTarget = null
                            }
                        )
                        needsDivider = true
                    }
                    if (canMoveDown) {
                        if (needsDivider) PanelDivider()
                        PanelActionRow(
                            title = "Ниже",
                            leadingIcon = Icons.Default.ArrowDownward,
                            onClick = {
                                actions.onUpdateDraft { RouteEditorLogic.moveRelay(it, target.relayIndex, +1, nodesById) }
                                pickerTarget = null
                            }
                        )
                        needsDivider = true
                    }
                    if (needsDivider) PanelDivider()
                    PanelActionRow(
                        title = "Убрать из маршрута",
                        titleColor = WtErrCoral,
                        leadingIcon = Icons.Outlined.Delete,
                        leadingTint = WtErrCoral,
                        onClick = {
                            actions.onUpdateDraft { RouteEditorLogic.removeRelay(it, target.relayIndex, nodesById) }
                            pickerTarget = null
                        }
                    )
                }
            }
        }
    }

    // Open Route Sheet (from ⋮ → Открыть маршрут)
    if (openRouteSheet) {
        WireTireBottomSheet(title = "Открыть маршрут", onDismiss = { openRouteSheet = false }) {
            if (state.core.routes.isEmpty()) {
                Text("Сохранённых маршрутов пока нет.", color = WtTextSecondary, fontSize = 14.sp)
            } else {
                PanelContainer(inSheet = true) {
                    state.core.routes.forEachIndexed { idx, route ->
                        if (idx > 0) PanelDivider()
                        PanelActionRow(
                            title = route.name.ifBlank { route.routeId },
                            showChevron = true,
                            onClick = {
                                openRouteSheet = false
                                requestReplacement(PendingDraftReplacement.OpenRoute(route.routeId))
                            }
                        )
                    }
                }
            }
        }
    }

    // Confirm delete current route from Editor ⋮ menu
    if (confirmDeleteCurrent && !draft.isNew && !draft.routeId.isNullOrBlank()) {
        val routeIdToDelete = draft.routeId
        val isActiveDel = state.vpn.active && state.vpn.routeId == routeIdToDelete
        AlertDialog(
            onDismissRequest = { confirmDeleteCurrent = false },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Удалить маршрут?") },
            text = {
                val baseText = "Маршрут «${draft.title.ifBlank { routeIdToDelete }}» будет удалён из сети."
                Text(if (isActiveDel) "$baseText Активное подключение по нему будет остановлено." else baseText)
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDeleteCurrent = false
                        actions.onDeleteRoute(routeIdToDelete)
                    }
                ) {
                    Text("Удалить", color = WtErrCoral)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteCurrent = false }) {
                    Text("Отмена", color = WtAccent)
                }
            }
        )
    }

    // Unsaved Draft Confirmation Dialog
    pendingReplacement?.let { nextAction ->
        AlertDialog(
            onDismissRequest = { pendingReplacement = null },
            containerColor = WtPanel,
            titleContentColor = WtTextPrimary,
            textContentColor = WtTextSecondary,
            title = { Text("Сохранить изменения?") },
            text = { Text("В текущем черновике есть несохранённые изменения. Сохранить их перед переходом?") },
            confirmButton = {
                TextButton(
                    enabled = draft.isComplete() && !state.isControlOffline,
                    onClick = {
                        val next = nextAction
                        pendingReplacement = null
                        actions.onSaveDraft {
                            when (next) {
                                PendingDraftReplacement.NewRoute -> actions.onNewDraft()
                                is PendingDraftReplacement.OpenRoute -> actions.onLoadRouteInEditor(next.routeId)
                            }
                        }
                    }
                ) {
                    Text("Сохранить", color = WtAccent)
                }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { pendingReplacement = null }) {
                        Text("Остаться", color = WtTextSecondary)
                    }
                    TextButton(
                        onClick = {
                            val next = nextAction
                            pendingReplacement = null
                            when (next) {
                                PendingDraftReplacement.NewRoute -> actions.onNewDraft()
                                is PendingDraftReplacement.OpenRoute -> actions.onLoadRouteInEditor(next.routeId)
                            }
                        }
                    ) {
                        Text("Отменить изменения", color = WtErrCoral)
                    }
                }
            }
        )
    }
}

private enum class TimelinePinStyle {
    ENTRY,
    MID,
    EXIT
}

@Composable
private fun EditorNodeRow(
    roleLabel: String,
    nodeLabel: String?,
    pinStyle: TimelinePinStyle,
    isDragging: Boolean = false,
    dragOffsetY: Float = 0f,
    rowModifier: Modifier = Modifier,
    cardPointerModifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Row(
        modifier = rowModifier
            .fillMaxWidth()
            .zIndex(if (isDragging) 10f else 0f)
            .graphicsLayer {
                translationY = dragOffsetY
                if (isDragging) {
                    scaleX = 1.02f
                    scaleY = 1.02f
                }
            },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Box(
            modifier = Modifier.size(32.dp),
            contentAlignment = Alignment.Center
        ) {
            when (pinStyle) {
                TimelinePinStyle.ENTRY -> {
                    Box(
                        modifier = Modifier
                            .size(20.dp)
                            .clip(CircleShape)
                            .background(WtBgDark),
                        contentAlignment = Alignment.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .clip(CircleShape)
                                .border(3.dp, WtAccent, CircleShape)
                                .background(WtBgDark)
                        )
                    }
                }
                TimelinePinStyle.MID -> {
                    Box(
                        modifier = Modifier
                            .size(18.dp)
                            .clip(CircleShape)
                            .background(WtBgDark),
                        contentAlignment = Alignment.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .size(11.dp)
                                .clip(CircleShape)
                                .border(2.dp, WtAccent, CircleShape)
                                .background(WtBgDark)
                        )
                    }
                }
                TimelinePinStyle.EXIT -> {
                    Box(
                        modifier = Modifier
                            .size(22.dp)
                            .clip(CircleShape)
                            .background(WtBgDark),
                        contentAlignment = Alignment.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .size(16.dp)
                                .clip(CircleShape)
                                .border(2.dp, WtAccent, CircleShape),
                            contentAlignment = Alignment.Center
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(WtAccent)
                            )
                        }
                    }
                }
            }
        }

        Surface(
            modifier = Modifier
                .weight(1f)
                .heightIn(min = 66.dp)
                .clip(RoundedCornerShape(16.dp))
                .then(
                    if (isDragging) Modifier.border(1.5.dp, WtAccent, RoundedCornerShape(16.dp))
                    else Modifier
                )
                .then(cardPointerModifier)
                .clickable(enabled = !isDragging, onClick = onClick),
            color = if (isDragging) WtMenuBg else WtPanel,
            shadowElevation = if (isDragging) 12.dp else 0.dp,
            shape = RoundedCornerShape(16.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 15.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = roleLabel,
                        color = WtTextSecondary,
                        fontSize = 12.sp
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = nodeLabel ?: "Выбрать ноду",
                        color = if (nodeLabel != null) WtTextPrimary else WtTextSecondary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                Icon(
                    imageVector = Icons.Default.KeyboardArrowDown,
                    contentDescription = "Выбрать: $roleLabel",
                    tint = WtTextSecondary,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}

@Composable
private fun TimelineEdgeStatusChip(
    edge: EdgeStatus,
    nodesById: Map<String, com.wiretire.android.bridge.NodeItem>,
    onRetry: () -> Unit
) {
    val fromName = RouteEditorLogic.nodeDisplayName(edge.from, nodesById)
    val toName = RouteEditorLogic.nodeDisplayName(edge.to, nodesById)
    val (label, color) = when (edge.health) {
        EdgeHealth.UNREACHABLE -> "Нет связи · $fromName → $toName" to WtWarnAmber
        EdgeHealth.NO_DATA -> "Нет данных · $fromName → $toName" to WtTextSecondary
        EdgeHealth.AVAILABLE -> return
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 42.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onRetry)
            .padding(horizontal = 6.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Icon(
            imageVector = if (edge.health == EdgeHealth.UNREACHABLE) Icons.Outlined.WarningAmber else Icons.AutoMirrored.Outlined.HelpOutline,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(15.dp)
        )
        Text(
            text = label,
            color = color,
            fontSize = 12.5.sp,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = "Проверить",
            color = WtAccent,
            fontSize = 12.5.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

private fun formatCandidateDirections(
    opt: CandidateNodeOption,
    nodesById: Map<String, com.wiretire.android.bridge.NodeItem>
): Pair<String?, Color> {
    val edges = listOfNotNull(opt.incomingEdge, opt.outgoingEdge)
    if (edges.isEmpty()) return null to WtTextSecondary

    val broken = edges.filter { it.health == EdgeHealth.UNREACHABLE }
    if (broken.isNotEmpty()) {
        val text = broken.joinToString(" · ") { e ->
            "Нет связи: ${RouteEditorLogic.nodeDisplayName(e.from, nodesById)} → ${RouteEditorLogic.nodeDisplayName(e.to, nodesById)}"
        }
        return text to WtWarnAmber
    }
    val missing = edges.filter { it.health == EdgeHealth.NO_DATA }
    if (missing.isNotEmpty()) {
        val text = if (edges.size == 2 && missing.size == 1) {
            val ok = edges.first { it.health == EdgeHealth.AVAILABLE }
            val m = missing.first()
            "${RouteEditorLogic.nodeDisplayName(ok.from, nodesById)} → ${RouteEditorLogic.nodeDisplayName(ok.to, nodesById)}: доступно · ${RouteEditorLogic.nodeDisplayName(m.from, nodesById)} → ${RouteEditorLogic.nodeDisplayName(m.to, nodesById)}: Нет данных"
        } else {
            "Нет данных"
        }
        return text to WtTextSecondary
    }
    val totalRtt = edges.mapNotNull { it.rttMs }.sum()
    return if (totalRtt > 0) {
        "Доступно · ${String.format("%.0f", totalRtt)} мс" to WtOkMint
    } else {
        "Доступно" to WtOkMint
    }
}
