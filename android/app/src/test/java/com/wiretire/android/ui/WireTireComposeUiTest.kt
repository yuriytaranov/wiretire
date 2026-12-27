package com.wiretire.android.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.wiretire.android.bridge.CoreStateSnapshot
import com.wiretire.android.bridge.DeviceItem
import com.wiretire.android.bridge.InvitePreview
import com.wiretire.android.bridge.NodeItem
import com.wiretire.android.bridge.ObservationItem
import com.wiretire.android.bridge.RouteCheckResult
import com.wiretire.android.bridge.RouteItem
import com.wiretire.android.bridge.RouteRevisionItem
import com.wiretire.android.bridge.TunnelSnapshot
import com.wiretire.android.policy.AppPolicyMode
import com.wiretire.android.policy.DeviceAppPolicy
import com.wiretire.android.policy.ImportedAppPolicy
import com.wiretire.android.policy.InstalledAppEntry
import com.wiretire.android.vpn.VpnRuntimeState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.io.FileOutputStream

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h892dp-xxhdpi")
class WireTireComposeUiTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    private val sampleNodes = listOf(
        NodeItem("relay-a", "Узел A", listOf("198.51.100.10:7443"), true, true, true, false, true, "", ""),
        NodeItem("relay-b", "Узел B", listOf("198.51.100.15:7443"), true, true, true, false, true, "", ""),
        NodeItem("exit-a", "Узел C", listOf("198.51.100.21:7443"), true, true, false, true, true, "10.199.0.1/16", "10.199.0.1"),
        NodeItem("exit-b", "Узел D", listOf("198.51.100.22:7443"), true, true, true, true, true, "10.99.0.1/16", "10.99.0.1"),
        NodeItem("exit-c", "Узел E", listOf("198.51.100.23:7443"), true, true, true, true, true, "10.99.0.1/16", "10.99.0.1"),
        NodeItem("exit-d", "Узел F", listOf("198.51.100.24:7443"), true, true, true, true, true, "10.99.0.1/16", "10.99.0.1")
    )

    private val sampleRoutes = listOf(
        RouteItem("work", "Работа", "owner", 1, 1, listOf(RouteRevisionItem(1, listOf("relay-a"), "exit-a", "active"))),
        RouteItem("daily", "Повседневный", "owner", 1, 1, listOf(RouteRevisionItem(1, listOf("relay-a"), "exit-b", "active"))),
        RouteItem("reserve", "Резервный", "owner", 1, 1, listOf(RouteRevisionItem(1, listOf("relay-a"), "exit-c", "active"))),
        RouteItem("travel", "Для поездок", "owner", 1, 1, listOf(RouteRevisionItem(1, listOf("relay-a", "relay-b"), "exit-b", "active"))),
        RouteItem("backup", "Запасной", "owner", 1, 1, listOf(RouteRevisionItem(1, listOf("relay-b"), "exit-d", "active")))
    )

    private val healthyObservations = listOf(
        ObservationItem("relay-a", "exit-a", "udp", "", "available", "", 155.0, 12, false, ""),
        ObservationItem("relay-a", "relay-b", "udp", "", "available", "", 48.0, 10, false, ""),
        ObservationItem("relay-b", "exit-a", "udp", "", "available", "", 122.0, 11, false, ""),
        ObservationItem("relay-a", "exit-b", "udp", "", "available", "", 52.0, 15, false, ""),
        ObservationItem("relay-a", "exit-c", "udp", "", "available", "", 49.0, 14, false, ""),
        ObservationItem("relay-b", "exit-d", "udp", "", "available", "", 44.0, 18, false, "")
    )

    private val sampleDevices = listOf(
        DeviceItem("mobile-1", "owner", "active", "pk1", "2027-01-01T00:00:00Z"),
        DeviceItem("desktop-1", "owner", "active", "pk2", "2027-01-01T00:00:00Z"),
        DeviceItem("tablet-user", "guest", "active", "pk3", "2027-01-01T00:00:00Z")
    )

    private val sampleApps = listOf(
        InstalledAppEntry("com.example.browser", "Браузер", null, installed = true),
        InstalledAppEntry("com.example.maps", "Карты", null, installed = true),
        InstalledAppEntry("com.example.chat", "Мессенджер", null, installed = true),
        InstalledAppEntry("com.example.chat.work", "Мессенджер", null, installed = true), // duplicate label!
        InstalledAppEntry("com.example.music", "Музыка", null, installed = true),
        InstalledAppEntry("com.example.mail", "Почта", null, installed = true)
    )

    private fun ownerState(
        activeTab: AppTab = AppTab.ROUTES,
        ownerScreenOpen: Boolean = false,
        controlState: String = "connected",
        observations: List<ObservationItem> = healthyObservations,
        routes: List<RouteItem> = sampleRoutes,
        vpn: VpnRuntimeState = VpnRuntimeState(
            active = true,
            routeId = "work",
            routeName = "Работа",
            revision = 1,
            exitId = "exit-a",
            tunnelAddress = "10.199.0.10/32",
            dnsServer = "10.199.0.1"
        ),
        draft: RouteDraft = RouteDraft.fromRoute(sampleRoutes.first()),
        savedPolicy: DeviceAppPolicy = DeviceAppPolicy(AppPolicyMode.INCLUDE, setOf("com.example.browser", "com.example.chat")),
        stagedPolicy: DeviceAppPolicy = DeviceAppPolicy(AppPolicyMode.INCLUDE, setOf("com.example.browser", "com.example.chat")),
        pendingImport: ImportedAppPolicy? = null
    ) = UiState(
        activeTab = activeTab,
        ownerScreenOpen = ownerScreenOpen,
        core = CoreStateSnapshot(
            enrolled = true,
            networkId = "wt-demo",
            userId = "owner",
            role = "owner",
            deviceId = "mobile-1",
            endpoint = "198.51.100.10:7443",
            controlState = controlState,
            controlObservedAt = "2026-12-25T14:15:00Z",
            configRevision = 12,
            hasQuorum = true,
            leaderId = "relay-a",
            tunnel = TunnelSnapshot(
                state = if (vpn.active) "connected" else "off",
                routeId = vpn.routeId,
                routeName = vpn.routeName,
                pinnedRevision = vpn.revision,
                tunnelAddress = vpn.tunnelAddress,
                dnsServer = vpn.dnsServer,
                exitId = vpn.exitId,
                observedAt = "2026-12-25T14:15:00Z"
            ),
            nodes = sampleNodes,
            routes = routes,
            observations = observations,
            devices = sampleDevices
        ),
        vpn = vpn,
        dataStale = controlState == "unreachable",
        lastSyncAt = "2026-12-25T14:15:00Z",
        editorDraft = draft,
        savedPolicy = savedPolicy,
        stagedPolicy = stagedPolicy,
        pendingImport = pendingImport,
        installedApps = sampleApps,
        keystoreBacked = true
    )

    private fun saveScreenshot(filename: String) {
        composeRule.waitForIdle()
        val outDir = resolveScreenshotDir()
        outDir.mkdirs()
        val roots = getWindowManagerViews()
        if (roots.isEmpty()) return
        val base = roots.first()
        val width = base.width.coerceAtLeast(1)
        val height = base.height.coerceAtLeast(1)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(Color.parseColor("#0D131C"))
        for ((index, view) in roots.withIndex()) {
            if (index > 0) {
                // Dim backdrop behind modal bottom sheets / dialogs
                canvas.drawColor(Color.argb(128, 0, 0, 0))
            }
            val loc = IntArray(2)
            view.getLocationOnScreen(loc)
            canvas.save()
            canvas.translate(loc[0].toFloat(), loc[1].toFloat())
            view.draw(canvas)
            canvas.restore()
        }
        FileOutputStream(File(outDir, filename)).use { fos ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
        }
        bitmap.recycle()
    }

    private fun resolveScreenshotDir(): File {
        val custom = System.getenv("WIRETIRE_SCREENSHOT_DIR")?.takeIf { it.isNotBlank() }
        return if (custom != null) File(custom) else File("build/ui-screenshots")
    }

    @Suppress("UNCHECKED_CAST")
    private fun getWindowManagerViews(): List<View> {
        return runCatching {
            val wmgClass = Class.forName("android.view.WindowManagerGlobal")
            val getInstance = wmgClass.getDeclaredMethod("getInstance")
            val instance = getInstance.invoke(null)
            val mViewsField = wmgClass.getDeclaredField("mViews")
            mViewsField.isAccessible = true
            val list = mViewsField.get(instance) as? List<View> ?: emptyList()
            list.filter { it.visibility == View.VISIBLE && it.width > 0 && it.height > 0 }
        }.getOrDefault(emptyList())
    }

    @Test
    fun mainRoutesScreen_cleanNormalStateAndInfoSheetAndTechData() {
        var state by mutableStateOf(ownerState())
        var connectCalls = 0
        var deletedRouteId: String? = null

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onConnectRoute = { rid, _ ->
                        connectCalls++
                        // Simulate pending switch guard
                        if (!state.isTunnelTransitioning) {
                            state = state.copy(pendingConnectRouteId = rid)
                        }
                    },
                    onDeleteRoute = { rid -> deletedRouteId = rid }
                )
            )
        }

        // Normal state: only route names, ⓘ, toggles — NO VPN card, NO IP/DNS, NO node chain in main screen!
        composeRule.onAllNodesWithText("Маршруты").onFirst().assertIsDisplayed()
        composeRule.onNodeWithText("Работа").assertIsDisplayed()
        composeRule.onNodeWithText("Повседневный").assertIsDisplayed()
        composeRule.onNodeWithText("Запасной").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("10.199.0.10/32", substring = true).fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("Узел A → Узел C", substring = true).fetchSemanticsNodes().size)

        saveScreenshot("ui-01-routes.png")

        // Tap ⓘ on Работа -> opens bottom sheet with real path & highlighted exit
        composeRule.onNodeWithContentDescription("Сведения о маршруте Работа").performClick()
        composeRule.onNodeWithText("Подключено").assertIsDisplayed()
        composeRule.onNodeWithText("Узел A").assertIsDisplayed()
        composeRule.onNodeWithText("Узел C").assertIsDisplayed()
        composeRule.onNodeWithText("Проверить маршрут").assertIsDisplayed()
        composeRule.onNodeWithText("Редактировать").assertIsDisplayed()
        composeRule.onNodeWithText("Технические данные").assertIsDisplayed()

        saveScreenshot("ui-02-route-info.png")

        // Open Technical Data -> shows ID, Tunnel IP, DNS, Control state
        composeRule.onNodeWithText("Технические данные").performClick()
        composeRule.onNodeWithText("work").assertIsDisplayed()
        composeRule.onNodeWithText("10.199.0.10/32").assertIsDisplayed()
        composeRule.onNodeWithText("10.199.0.1").assertIsDisplayed()
        composeRule.onNodeWithText("К маршруту").performClick()

        // Delete route action inside ⓘ opens confirmation dialog and invokes onDeleteRoute
        composeRule.onNodeWithText("Удалить маршрут").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("Удалить маршрут?").assertIsDisplayed()
        composeRule.onNodeWithText("Удалить").performClick()
        assertEquals("work", deletedRouteId)

        // Rapid double-tap on another route's switch does not trigger duplicate connect requests
        composeRule.onNodeWithContentDescription("Маршрут Повседневный").performClick()
        composeRule.onNodeWithContentDescription("Маршрут Резервный").performClick()
        assertEquals(1, connectCalls)

        // Switching from active "Работа" to "Повседневный" must show "Подключение…" ONLY on "Повседневный" (1 node, not 2!)
        state = state.copy(
            vpn = state.vpn.copy(active = true, routeId = "work", connecting = true, connectingRouteId = "daily"),
            pendingConnectRouteId = "daily"
        )
        assertEquals(1, composeRule.onAllNodesWithText("Подключение…").fetchSemanticsNodes().size)

        // When all routes are disconnected and user connects to "Резервный", even if old routeId lingered,
        // "Подключение…" must appear ONLY on "Резервный" (1 node)
        state = state.copy(
            vpn = VpnRuntimeState(active = false, connecting = true, connectingRouteId = "reserve", routeId = "work"),
            pendingConnectRouteId = "reserve"
        )
        assertEquals(1, composeRule.onAllNodesWithText("Подключение…").fetchSemanticsNodes().size)
    }

    @Test
    @Config(sdk = [34], qualifiers = "w360dp-h740dp-xxhdpi")
    fun compactWidth360dp_longRouteNameAndLargeFont_noOverlap() {
        val longRoutes = listOf(
            RouteItem(
                "long-corp",
                "Очень длинное название корпоративного маршрута через внешний узел для проверки переноса",
                "owner",
                1,
                1,
                listOf(RouteRevisionItem(1, listOf("relay-a"), "exit-a", "active"))
            ),
            sampleRoutes[1]
        )
        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(baseDensity.density, fontScale = 1.35f)
            ) {
                WireTireContent(
                    state = ownerState(
                        routes = longRoutes,
                        vpn = VpnRuntimeState(active = true, routeId = "long-corp", routeName = longRoutes[0].name, revision = 1)
                    ),
                    actions = WireTireUiActions()
                )
            }
        }
        composeRule.onAllNodesWithText("Маршруты").onFirst().assertIsDisplayed()
        val infoNode = composeRule.onNodeWithContentDescription("Сведения о маршруте ${longRoutes[0].name}").assertIsDisplayed()
        val switchNode = composeRule.onNodeWithContentDescription("Маршрут ${longRoutes[0].name}").assertIsDisplayed()

        // Verify >= 48x48dp touch targets and zero overlap even at 360dp + 1.35x fontScale!
        val infoBounds = infoNode.getUnclippedBoundsInRoot()
        val switchBounds = switchNode.getUnclippedBoundsInRoot()
        assertTrue("info width >= 48dp", (infoBounds.right - infoBounds.left) >= 47.5.dp)
        assertTrue("info height >= 48dp", (infoBounds.bottom - infoBounds.top) >= 47.5.dp)
        assertTrue("switch width >= 48dp", (switchBounds.right - switchBounds.left) >= 47.5.dp)
        assertTrue("switch height >= 48dp", (switchBounds.bottom - switchBounds.top) >= 47.5.dp)
        assertTrue("info and switch must not overlap", infoBounds.right <= switchBounds.left)

        saveScreenshot("ui-01b-routes-360dp-largefont.png")
    }

    @Test
    fun editorInsertRelayBBeforeExitA_andApplyLaterFlow() {
        var state by mutableStateOf(ownerState(activeTab = AppTab.EDITOR))
        var appliedRevision = 0L

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onUpdateDraft = { transform -> state = state.copy(editorDraft = transform(state.editorDraft)) },
                    onSaveDraft = {
                        val updatedWork = sampleRoutes[0].copy(
                            activeRevision = 2,
                            latestRevision = 2,
                            revisions = sampleRoutes[0].revisions + RouteRevisionItem(
                                2,
                                state.editorDraft.fullRelays,
                                state.editorDraft.exitId!!,
                                "active"
                            )
                        )
                        state = state.copy(
                            activeTab = AppTab.ROUTES,
                            editorDraft = RouteDraft.empty(),
                            core = state.core.copy(routes = listOf(updatedWork) + sampleRoutes.drop(1)),
                            applyPromptRouteId = "work",
                            applyPromptRevision = 2L
                        )
                    },
                    onDismissApplyPrompt = {
                        state = state.copy(applyPromptRouteId = null, applyPromptRevision = 0L)
                    },
                    onConnectRoute = { _, rev -> appliedRevision = rev }
                )
            )
        }

        // Before insert: Узел A -> (+ Добавить ноду) -> Узел C
        composeRule.onAllNodesWithText("Редактор").onFirst().assertIsDisplayed()
        composeRule.onNodeWithText("Узел A").assertIsDisplayed()
        composeRule.onNodeWithText("Узел C").assertIsDisplayed()
        composeRule.onNodeWithText("Добавить ноду").assertIsDisplayed()
        saveScreenshot("ui-03-editor-before.png")

        // Tap "+ Добавить ноду" and select "Узел B" -> inserts before Узел C without re-picking Exit!
        composeRule.onNodeWithText("Добавить ноду").performClick()
        composeRule.onNodeWithText("Узел B").performClick()

        assertEquals(listOf("relay-a", "relay-b", "exit-a"), state.editorDraft.fullPath)
        composeRule.onNodeWithText("Релей").assertIsDisplayed()
        composeRule.onNodeWithText("Узел B").assertIsDisplayed()
        composeRule.onNodeWithText("Узел C").assertIsDisplayed()
        saveScreenshot("ui-04-editor-after-insert.png")

        // Save -> active route prompt appears -> choose "Позже" -> active stays v1, "Применить изменения" available in ⓘ!
        composeRule.onNodeWithText("Сохранить").performClick()
        composeRule.onNodeWithText("Применить изменения к текущему подключению?").assertIsDisplayed()
        composeRule.onNodeWithText("Позже").performClick()

        assertEquals(1L, state.vpn.revision)
        composeRule.onNodeWithText("Есть изменения").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Сведения о маршруте Работа").performClick()
        composeRule.onNodeWithText("Применить изменения").assertIsDisplayed().performClick()
        assertEquals(2L, appliedRevision)
    }

    @Test
    fun editorSingleNode_transitionsCleanlyAcross1To2To3AndBackTo1() {
        var state by mutableStateOf(
            ownerState(
                activeTab = AppTab.EDITOR,
                draft = RouteDraft.empty().copy(title = "Прямой", titleAutoGenerated = false, exitId = "exit-b")
            )
        )

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onUpdateDraft = { transform -> state = state.copy(editorDraft = transform(state.editorDraft)) }
                )
            )
        }

        // 1 node: Вход / Выход -> Save is enabled immediately!
        composeRule.onNodeWithText("Вход / Выход").assertIsDisplayed()
        composeRule.onNodeWithText("Узел D").assertIsDisplayed()
        composeRule.onNodeWithText("Сохранить").assertIsEnabled()
        saveScreenshot("ui-03b-editor-single-node.png")

        // Add node -> becomes 2 nodes (Вход: Узел A -> Выход: Узел D); manual title stays intact!
        composeRule.onNodeWithText("Добавить ноду").performClick()
        composeRule.onNodeWithText("Узел A").performClick()
        assertEquals(listOf("relay-a", "exit-b"), state.editorDraft.fullPath)
        assertEquals("Прямой", state.editorDraft.title)
        composeRule.onNodeWithText("Вход").assertIsDisplayed()
        composeRule.onNodeWithText("Выход").assertIsDisplayed()

        // Clear title completely, then remove Entry -> auto title fills "Узел D"!
        state = state.copy(editorDraft = RouteEditorLogic.updateManualTitle(state.editorDraft, ""))
        composeRule.onNodeWithText("Узел A").performClick()
        composeRule.onNodeWithText("Убрать из маршрута").performClick()
        assertEquals(listOf("exit-b"), state.editorDraft.fullPath)
        assertEquals("Узел D", state.editorDraft.title)
        composeRule.onNodeWithText("Вход / Выход").assertIsDisplayed()
        composeRule.onNodeWithText("Сохранить").assertIsEnabled()
    }

    @Test
    fun appsScreen_emptyIncludeBlocked_duplicateLabelsShowPkg_andImportPreview() {
        var state by mutableStateOf(ownerState(activeTab = AppTab.APPS))
        var exportTriggered = false
        var importTriggered = false

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onSetStagedMode = { mode ->
                        state = state.copy(stagedPolicy = state.stagedPolicy.copy(mode = mode))
                    },
                    onToggleStagedPackage = { pkg ->
                        val next = state.stagedPolicy.packages.toMutableSet()
                        if (pkg in next) next.remove(pkg) else next.add(pkg)
                        state = state.copy(stagedPolicy = state.stagedPolicy.copy(packages = next))
                    },
                    onExportAppPolicy = { exportTriggered = true },
                    onImportAppPolicy = { importTriggered = true },
                    onConfirmImportPolicy = { replace ->
                        val imp = state.pendingImport!!
                        state = state.copy(
                            stagedPolicy = com.wiretire.android.policy.AppPolicyTransfer.applyImported(
                                state.stagedPolicy,
                                imp,
                                replace
                            ),
                            pendingImport = null
                        )
                    },
                    onDismissPendingImport = { state = state.copy(pendingImport = null) }
                )
            )
        }

        // Duplicate label "Мессенджер" shows package IDs automatically, unique "Браузер" does not
        composeRule.onAllNodesWithText("Приложения").onFirst().assertIsDisplayed()
        composeRule.onNodeWithText("com.example.chat").assertIsDisplayed()
        composeRule.onNodeWithText("com.example.chat.work").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("com.example.browser").fetchSemanticsNodes().size)
        saveScreenshot("ui-05-apps.png")

        // Keyboard search by package ID filters list and shows technical package ID on match
        composeRule.onNodeWithContentDescription("Поиск приложений").performTextInput("browser")
        composeRule.onNodeWithText("Браузер").assertIsDisplayed()
        composeRule.onNodeWithText("com.example.browser").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("Карты").fetchSemanticsNodes().size)
        composeRule.onNodeWithContentDescription("Очистить поиск").performClick()
        composeRule.onNodeWithText("Карты").assertIsDisplayed()

        // Open ⋮ menu and verify Export & Import actions
        composeRule.onNodeWithContentDescription("Меню списка приложений").performClick()
        composeRule.onNodeWithText("Экспортировать список").performClick()
        assertTrue(exportTriggered)

        composeRule.onNodeWithContentDescription("Меню списка приложений").performClick()
        composeRule.onNodeWithText("Импортировать список").performClick()
        assertTrue(importTriggered)

        // Show Import preview sheet and verify Merge/Replace
        state = state.copy(
            pendingImport = ImportedAppPolicy(
                mode = AppPolicyMode.EXCLUDE,
                packages = setOf("com.example.maps", "com.other.uninstalled")
            )
        )
        composeRule.onNodeWithText("Импорт списка").assertIsDisplayed()
        composeRule.onNodeWithText("Не установлено (будут сохранены)").assertIsDisplayed()
        saveScreenshot("ui-05b-apps-import.png")
        composeRule.onNodeWithText("Заменить").performClick()
        assertEquals(AppPolicyMode.EXCLUDE, state.stagedPolicy.mode)
        assertEquals(setOf("com.example.maps", "com.other.uninstalled"), state.stagedPolicy.packages)

        // Empty INCLUDE mode MUST block Apply and explain reason!
        state = state.copy(stagedPolicy = DeviceAppPolicy(AppPolicyMode.INCLUDE, emptySet()))
        composeRule.onNodeWithText("Выберите хотя бы одно приложение.").assertIsDisplayed()
        composeRule.onNodeWithText("Применить").assertIsNotEnabled()
    }

    @Test
    fun ownerScreen_openedFromMenu_andDevicesTabVisibleForBothOwnerAndRegularUser() {
        var createdSelfInviteUser: String? = null
        var state by mutableStateOf(ownerState())

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onSelectTab = { tab -> state = state.copy(activeTab = tab) },
                    onOpenOwnerScreen = { state = state.copy(ownerScreenOpen = true) },
                    onCloseOwnerScreen = { state = state.copy(ownerScreenOpen = false) },
                    onCreateInvite = { uid, _ ->
                        createdSelfInviteUser = uid
                        state = state.copy(generatedInviteUri = "wiretire-invite://self-invite-token")
                    },
                    onClearGeneratedInvite = {
                        state = state.copy(generatedInviteUri = null)
                    }
                )
            )
        }

        // Owner sees Устройства tab in bottom navigation and can add own device there
        composeRule.onNodeWithText("Устройства").assertIsDisplayed().performClick()
        assertEquals(AppTab.DEVICES, state.activeTab)
        composeRule.onNodeWithText("mobile-1").assertIsDisplayed()
        composeRule.onNodeWithText("desktop-1").assertIsDisplayed()
        // Other users' devices ("tablet-user" of "guest") must NOT appear in owner's personal Устройства tab!
        assertEquals(0, composeRule.onAllNodesWithText("tablet-user").fetchSemanticsNodes().size)
        composeRule.onNodeWithText("Добавить моё устройство").assertIsDisplayed().performClick()
        assertEquals("owner", createdSelfInviteUser)
        composeRule.onNodeWithText("Приглашение готово").assertIsDisplayed()
        composeRule.onNodeWithText("Скрыть").performClick()

        // Return to Маршруты and open Управление сетью via ⋮ menu
        composeRule.onNodeWithText("Маршруты").performClick()
        composeRule.onNodeWithContentDescription("Меню").performClick()
        composeRule.onNodeWithText("Управление сетью").assertIsDisplayed().performClick()
        assertTrue(state.ownerScreenOpen)

        composeRule.onNodeWithText("Управление сетью").assertIsDisplayed()
        composeRule.onNodeWithText("Сеть").assertIsDisplayed()
        composeRule.onNodeWithText("Ноды").assertIsDisplayed()
        composeRule.onNodeWithText("Доступ").assertIsDisplayed()
        // Owner settings shows Пользователи и устройства (without duplicate standalone Устройства row)
        composeRule.onNodeWithText("Пользователи и устройства").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("Устройства").fetchSemanticsNodes().size)
        composeRule.onNodeWithText("Приглашения").assertIsDisplayed()
        composeRule.onNodeWithText("Дополнительно").assertIsDisplayed()
        composeRule.onNodeWithText("Права доступа").assertIsDisplayed()
        saveScreenshot("ui-06-owner-network.png")

        // Back button returns to Маршруты
        composeRule.onNodeWithContentDescription("К списку маршрутов").performClick()
        assertFalse(state.ownerScreenOpen)
        composeRule.onAllNodesWithText("Маршруты").onFirst().assertIsDisplayed()

        // System Back gesture / hardware Back from Owner screen also closes Owner screen
        state = state.copy(ownerScreenOpen = true)
        composeRule.waitForIdle()
        composeRule.runOnIdle { composeRule.activity.onBackPressedDispatcher.onBackPressed() }
        composeRule.waitForIdle()
        assertFalse(state.ownerScreenOpen)

        // Regular user has NO "Редактор" tab and NO "Управление сетью",
        // but DOES have the "Устройства" tab and CAN issue a self-device invite!
        createdSelfInviteUser = null
        state = state.copy(
            activeTab = AppTab.ROUTES,
            core = state.core.copy(
                userId = "guest",
                role = "user",
                deviceId = "tablet-user",
                routes = emptyList(),
                devices = listOf(DeviceItem("tablet-user", "guest", "active", "pk3", "2027-01-01T00:00:00Z"))
            ),
            vpn = VpnRuntimeState()
        )
        assertEquals(0, composeRule.onAllNodesWithText("Редактор").fetchSemanticsNodes().size)
        composeRule.onNodeWithText("Устройства").assertIsDisplayed()
        composeRule.onNodeWithText("Вам пока не назначены маршруты").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Меню").performClick()
        assertEquals(0, composeRule.onAllNodesWithText("Управление сетью").fetchSemanticsNodes().size)
        composeRule.onNodeWithText("Устройства").performClick()
        composeRule.onNodeWithText("tablet-user").assertIsDisplayed()
        composeRule.onNodeWithText("Добавить моё устройство").assertIsDisplayed().performClick()
        assertEquals("guest", createdSelfInviteUser)
        composeRule.onNodeWithText("Приглашение готово").assertIsDisplayed()
    }

    @Test
    fun unhideableFailureStates_brokenHop_controlOffline_andRevoked() {
        // 1. Broken hop while VPN is up
        val brokenObs = healthyObservations.map {
            if (it.source == "relay-a" && it.destination == "exit-a") it.copy(result = "unreachable")
            else it
        }
        var state by mutableStateOf(ownerState(observations = brokenObs))

        composeRule.setContent {
            WireTireContent(state = state, actions = WireTireUiActions())
        }

        composeRule.onNodeWithText("Нет связи · Узел A → Узел C").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Маршрут Работа").assertIsEnabled()
        saveScreenshot("ui-07-broken-hop.png")

        // 2. Control unavailable while VPN is still working
        state = ownerState(controlState = "unreachable")
        composeRule.onNodeWithText("Управление недоступно. VPN работает.").assertIsDisplayed()
        composeRule.onNodeWithText("Работа").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Маршрут Работа").assertIsEnabled()
        saveScreenshot("ui-08-control-offline.png")

        // 3. Confirmed revocation takes priority and hides tabs & admin
        state = CoreSnapshotMerger.mergeCoreSnapshot(
            state,
            CoreStateSnapshot(enrolled = true, controlState = "revoked")
        ).let { CoreSnapshotMerger.mergeVpnRuntime(it, VpnRuntimeState(active = false)) }

        composeRule.onNodeWithText("Доступ к сети отозван").assertIsDisplayed()
        composeRule.onNodeWithText("Ввести новое приглашение").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("Редактор").fetchSemanticsNodes().size)
        saveScreenshot("ui-09-revoked.png")
    }

    @Test
    fun enrollmentFlow_hidesTokenAfterCheckAndRequiresFingerprintConfirmation() {
        val secretToken = "wiretire-invite://very-long-secret-token-should-disappear"
        var state by mutableStateOf(
            UiState(
                core = CoreStateSnapshot(enrolled = false)
            )
        )

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onPreviewInvite = {
                        state = state.copy(
                            invitePreview = InvitePreview(
                                networkId = "wt-office",
                                inviteId = "inv-1",
                                kind = "device",
                                targetUserId = "owner",
                                endpoint = "198.51.100.10:7443",
                                serverFingerprint = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
                                expiresAt = "2026-12-25T15:00:00Z",
                                expired = false
                            )
                        )
                    },
                    onClearInvitePreview = {
                        state = state.copy(invitePreview = null)
                    }
                )
            )
        }

        // Step 1: Invite input + Проверить
        composeRule.onNodeWithText("Подключение устройства").assertIsDisplayed()
        composeRule.onNodeWithText("wiretire-invite://…").performTextInput(secretToken)
        composeRule.onNodeWithText("Проверить").performClick()

        // Step 2: Token is hidden; full fingerprint shown; register disabled until checkbox ticked
        assertEquals(0, composeRule.onAllNodesWithText(secretToken).fetchSemanticsNodes().size)
        composeRule.onNodeWithText("Сверка параметров сети").assertIsDisplayed()
        composeRule.onNodeWithText("Зарегистрировать устройство").assertIsNotEnabled()
        saveScreenshot("ui-10-enrollment-verify.png")

        composeRule.onNodeWithText("Подтверждаю отпечаток сервера этой сети").performClick()
        composeRule.onNodeWithText("Зарегистрировать устройство").assertIsEnabled()

        // Replacing invite resets confirmation
        composeRule.onNodeWithText("Заменить").performClick()
        composeRule.onNodeWithText("Проверить").assertIsDisplayed()
    }

    @Test
    fun ownerAddUser_addDevice_importCa_offlineResilience_andMinimalNotification() {
        var createdUser: Triple<String, String, List<String>>? = null
        var switchedEndpoint: String? = null
        var createdInviteUser: String? = null

        var state by mutableStateOf(
            ownerState(
                ownerScreenOpen = true,
                controlState = "unreachable",
                vpn = VpnRuntimeState(active = false)
            ).copy(
                core = ownerState().core.copy(
                    controlState = "unreachable",
                    hasLocalCa = false,
                    users = listOf(
                        com.wiretire.android.bridge.UserItem("owner", "owner", true),
                        com.wiretire.android.bridge.UserItem("guest", "user", true)
                    ),
                    grants = listOf(
                        com.wiretire.android.bridge.GrantItem("guest", "work")
                    ),
                    pendingEnrollments = listOf(
                        com.wiretire.android.bridge.PendingEnrollmentItem(
                            "enr-1", "device", "guest", "mobile-2", "fp-sha256-test", "pending_approval"
                        )
                    )
                )
            )
        )

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onOpenOwnerScreen = { state = state.copy(ownerScreenOpen = true) },
                    onCloseOwnerScreen = { state = state.copy(ownerScreenOpen = false) },
                    onCreateUser = { uid, role, routes ->
                        createdUser = Triple(uid, role, routes)
                    },
                    onCreateInvite = { uid, _ -> createdInviteUser = uid },
                    onSetControlEndpoint = { ep -> switchedEndpoint = ep }
                )
            )
        }

        // 1. Even while control is unreachable, Owner screen is accessible, Users & their Devices work
        //    (showing only other users like "guest" and their devices like "tablet-user", NOT "owner"):
        composeRule.onNodeWithText("Пользователи и устройства").performClick()
        assertEquals(0, composeRule.onAllNodesWithText("owner").fetchSemanticsNodes().size)
        composeRule.onNodeWithText("guest").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("tablet-user").assertIsDisplayed()
        composeRule.onNodeWithText("Добавить устройство пользователю").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("Новое приглашение").assertIsDisplayed()
        composeRule.onNodeWithText("Создать приглашение").performClick()
        assertEquals("guest", createdInviteUser)

        // Go back to Users list and add a new user
        composeRule.onNodeWithText("Назад").performClick()
        composeRule.onNodeWithText("К списку пользователей").performClick()
        composeRule.onNodeWithText("Добавить пользователя").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("Например: family или colleague").performTextInput("friend")
        composeRule.onNodeWithText("Только сохранить пользователя").performClick()
        assertEquals("friend", createdUser?.first)
        assertEquals("user", createdUser?.second)
        assertTrue(createdUser!!.third.contains("work"))

        // Close sheet, open Invites -> shows CA key import action when hasLocalCa == false
        composeRule.onNodeWithContentDescription("Закрыть").performClick()
        composeRule.onNodeWithText("Приглашения").performClick()
        composeRule.onNodeWithText("Импортировать ключ подписи CA").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Закрыть").performClick()

        // 2. Return to Routes screen while controlState == "unreachable":
        //    - Route toggles MUST still be enabled (for valid cached profile / entry fast-path)!
        //    - "Управление сетью" MUST still be present in ⋮ menu!
        //    - "Устройство" -> "Сменить точку входа" allows switching away from unreachable node!
        composeRule.onNodeWithContentDescription("К списку маршрутов").performClick()
        composeRule.onNodeWithContentDescription("Маршрут Работа").assertIsEnabled()
        composeRule.onNodeWithContentDescription("Меню").performClick()
        composeRule.onNodeWithText("Управление сетью").assertIsDisplayed()
        composeRule.onNodeWithText("Устройство").performClick()
        composeRule.onNodeWithText("Сменить точку входа").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("Узел B").performClick()
        composeRule.onNodeWithText("Применить").performClick()
        assertEquals("198.51.100.15:7443", switchedEndpoint)

        // 3. Verify concise notification title (only route name, no "WireTire" prefix), live ↓/↑ B/s subtitle, & boot auto-reconnect rules!
        val svc = com.wiretire.android.vpn.WireTireVpnService()
        assertEquals("Работа", svc.notificationTitleFor("Работа"))
        assertEquals("VPN", svc.notificationTitleFor("   "))
        assertEquals("↓ 0 B/s   ↑ 0 B/s", svc.notificationTrafficTextFor(0L, 0L))
        assertEquals("↓ 12.5 KB/s   ↑ 512 B/s", svc.notificationTrafficTextFor(12800L, 512L))

        assertTrue(com.wiretire.android.vpn.BootCompletedReceiver.shouldHandleBroadcastAction(android.content.Intent.ACTION_BOOT_COMPLETED))
        assertTrue(com.wiretire.android.vpn.BootCompletedReceiver.shouldHandleBroadcastAction("android.intent.action.QUICKBOOT_POWERON"))
        assertTrue(com.wiretire.android.vpn.BootCompletedReceiver.shouldHandleBroadcastAction(android.content.Intent.ACTION_MY_PACKAGE_REPLACED))
        assertTrue(
            com.wiretire.android.vpn.BootCompletedReceiver.shouldAutoStartOnBoot(
                autoReconnectEnabled = true,
                defaultRouteId = "work",
                desiredActive = true,
                lastRouteId = "work",
                profileEnrolled = true,
                vpnPermissionGranted = true
            )
        )
        assertFalse(
            com.wiretire.android.vpn.BootCompletedReceiver.shouldAutoStartOnBoot(
                autoReconnectEnabled = true,
                defaultRouteId = "work",
                desiredActive = false, // manually disconnected before reboot -> stay off!
                lastRouteId = "work",
                profileEnrolled = true,
                vpnPermissionGranted = true
            )
        )

        val store = com.wiretire.android.policy.AppPolicyStore(composeRule.activity)
        assertTrue("autoReconnectOnBoot enabled by default", store.loadAutoReconnectOnBoot())
        store.saveDefaultRouteId("work")
        assertEquals("work", store.loadDefaultRouteId())
        store.saveLastRoute("work", 2L, "Работа", desiredActive = true)
        assertTrue(store.isDesiredActive())
        assertEquals("Работа", store.loadLastRouteName())
        store.setDesiredActive(false)
        assertFalse(store.isDesiredActive())
        val ctx = composeRule.activity
        org.junit.Assert.assertNotNull(ctx.getDrawable(com.wiretire.android.R.mipmap.ic_launcher))
        org.junit.Assert.assertNotNull(ctx.getDrawable(com.wiretire.android.R.drawable.ic_wiretire_notification))
    }

    @Test
    fun revokedDevices_separatedIntoLowerSection_withReconnectAndDelete() {
        var reconnectedPair: Pair<String, String>? = null
        var deletedDeviceId: String? = null
        var submittedDeviceId: String? = null

        val devicesWithRevoked = listOf(
            DeviceItem("mobile-1", "owner", "active", "pk1", "2027-01-01T00:00:00Z"),
            DeviceItem("desktop-1", "owner", "active", "pk2", "2027-01-01T00:00:00Z"),
            DeviceItem("mobile-revoked", "owner", "revoked", "pk-old", "2027-01-01T00:00:00Z")
        )

        var state by mutableStateOf(
            ownerState(activeTab = AppTab.DEVICES).copy(
                core = ownerState().core.copy(devices = devicesWithRevoked)
            )
        )

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onReconnectDevice = { uid, devId ->
                        reconnectedPair = uid to devId
                        state = state.copy(
                            generatedInviteUri = "wiretire-invite://reconnect-token",
                            generatedInviteTargetDevice = devId
                        )
                    },
                    onClearGeneratedInvite = {
                        state = state.copy(
                            generatedInviteUri = null,
                            generatedInviteTargetDevice = null
                        )
                    },
                    onDeleteDevice = { devId ->
                        deletedDeviceId = devId
                        state = state.copy(
                            core = state.core.copy(
                                devices = state.core.devices.filterNot { it.deviceId == devId }
                            )
                        )
                    },
                    onSubmitEnrollment = { _, devId ->
                        submittedDeviceId = devId
                    }
                )
            )
        }

        // Primary list counts only active devices (2), while revoked device moves to lower section (1)
        composeRule.onNodeWithText("Мои устройства (2)").assertIsDisplayed()
        composeRule.onNodeWithText("Отозванные устройства (1)").assertIsDisplayed()
        composeRule.onNodeWithText("mobile-revoked").assertIsDisplayed()
        composeRule.onNodeWithText("Доступ отозван").assertIsDisplayed()

        // Reconnect generates targeted invite
        composeRule.onNodeWithText("Переподключить").assertIsDisplayed().performClick()
        assertEquals("owner" to "mobile-revoked", reconnectedPair)
        composeRule.onNodeWithText("Переподключение · mobile-revoked").assertIsDisplayed()
        composeRule.onNodeWithText("Скрыть").performClick()

        // Delete opens confirmation dialog and removes revoked record
        composeRule.onNodeWithText("Удалить").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("Удалить запись об устройстве?").assertIsDisplayed()
        composeRule.onAllNodesWithText("Удалить").fetchSemanticsNodes().let {
            composeRule.onAllNodesWithText("Удалить")[it.lastIndex].performClick()
        }
        assertEquals("mobile-revoked", deletedDeviceId)
        assertEquals(0, composeRule.onAllNodesWithText("Отозванные устройства (1)").fetchSemanticsNodes().size)

        // Enrollment screen pre-fills targetDeviceId when reconnect invite is previewed
        state = UiState(
            core = CoreStateSnapshot(enrolled = false),
            stagedInviteUri = "wiretire-invite://reconnect-token",
            invitePreview = InvitePreview(
                networkId = "wt-demo",
                inviteId = "inv-rec",
                kind = "device",
                targetUserId = "owner",
                targetDeviceId = "mobile-revoked",
                endpoint = "198.51.100.10:7443",
                serverFingerprint = "aa:bb:cc",
                expiresAt = "2026-12-27T15:00:00Z",
                expired = false
            )
        )
        composeRule.onNodeWithText("Подтверждаю отпечаток сервера этой сети").performClick()
        composeRule.onNodeWithText("Зарегистрировать устройство").assertIsEnabled().performClick()
        assertEquals("mobile-revoked", submittedDeviceId)
    }

    @Test
    fun defaultRoute_fliesToTopViaDetailsSwitch_andViaLongPressDragAndDrop() {
        var state by mutableStateOf(ownerState(activeTab = AppTab.ROUTES))

        composeRule.setContent {
            WireTireContent(
                state = state,
                actions = WireTireUiActions(
                    onSetDefaultRoute = { routeId ->
                        state = state.copy(defaultRouteId = routeId)
                    }
                )
            )
        }

        // Initially no default route section is displayed, and "Для поездок" is below "Работа"
        assertEquals(0, composeRule.onAllNodesWithText("Маршрут по умолчанию").fetchSemanticsNodes().size)
        val initialWorkTop = composeRule.onNodeWithText("Работа").getUnclippedBoundsInRoot().top
        val initialTravelTop = composeRule.onNodeWithText("Для поездок").getUnclippedBoundsInRoot().top
        assertTrue("Для поездок starts below Работа", initialTravelTop > initialWorkTop)

        // 1. Open details sheet for "Для поездок" and toggle "Маршрут по умолчанию" ON
        composeRule.onNodeWithText("Для поездок").performClick()
        composeRule.onNodeWithText("Маршрут по умолчанию").assertIsDisplayed().performClick()
        assertEquals("travel", state.defaultRouteId)

        // Dismiss sheet -> verify "Для поездок" moved above "Работа" under "Маршрут по умолчанию"
        composeRule.onNodeWithContentDescription("Закрыть").performClick()
        composeRule.onNodeWithText("Маршрут по умолчанию").assertIsDisplayed()
        composeRule.onNodeWithText("Все маршруты").assertIsDisplayed()
        val promotedTravelTop = composeRule.onNodeWithText("Для поездок").getUnclippedBoundsInRoot().top
        val afterWorkTop = composeRule.onNodeWithText("Работа").getUnclippedBoundsInRoot().top
        assertTrue("Для поездок flew above Работа", promotedTravelTop < afterWorkTop)

        // 2. Long-press drag "Для поездок" DOWN into the lower list to unset default route
        composeRule.onNodeWithText("Для поездок").performTouchInput {
            down(center)
            advanceEventTime(750L)
            moveBy(androidx.compose.ui.geometry.Offset(0f, 520f))
            advanceEventTime(50L)
            up()
        }
        composeRule.waitForIdle()
        assertEquals("", state.defaultRouteId)
        assertEquals(0, composeRule.onAllNodesWithText("Маршрут по умолчанию").fetchSemanticsNodes().size)

        // 3. Long-press drag "Резервный" UP to the top drop zone to promote it to default route
        composeRule.onNodeWithText("Резервный").performTouchInput {
            down(center)
            advanceEventTime(750L)
            moveBy(androidx.compose.ui.geometry.Offset(0f, -420f))
            advanceEventTime(50L)
            up()
        }
        composeRule.waitForIdle()
        assertEquals("reserve", state.defaultRouteId)
        composeRule.onNodeWithText("Маршрут по умолчанию").assertIsDisplayed()
        val reserveTop = composeRule.onNodeWithText("Резервный").getUnclippedBoundsInRoot().top
        val workTopNow = composeRule.onNodeWithText("Работа").getUnclippedBoundsInRoot().top
        assertTrue("Резервный dragged into top default slot above Работа", reserveTop < workTopNow)
    }
}
