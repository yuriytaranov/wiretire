import AppKit
import SwiftUI

struct WireTireRootView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        VStack(spacing: 0) {
            Group {
                if store.state == nil {
                    VStack(spacing: 14) {
                        ProgressView()
                            .controlSize(.regular)
                        Text("Подключение к службе WireTire…")
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if !store.isEnrolled {
                    EnrollmentView(store: store)
                } else {
                    MainNavigationView(store: store)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let upd = store.state?.update, upd.show_banner, let latest = upd.latest_version {
                UpdateBottomBarView(store: store, update: upd, latestVersion: latest)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.18), value: store.state?.update?.show_banner == true)
        .frame(minWidth: 500, idealWidth: 540, minHeight: 540, idealHeight: 660)
    }
}

private struct UpdateBottomBarView: View {
    @ObservedObject var store: WireTireStore
    let update: UpdateStatusDTO
    let latestVersion: String

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 14) {
                Image(systemName: "arrow.down.circle.fill")
                    .font(.title3)
                    .foregroundStyle(.mint)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Доступно обновление v\(latestVersion)")
                        .font(.subheadline.weight(.semibold))
                    if let fn = update.filename, !fn.isEmpty {
                        let shortHash = (update.sha256 ?? "").prefix(12)
                        Text(shortHash.isEmpty ? fn : "\(fn) · sha256: \(shortHash)…")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                Toggle("Отложить", isOn: Binding(
                    get: { update.postponed },
                    set: { checked in
                        store.setUpdatePostponed(checked)
                    }
                ))
                .toggleStyle(.checkbox)
                .font(.caption)
                .help("Скрыть уведомление об обновлении на 24 часа")

                Button("Скачать") {
                    store.openUpdateDownloadInBrowser()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .background(.regularMaterial)
        }
    }
}

// MARK: - Main Enrolled Window (Apple HIG NavigationStack + Native Toolbar + Grouped Forms)

private struct MainNavigationView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        NavigationStack(path: $store.navPath) {
            VStack(spacing: 0) {
                StatusBannersView(store: store)

                if store.selectedTab == .editor && store.canEditRoutes {
                    RouteEditorView(store: store, requestGuardedAction: runDraftGuarded)
                } else if store.selectedTab == .devices {
                    MyDevicesTabView(store: store)
                } else {
                    RoutesListView(store: store)
                }
            }
            .navigationTitle(store.selectedTab == .editor && store.canEditRoutes ? "Редактор" : (store.selectedTab == .devices ? "Устройства" : "Маршруты"))
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Picker("Раздел", selection: $store.selectedTab) {
                        ForEach(store.visibleTabs) { tab in
                            Text(tab.title).tag(tab)
                        }
                    }
                    .pickerStyle(.segmented)
                    .fixedSize()
                }

                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        if store.selectedTab == .editor && store.canEditRoutes {
                            Button {
                                runDraftGuarded { store.resetDraftToDefaults() }
                            } label: {
                                Label("Новый маршрут", systemImage: "plus")
                            }

                            if !store.routes.isEmpty {
                                Menu("Открыть маршрут") {
                                    ForEach(store.routes) { r in
                                        Button(r.displayTitle) {
                                            runDraftGuarded { store.loadRouteIntoEditor(r) }
                                        }
                                    }
                                }
                            }
                            Divider()
                        }

                        // STRICT ROLE VISIBILITY: Network Management is shown ONLY to the network owner!
                        if store.isOwner {
                            Button {
                                store.navPath = [.ownerNetwork]
                            } label: {
                                Label("Управление сетью…", systemImage: "network")
                            }
                        }

                        Button {
                            store.navPath = [.deviceSettings]
                        } label: {
                            Label("Устройство…", systemImage: "laptopcomputer")
                        }

                        Divider()

                        Button {
                            Task { await store.refresh(force: true) }
                        } label: {
                            Label("Обновить", systemImage: "arrow.clockwise")
                        }
                    } label: {
                        Label("Ещё", systemImage: "ellipsis.circle")
                    }
                }
            }
            .navigationDestination(for: NavigationDestination.self) { dest in
                switch dest {
                case .ownerNetwork:
                    if store.isOwner { OwnerNetworkView(store: store) }
                case .ownerNodes:
                    if store.isOwner { OwnerNodesView(store: store) }
                case .ownerCluster:
                    if store.isOwner { OwnerClusterView(store: store) }
                case .ownerDevices:
                    if store.isOwner { OwnerDevicesView(store: store) }
                case .ownerUsers:
                    if store.isOwner { OwnerUsersView(store: store) }
                case .ownerInvites:
                    if store.isOwner { OwnerInvitesView(store: store) }
                case .ownerGrants:
                    if store.isOwner { OwnerGrantsView(store: store) }
                case .ownerDiagnostics:
                    if store.isOwner { OwnerDiagnosticsView(store: store) }
                case .deviceSettings:
                    DeviceSettingsView(store: store)
                }
            }
        }
        .sheet(isPresented: Binding(
            get: { store.activeRouteSheetID != nil },
            set: { if !$0 { store.activeRouteSheetID = nil; store.routeCheckReport = nil } }
        )) {
            if let rid = store.activeRouteSheetID,
               let route = store.routes.first(where: { $0.route_id == rid }) {
                RouteDetailSheet(store: store, route: route)
            }
        }
        .alert(item: $store.routePendingDeletion) { (r: DesktopRouteDTO) in
            Alert(
                title: Text("Удалить маршрут «\(r.displayTitle)»?"),
                message: Text("Маршрут будет отключён и удалён из сети."),
                primaryButton: .destructive(Text("Удалить")) {
                    store.deleteRoute(r.route_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
        .alert("Несохранённые изменения", isPresented: $store.showDiscardDraftAlert) {
            Button("Отменить изменения", role: .destructive) {
                let act = store.pendingDraftAction
                store.pendingDraftAction = nil
                act?()
            }
            Button("Продолжить редактирование", role: .cancel) {
                store.pendingDraftAction = nil
            }
        } message: {
            Text("В текущем черновике маршрута есть несохранённые изменения.")
        }
    }

    private func runDraftGuarded(_ action: @escaping () -> Void) {
        if store.draft.isDirty {
            store.pendingDraftAction = action
            store.showDiscardDraftAlert = true
        } else {
            action()
        }
    }
}

// MARK: - Status Banners (Non-hideable Section 5 states + transient feedback)

private struct StatusBannersView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        VStack(spacing: 8) {
            if store.state?.control_state == "revoked" {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.octagon.fill")
                        .foregroundStyle(.red)
                    Text("Сертификат устройства недействителен или доступ отозван.")
                        .font(.callout)
                    Spacer()
                    Button("Ввести новое приглашение…") {
                        store.confirmResetProfile = true
                    }
                    .controlSize(.small)
                }
                .padding(12)
                .background(Color.red.opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .alert("Сбросить профиль сети?", isPresented: $store.confirmResetProfile) {
                    Button("Сбросить", role: .destructive) {
                        store.resetNetworkProfile()
                    }
                    Button("Отмена", role: .cancel) {}
                } message: {
                    Text("Активные туннели будут отключены, а старый сертификат удалён для ввода нового приглашения.")
                }
            } else if store.state?.control_state == "unreachable" || store.state?.control_state == "degraded" {
                let anyLive = store.routes.contains(where: { $0.vpn_state == "connected" })
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(anyLive ? "Управление недоступно. Активные туннели продолжают работать." : "Управление временно недоступно.")
                        .font(.callout)
                    Spacer()
                    Button("Обновить") {
                        Task { await store.refresh(force: true) }
                    }
                    .controlSize(.small)
                }
                .padding(12)
                .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            if let msg = store.bannerMessage {
                HStack(spacing: 8) {
                    Image(systemName: store.bannerIsError ? "xmark.circle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(store.bannerIsError ? .red : .green)
                    Text(msg)
                        .font(.callout)
                    Spacer()
                }
                .padding(10)
                .background(
                    (store.bannerIsError ? Color.red : Color.accentColor).opacity(0.12),
                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                )
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, (store.state?.control_state == "revoked" || store.state?.control_state == "unreachable" || store.state?.control_state == "degraded" || store.bannerMessage != nil) ? 10 : 0)
    }
}

// MARK: - 1. Маршруты (Calm Android-style list in native Apple Grouped Form)

private struct RoutesListView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        Form {
            if store.routes.isEmpty {
                Section {
                    VStack(spacing: 12) {
                        Image(systemName: "point.topleft.down.curvedto.point.bottomright.up")
                            .font(.system(size: 28))
                            .foregroundStyle(.secondary)
                        Text(store.canEditRoutes ? "Маршруты ещё не созданы" : "Вам пока не назначены маршруты")
                            .foregroundStyle(.secondary)
                        if store.canEditRoutes {
                            Button("Создать маршрут") {
                                store.selectedTab = .editor
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                }
            } else {
                if let primary = store.primarySystemRoute {
                    Section("Основной VPN") {
                        PrimaryVPNHeroRowView(store: store, route: primary)
                    }
                    let others = store.routes.filter { $0.route_id != primary.route_id }
                    if !others.isEmpty {
                        Section("Маршруты") {
                            ForEach(others) { route in
                                RouteRowView(store: store, route: route)
                            }
                        }
                    }
                } else {
                    Section {
                        ForEach(store.routes) { route in
                            RouteRowView(store: store, route: route)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct PrimaryVPNHeroRowView: View {
    @ObservedObject var store: WireTireStore
    let route: DesktopRouteDTO

    private var statusInfo: (text: String, color: Color) {
        if route.isSystemActive, let pe = route.problem_edge {
            return ("Нет связи · \(store.nodeDisplayName(pe.source)) → \(store.nodeDisplayName(pe.destination))", .red)
        }
        if route.mode == "system" && (route.vpn_state == "error" || route.vpn_state == "blocked") {
            return (route.last_error ?? "Ошибка подключения", .red)
        }
        if route.mode == "system" && route.isTransitioning {
            return (route.vpn_state == "retrying" ? "Повтор подключения…" : "Подключение…", .orange)
        }
        if route.isSystemConnected {
            let suffix = route.hasNewerPublishedRevision ? " · доступна новая версия" : ""
            return ("Весь трафик macOS защищён\(suffix)", route.hasNewerPublishedRevision ? .orange : .green)
        }
        if !store.canSystemVPN {
            return ("Отключено · нажмите «Подключить» для включения системной службы", .secondary)
        }
        if route.isSocksConnected {
            return ("Основной VPN отключён · активен SOCKS5 :\(route.socks_port ?? 23480)", .cyan)
        }
        let entryID = store.routeEntryNodeID(route)
        if store.isNodeEntryUnreachable(entryID) {
            return ("Недоступна для входа · \(store.nodeDisplayName(entryID))", .red)
        }
        return ("Весь трафик macOS · отключено", .secondary)
    }

    var body: some View {
        let isBusy = store.busyRouteIDs.contains(route.route_id)
        let isRevoked = store.state?.control_state == "revoked"
        let info = statusInfo

        HStack(spacing: 12) {
            Button {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: route.isSystemConnected ? "shield.lefthalf.filled.badge.checkmark" : "shield.lefthalf.filled")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(route.isSystemConnected ? .green : Color.accentColor)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(route.displayTitle)
                            .font(.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        Text(info.text)
                            .font(.caption)
                            .foregroundStyle(info.color)
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isBusy {
                ProgressView()
                    .controlSize(.small)
            }

            Button {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            } label: {
                Image(systemName: "info.circle")
                    .font(.system(size: 16))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .help("Сведения и настройки маршрута")

            Button(route.isSystemActive ? "Отключить" : "Подключить") {
                store.togglePrimarySystemVPN()
            }
            .buttonStyle(.borderedProminent)
            .tint(route.isSystemActive ? .red : .accentColor)
            .disabled(isBusy || (isRevoked && !route.isSystemActive))
        }
        .padding(.vertical, 4)
        .contextMenu {
            Button("Сведения…") {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            }
            Button("Убрать из основного VPN") {
                store.setPrimarySystemRoute(routeID: "")
            }
            if store.canEditRoutes {
                Divider()
                Button("Редактировать") {
                    store.loadRouteIntoEditor(route)
                }
            }
        }
    }
}

private struct RouteRowView: View {
    @ObservedObject var store: WireTireStore
    let route: DesktopRouteDTO

    private var subtitleInfo: (text: String, color: Color)? {
        if route.isAnyActive, let pe = route.problem_edge {
            return ("Нет связи · \(store.nodeDisplayName(pe.source)) → \(store.nodeDisplayName(pe.destination))", .red)
        }
        if route.vpn_state == "error" || route.vpn_state == "blocked" {
            return (route.last_error ?? "Ошибка подключения", .red)
        }
        if route.isTransitioning {
            return (route.vpn_state == "retrying" ? "Повтор подключения…" : "Подключение…", .orange)
        }
        if route.isSystemConnected {
            let suffix = route.hasNewerPublishedRevision ? " · доступна новая версия" : ""
            return ("Основной VPN\(suffix)", route.hasNewerPublishedRevision ? .orange : .green)
        }
        if route.isSocksConnected {
            let port = route.socks_port ?? 23480
            let suffix = route.hasNewerPublishedRevision ? " · доступна новая версия" : ""
            return ("SOCKS5 · 127.0.0.1:\(port)\(suffix)", route.hasNewerPublishedRevision ? .orange : .cyan)
        }
        let entryID = store.routeEntryNodeID(route)
        if store.isNodeEntryUnreachable(entryID) {
            return ("Недоступна для входа · \(store.nodeDisplayName(entryID))", .red)
        }
        if route.autostart {
            let modeLabel = route.autostart_mode == "system"
                ? "Основной VPN"
                : "SOCKS5 :\(route.socks_port ?? 23480)"
            return ("Автозапуск · \(modeLabel)", .secondary)
        }
        return nil
    }

    var body: some View {
        let isBusy = store.busyRouteIDs.contains(route.route_id)
        let isRevoked = store.state?.control_state == "revoked"

        HStack(spacing: 12) {
            Button {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(route.displayTitle)
                        .font(.body.weight(.medium))
                        .foregroundStyle(route.isAnyActive ? Color.accentColor : Color.primary)
                        .lineLimit(1)

                    if let sub = subtitleInfo {
                        Text(sub.text)
                            .font(.caption)
                            .foregroundStyle(sub.color)
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isBusy {
                ProgressView()
                    .controlSize(.small)
            }

            Button {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            } label: {
                Image(systemName: "info.circle")
                    .font(.system(size: 16))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .help("Сведения и настройки маршрута")

            Toggle("", isOn: Binding(
                get: { route.isAnyActive },
                set: { _ in store.toggleRoutePrimarySwitch(route) }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            .disabled(isBusy || (isRevoked && !route.isAnyActive))
        }
        .padding(.vertical, 3)
        .contextMenu {
            Button("Сведения…") {
                store.routeCheckReport = nil
                store.activeRouteSheetID = route.route_id
            }
            if store.primarySystemRoute?.route_id == route.route_id {
                Button("Убрать из основного VPN") {
                    store.setPrimarySystemRoute(routeID: "")
                }
            } else {
                Button("Назначить основным VPN") {
                    store.setPrimarySystemRoute(routeID: route.route_id)
                }
            }
            if store.canEditRoutes {
                Button("Редактировать") {
                    store.loadRouteIntoEditor(route)
                }
                Divider()
                Button("Удалить маршрут…", role: .destructive) {
                    store.routePendingDeletion = route
                }
            }
        }
    }
}

// MARK: - Route Details Sheet (ⓘ — Hop Path + Desktop System VPN / SOCKS5 / Autostart + Actions)

private struct RouteDetailSheet: View {
    @ObservedObject var store: WireTireStore
    let route: DesktopRouteDTO

    private var hops: [(nodeID: String, role: String, isExit: Bool)] {
        let rels = route.relays ?? []
        if rels.isEmpty {
            return [(route.exit_id, "Вход / Выход", true)]
        }
        var items: [(String, String, Bool)] = []
        for (i, id) in rels.enumerated() {
            items.append((id, i == 0 ? "Вход" : "Транзит", false))
        }
        items.append((route.exit_id, "Выход", true))
        return items
    }

    var body: some View {
        let isBusy = store.busyRouteIDs.contains(route.route_id)
        let activePort = store.effectiveSocksPort(for: route)

        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(route.displayTitle)
                        .font(.title3.weight(.semibold))
                    statusLabel
                }
                Spacer()
                Button("Готово") {
                    store.activeRouteSheetID = nil
                }
                .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Form {
                Section("Путь маршрута") {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(hops.enumerated()), id: \.offset) { idx, hop in
                            if idx > 0 {
                                Rectangle()
                                    .fill(Color.accentColor.opacity(0.45))
                                    .frame(width: 2, height: 14)
                                    .padding(.leading, 6)
                            }
                            HStack {
                                Image(systemName: hop.isExit ? "largecircle.fill.circle" : "circle")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(Color.accentColor)
                                Text(store.nodeDisplayName(hop.nodeID))
                                    .font(.body.weight(hop.isExit ? .semibold : .regular))
                                    .foregroundStyle(hop.isExit ? Color.accentColor : Color.primary)
                                Spacer()
                                Text(hop.role)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section("Подключение на этом Mac") {
                    let isDesignatedPrimary = store.primarySystemRoute?.route_id == route.route_id
                    Toggle(isOn: Binding(
                        get: { isDesignatedPrimary },
                        set: { wantPrimary in
                            store.setPrimarySystemRoute(routeID: wantPrimary ? route.route_id : "")
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Назначить основным VPN")
                            Text("Выделять вверху списка маршрутов и первым пунктом в меню трея")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(isBusy)

                    Toggle(isOn: Binding(
                        get: { route.isSystemActive },
                        set: { wantOn in
                            if wantOn { store.connectSystem(routeID: route.route_id) }
                            else { store.disconnect(routeID: route.route_id) }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Подключить весь трафик macOS")
                            Text(store.canSystemVPN ? "Направляет весь трафик системы через этот маршрут" : "Требуется системная служба LaunchDaemon")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(!store.canSystemVPN || isBusy)

                    VStack(alignment: .leading, spacing: 8) {
                        Toggle(isOn: Binding(
                            get: { route.isSocksActive },
                            set: { wantOn in
                                let p = Int(store.sheetPortText) ?? activePort
                                if wantOn { store.connectSocks(routeID: route.route_id, port: p) }
                                else { store.disconnect(routeID: route.route_id) }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("SOCKS5 прокси")
                                Text("Локальный интерфейс поверх туннеля AmneziaWG")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(isBusy)

                        HStack(spacing: 8) {
                            Text("127.0.0.1 :")
                                .font(.system(.callout, design: .monospaced))
                                .foregroundStyle(.secondary)
                            TextField("Порт", text: $store.sheetPortText)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.callout, design: .monospaced))
                                .frame(width: 76)
                                .onSubmit {
                                    if let p = Int(store.sheetPortText), p != activePort {
                                        store.updateSocksPort(for: route, newPort: p)
                                    }
                                }
                            if let p = Int(store.sheetPortText), p != activePort, (1024...65535).contains(p) {
                                Button("Сохранить порт") {
                                    store.updateSocksPort(for: route, newPort: p)
                                }
                                .controlSize(.small)
                            }
                            Spacer()
                            Button {
                                let addr = "127.0.0.1:\(Int(store.sheetPortText) ?? activePort)"
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(addr, forType: .string)
                                store.showBanner("Скопировано: \(addr)")
                            } label: {
                                Label("Копировать", systemImage: "doc.on.doc")
                            }
                            .controlSize(.small)
                        }
                    }

                    Toggle(isOn: Binding(
                        get: { route.autostart },
                        set: { store.setAutostart(for: route, enabled: $0) }
                    )) {
                        let autoMode = (route.autostart_mode ?? (route.isSystemActive ? "system" : store.preferredMode(for: route)))
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Автозапуск при старте системы")
                            Text(autoMode == "system" ? "Восстанавливать как основной VPN" : "Восстанавливать как SOCKS5 (:\(activePort))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(isBusy)
                }

                Section("Действия") {
                    if route.hasNewerPublishedRevision {
                        Button {
                            store.applyLatestRevision(for: route)
                        } label: {
                            Label("Применить новую версию (v\(route.active_revision))", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }

                    HStack {
                        Button {
                            store.checkRoute(route)
                        } label: {
                            Label("Проверить маршрут", systemImage: "waveform.path.ecg")
                        }
                        .disabled(store.isCheckingRoute)
                        if store.isCheckingRoute {
                            Spacer()
                            ProgressView().controlSize(.small)
                        }
                    }

                    if let rep = store.routeCheckReport, rep.route_id == route.route_id {
                        let awgOK = rep.awg_result == "available" || rep.awg_result == "ok"
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("Туннель AmneziaWG:")
                                    .foregroundStyle(.secondary)
                                Text(awgOK ? "Доступен" : rep.awg_result)
                                    .fontWeight(.medium)
                                    .foregroundStyle(awgOK ? .green : .orange)
                            }
                            .font(.callout)

                            ForEach(rep.hops ?? []) { h in
                                let hopOK = h.udp_result == "available" || h.udp_result == "ok"
                                HStack {
                                    Text("\(store.nodeDisplayName(h.from)) → \(store.nodeDisplayName(h.to))")
                                    Spacer()
                                    Text(String(format: "%@ · %.1f мс", hopOK ? "Доступно" : h.udp_result, h.udp_rtt_ms ?? h.control_rtt_ms ?? 0))
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(hopOK ? .green : .red)
                                }
                                .font(.caption)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    if store.canEditRoutes {
                        Button {
                            store.loadRouteIntoEditor(route)
                        } label: {
                            Label("Редактировать", systemImage: "pencil")
                        }
                    }

                    DisclosureGroup("Технические данные", isExpanded: $store.showTechDetails) {
                        LabeledContent("ID маршрута") {
                            Text(route.route_id).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                        LabeledContent("Версия") {
                            if let pin = route.pinned_revision, pin > 0, pin != route.active_revision {
                                Text("активна v\(pin) · сохранена v\(route.active_revision)")
                                    .font(.system(.caption, design: .monospaced))
                            } else {
                                Text("v\(max(route.active_revision, route.latest_revision))")
                                    .font(.system(.caption, design: .monospaced))
                            }
                        }
                        if let ep = route.entry_endpoint, !ep.isEmpty {
                            LabeledContent("Точка входа") {
                                Text(ep).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                        if let tun = route.tunnel_address, !tun.isEmpty {
                            LabeledContent("Адрес туннеля") {
                                Text(tun).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                        if let dns = route.dns_server, !dns.isEmpty {
                            LabeledContent("DNS") {
                                Text(dns).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                        if let err = route.last_error, !err.isEmpty {
                            LabeledContent("Ошибка") {
                                Text(err).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                            }
                        }
                    }

                    if store.canEditRoutes {
                        Button(role: .destructive) {
                            store.confirmDeleteSheetRoute = true
                        } label: {
                            Label("Удалить маршрут…", systemImage: "trash")
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 450, height: 560)
        .onAppear {
            store.sheetPortText = String(activePort)
            store.showTechDetails = false
        }
        .alert("Удалить маршрут «\(route.displayTitle)»?", isPresented: $store.confirmDeleteSheetRoute) {
            Button("Удалить маршрут", role: .destructive) {
                store.deleteRoute(route.route_id)
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Маршрут будет отключён и удалён из сети.")
        }
    }

    @ViewBuilder
    private var statusLabel: some View {
        if route.isAnyActive, let pe = route.problem_edge {
            Text("Нет связи · \(store.nodeDisplayName(pe.source)) → \(store.nodeDisplayName(pe.destination))")
                .font(.caption)
                .foregroundStyle(.red)
        } else if route.isSystemConnected {
            Label("Подключено · Основной VPN", systemImage: "checkmark.circle.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.green)
        } else if route.isSocksConnected {
            Label("Подключено · SOCKS5 127.0.0.1:\(route.socks_port ?? 23480)", systemImage: "checkmark.circle.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.cyan)
        } else if route.isTransitioning {
            Text("Подключение…")
                .font(.caption)
                .foregroundStyle(.orange)
        } else {
            Text("Отключено")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - 2. Редактор (Vertical Timeline matching Android + Apple HIG)

private struct RouteEditorView: View {
    @ObservedObject var store: WireTireStore
    var requestGuardedAction: (@escaping () -> Void) -> Void

    private var relayNodes: [NodeDTO] { store.enabledNodes.filter(\.can_relay) }
    private var exitNodes: [NodeDTO] { store.enabledNodes.filter(\.can_exit) }

    private var usedNodeIDs: Set<String> {
        var s = Set(store.draft.intermediateRelays)
        if !store.draft.entryID.isEmpty { s.insert(store.draft.entryID) }
        if !store.draft.exitID.isEmpty { s.insert(store.draft.exitID) }
        return s
    }

    var body: some View {
        Form {
            Section("Название") {
                TextField("Например: Работа", text: Binding(
                    get: { store.draft.name },
                    set: { store.updateManualDraftName($0) }
                ))
            }

            Section {
                // 1. Entry Node
                Menu {
                    if store.draft.intermediateRelays.isEmpty {
                        Button {
                            store.setDraftEntry("")
                        } label: {
                            HStack {
                                Text("Прямой вход на выход (без релея)")
                                if store.draft.entryID.isEmpty { Image(systemName: "checkmark") }
                            }
                        }
                        Divider()
                    }
                    let blocked = Set(store.draft.intermediateRelays + [store.draft.exitID])
                    ForEach(relayNodes.filter { !blocked.contains($0.node_id) }) { n in
                        Button {
                            store.setDraftEntry(n.node_id)
                        } label: {
                            HStack {
                                Text(n.entry_unreachable == true ? "\(n.displayName) (недоступна для входа)" : n.displayName)
                                if store.draft.entryID == n.node_id { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    let effectiveEntryID = store.draft.entryID.isEmpty ? store.draft.exitID : store.draft.entryID
                    let entrySuffix = store.isNodeEntryUnreachable(effectiveEntryID) ? " · Недоступна для входа" : ""
                    TimelineRowLabel(
                        icon: "circle",
                        role: "Вход",
                        title: (store.draft.entryID.isEmpty ? "Прямой вход на выход" : store.nodeDisplayName(store.draft.entryID)) + entrySuffix,
                        isExit: false
                    )
                }
                .buttonStyle(.plain)

                // 2. Intermediate Relays (click to replace / reorder / remove — no clutter icons!)
                ForEach(Array(store.draft.intermediateRelays.enumerated()), id: \.offset) { idx, rid in
                    let prevID = idx == 0 ? store.draft.entryID : store.draft.intermediateRelays[idx - 1]
                    EdgeHealthRow(store: store, from: prevID, to: rid)

                    Menu {
                        let canUp = idx > 0 || !store.draft.entryID.isEmpty
                        let canDown = idx < store.draft.intermediateRelays.count - 1
                        if canUp {
                            Button {
                                store.moveIntermediateRelay(at: idx, direction: -1)
                            } label: {
                                Label("Выше по маршруту", systemImage: "arrow.up")
                            }
                        }
                        if canDown {
                            Button {
                                store.moveIntermediateRelay(at: idx, direction: 1)
                            } label: {
                                Label("Ниже по маршруту", systemImage: "arrow.down")
                            }
                        }

                        let replacements = relayNodes.filter { !usedNodeIDs.contains($0.node_id) }
                        if !replacements.isEmpty {
                            Menu("Заменить на…") {
                                ForEach(replacements) { cand in
                                    Button(cand.displayName) {
                                        store.replaceIntermediateRelay(at: idx, with: cand.node_id)
                                    }
                                }
                            }
                        }

                        Divider()
                        Button(role: .destructive) {
                            store.removeIntermediateRelay(at: idx)
                        } label: {
                            Label("Убрать из маршрута", systemImage: "trash")
                        }
                    } label: {
                        TimelineRowLabel(
                            icon: "circle.dotted.circle",
                            role: "Транзит \(idx + 1)",
                            title: store.nodeDisplayName(rid),
                            isExit: false
                        )
                    }
                    .buttonStyle(.plain)
                }

                // 3. "+ Добавить ноду" — always inserts immediately BEFORE Exit!
                let availableRelays = relayNodes.filter { !usedNodeIDs.contains($0.node_id) }
                Menu {
                    if availableRelays.isEmpty {
                        Text("Нет свободных релеев")
                    } else {
                        ForEach(availableRelays) { cand in
                            Button(cand.displayName) {
                                store.insertRelayBeforeExit(cand.node_id)
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "plus.circle.fill")
                            .font(.system(size: 16))
                            .foregroundStyle(Color.accentColor)
                        Text("Добавить ноду")
                            .font(.body.weight(.medium))
                            .foregroundStyle(Color.accentColor)
                        Spacer()
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(availableRelays.isEmpty)

                // Edge health right before Exit
                let lastRelayBeforeExit = store.draft.intermediateRelays.last ?? store.draft.entryID
                EdgeHealthRow(store: store, from: lastRelayBeforeExit, to: store.draft.exitID)

                // 4. Exit Node
                Menu {
                    let blocked = Set([store.draft.entryID] + store.draft.intermediateRelays)
                    ForEach(exitNodes.filter { !blocked.contains($0.node_id) }) { ex in
                        Button {
                            store.setDraftExit(ex.node_id)
                        } label: {
                            HStack {
                                Text(ex.displayName)
                                if store.draft.exitID == ex.node_id { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    TimelineRowLabel(
                        icon: "largecircle.fill.circle",
                        role: "Выход",
                        title: store.draft.exitID.isEmpty ? "Выберите выход" : store.nodeDisplayName(store.draft.exitID),
                        isExit: true
                    )
                }
                .buttonStyle(.plain)
            } header: {
                Text("Путь маршрута")
            } footer: {
                Text("Нажмите на выбранную ноду, чтобы заменить её или изменить порядок.")
            }

            Section {
                HStack {
                    if !store.draft.routeID.isEmpty {
                        Button("Удалить…", role: .destructive) {
                            store.confirmDeleteDraftRoute = true
                        }
                    }
                    Spacer()
                    Button("Сохранить") {
                        store.requestSaveDraft()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
            }
        }
        .formStyle(.grouped)
        .alert(item: $store.pendingActiveSave) { pending in
            Alert(
                title: Text("Применить изменения к текущему подключению?"),
                message: Text("Маршрут сейчас активен. Вы можете переключить его сразу или применить новую версию позже из панели ⓘ."),
                primaryButton: .default(Text("Применить")) {
                    store.commitSaveDraft(routeID: pending.routeID, name: pending.name, relays: pending.relays, exitID: pending.exitID, applyNow: true)
                },
                secondaryButton: .cancel(Text("Позже")) {
                    store.commitSaveDraft(routeID: pending.routeID, name: pending.name, relays: pending.relays, exitID: pending.exitID, applyNow: false)
                }
            )
        }
        .alert("Удалить маршрут «\(store.draft.name)»?", isPresented: $store.confirmDeleteDraftRoute) {
            Button("Удалить маршрут", role: .destructive) {
                store.deleteRoute(store.draft.routeID)
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Маршрут будет отключён и удалён из сети.")
        }
    }
}

private struct TimelineRowLabel: View {
    let icon: String
    let role: String
    let title: String
    let isExit: Bool

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 20)

            VStack(alignment: .leading, spacing: 2) {
                Text(role)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(title)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(isExit ? Color.accentColor : Color.primary)
            }
            Spacer()
            Image(systemName: "chevron.up.chevron.down")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 3)
        .contentShape(Rectangle())
    }
}

private struct EdgeHealthRow: View {
    @ObservedObject var store: WireTireStore
    let from: String
    let to: String

    var body: some View {
        if !from.isEmpty, !to.isEmpty {
            if let obs = store.edgeObservation(from: from, to: to) {
                let isOK = obs.result == "available" || obs.result == "ok"
                let isStale = obs.result == "unknown" || (obs.age_sec ?? 0) > 180
                if !isOK {
                    if isStale {
                        HStack {
                            Text("Нет свежих данных · \(store.nodeDisplayName(from)) → \(store.nodeDisplayName(to))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Проверить") {
                                store.recheckDirectedEdge(from: from, to: to)
                            }
                            .controlSize(.mini)
                        }
                    } else {
                        HStack {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                            Text("Нет связи · \(store.nodeDisplayName(from)) → \(store.nodeDisplayName(to))")
                                .font(.caption)
                                .foregroundStyle(.red)
                            Spacer()
                            Button("Повторить") {
                                store.recheckDirectedEdge(from: from, to: to)
                            }
                            .controlSize(.mini)
                        }
                    }
                }
            } else {
                HStack {
                    Text("Нет данных об участке \(store.nodeDisplayName(from)) → \(store.nodeDisplayName(to))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Проверить") {
                        store.recheckDirectedEdge(from: from, to: to)
                    }
                    .controlSize(.mini)
                }
            }
        }
    }
}

// MARK: - 3. Управление сетью (Owner Only — 3 Apple HIG Sections: Сеть / Доступ / Дополнительно)

private struct OwnerNetworkView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let ow = store.state?.owner
        let pendingCount = ow?.pending_enrollments?.count ?? 0

        Form {
            Section("Сеть") {
                NavigationLink(value: NavigationDestination.ownerNodes) {
                    LabeledContent {
                        Text("\(store.nodes.count)")
                            .foregroundStyle(.secondary)
                    } label: {
                        Label("Ноды", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                }

                NavigationLink(value: NavigationDestination.ownerCluster) {
                    LabeledContent {
                        Text(ow?.has_quorum == true ? "Кворум" : "Нет кворума")
                            .foregroundStyle(ow?.has_quorum == true ? .green : .red)
                    } label: {
                        Label("Состояние сети", systemImage: "waveform.path.ecg")
                    }
                }
            }

            Section("Доступ") {
                let nonOwnerUsersCount = (ow?.users ?? []).filter { $0.user_id != store.state?.user_id }.count
                NavigationLink(value: NavigationDestination.ownerUsers) {
                    LabeledContent {
                        Text("\(nonOwnerUsersCount)")
                            .foregroundStyle(.secondary)
                    } label: {
                        Label("Пользователи и устройства", systemImage: "person.2")
                    }
                }

                NavigationLink(value: NavigationDestination.ownerInvites) {
                    LabeledContent {
                        if pendingCount > 0 {
                            Text("Ожидают: \(pendingCount)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.orange)
                        }
                    } label: {
                        Label("Приглашения и заявки", systemImage: "qrcode")
                    }
                }
            }

            Section("Дополнительно") {
                NavigationLink(value: NavigationDestination.ownerGrants) {
                    Label("Права доступа", systemImage: "checkmark.shield")
                }

                NavigationLink(value: NavigationDestination.ownerDiagnostics) {
                    Label("Диагностика участков", systemImage: "info.circle")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Управление сетью")
    }
}

private struct OwnerNodesView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let voterCount = store.state?.owner?.voter_count ?? store.nodes.filter(\.raft_voter).count

        Form {
            Section("Узлы кластера (\(store.nodes.count))") {
                ForEach(store.nodes) { n in
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(n.displayName).fontWeight(.semibold)
                                Text("(\(n.node_id))")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            let roles = [
                                n.can_controller ? "Управление" : nil,
                                n.can_relay ? "Релей" : nil,
                                n.can_exit ? "Выход" : nil,
                            ].compactMap { $0 }.joined(separator: " · ")
                            Text("\(roles) · \(n.enabled ? "В работе" : "Drain")")
                                .font(.caption)
                                .foregroundStyle(n.enabled ? Color.secondary : Color.orange)
                        }
                        Spacer()
                        Button(n.enabled ? "Drain" : "Включить") {
                            store.ownerSetNodeEnabled(nodeID: n.node_id, enabled: !n.enabled)
                        }
                        .controlSize(.small)

                        Button("Удалить", role: .destructive) {
                            store.nodeToRemove = n
                        }
                        .controlSize(.small)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Ноды")
        .alert(item: $store.nodeToRemove) { (n: NodeDTO) in
            let newVoters = max(0, voterCount - 1)
            let oldQ = voterCount / 2 + 1
            let newQ = newVoters > 0 ? (newVoters / 2 + 1) : 0
            return Alert(
                title: Text("Удалить ноду «\(n.displayName)»?"),
                message: Text("Кворум Raft изменится: \(oldQ)/\(voterCount) → \(newQ)/\(newVoters)."),
                primaryButton: .destructive(Text("Удалить")) {
                    store.ownerRemoveNode(nodeID: n.node_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
    }
}

private struct OwnerClusterView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let ow = store.state?.owner
        Form {
            Section("Состояние Raft и CA") {
                LabeledContent("Кворум") {
                    Text(ow?.has_quorum == true ? "Есть (\(ow?.quorum_size ?? 1) из \(ow?.voter_count ?? 1))" : "Потерян")
                        .foregroundStyle(ow?.has_quorum == true ? .green : .red)
                }
                LabeledContent("Лидер управления") {
                    Text(ow?.leader_id ?? "—")
                        .font(.system(.body, design: .monospaced))
                }
                LabeledContent("Ключ подписи CA на этом Mac") {
                    Text(ow?.has_local_ca == true ? "Активен" : "Не загружен")
                        .foregroundStyle(ow?.has_local_ca == true ? .green : .orange)
                }
            }

            if ow?.has_local_ca != true {
                Section("Импорт ключа подписи CA") {
                    TextEditor(text: $store.caBackupText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 90)
                    SecureField("Пароль резервной копии (если зашифрована)", text: $store.caPassphrase)
                    Button("Импортировать ключ CA") {
                        store.ownerImportCA(content: store.caBackupText, passphrase: store.caPassphrase)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.caBackupText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Состояние сети")
    }
}

private struct MyDevicesTabView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let myUser = store.state?.user_id ?? ""
        let currentDev = store.state?.device_id ?? ""
        let activeDevices = store.ownDevices.filter { $0.state == "active" }
        let revokedDevices = store.ownDevices.filter { $0.state != "active" }
        let ownPending = (store.state?.owner?.pending_enrollments ?? []).filter {
            $0.kind == "device" && $0.target_user_id == myUser
        }

        Form {
            Section {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Добавить моё устройство")
                            .font(.body.weight(.medium))
                        Text(store.isOwner
                             ? "Создайте QR-код или одноразовый код для своего телефона или компьютера."
                             : "Создайте QR-код для второго устройства. После отправки заявка поступит владельцу сети на одобрение.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        store.createOwnDeviceInvite()
                    } label: {
                        Label("Добавить устройство", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            if let created = store.selfDeviceInvite {
                let inviteTitle: String = {
                    if let dev = created.target_device_id, !dev.isEmpty {
                        return "Переподключение устройства «\(dev)»"
                    }
                    return "Одноразовое приглашение (\(myUser))"
                }()
                Section(inviteTitle) {
                    VStack(spacing: 12) {
                        if let qrImage = WireTireGraphics.makeQRCodeImage(from: created.invite_uri, dimension: 260) {
                            Image(nsImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 260, height: 260)
                                .padding(16)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        Text(store.isOwner
                             ? "Отсканируйте QR-код на новом устройстве, затем нажмите «Одобрить» ниже."
                             : "Отсканируйте QR-код на новом устройстве — заявка появится у владельца сети на одобрение.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)

                        Text(created.invite_uri)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)

                        HStack {
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(created.invite_uri, forType: .string)
                                store.showBanner("Код приглашения скопирован в буфер обмена")
                            } label: {
                                Label("Скопировать код", systemImage: "doc.on.doc")
                            }
                            Button("Скрыть") {
                                store.selfDeviceInvite = nil
                            }
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
            }

            if store.isOwner && !ownPending.isEmpty {
                Section("Мои заявки на одобрение (\(ownPending.count))") {
                    ForEach(ownPending) { pe in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(pe.applicant_id).fontWeight(.semibold)
                            Text(pe.public_key_fingerprint)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                            Button("Подписать и одобрить") {
                                store.ownerApproveEnrollment(enrollmentID: pe.enrollment_id, fingerprint: pe.public_key_fingerprint)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Section("Мои устройства (\(activeDevices.count))") {
                if activeDevices.isEmpty {
                    Text("Нет активных устройств").foregroundStyle(.secondary)
                } else {
                    ForEach(activeDevices) { d in
                        let isThisMac = (d.device_id == currentDev)
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(d.device_id)
                                        .font(.system(.body, design: .monospaced))
                                        .fontWeight(.medium)
                                    if isThisMac {
                                        Text("этот Mac")
                                            .font(.caption2)
                                            .fontWeight(.semibold)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.green.opacity(0.18), in: Capsule())
                                            .foregroundStyle(.green)
                                    }
                                }
                                Text("Активно")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if store.isOwner && !isThisMac {
                                Button("Отозвать", role: .destructive) {
                                    store.deviceToRevoke = d
                                }
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }

            if !revokedDevices.isEmpty {
                Section("Отозванные устройства (\(revokedDevices.count))") {
                    ForEach(revokedDevices) { d in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(d.device_id)
                                    .font(.system(.body, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                Text("Доступ отозван")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                            Spacer()
                            Button {
                                store.createOwnDeviceInvite(deviceID: d.device_id)
                            } label: {
                                Label("Переподключить", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .controlSize(.small)

                            Button("Удалить", role: .destructive) {
                                store.deviceToDelete = d
                            }
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .alert(item: $store.deviceToRevoke) { (d: DeviceDTO) in
            Alert(
                title: Text("Отозвать доступ устройства «\(d.device_id)»?"),
                message: Text("Устройство немедленно потеряет доступ к управлению и маршрутам сети."),
                primaryButton: .destructive(Text("Отозвать")) {
                    store.ownerRevokeDevice(deviceID: d.device_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
        .alert(item: $store.deviceToDelete) { (d: DeviceDTO) in
            Alert(
                title: Text("Удалить «\(d.device_id)» из списка?"),
                message: Text("Отозванная запись будет удалена. Старый сертификат этого устройства по-прежнему останется недействительным."),
                primaryButton: .destructive(Text("Удалить")) {
                    store.deleteRevokedDevice(deviceID: d.device_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
    }
}

private struct OwnerDevicesView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let devices = store.state?.owner?.devices ?? []
        let currentDev = store.state?.device_id ?? ""

        Form {
            Section {
                HStack {
                    Text("Новые телефоны и компьютеры подключаются по одноразовому приглашению или QR-коду.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        store.inviteKind = "device"
                        store.navPath.append(.ownerInvites)
                    } label: {
                        Label("Добавить устройство…", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            Section("Зарегистрированные устройства (\(devices.count))") {
                ForEach(devices) { d in
                    deviceRow(d, currentDev: currentDev)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Устройства")
        .alert(item: $store.deviceToRevoke) { (d: DeviceDTO) in
            Alert(
                title: Text("Отозвать доступ устройства «\(d.device_id)»?"),
                message: Text("Устройство немедленно потеряет доступ к управлению и маршрутам сети."),
                primaryButton: .destructive(Text("Отозвать")) {
                    store.ownerRevokeDevice(deviceID: d.device_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
    }

    @ViewBuilder
    private func deviceRow(_ d: DeviceDTO, currentDev: String) -> some View {
        let isThisMac = (d.device_id == currentDev)
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(d.device_id)
                        .font(.system(.body, design: .monospaced))
                        .fontWeight(.medium)
                    if isThisMac {
                        Text("этот Mac")
                            .font(.caption2)
                            .fontWeight(.semibold)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.green.opacity(0.18), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }
                Text("\(d.user_id) · \(d.state == "active" ? "Активно" : d.state)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if d.state == "active" && !isThisMac {
                Button("Отозвать", role: .destructive) {
                    store.deviceToRevoke = d
                }
                .controlSize(.small)
            }
        }
    }
}

private struct OwnerUsersView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let myUser = store.state?.user_id ?? ""
        let allUsers = store.state?.owner?.users ?? []
        let otherUsers = allUsers.filter { $0.user_id != myUser }
        let allDevices = store.state?.owner?.devices ?? []
        let pending = (store.state?.owner?.pending_enrollments ?? []).filter { $0.target_user_id != myUser }

        Form {
            if !pending.isEmpty {
                Section("Заявки пользователей на одобрение (\(pending.count))") {
                    ForEach(pending) { pe in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(pe.applicant_id).fontWeight(.semibold)
                                Text("(\(pe.target_user_id))").foregroundStyle(.secondary)
                            }
                            Text(pe.public_key_fingerprint)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                            Button("Подписать и одобрить") {
                                store.ownerApproveEnrollment(enrollmentID: pe.enrollment_id, fingerprint: pe.public_key_fingerprint)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            if otherUsers.isEmpty {
                Section("Пользователи") {
                    Text("Других пользователей пока нет. Свои устройства добавляются на вкладке «Устройства».")
                        .foregroundStyle(.secondary)
                }
            } else {
                ForEach(otherUsers) { u in
                    let userDevs = allDevices.filter { $0.user_id == u.user_id }
                    Section {
                        HStack(spacing: 8) {
                            Text((u.role == "owner" ? "Роль: Владелец" : "Роль: Пользователь") + (u.enabled ? "" : " · Отключён"))
                                .font(.caption)
                                .foregroundStyle(u.enabled ? Color.secondary : Color.orange)
                            Spacer()
                            Button(u.enabled ? "Отключить пользователя" : "Включить пользователя") {
                                store.ownerUpsertUser(userID: u.user_id, role: u.role, enabled: !u.enabled, createOnly: false)
                            }
                            .controlSize(.small)

                            if u.enabled {
                                Button {
                                    store.inviteKind = "device"
                                    store.inviteTargetUser = u.user_id
                                    store.ownerCreateInvite(userID: u.user_id, kind: "device", ttlSec: 900)
                                    store.navPath.append(.ownerInvites)
                                } label: {
                                    Label("Пригласить устройство", systemImage: "qrcode")
                                }
                                .controlSize(.small)
                            }
                        }

                        let activeUserDevs = userDevs.filter { $0.state == "active" }
                        let revokedUserDevs = userDevs.filter { $0.state != "active" }

                        if activeUserDevs.isEmpty {
                            Text("Нет активных устройств")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(activeUserDevs) { d in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(d.device_id)
                                            .font(.system(.body, design: .monospaced))
                                            .fontWeight(.medium)
                                        Text("Активно")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button("Отозвать", role: .destructive) {
                                        store.deviceToRevoke = d
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }

                        if !revokedUserDevs.isEmpty {
                            Text("Отозванные устройства (\(revokedUserDevs.count))")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .padding(.top, 4)

                            ForEach(revokedUserDevs) { d in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(d.device_id)
                                            .font(.system(.body, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                        Text("Доступ отозван")
                                            .font(.caption)
                                            .foregroundStyle(.red)
                                    }
                                    Spacer()
                                    Button {
                                        store.inviteKind = "device"
                                        store.inviteTargetUser = u.user_id
                                        store.ownerCreateInvite(userID: u.user_id, kind: "device", ttlSec: store.inviteTTLSec, deviceID: d.device_id)
                                        store.navPath.append(.ownerInvites)
                                    } label: {
                                        Label("Переподключить", systemImage: "arrow.triangle.2.circlepath")
                                    }
                                    .controlSize(.small)

                                    Button("Удалить", role: .destructive) {
                                        store.deviceToDelete = d
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }
                    } header: {
                        Text(u.user_id)
                    }
                }
            }

            Section("Добавить пользователя") {
                let cleanInput = store.newUserID.trimmingCharacters(in: .whitespacesAndNewlines)
                let myUID = store.state?.user_id ?? ""
                let isSelfInput = !cleanInput.isEmpty && cleanInput.caseInsensitiveCompare(myUID) == .orderedSame
                let isDuplicateUser = !cleanInput.isEmpty && (store.state?.owner?.users ?? []).contains {
                    $0.user_id.caseInsensitiveCompare(cleanInput) == .orderedSame
                }

                if let msg = store.bannerMessage {
                    Label(msg, systemImage: store.bannerIsError ? "xmark.circle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(store.bannerIsError ? .red : .green)
                        .font(.callout)
                }

                TextField("Идентификатор (например: family)", text: $store.newUserID)
                Picker("Роль", selection: $store.newUserRole) {
                    Text("Пользователь").tag("user")
                    Text("Владелец").tag("owner")
                }

                if isSelfInput {
                    Text("«\(cleanInput)» — это ваш собственный аккаунт владельца. Свои устройства добавляются на вкладке «Устройства».")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else if isDuplicateUser {
                    Text("Пользователь «\(cleanInput)» уже существует в списке выше.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                Button("Добавить пользователя") {
                    store.ownerUpsertUser(userID: cleanInput, role: store.newUserRole, enabled: true, createOnly: true)
                }
                .buttonStyle(.borderedProminent)
                .disabled(cleanInput.isEmpty || isSelfInput || isDuplicateUser)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Пользователи и устройства")
        .alert(item: $store.deviceToRevoke) { (d: DeviceDTO) in
            Alert(
                title: Text("Отозвать доступ устройства «\(d.device_id)»?"),
                message: Text("Устройство пользователя «\(d.user_id)» немедленно потеряет доступ к сети."),
                primaryButton: .destructive(Text("Отозвать")) {
                    store.ownerRevokeDevice(deviceID: d.device_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
        .alert(item: $store.deviceToDelete) { (d: DeviceDTO) in
            Alert(
                title: Text("Удалить «\(d.device_id)» из списка?"),
                message: Text("Отозванная запись пользователя «\(d.user_id)» будет удалена."),
                primaryButton: .destructive(Text("Удалить")) {
                    store.deleteRevokedDevice(deviceID: d.device_id)
                },
                secondaryButton: .cancel(Text("Отмена"))
            )
        }
    }
}

private struct OwnerInvitesView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let pending = store.state?.owner?.pending_enrollments ?? []

        Form {
            if !pending.isEmpty {
                Section("Ожидают одобрения (\(pending.count))") {
                    ForEach(pending) { pe in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(pe.applicant_id).fontWeight(.semibold)
                                Text("(\(pe.kind) → \(pe.target_user_id))")
                                    .foregroundStyle(.secondary)
                            }
                            Text(pe.public_key_fingerprint)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                            Button("Подписать и одобрить") {
                                store.ownerApproveEnrollment(enrollmentID: pe.enrollment_id, fingerprint: pe.public_key_fingerprint)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Section("Выдать новое приглашение") {
                Picker("Назначение", selection: $store.inviteKind) {
                    Text("Устройство (телефон или компьютер)").tag("device")
                    Text("Серверная нода").tag("node")
                }
                if store.inviteKind == "device" {
                    TextField("Пользователь", text: $store.inviteTargetUser)
                }
                Picker("Срок действия", selection: $store.inviteTTLSec) {
                    Text("15 минут").tag(900)
                    Text("1 час").tag(3600)
                    Text("24 часа").tag(86400)
                }
                Button("Создать приглашение и QR-код") {
                    store.ownerCreateInvite(userID: store.inviteTargetUser, kind: store.inviteKind, ttlSec: store.inviteTTLSec)
                }
                .buttonStyle(.borderedProminent)
            }

            if let created = store.createdInvite {
                Section("Одноразовое приглашение") {
                    VStack(spacing: 12) {
                        if let qrImage = WireTireGraphics.makeQRCodeImage(from: created.invite_uri, dimension: 260) {
                            Image(nsImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 260, height: 260)
                                .padding(16)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                            Text("Наведите камеру в приложении WireTire на Android")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Text(created.invite_uri)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)

                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(created.invite_uri, forType: .string)
                            store.showBanner("Код приглашения скопирован в буфер обмена")
                        } label: {
                            Label("Скопировать код приглашения", systemImage: "doc.on.doc")
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Приглашения")
        .onAppear {
            if store.inviteTargetUser.isEmpty {
                store.inviteTargetUser = store.state?.user_id ?? "owner"
            }
        }
    }
}

private struct OwnerGrantsView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let nonOwners = (store.state?.owner?.users ?? []).filter { $0.role != "owner" }
        let grants = store.state?.owner?.grants ?? []

        Form {
            if nonOwners.isEmpty {
                Section {
                    Text("Добавьте обычного пользователя в разделе «Пользователи», чтобы выдавать ему доступ к отдельным маршрутам.")
                        .foregroundStyle(.secondary)
                }
            } else {
                ForEach(nonOwners) { u in
                    Section(u.user_id) {
                        ForEach(store.routes) { r in
                            let hasGrant = grants.contains { $0.principal_id == u.user_id && $0.route_id == r.route_id }
                            Toggle(r.displayTitle, isOn: Binding(
                                get: { hasGrant },
                                set: { store.ownerSetGrant(userID: u.user_id, routeID: r.route_id, granted: $0) }
                            ))
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Права доступа")
    }
}

private struct OwnerDiagnosticsView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let udpObs = (store.state?.observations ?? []).filter { $0.channel == "udp" }
        Form {
            Section("UDP связность между нодами") {
                if udpObs.isEmpty {
                    Text("Нет свежих наблюдений").foregroundStyle(.secondary)
                } else {
                    ForEach(udpObs) { o in
                        let ok = o.result == "available" || o.result == "ok"
                        LabeledContent {
                            Text(String(format: "%@ · %.1f мс", ok ? "Доступно" : o.result, o.rtt_ms))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(ok ? .green : .red)
                        } label: {
                            Text("\(store.nodeDisplayName(o.source)) → \(store.nodeDisplayName(o.destination))")
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Диагностика")
    }
}

// MARK: - 4. Устройство и служба (⌘, / ⋯ → Устройство)

private struct DeviceSettingsView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        let st = store.state
        Form {
            Section("Профиль устройства") {
                LabeledContent("Сеть") {
                    Text(st?.network_id ?? "—").font(.system(.body, design: .monospaced))
                }
                LabeledContent("Пользователь") {
                    Text(st?.user_id ?? "—")
                }
                LabeledContent("Роль") {
                    Text(store.isOwner ? "Владелец сети" : "Пользователь")
                }
                LabeledContent("Устройство") {
                    Text(st?.device_id ?? "—").font(.system(.body, design: .monospaced))
                }
            }

            Section("Служба на этом Mac") {
                LabeledContent("Режим службы") {
                    Text(st?.service_mode == "system" ? "Системная (LaunchDaemon)" : "Пользовательская (LaunchAgent)")
                }
                LabeledContent("Основной VPN всей ОС") {
                    Text(store.canSystemVPN ? "Доступен" : "Только SOCKS5 в текущем режиме")
                        .foregroundStyle(store.canSystemVPN ? .green : .secondary)
                }
                LabeledContent("Unix-сокет IPC") {
                    Text(st?.ipc_endpoint ?? "—")
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
                if st?.service_mode != "system" {
                    Button("Установить системную службу (для основного VPN)…") {
                        store.installSystemServiceWithAdminPrompt()
                    }
                }
            }

            Section("Точка входа управления") {
                TextField("198.51.100.10:7443", text: $store.controlEndpointInput)
                    .font(.system(.body, design: .monospaced))
                Button("Сохранить адрес") {
                    store.saveControlEndpoint(store.controlEndpointInput)
                }
                .disabled(store.controlEndpointInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            Section("Обновления") {
                LabeledContent("Версия приложения") {
                    Text("v\(st?.version ?? st?.update?.current_version ?? "—")")
                        .font(.system(.body, design: .monospaced))
                }
                if let upd = st?.update, upd.available, let latest = upd.latest_version {
                    LabeledContent("Доступна сборка") {
                        HStack(spacing: 8) {
                            Text("v\(latest)")
                                .font(.system(.body, design: .monospaced))
                                .foregroundStyle(.mint)
                            Button("Скачать") {
                                store.openUpdateDownloadInBrowser()
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                    }
                    if let sha = upd.sha256, !sha.isEmpty {
                        LabeledContent("SHA-256") {
                            Text(sha)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                }
                TextField(st?.update?.default_source_url ?? "https://.../release.json", text: $store.updateSourceInput)
                    .font(.system(.caption, design: .monospaced))
                HStack(spacing: 10) {
                    Button("Сохранить источник") {
                        store.saveUpdateSourceURL(store.updateSourceInput)
                    }
                    .disabled(store.updateSourceInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    if st?.update?.is_custom_source == true {
                        Button("По умолчанию") {
                            store.saveUpdateSourceURL("")
                        }
                    }

                    Spacer()

                    Button(store.isCheckingUpdate ? "Проверка…" : "Проверить обновления") {
                        store.checkForUpdatesNow()
                    }
                    .disabled(store.isCheckingUpdate)
                }
            }

            Section {
                Button(role: .destructive) {
                    store.confirmResetProfile = true
                } label: {
                    Label("Сменить сеть / Сбросить профиль…", systemImage: "arrow.counterclockwise.circle")
                        .foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Устройство")
        .alert("Сбросить профиль сети?", isPresented: $store.confirmResetProfile) {
            Button("Сбросить", role: .destructive) {
                store.resetNetworkProfile()
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Активные туннели будут отключены, а локальные ключи текущего устройства удалены для подключения по новому приглашению.")
        }
        .onAppear {
            store.controlEndpointInput = st?.control_endpoint ?? ""
            store.updateSourceInput = st?.update?.source_url ?? ""
        }
    }
}

// MARK: - 5. Подключение устройства (Two-Step Invite Verification)

private struct EnrollmentView: View {
    @ObservedObject var store: WireTireStore

    var body: some View {
        Form {
            Section {
                VStack(spacing: 10) {
                    WireTireAppIconView(size: 64)
                    Text("WireTire")
                        .font(.title2.weight(.semibold))
                    Text(store.state?.pending_enrollment != nil
                         ? "Ожидается подтверждение владельцем сети"
                         : "Подключение Mac к частной сети")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }

            if let msg = store.bannerMessage {
                Section {
                    Label(msg, systemImage: store.bannerIsError ? "xmark.circle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(store.bannerIsError ? .red : .green)
                }
            }

            if let pending = store.state?.pending_enrollment {
                Section("Сверка заявки с владельцем сети") {
                    LabeledContent("Сеть", value: pending.network_id)
                    LabeledContent("Сервер", value: pending.endpoint)
                    LabeledContent("Устройство") {
                        Text(pending.device_id).font(.system(.body, design: .monospaced))
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Отпечаток ключа устройства (SHA-256)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(pending.public_key_fingerprint)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.green)
                            .textSelection(.enabled)
                    }
                    Button("Проверить одобрение") {
                        store.checkEnrollmentApproval()
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if let preview = store.invitePreview {
                Section {
                    LabeledContent("Сеть", value: preview.network_id)
                    LabeledContent("Точка входа") {
                        Text(preview.endpoint).font(.system(.body, design: .monospaced))
                    }
                    LabeledContent("Пользователь", value: preview.target_user_id)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Отпечаток сервера (SHA-256)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(preview.server_fingerprint)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.green)
                            .textSelection(.enabled)
                    }
                    Toggle("Подтверждаю совпадение отпечатка сервера этой сети", isOn: $store.fingerprintConfirmed)
                    TextField("Имя этого Mac", text: $store.enrollDeviceName)
                } header: {
                    HStack {
                        Text("Сверка параметров сети")
                        Spacer()
                        Button("Изменить код") {
                            store.invitePreview = nil
                            store.fingerprintConfirmed = false
                        }
                        .font(.caption)
                    }
                }

                Section {
                    HStack {
                        Spacer()
                        Button("Подключить устройство") {
                            store.submitEnrollment()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(!store.fingerprintConfirmed)
                    }
                }
            } else {
                Section("Код приглашения") {
                    TextEditor(text: $store.inviteInput)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 84)
                    HStack {
                        Spacer()
                        Button("Проверить приглашение") {
                            store.previewInviteCode()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.inviteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }

                Section("Версия и источник обновлений") {
                    LabeledContent("Версия") {
                        Text("v\(store.state?.version ?? store.state?.update?.current_version ?? "—")")
                            .font(.system(.caption, design: .monospaced))
                    }
                    TextField(store.state?.update?.default_source_url ?? "https://.../release.json", text: $store.updateSourceInput)
                        .font(.system(.caption, design: .monospaced))
                    HStack {
                        Button("Сохранить источник") {
                            store.saveUpdateSourceURL(store.updateSourceInput)
                        }
                        .disabled(store.updateSourceInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        if store.state?.update?.is_custom_source == true {
                            Button("По умолчанию") {
                                store.saveUpdateSourceURL("")
                            }
                        }
                        Spacer()
                        Button("Проверить обновления") {
                            store.checkForUpdatesNow()
                        }
                    }
                }
                .onAppear {
                    if store.updateSourceInput.isEmpty {
                        store.updateSourceInput = store.state?.update?.source_url ?? ""
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}
