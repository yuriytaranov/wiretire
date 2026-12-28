import AppKit
import Foundation
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    private let store: WireTireStore
    private let initialOpenTarget: String
    private var statusItem: NSStatusItem!
    private var mainWindow: NSWindow?
    private var lastRenderedIconState: WireTireTrayIconState?

    init(store: WireTireStore, initialOpenTarget: String) {
        self.store = store
        self.initialOpenTarget = initialOpenTarget
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        installStandardAppleMainMenu()

        if let icnsURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let appImg = NSImage(contentsOf: icnsURL) {
            NSApp.applicationIconImage = appImg
        }

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusBarIcon()
        statusItem.button?.toolTip = "WireTire"

        let trayMenu = NSMenu()
        trayMenu.delegate = self
        statusItem.menu = trayMenu
        rebuildTrayMenu(trayMenu)

        store.onStateUpdated = { [weak self] in
            guard let self else { return }
            self.updateStatusBarIcon()
        }
        store.startPolling()

        if !initialOpenTarget.isEmpty {
            openMainWindow(target: initialOpenTarget)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            openMainWindow(target: "routes")
        }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        store.stopPolling()
    }

    // MARK: - Menu Bar Icon & NSMenu

    private func updateStatusBarIcon() {
        let desired = store.trayIconState
        guard desired != lastRenderedIconState else { return }
        lastRenderedIconState = desired
        statusItem?.button?.image = WireTireGraphics.makeMenuBarIcon(state: desired)
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        rebuildTrayMenu(menu)
        Task { await store.refresh(force: false) }
    }

    private func rebuildTrayMenu(_ menu: NSMenu) {
        menu.removeAllItems()
        let routes = store.routes

        if !store.isEnrolled {
            let unreg = NSMenuItem(title: "Устройство не подключено", action: nil, keyEquivalent: "")
            unreg.isEnabled = false
            menu.addItem(unreg)
            menu.addItem(.separator())
        } else if routes.isEmpty {
            let empty = NSMenuItem(title: "Нет маршрутов", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
            menu.addItem(.separator())
        } else {
            if let primary = store.primarySystemRoute {
                let title = primary.isSystemActive
                    ? "Отключить \(primary.displayTitle)"
                    : "Подключить \(primary.displayTitle)"
                let primItem = NSMenuItem(title: title, action: #selector(onTrayTogglePrimaryVPN), keyEquivalent: "")
                primItem.target = self
                if primary.isSystemConnected {
                    primItem.state = .on
                }
                menu.addItem(primItem)
                menu.addItem(.separator())
            }

            for r in routes {
                let port = store.effectiveSocksPort(for: r)
                var title = r.displayTitle
                if r.isSystemConnected {
                    title += "  · VPN"
                } else if r.isSocksConnected {
                    title += "  · :\(port)"
                }
                let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
                if r.isAnyActive {
                    item.state = .on
                }

                let sub = NSMenu(title: r.displayTitle)

                let sysItem = NSMenuItem(
                    title: "Основной VPN",
                    action: #selector(onTrayConnectSystem(_:)),
                    keyEquivalent: ""
                )
                sysItem.target = self
                sysItem.representedObject = r.route_id
                sysItem.isEnabled = store.canSystemVPN
                if r.isSystemConnected { sysItem.state = .on }
                sub.addItem(sysItem)

                let socksItem = NSMenuItem(
                    title: "SOCKS5 :\(port)",
                    action: #selector(onTrayConnectSocks(_:)),
                    keyEquivalent: ""
                )
                socksItem.target = self
                socksItem.representedObject = ["route_id": r.route_id, "port": port] as [String: Any]
                if r.isSocksConnected { socksItem.state = .on }
                sub.addItem(socksItem)

                if r.isAnyActive {
                    sub.addItem(.separator())
                    let discItem = NSMenuItem(title: "Отключить", action: #selector(onTrayDisconnect(_:)), keyEquivalent: "")
                    discItem.target = self
                    discItem.representedObject = r.route_id
                    sub.addItem(discItem)
                }

                item.submenu = sub
                menu.addItem(item)
            }
            menu.addItem(.separator())
        }

        if let upd = store.state?.update, upd.show_banner, let latest = upd.latest_version {
            let updItem = NSMenuItem(title: "Доступно обновление v\(latest)…", action: #selector(onOpenMainWindow), keyEquivalent: "")
            updItem.target = self
            menu.addItem(updItem)
            menu.addItem(.separator())
        }

        let settingsItem = NSMenuItem(title: "Настройки…", action: #selector(onOpenMainWindow), keyEquivalent: ",")
        settingsItem.target = self
        menu.addItem(settingsItem)

        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Выход", action: #selector(onQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
    }

    @objc private func onOpenMainWindow() { openMainWindow(target: "routes") }
    @objc private func onOpenDeviceSettings() { openMainWindow(target: "settings") }
    @objc private func onRefreshShortcut() {
        Task { await store.refresh(force: true) }
    }
    @objc private func onQuit() { NSApp.terminate(nil) }

    @objc private func onTrayTogglePrimaryVPN() {
        store.togglePrimarySystemVPN()
    }

    @objc private func onTrayConnectSystem(_ sender: NSMenuItem) {
        guard let rid = sender.representedObject as? String else { return }
        store.connectSystem(routeID: rid)
    }

    @objc private func onTrayConnectSocks(_ sender: NSMenuItem) {
        guard let dict = sender.representedObject as? [String: Any],
              let rid = dict["route_id"] as? String,
              let port = dict["port"] as? Int else { return }
        store.connectSocks(routeID: rid, port: port)
    }

    @objc private func onTrayDisconnect(_ sender: NSMenuItem) {
        guard let rid = sender.representedObject as? String else { return }
        store.disconnect(routeID: rid)
    }

    // MARK: - Native SwiftUI Window Hosting

    private func openMainWindow(target: String) {
        store.navigateToInitialTarget(target)

        if mainWindow == nil {
            let contentRect = NSRect(x: 0, y: 0, width: 480, height: 660)
            let win = NSWindow(
                contentRect: contentRect,
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            win.title = "WireTire"
            win.toolbarStyle = .unified
            win.minSize = NSSize(width: 420, height: 540)
            win.isReleasedWhenClosed = false
            win.delegate = self
            win.contentView = NSHostingView(rootView: WireTireRootView(store: store))
            win.center()
            self.mainWindow = win
        }

        NSApp.setActivationPolicy(.regular)
        mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        return false
    }

    /// Standard Apple HIG macOS main menu so ⌘C / ⌘V / ⌘X / ⌘A / ⌘Z / ⌘, / ⌘R / ⌘W / ⌘Q work natively everywhere.
    private func installStandardAppleMainMenu() {
        let mainMenu = NSMenu()

        // 1. Application Menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "О программе WireTire", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        let prefs = NSMenuItem(title: "Устройство…", action: #selector(onOpenDeviceSettings), keyEquivalent: ",")
        prefs.target = self
        appMenu.addItem(prefs)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Скрыть WireTire", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let quit = NSMenuItem(title: "Выйти из WireTire", action: #selector(onQuit), keyEquivalent: "q")
        quit.target = self
        appMenu.addItem(quit)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // 2. Edit Menu (enables native Cut/Copy/Paste/Undo/Select All in all SwiftUI TextFields)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Правка")
        editMenu.addItem(withTitle: "Отменить", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Повторить", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Скопировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Выбрать всё", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // 3. View / Window Menu
        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: "Окно")
        let refresh = NSMenuItem(title: "Обновить состояние", action: #selector(onRefreshShortcut), keyEquivalent: "r")
        refresh.target = self
        winMenu.addItem(refresh)
        winMenu.addItem(.separator())
        winMenu.addItem(withTitle: "Свернуть", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "Закрыть окно", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
    }
}

@main
struct WireTireMacNativeMain {
    static func main() {
        var cliSocket: String?
        var cliOpen = "routes"
        var trayOnly = false
        var idx = 1
        let argv = CommandLine.arguments
        while idx < argv.count {
            switch argv[idx] {
            case "--socket":
                if idx + 1 < argv.count { cliSocket = argv[idx + 1]; idx += 1 }
            case "--open":
                if idx + 1 < argv.count { cliOpen = argv[idx + 1]; idx += 1 }
            case "--tray-only", "--background":
                trayOnly = true
                cliOpen = ""
            default:
                break
            }
            idx += 1
        }

        // Single-instance guard: avoid duplicate menu-bar icons when LaunchAgent already started WireTireMacHost.
        if let bundleID = Bundle.main.bundleIdentifier {
            let myPID = ProcessInfo.processInfo.processIdentifier
            let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                .filter { $0.processIdentifier != myPID && !$0.isTerminated }
            if let existing = others.first {
                if !trayOnly {
                    existing.activate(options: [.activateAllWindows])
                }
                return
            }
        }

        let app = NSApplication.shared
        let store = WireTireStore(explicitSocket: cliSocket)
        let delegate = AppDelegate(store: store, initialOpenTarget: cliOpen)
        app.delegate = delegate
        app.run()
    }
}
