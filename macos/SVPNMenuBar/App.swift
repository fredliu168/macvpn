import AppKit
import Combine
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let model = AppModel()
    private var mainWindow: NSWindow?
    private var statusItem: NSStatusItem?
    private var cancellables = Set<AnyCancellable>()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        buildMainMenu()
        buildMainWindow()
        buildStatusItem()
        model.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.refreshStatusItem() }
            .store(in: &cancellables)
        showMainWindow()
    }

    // MARK: - Main menu (gives the standard text-field shortcuts, especially Cmd+V)

    private func buildMainMenu() {
        let mainMenu = NSMenu()

        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu(title: "SVPN")
        appMenu.addItem(
            withTitle: "关于 SVPN",
            action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
            keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(
            withTitle: "隐藏 SVPN", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let quitItem = NSMenuItem(title: "退出 SVPN", action: #selector(menuQuit(_:)), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = editMenu.addItem(
            withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(.separator())
        editMenu.addItem(
            withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(
            withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(
            withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(
            withTitle: "删除", action: #selector(NSText.delete(_:)), keyEquivalent: "")
        editMenu.addItem(.separator())
        editMenu.addItem(
            withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu

        let windowItem = NSMenuItem()
        mainMenu.addItem(windowItem)
        let windowMenu = NSMenu(title: "窗口")
        let hideItem = NSMenuItem(
            title: "隐藏到状态栏", action: #selector(hideToStatusBar(_:)), keyEquivalent: "m")
        hideItem.target = self
        windowMenu.addItem(hideItem)
        windowItem.submenu = windowMenu

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Main window

    private func buildMainWindow() {
        let host = NSHostingView(rootView: ContentView(model: model))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 300, height: 620),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "SVPN"
        window.contentView = host
        window.setContentSize(NSSize(width: 300, height: 620))
        window.minSize = NSSize(width: 280, height: 480)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.delegate = self
        if let mini = window.standardWindowButton(.miniaturizeButton) {
            mini.target = self
            mini.action = #selector(hideToStatusBar(_:))
        }
        window.center()
        window.setFrameAutosaveName("SVPNMainWindowV2")
        mainWindow = window
    }

    @objc private func showMainWindow() {
        guard let window = mainWindow else { return }
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Closing the window hides it; the app stays in the menu bar and the status-item
    /// click brings the same window back.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    /// The yellow button also hides to the status item instead of creating a Dock tile.
    @objc private func hideToStatusBar(_ sender: Any?) {
        mainWindow?.orderOut(nil)
    }

    // MARK: - Menu-bar status item

    private func buildStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            button.target = self
            button.action = #selector(statusItemClicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageOnly
        }
        statusItem = item
        refreshStatusItem()
    }

    private func refreshStatusItem() {
        guard let button = statusItem?.button else { return }
        let image = NSImage(systemSymbolName: model.menuBarSymbol, accessibilityDescription: "SVPN")
        image?.isTemplate = true
        button.image = image
        button.toolTip = "SVPN · \(model.statusTitle) — 点击显示界面，右键菜单"
    }

    @objc private func statusItemClicked(_ sender: Any?) {
        if NSApp.currentEvent?.type == .rightMouseUp {
            showStatusMenu()
        } else {
            showMainWindow()
        }
    }

    private func showStatusMenu() {
        let menu = NSMenu()
        let stateItem = NSMenuItem(title: model.menuStatusLine, action: nil, keyEquivalent: "")
        stateItem.isEnabled = false
        menu.addItem(stateItem)
        menu.addItem(.separator())
        addMenuItem(menu, "显示主窗口", #selector(menuShowWindow(_:)))

        switch model.state {
        case .connected, .connecting:
            addMenuItem(
                menu,
                model.state == .connected ? "断开 VPN" : "取消连接",
                #selector(menuDisconnect(_:)))
        case .disconnected, .failed:
            addMenuItem(menu, "连接 VPN", #selector(menuConnect(_:)))
        case .disconnecting:
            let item = NSMenuItem(title: "正在断开…", action: nil, keyEquivalent: "")
            item.isEnabled = false
            menu.addItem(item)
        }

        menu.addItem(.separator())
        addMenuItem(menu, "退出 SVPN", #selector(menuQuit(_:)))

        if let button = statusItem?.button, let event = NSApp.currentEvent {
            NSMenu.popUpContextMenu(menu, with: event, for: button)
        }
    }

    private func addMenuItem(_ menu: NSMenu, _ title: String, _ action: Selector) {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        menu.addItem(item)
    }

    @objc private func menuShowWindow(_ sender: Any?) {
        showMainWindow()
    }

    @objc private func menuConnect(_ sender: Any?) {
        if !model.connect() { showMainWindow() }
    }

    @objc private func menuDisconnect(_ sender: Any?) {
        model.disconnect()
    }

    @objc private func menuQuit(_ sender: Any?) {
        NSApp.terminate(nil)
    }

    // MARK: - Lifecycle

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        model.prepareForTermination()
        return .terminateNow
    }
}

@main
enum SVPNMain {
    @MainActor static let delegate = AppDelegate()

    @MainActor
    static func main() {
        let app = NSApplication.shared
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}
