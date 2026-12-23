import AppKit
import SwiftUI

@main
struct ClaudeNetworkGuardApp: App {
    @NSApplicationDelegateAdaptor(GuardAppDelegate.self) private var appDelegate
    @StateObject private var model = GuardModel()
    @StateObject private var session = GuardSession()
    @StateObject private var surroundings = SurroundingsModel()

    var body: some Scene {
        Window("Claude Network Guard", id: DashboardWindow.id) {
            Dashboard(model: model, session: session, isolation: session.isolation, surroundings: surroundings).onAppear(perform: begin)
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in session.refreshClaude() }
                .modifier(ReopenBridge(delegate: appDelegate))
        }
        .defaultSize(width: 1040, height: 800)
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)

        MenuBarExtra {
            MenuCard(session: session, isolation: session.isolation).onAppear(perform: begin)
                .modifier(ReopenBridge(delegate: appDelegate))
        } label: {
            // 菜单栏图标启动时就画出来：主窗口没打开时，也能拿到重新打开它的方法。
            Label("Claude Network Guard", systemImage: session.lineCut ? "shield.slash" : session.active ? "checkmark.shield.fill" : "shield")
                .modifier(ReopenBridge(delegate: appDelegate))
        }
        .menuBarExtraStyle(.window)
    }

    private func begin() {
        appDelegate.session = session
        session.importWatchdogEvents()
        session.refreshClaude()
        surroundings.monitor()
        session.isolation.onEvent = { [weak session] event in
            guard ["escape", "udp", "dns", "repair", "killed", "shield", "leftover", "exit", "outside", "update"].contains(event.kind) else { return }
            let note = DaemonNote(event, shield: session?.isolation.status?.shield, labels: NetworkCheck.interfaceLabels())
            session?.recordEntry(note.title, detail: note.detail, kind: note.kind)
            if event.kind == "outside" { session?.closedOutsideAt = event.date }
            if note.notify { GuardNotifications.shared.report(title: event.hit == nil ? "隔离保护" : note.title, detail: note.detail) }
        }
        model.start()
        session.isolation.monitor()
    }
}

/// 主窗口。关掉它 Guard 不退出：会话要有人盯着，它还在菜单栏运行。
@MainActor
enum DashboardWindow {
    static let id = "dashboard"

    /// 叫到最前：最小化了就还原，关掉了就重新打开。
    static func show(_ openWindow: OpenWindowAction) {
        NSApp.activate(ignoringOtherApps: true)
        for window in NSApp.windows where window.isMiniaturized { window.deminiaturize(nil) }
        openWindow(id: id)
    }
}

/// 把打开主窗口的方法交给 AppDelegate：程序坞图标的点击由它处理。
private struct ReopenBridge: ViewModifier {
    let delegate: GuardAppDelegate
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.onAppear { delegate.openWindow = openWindow }
    }
}

@MainActor
final class GuardAppDelegate: NSObject, NSApplicationDelegate {
    weak var session: GuardSession?
    var openWindow: OpenWindowAction?

    /// 点程序坞图标，或在「应用程序」里再打开一次。窗口关掉后 Guard 仍在运行，系统默认不会重开窗口，这里叫回来。
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        guard let openWindow else { return true }
        DashboardWindow.show(openWindow)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard session?.active == true else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = "Claude 会话仍由 Guard 管理"
        alert.informativeText = "请先在 Guard 停止会话，或退出 Claude，再退出 Guard。"
        alert.runModal()
        return .terminateCancel
    }
}
