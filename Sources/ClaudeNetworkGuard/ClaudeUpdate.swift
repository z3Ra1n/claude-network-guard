import AppKit
import Darwin
import Foundation
import GuardCore

/// Claude 的更新：新版在保护里下载，再由系统代跑它自带的安装程序 ShipIt。
/// ShipIt 等 Claude 退出、换上新版，然后另起一个进程去打开 Claude。那样打开的不在保护里，
/// 所以在它打开之前拦下（后台也在拦，见 guardnetd 的 closeOutside），改由 Guard 在保护里打开。
enum ClaudeUpdate {
    static let job = ClaudeApp.bundleID + ".ShipIt"
    private static let request = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Caches/\(job)/ShipItState.plist")

    /// 正在装更新，而且装完会打开 Claude。平时退出时顺带装上的不算，那种不会再打开。
    static var reopening: Bool { installing && willReopen(try? Data(contentsOf: request)) }

    static func willReopen(_ request: Data?) -> Bool {
        let object = request.flatMap { try? JSONSerialization.jsonObject(with: $0) }
        return (object as? [String: Any])?["launchAfterInstallation"] as? Bool == true
    }

    /// 安装时连 ShipIt 自己的文件也会被换掉，路径靠不住，所以按启动参数里的任务名认。
    static var installing: Bool {
        ProcessAudit.processes().contains { $0.name == "ShipIt" && $0.uid == getuid() && ProcessAudit.arguments(of: $0.pid).contains(job) }
    }

    /// 拦下安装程序去打开 Claude 的那一步。
    static func stopOpening(_ executable: String) {
        guard let group = getgrnam(GuardContract.group)?.pointee.gr_gid else { return }
        for opener in ProcessAudit.outside(executable, gid: group, uid: getuid(), in: ProcessAudit.processes()).openers { kill(opener.pid, SIGKILL) }
    }
}

/// Claude 退出后，看它是在自己重启（装更新、改设置），还是真的退出了。
struct RestartWatch {
    enum Outcome: Equatable { case quit, restart, stuck }

    /// 这么多秒没有动静，就算真的退出了。
    static let grace = 6.0
    /// 重启的动静停下后再等一秒，免得刚打开的那个还没来得及关。
    static let settle = 1.0
    /// 后台在 Claude 退出一分钟后会自动撤销保护，要在那之前有结果。
    static let limit = 45.0

    /// 最后一次看到它在重启：安装程序在运行，或者在保护外打开了。
    private var restartingAt: Double?

    /// time 是 Claude 退出后的秒数。还看不出结果时返回 nil。
    mutating func observe(at time: Double, installing: Bool, openedOutside: Bool) -> Outcome? {
        if installing || openedOutside { restartingAt = time }
        // 装到一半不能打开，等安装程序结束。
        if installing { return time >= Self.limit ? .stuck : nil }
        guard let restartingAt else { return time >= Self.grace ? .quit : nil }
        return time - restartingAt >= Self.settle || time >= Self.limit ? .restart : nil
    }
}

extension GuardSession {
    /// Claude 退出后调用。它是在自己重启，就在保护里重新打开并返回 true；真的退出了返回 false，由调用方结束会话。
    func reopenIfRestarting(_ run: UUID, after old: NSRunningApplication) async -> Bool {
        let before = (title: title, detail: detail)
        let outcome = await watchRestart(except: old.processIdentifier, while: { self.currentRun == run && !self.stopping }) { installing in
            guard self.runningApp != nil else { return }
            self.awaitReopen(installing ? "Claude 正在更新" : "Claude 正在重启", "先核对出口 IP，通过就在保护里重新打开。")
        }
        guard currentRun == run else { return false }
        guard let outcome, !stopping else {
            // 还没看出要重启时点的停止，由停止流程收尾。
            if runningApp == nil { finishNative("会话已停止", "Claude 已退出，没有重新打开。") }
            return false
        }
        switch outcome {
        case .quit: return false
        case .stuck:
            endWithoutReopening("等了很久，更新还没装完。请过一会儿从 Guard 启动。")
            return false
        case .restart: break
        }
        // 断网时后台不放行，开了也连不上。
        guard !lineCut, !recovering, isolation.status?.state == .armed, let target else {
            endWithoutReopening("它重启时线路断了。请从 Guard 重新启动。")
            return false
        }
        // 和平时启动一样：打开之前先确认出口 IP 都在认可的那组里，Claude 的签名也没问题。
        let problem = await checkGroup(protectionMode, interface: isolation.status?.interface)
        guard currentRun == run else { return false }
        if let problem, !stopping {
            endWithoutReopening(problem)
            return false
        }
        do {
            let current = try await Task.detached(priority: .userInitiated) { try target.checked() }.value
            guard currentRun == run else { return false }
            guard !stopping else {
                finishNative("会话已停止", "Claude 已退出，没有重新打开。")
                return false
            }
            let app = try await Self.launchIsolated(current, port: usbSession ? usbRelayPort : nil, locked: usbSession && isolation.lockdown)
            adopt(app, run: run)
            guard currentRun == run, !stopping else {
                await stopNative(run, title: "会话已停止", detail: "已退出刚打开的 Claude，恢复普通模式。")
                return false
            }
            setState(before.title, before.detail)
            return true
        } catch {
            if currentRun == run { endWithoutReopening(Self.describe(error) + " 请从 Guard 重新启动。") }
            return false
        }
    }

    private func endWithoutReopening(_ reason: String) {
        GuardNotifications.shared.report(title: "Claude 没有重新打开", detail: reason)
        finishNative("Claude 没有重新打开", reason)
    }

    /// 会话结束时更新还在装：装完会在保护外打开 Claude，守到那时把它关掉。
    func closeLateReopening() async {
        guard await watchRestart(except: 0, while: { !self.active }, noticed: { _ in }) == .restart else { return }
        GuardNotifications.shared.report(title: "Claude 更新装好了", detail: "它装完会在保护外自己打开，已经关掉。要用请从 Guard 启动。")
    }

    /// 盯到看出结果为止，期间在保护外打开的 Claude 一律关掉。不用再盯时返回 nil。
    private func watchRestart(except pid: pid_t, while wanted: () -> Bool, noticed: (_ installing: Bool) -> Void) async -> RestartWatch.Outcome? {
        let start = ContinuousClock.now
        var watch = RestartWatch()
        let executable = target?.identity.executable ?? ""
        while wanted() {
            let installing = await Task.detached(priority: .userInitiated) {
                ClaudeUpdate.stopOpening(executable)
                return ClaudeUpdate.reopening
            }.value
            // 等的时候可能已经开了新会话，那个 Claude 不能碰。
            guard wanted() else { return nil }
            let outside = ClaudeApp.running.filter { $0.processIdentifier != pid }
            outside.forEach { $0.forceTerminate() }
            if installing || !outside.isEmpty { noticed(installing) }
            let time = start.duration(to: .now) / .seconds(1)
            if let outcome = watch.observe(at: time, installing: installing, openedOutside: !outside.isEmpty) { return outcome }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return nil
    }
}
