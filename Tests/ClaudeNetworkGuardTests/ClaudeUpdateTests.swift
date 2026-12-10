import XCTest
@testable import ClaudeNetworkGuard
@testable import GuardCore

final class ClaudeUpdateTests: XCTestCase {
    /// 按 0.1 秒一次喂给它，返回看出结果的时间和结果。
    private func watch(installing: ClosedRange<Double>? = nil, opened: ClosedRange<Double>? = nil) -> (time: Double, outcome: RestartWatch.Outcome)? {
        var watch = RestartWatch()
        for tick in 0...600 {
            let time = Double(tick) / 10
            if let outcome = watch.observe(at: time, installing: installing?.contains(time) == true, openedOutside: opened?.contains(time) == true) {
                return (time, outcome)
            }
        }
        return nil
    }

    func testQuittingEndsAfterTheGracePeriod() {
        let result = watch()
        XCTAssertEqual(result?.outcome, .quit)
        XCTAssertEqual(result?.time, RestartWatch.grace)
    }

    /// 2026-12-10 一次真实更新：退出 1.5 秒后装好，4 秒后在保护外打开，安装程序随后结束。
    func testUpdateReopensOnlyAfterTheInstallerIsGone() {
        let result = watch(installing: 0...4.6, opened: 4.0...4.2)
        XCTAssertEqual(result?.outcome, .restart)
        XCTAssertEqual(result?.time ?? 0, 5.6, accuracy: 0.11, "装到一半不能打开")
    }

    func testSlowUpdateIsWaitedFor() {
        XCTAssertEqual(watch(installing: 0...30, opened: 29.5...29.8)?.outcome, .restart)
    }

    /// 正常情况：打开 Claude 的那一步被提前拦下，保护外从头到尾没有 Claude。
    func testUpdateStoppedBeforeOpeningClaudeIsReopenedInside() {
        let result = watch(installing: 0...2)
        XCTAssertEqual(result?.outcome, .restart)
        XCTAssertEqual(result?.time ?? 0, 3, accuracy: 0.11)
    }

    func testPlainRestartIsReopened() {
        let result = watch(opened: 1.0...1.1)
        XCTAssertEqual(result?.outcome, .restart)
        XCTAssertLessThan(result?.time ?? 99, 2.3)
    }

    /// 后台一分钟后会撤销保护，所以等不到就放弃，不能拖过去。
    func testGivesUpBeforeProtectionIsReleased() {
        let result = watch(installing: 0...600)
        XCTAssertEqual(result?.outcome, .stuck)
        XCTAssertEqual(result?.time, RestartWatch.limit)
        XCTAssertLessThan(RestartWatch.limit, 60 - 10, "还要留出重新启动的时间")
    }

    func testInstallerRequest() {
        func reopens(_ text: String) -> Bool { ClaudeUpdate.willReopen(Data(text.utf8)) }
        XCTAssertTrue(reopens(#"{"launchAfterInstallation":true,"bundleIdentifier":"com.anthropic.claudefordesktop"}"#))
        XCTAssertFalse(reopens(#"{"launchAfterInstallation":false}"#), "平时退出顺带装更新，不会再打开")
        XCTAssertFalse(reopens(#"{}"#))
        XCTAssertFalse(reopens("不是 JSON"))
        XCTAssertFalse(ClaudeUpdate.willReopen(nil))
    }

    func testReadsProcessArguments() {
        XCTAssertEqual(ProcessAudit.arguments(of: getpid()), CommandLine.arguments)
        XCTAssertEqual(ProcessAudit.arguments(of: -1), [])
        XCTAssertEqual(ProcessAudit.path(of: getpid())?.hasSuffix("/xctest"), true)
    }

    /// 保护外的 Claude 要关掉；保护里的、它的辅助程序、别的软件、正在装更新的安装程序都不能碰。
    func testOnlyClaudeOutsideProtectionIsClosed() {
        let claude = "/Applications/Claude.app/Contents/MacOS/Claude"
        func process(_ pid: pid_t, _ name: String, gid: gid_t = 20, realGID: gid_t? = nil, uid: uid_t = 501) -> ProcessEntry {
            ProcessEntry(pid: pid, uid: uid, gid: gid, realGID: realGID ?? gid, name: name)
        }
        let shipIt = "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Resources/ShipIt"
        let paths: [pid_t: String] = [1: claude, 2: claude, 3: claude, 4: "/Users/x/Claude.app/Contents/MacOS/Claude", 5: claude, 6: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"]
        let arguments: [pid_t: [String]] = [
            10: [shipIt, "com.anthropic.claudefordesktop.ShipIt", "/Users/x/Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipItState.plist"],
            11: [shipIt, "___launch___", "/Applications/Claude.app"],
            12: ["/Applications/Slack.app/Contents/Frameworks/Squirrel.framework/Resources/ShipIt", "___launch___", "/Applications/Slack.app"],
            13: [shipIt, "___launch___", "/Applications/Claude.app"]]
        let all = [process(1, "Claude"), process(2, "Claude", gid: 600), process(3, "Claude", gid: 20, realGID: 600), process(4, "Claude"), process(5, "Claude", uid: 502),
                   process(6, "Claude Helper"), process(10, "ShipIt"), process(11, "ShipIt"), process(12, "ShipIt"), process(13, "ShipIt", uid: 502)]
        let found = ProcessAudit.outside(claude, gid: 600, uid: 501, in: all, path: { paths[$0] }, arguments: { arguments[$0] ?? [] })
        XCTAssertEqual(found.apps.map(\.pid), [1])
        XCTAssertEqual(found.openers.map(\.pid), [11])
        for bad in ["", "Claude", "/", "/usr/bin/true", "/Contents/MacOS/"] {
            let none = ProcessAudit.outside(bad, gid: 600, uid: 501, in: all, path: { paths[$0] }, arguments: { arguments[$0] ?? [] })
            XCTAssertTrue(none.apps.isEmpty && none.openers.isEmpty, bad)
        }
    }

    /// 更新时保护里恰好没有 Claude，后台仍要照查，不能被“Claude 已退出”提前跳过。
    func testDaemonKeepsWatchingWhileClaudeIsClosed() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let daemon = try String(contentsOf: root.appendingPathComponent("Sources/guardnetd/main.swift"), encoding: .utf8)
        let audit = try XCTUnwrap(daemon.range(of: "    private func audit() {"))
        let check = try XCTUnwrap(daemon.range(of: "closeOutside(all)", range: audit.upperBound..<daemon.endIndex))
        let skip = try XCTUnwrap(daemon.range(of: "guard !members.isEmpty else {", range: audit.upperBound..<daemon.endIndex))
        XCTAssertLessThan(check.lowerBound, skip.lowerBound)
    }

    func testDaemonIsToldWhereClaudeIs() throws {
        let sent = try JSONDecoder().decode(ControlRequest.self, from: JSONEncoder().encode(ControlRequest(.arm, mode: .pin, interface: "en0", app: "/Applications/Claude.app/Contents/MacOS/Claude")))
        XCTAssertEqual(sent.app, "/Applications/Claude.app/Contents/MacOS/Claude")
        XCTAssertNil(try JSONDecoder().decode(ControlRequest.self, from: Data(#"{"command":"arm"}"#.utf8)).app)
    }

    /// 请系统代跑后台任务等于离开隔离组，只能给 Claude 主程序，不能给它启动的命令和终端。
    func testOnlyClaudeItselfMayStartTheInstaller() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func source(_ path: String) throws -> String { try String(contentsOf: root.appendingPathComponent("Sources/" + path), encoding: .utf8) }
        let confine = try source("GuardConfine/GuardConfine.c")
        XCTAssertEqual(confine.components(separatedBy: "allow job-creation").count, 2)
        XCTAssertTrue(confine.contains(#"(allow job-creation (process-path \""#))
        XCTAssertTrue(try source("guardshell/main.c").contains(#"getenv("GUARD_SHELL_LOCK") != NULL, NULL)"#))
        XCTAssertTrue(try source("ClaudeNetworkGuard/Isolation.swift").contains(#"if target.identity.bundleID == ClaudeApp.bundleID { environment["GUARD_UPDATE"] = "1" }"#))
    }
}
