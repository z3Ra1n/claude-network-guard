import XCTest
@testable import ClaudeNetworkGuard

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
        XCTAssertEqual(result?.time ?? 0, 4.7, accuracy: 0.01, "装到一半不能打开")
    }

    func testSlowUpdateIsWaitedFor() {
        XCTAssertEqual(watch(installing: 0...30, opened: 29.5...29.8)?.outcome, .restart)
    }

    func testUpdateThatNeverOpensClaudeIsStillReopened() {
        XCTAssertEqual(watch(installing: 0...3)?.outcome, .restart)
    }

    func testPlainRestartIsReopened() {
        let result = watch(opened: 1.0...1.1)
        XCTAssertEqual(result?.outcome, .restart)
        XCTAssertLessThan(result?.time ?? 99, 2)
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
        XCTAssertEqual(ClaudeUpdate.arguments(of: getpid()), CommandLine.arguments)
        XCTAssertEqual(ClaudeUpdate.arguments(of: -1), [])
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
