import XCTest
@testable import ClaudeNetworkGuard

final class RecordsTests: XCTestCase {
    func testStatusTitlesGetTheRightKind() {
        let expected: [RecordKind: [String]] = [
            .progress: ["正在准备 USB 专线", "正在核对出口 IP", "正在停止 Claude"],
            .network: ["网卡或地址变化", "DNS 设置变化", "Mac 默认线路变为 en0"],
            .start: ["USB 专线会话进行中", "Claude 会话监测中"],
            .ok: ["线路已恢复", "USB 专线已恢复", "检查iPhone USB 专线 · 通过", "已认可iPhone USB 专线的 2 个出口 IP", "已放行 1 个新出口 IP（VPN）"],
            .stop: ["会话已停止", "启动已取消", "已结束后台保护", "检测窗口已关闭"],
            .problem: ["Claude 已断网", "Claude 仍然断网", "USB 已断开，Claude 已断网", "出口 IP 不在认可的那组里", "隔离组件需要更新",
                       "已有受保护会话", "Claude 已在运行", "隔离组件不可用", "无法确认会话归属", "锁线没有通过", "内核锁定未生效",
                       "所选线路检查未通过", "Claude 启动失败", "网络检查未通过", "Claude 尚未退出", "保护规则没有撤销干净", "Claude 没有重新打开"],
            .warning: ["Claude 主程序已退出，仍有相关进程", "看到 2 个没认可过的出口 IP（同运营商、同地区，等你决定）"],
            .blocked: ["保护外的软件尝试从其他线路连接 Claude 的服务，已拦截", "关闭了保护范围外启动的另一个 Claude 实例（PID 1）。"],
            .info: ["打开第三方检测 ip.net.coffee · 线路 iPhone USB"],
        ]
        for (kind, texts) in expected {
            for text in texts { XCTAssertEqual(RecordKind.classify(text), kind, text) }
        }
    }

    /// 以后新加的状态标题，要能分进某一类，不能默默落进“信息”。
    func testEveryStatusTitleInTheSourceIsClassified() throws {
        let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ClaudeNetworkGuard")
        let pattern = try NSRegularExpression(pattern: #"(?:setState|finishNative|finishUSB|finishNativeWithProcessCheck)\("([^"\\]+)""#)
        var titles: Set<String> = []
        for file in try FileManager.default.contentsOfDirectory(atPath: folder.path) where file.hasSuffix(".swift") {
            let text = try String(contentsOf: folder.appendingPathComponent(file), encoding: .utf8)
            for match in pattern.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                titles.insert(String(text[Range(match.range(at: 1), in: text)!]))
            }
        }
        XCTAssertGreaterThan(titles.count, 20)
        for title in titles { XCTAssertNotEqual(RecordKind.classify(title), .info, title) }
    }

    func testOnlyStepsAndNetworkChangesAreHiddenFromImportant() {
        XCTAssertEqual(RecordKind.allCases.filter(\.isDetail), [.progress, .network])
    }

    func testDaemonEventsGetShortTitles() {
        let named = "ego Helper (Ape 不在保护内，想从其他线路连接 Claude 的服务，已拦截"
        XCTAssertEqual(RecordKind.daemon("shield", detail: named).title, "拦下保护外的连接")
        XCTAssertEqual(RecordKind.daemon("shield", detail: named).kind, .blocked)
        XCTAssertEqual(RecordKind.daemon("shield", detail: "拦截规则被其他程序清掉，已重新装载；空隙里可能有保护外的软件连过服务").kind, .warning)
        XCTAssertEqual(RecordKind.daemon("shield", detail: "拦截规则更新失败，沿用原规则").kind, .warning)
        for kind in ["outside", "update", "escape", "udp", "dns"] { XCTAssertEqual(RecordKind.daemon(kind, detail: "x").kind, .blocked, kind) }
        XCTAssertEqual(RecordKind.daemon("repair", detail: "x").kind, .warning)
        XCTAssertEqual(RecordKind.daemon("killed", detail: "x").kind, .problem)
        XCTAssertEqual(RecordKind.daemon("exit", detail: "x").kind, .warning)
        XCTAssertEqual(RecordKind.daemon("new", detail: "Claude 已断网").title, "Claude 已断网")
    }

    /// 旧版本存下的记录只有 message，读得出来，细节按“ · ”拆开。
    func testOldHistoryStillLoads() throws {
        let saved = #"[{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","date":818756251,"message":"检测窗口已关闭 · 已恢复普通模式。"}]"#
        let entries = try JSONDecoder().decode([GuardSession.Entry].self, from: Data(saved.utf8))
        XCTAssertNil(entries[0].kind)
        XCTAssertNil(entries[0].detail)
        let record = Record(entries[0])
        XCTAssertEqual(record.title, "检测窗口已关闭")
        XCTAssertEqual(record.detail, "已恢复普通模式。")
        XCTAssertEqual(record.kind, .stop)

        let fresh = GuardSession.Entry(message: "试连 Claude", detail: "VPN · 能连上", kind: .ok)
        let round = try JSONDecoder().decode(GuardSession.Entry.self, from: JSONEncoder().encode(fresh))
        XCTAssertEqual(Record(round).title, "试连 Claude")
        XCTAssertEqual(Record(round).detail, "VPN · 能连上")
        XCTAssertEqual(Record(round).kind, .ok)
    }

    func testRecordsAreGroupedByDayAndRepeatsMerged() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Asia/Singapore")!
        let base = calendar.date(from: DateComponents(year: 2026, month: 12, day: 12, hour: 16, minute: 30))!
        func at(_ minutes: Double, _ title: String, _ kind: RecordKind = .network) -> Record {
            Record(title: title, kind: kind, date: base.addingTimeInterval(minutes * 60))
        }
        let records = [at(0, "网卡或地址变化"), at(-8, "网卡或地址变化"), at(-16, "网卡或地址变化"), at(-20, "USB 专线会话进行中", .start),
                       at(-25, "网卡或地址变化"), at(-24 * 60, "会话已停止", .stop), at(-24 * 60 - 1, "会话已停止", .stop)]
        let days = RecordList.days(records.shuffled(), calendar: calendar)
        XCTAssertEqual(days.count, 2)
        XCTAssertEqual(days[0].rows.map(\.count), [3, 1, 1], "隔开的同类记录不合并")
        XCTAssertEqual(days[0].rows[0].record.date, base, "合并后显示最近一次")
        XCTAssertEqual(days[0].rows[0].earliest, base.addingTimeInterval(-16 * 60))
        XCTAssertEqual(days[1].rows.map(\.count), [2])
        XCTAssertTrue(RecordList.tooltip(days[0].rows[0], calendar: calendar).hasPrefix("共 3 次，16:14:00 到 16:30:00"))

        XCTAssertEqual(RecordList.dayTitle(days[0].start, now: base, calendar: calendar), "今天")
        XCTAssertEqual(RecordList.dayTitle(days[1].start, now: base, calendar: calendar), "昨天")
        let earlier = calendar.date(from: DateComponents(year: 2026, month: 12, day: 10))!
        XCTAssertEqual(RecordList.dayTitle(earlier, now: base, calendar: calendar), "12月10日 周四")
        let lastYear = calendar.date(from: DateComponents(year: 2025, month: 12, day: 10))!
        XCTAssertEqual(RecordList.dayTitle(lastYear, now: base, calendar: calendar), "2025年12月10日 周三")
    }

    func testCopiedLineKeepsFullTimeAndDetail() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let date = calendar.date(from: DateComponents(year: 2026, month: 12, day: 12, hour: 16, minute: 17, second: 31))!
        XCTAssertEqual(Record(title: "拦下保护外的连接", detail: "保护外的软件尝试连接", kind: .blocked, date: date).line,
                       "2026-12-12 16:17:31  拦下保护外的连接 · 保护外的软件尝试连接")
        XCTAssertEqual(Record(title: "会话已停止", kind: .stop, date: date).line, "2026-12-12 16:17:31  会话已停止")
    }

    /// 网络变化一分钟就可能来一条，不能把重要的挤掉。
    func testNoiseNeverPushesOutImportantRecords() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        func entry(_ message: String, _ kind: RecordKind?, _ minute: Int) -> GuardSession.Entry { .init(message: message, kind: kind, date: start.addingTimeInterval(Double(minute) * 60)) }
        var entries = [entry("检查没有通过", nil, 1), entry("拦下了 Safari", .blocked, 0)]
        for minute in 2..<600 { entries = RecordList.trimmed([entry(NetworkEvent.interface.rawValue, .network, minute)] + entries) }
        XCTAssertEqual(entries.filter { $0.kind == .network }.count, 60)
        XCTAssertEqual(entries.first?.date, start.addingTimeInterval(599 * 60), "留的是最近的")
        XCTAssertEqual(entries.suffix(2).map(\.message), ["检查没有通过", "拦下了 Safari"])
        XCTAssertEqual(entries.map(\.id), entries.sorted { $0.date > $1.date }.map(\.id))
    }

    /// Wi-Fi 信号变来变去不记；真的换了网卡或地址才记。
    func testWiFiChatterIsCheckedButNotRecorded() {
        XCTAssertEqual(NetworkEvent.classify(["State:/Network/Interface/en0/AirPort"]), [.wifi])
        XCTAssertEqual(NetworkEvent.classify(["State:/Network/Interface/en0/AirPort", "State:/Network/Interface/en0/IPv4"]), [.wifi, .interface])
        XCTAssertEqual(NetworkEvent.allCases.filter { !$0.isRecorded }, [.wifi])
    }
}
