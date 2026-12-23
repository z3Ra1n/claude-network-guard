import Foundation
import XCTest
@testable import ClaudeNetworkGuard
@testable import GuardCore

/// 拦下保护外的连接时，要说得出是谁、为什么、怎么办；说不出就老实说没认出来。
final class BlockTraceTests: XCTestCase {
    private typealias Block = ServiceShield.Block
    private let main = AddressBlock("160.79.104.0/23")!, cdn = AddressBlock("34.36.57.103")!, v6 = AddressBlock("2607:6bc0::/48")!
    private let start = Date(timeIntervalSince1970: 1_000_000)

    private func pfctl(_ rules: String) throws -> Int32 {
        let process = Process(), input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
        process.arguments = ["-n", "-f", "-"]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        input.fileHandleForWriting.write(Data(rules.utf8))
        try input.fileHandleForWriting.close()
        process.waitUntilExit()
        return process.terminationStatus
    }

    // MARK: 规则

    /// 分开计数不能改变拦什么：原来的每一条都原样还在，多出来的每一条都只是它的一部分，动作也都是丢弃。
    func testTracedRulesBlockExactlyWhatPlainRulesBlock() throws {
        for (interface, address) in [("en7", ""), ("en0", "172.20.10.4"), ("utun4", ""), (nil, "")] as [(String?, String)] {
            for anywhere in [false, true] {
                func rules(_ traced: Bool) -> [String] {
                    ServiceShield.rules(interface: interface, address: address, networks: [main, cdn, v6], canaryAnywhere: anywhere, traced: traced)
                        .split(separator: "\n").map(String.init)
                }
                func body(_ line: String) -> String { String(line[..<line.range(of: " label ")!.lowerBound]) }
                let plain = rules(false).map(body), traced = rules(true).map(body)
                XCTAssertEqual(try pfctl(rules(true).joined(separator: "\n") + "\n"), 0)
                XCTAssertEqual(try pfctl(rules(false).joined(separator: "\n") + "\n"), 0)
                let extra = traced.filter { !plain.contains($0) }
                XCTAssertEqual(traced.filter(plain.contains), plain, "原来的规则一条不少，顺序不变")
                XCTAssertEqual(extra.count, (plain.count - 1) * 2)
                for line in extra {
                    XCTAssertTrue(line.hasPrefix("block drop out quick"), line)
                    XCTAssertTrue(plain.contains(line.replacingOccurrences(of: " proto tcp", with: "").replacingOccurrences(of: " flags S/SA", with: "")), line)
                }
            }
        }
    }

    func testCountersKeepKindAndNetwork() {
        let labels = """
        angcanary 10 2 60 0 0 0 0
        angservice:new:160.79.104.0/23 9 3 120 0 0 0 0
        angservice:old:160.79.104.0/23 9 1 40 0 0 0 0
        angservice:old:160.79.104.0/23 9 1 40 0 0 0 0
        angservice:other:2607:6bc0::/48 9 5 40 0 0 0 0
        angservice 9 4 120 0 0 0 0
        """
        XCTAssertEqual(ServiceShield.blocks(in: labels), [Block(kind: .new, network: main): 3, Block(kind: .old, network: main): 2,
                                                          Block(kind: .other, network: v6): 5, Block(kind: nil, network: nil): 4])
        XCTAssertEqual(ServiceShield.packets(in: labels, label: ServiceShield.canaryLabel), 2)
        XCTAssertEqual(ServiceShield.blocks(in: ""), [:])
        let names = ["claude.ai": Set([AddressBlock("160.79.104.10")!]), "api.anthropic.com": Set([AddressBlock("160.79.104.10")!]), "downloads.claude.ai": Set([cdn])]
        XCTAssertEqual(ServiceShield.sites(in: main, names: names), ["claude.ai", "api.anthropic.com"])
        XCTAssertEqual(ServiceShield.sites(in: cdn, names: names), ["downloads.claude.ai"])
        XCTAssertEqual(ServiceShield.sites(in: nil, names: names), [])
    }

    // MARK: 认人

    private func flow(_ id: UInt64, _ remote: String = "160.79.104.10", udp: Bool = false, on interface: String? = "en0", pid: pid_t = 100, owner: pid_t? = nil,
                      state: String = "SynSent", name: String = "x") -> ServiceFlow {
        ServiceFlow(id: id, udp: udp, remote: AddressBlock(remote)!, interface: interface, pid: pid, owner: owner, state: state, name: name)
    }

    func testFlowLines() {
        XCTAssertEqual(ServiceFlow("flow\t7\ttcp\t160.79.104.10\t443\ten0\t100\t0\tSynSent\tego Helper (Aperitif)"),
                       flow(7, name: "ego Helper (Aperitif)"))
        XCTAssertEqual(ServiceFlow("flow\t8\tudp\t2607:6bc0::10\t443\t-\t100\t55\t-\tx")?.owner, 55)
        XCTAssertNil(ServiceFlow("flow\t8\tudp\t2607:6bc0::10\t443\t-\t100\t55\t-\tx")?.interface)
        for bad in ["", "ready", "gone\t7", "flow\t7\ttcp\tnope\t443\ten0\t100\t0\tSynSent\tx", "flow\t7\ticmp\t1.1.1.1\t0\ten0\t100\t0\t-\tx", "flow\tx\ttcp\t1.1.1.1\t0\ten0\t100\t0\t-\tx"] {
            XCTAssertNil(ServiceFlow(bad), bad)
        }
    }

    func testCallerIsTheAppPeopleKnow() {
        let paths: [pid_t: String] = [
            1: "/sbin/launchd",
            10: "/Applications/ego lite.app/Contents/Frameworks/ego Framework.framework/Versions/1/Helpers/ego Helper.app/Contents/MacOS/ego Helper",
            20: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            21: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
            30: "/Users/me/.local/share/claude/versions/2.1.335", 31: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            40: "/opt/homebrew/bin/node", 41: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            50: "/Applications/Xcode.app/Contents/Developer/usr/bin/git", 60: "/usr/local/bin/syncer", 70: "/usr/libexec/nsurlsessiond"
        ]
        let hosts: [pid_t: pid_t] = [10: 10, 20: 21, 30: 31, 40: 41, 50: 31, 60: 60, 70: 70]
        func who(_ pid: pid_t, _ name: String, owner: pid_t? = nil, arguments: [String] = []) -> ServiceCaller {
            ServiceCaller.identify(flow(1, pid: pid, owner: owner, name: name), path: { paths[$0] }, responsible: { hosts[$0] }, arguments: { _ in arguments })
        }
        XCTAssertEqual(who(10, "ego Helper"), .init(app: "/Applications/ego lite.app"))
        XCTAssertEqual(who(10, "ego Helper").name, "ego lite")
        XCTAssertEqual(who(20, "com.apple.WebKit.Networking").name, "Safari", "系统的网络进程算到它服务的 App 头上")
        XCTAssertEqual(who(30, "2.1.335").name, "Terminal 里的 claude", "官方安装的 claude 以版本号当文件名")
        XCTAssertEqual(who(40, "node", arguments: ["node", "/opt/homebrew/bin/claude"]).name, "Visual Studio Code 里的 claude")
        XCTAssertEqual(who(40, "node", arguments: ["node", "server.js"]).name, "Visual Studio Code 里的 node")
        XCTAssertEqual(who(50, "git").name, "Terminal 里的 git", "Xcode 自带的命令不能说成 Xcode")
        XCTAssertEqual(who(60, "syncer"), .init(tool: "syncer", path: "/usr/local/bin/syncer"))
        XCTAssertEqual(who(70, "nsurlsessiond", owner: 21).name, "Safari", "系统代办的下载算到委托它的 App 头上")
        XCTAssertEqual(who(99, "curl").name, "curl", "程序已经退出，至少还有名字")
    }

    // MARK: 对上是谁

    private func table(_ flows: [(ServiceFlow, inside: Bool, closed: TimeInterval?)]) -> FlowTable {
        var table = FlowTable()
        for item in flows {
            table.note(item.0) { (ServiceCaller(tool: $0.name), item.inside) }
            if let closed = item.closed { table.close(item.0.id, at: start.addingTimeInterval(closed)) }
        }
        return table
    }

    /// 第 0 秒开始看，第 10 秒读到计数增长，之后每秒对一次，直到有结论。
    private func settle(_ kind: Block.Kind?, _ network: AddressBlock?, _ flows: [(ServiceFlow, inside: Bool, closed: TimeInterval?)], live: Bool = true, covers: Bool = true,
                        open: String? = "en7") -> (after: TimeInterval, found: [BlockTracker.Finding]) {
        var tracker = BlockTracker(at: start)
        let block = Block(kind: kind, network: network), table = table(flows)
        XCTAssertEqual(tracker.count([block: 5], interface: "en0", at: start.addingTimeInterval(9)), 5)
        XCTAssertEqual(tracker.count([block: 7], interface: "en0", at: start.addingTimeInterval(10)), 2)
        for second in stride(from: 10.0, through: 20, by: 1) {
            let found = tracker.settle(table, live: live, covers: { _ in covers }, except: open, at: start.addingTimeInterval(second))
            if !found.isEmpty { XCTAssertFalse(tracker.waiting); return (second - 9, found) }
        }
        return (99, [])
    }

    func testNamesTheProgramBehindABlockedPacket() {
        let found = settle(.new, main, [(flow(1, name: "ego"), false, nil), (flow(2, name: "ego"), false, nil), (flow(3, "34.36.57.103", name: "other"), false, nil)]).found
        XCTAssertEqual(found.map(\.caller?.name), ["ego"], "同一个软件只说一次，连别处的不算")
        XCTAssertEqual(found.first?.source, .program)
        XCTAssertEqual(found.first?.packets, 7)
        XCTAssertEqual(settle(.new, main, [(flow(1, name: "curl"), false, 9.5)]).found.first?.caller?.name, "curl", "一闪而过的也认得出")
        XCTAssertEqual(settle(nil, nil, [(flow(1, name: "ego"), false, nil)]).found.first?.caller?.name, "ego", "不分开计数的旧式规则也能对")
    }

    func testDoesNotBlameTheInnocent() {
        XCTAssertEqual(settle(.new, main, [(flow(1, name: "claude"), true, nil)]).found.first?.source, .foreign, "受保护的程序不算")
        XCTAssertEqual(settle(.new, main, [(flow(1, on: "en7", name: "relay"), false, nil)]).found.first?.source, .foreign, "走认可线路的本来就放行")
        XCTAssertEqual(settle(.new, main, [(flow(1, udp: true, name: "quic"), false, nil)]).found.first?.source, .foreign, "拦的是 TCP，UDP 的不算")
        XCTAssertEqual(settle(.other, main, [(flow(1, udp: true, name: "quic"), false, nil)]).found.first?.caller?.name, "quic")
        XCTAssertEqual(settle(.new, main, [(flow(1, name: "early"), false, -1)]).found.first?.source, .foreign, "上次读数之前就关掉的不算")
        // 新旧连接都在：想新开连接的才是这次拦到的。
        let both: [(ServiceFlow, inside: Bool, closed: TimeInterval?)] = [(flow(1, state: "Established", name: "idle"), false, nil), (flow(2, state: "SynSent", name: "knocking"), false, nil)]
        XCTAssertEqual(settle(.new, main, both).found.map(\.caller?.name), ["knocking"])
        XCTAssertEqual(settle(.old, main, both).found.map(\.caller?.name), ["idle"])
    }

    /// 找不到主人时，只有一直看着，才能说“没有软件对得上”。
    func testUnclaimedPacketsAreDescribedHonestly() {
        let leftover = settle(.old, main, [(flow(1, on: "en7", name: "guardrelay"), true, 4), (flow(2, on: "en7", name: "node"), true, 7)])
        XCTAssertEqual(leftover.found.first?.source, .leftover)
        XCTAssertEqual(leftover.found.first?.last?.caller.name, "node", "留下最近断开的是谁")
        XCTAssertGreaterThanOrEqual(leftover.after, 3, "先等几秒，别急着下结论")
        XCTAssertLessThanOrEqual(leftover.after, 4)
        XCTAssertEqual(settle(.new, main, []).found.first?.source, .foreign)
        XCTAssertEqual(settle(.other, main, []).found.first?.source, .foreign)
        XCTAssertEqual(settle(.old, main, [], covers: false).found.first?.source, .unknown, "不是一直看着，就不能说没有")
        XCTAssertEqual(settle(.old, main, [], live: false).found.first?.source, .unknown)
        XCTAssertEqual(settle(nil, nil, []).found.first?.source, .unknown)
        XCTAssertEqual(settle(.new, main, []).found.first?.interface, "en0", "没认出时写当时的默认网卡")
    }

    func testReloadingRulesOnlyRestartsTheCounters() {
        var tracker = BlockTracker(at: start)
        let block = Block(kind: .new, network: main)
        XCTAssertEqual(tracker.count([block: 5], interface: "en0", at: start.addingTimeInterval(1)), 5)
        tracker.reload(at: start.addingTimeInterval(1.5))
        XCTAssertTrue(tracker.waiting, "还没查清的接着查")
        XCTAssertEqual(tracker.count([block: 2], interface: "en0", at: start.addingTimeInterval(2)), 2, "归零后重新数，不会漏也不会算成负数")
        XCTAssertEqual(tracker.count([block: 2], interface: "en0", at: start.addingTimeInterval(3)), 0)
    }

    /// 用刚编译出来的 guardflows 真跑一遍：看得到自己的测试连接，认得出一闪而过的命令，不报别处的连接。
    func testRealHelperSeesShortConnections() throws {
        let helper = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("guardflows").path
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: helper), "没有编译 guardflows")
        let watch = try XCTUnwrap(FlowWatch(gid: 1, owner: getuid(), helper: helper))
        defer { watch.stop() }
        watch.ask([AddressBlock("203.0.113.0/24")!])
        watch.waitUntilReady(3)
        try XCTSkipUnless(watch.alive, "这台 Mac 没有这个系统接口")
        XCTAssertFalse(watch.working, "没看到自己的测试连接之前不算数")
        func wait(_ seconds: Double, _ done: () -> Bool) -> Bool {
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { if done() { return true }; usleep(50_000) }
            return done()
        }
        XCTAssertTrue(wait(6) { watch.prove(); usleep(300_000); return watch.working }, "开着时、关掉后都要看得到")
        XCTAssertTrue(watch.covers(Date()))
        XCTAssertFalse(watch.covers(Date().addingTimeInterval(-60)), "开始看之前的事说不清")
        for target in ["203.0.113.40", "198.51.100.40"] {
            let nc = Process()
            nc.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
            nc.arguments = ["-G", "1", "-w", "1", target, "443"]
            nc.standardOutput = FileHandle.nullDevice; nc.standardError = FileHandle.nullDevice; nc.standardInput = FileHandle.nullDevice
            try nc.run()
        }
        XCTAssertTrue(wait(5) { watch.table.entries.values.contains { $0.caller.tool == "nc" && $0.closedAt != nil } })
        XCTAssertEqual(Set(watch.table.entries.values.map(\.flow.remote.description)), ["203.0.113.40"], "连往别处的一概不报")
        XCTAssertTrue(watch.alive)
        watch.stop()
        XCTAssertTrue(wait(2) { !watch.alive })
        watch.ask([])  // 停了以后再问，什么都不会发生
    }

    /// 退路：只看这个用户自己的程序。认得出人，但说不了“没有软件对得上”。
    func testLimitedHelperNamesButNeverClaimsNobody() throws {
        let helper = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("guardflows").path
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: helper), "没有编译 guardflows")
        let watch = try XCTUnwrap(FlowWatch(gid: 1, owner: getuid(), limited: true, helper: helper))
        defer { watch.stop() }
        watch.ask([main])
        watch.waitUntilReady(3)
        try XCTSkipUnless(watch.alive, "这台 Mac 没有这个系统接口")
        let end = Date().addingTimeInterval(6)
        while Date() < end, !watch.working { watch.prove(); usleep(300_000) }
        XCTAssertTrue(watch.working)
        XCTAssertFalse(watch.complete, "只看得到自己的，不能写成已验证可用")
        XCTAssertFalse(watch.failed)
        XCTAssertFalse(watch.covers(Date()))
    }

    /// 测试连接要开着时和关掉后都看到才算数：只看得到一半，挂着重试的或一闪而过的就会漏认。
    func testHalfSightedHelperDoesNotCountAsWorking() throws {
        var watches: [(states: String, watch: FlowWatch)] = []
        defer { watches.forEach { $0.watch.stop() } }
        for states in ["Closed", "SynSent", "SynSent Closed"] {
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
            let path = folder.appendingPathComponent("helper").path
            try """
            #!/bin/sh
            seen="\(folder.path)/pid"
            if [ "$1" = knock ]; then echo $$ > "$seen"; exec /bin/sleep 1; fi
            echo ready
            while read -r line; do
                [ -s "$seen" ] || continue
                for state in \(states); do printf 'flow\\t1\\ttcp\\t192.0.2.1\\t9\\ten0\\t%s\\t0\\t%s\\tguardflows\\n' "$(cat "$seen")" "$state"; done
            done
            """.write(toFile: path, atomically: true, encoding: .utf8)
            chmod(path, 0o755)
            let watch = try XCTUnwrap(FlowWatch(gid: 1, owner: getuid(), helper: path))
            watch.ask([main])
            watch.waitUntilReady(3)
            watches.append((states, watch))
        }
        let end = Date().addingTimeInterval(8)
        while Date() < end, !(watches[2].watch.working && watches[0].watch.failed && watches[1].watch.failed) {
            watches.forEach { $0.watch.prove() }
            usleep(200_000)
        }
        XCTAssertTrue(watches[2].watch.working, "两样都看到了")
        for (states, watch) in watches.dropLast() {
            XCTAssertTrue(watch.alive)
            XCTAssertFalse(watch.working, "只看到 \(states)")
            XCTAssertFalse(watch.covers(Date()), "只看到 \(states)")
        }
    }

    /// 小程序坏了、卡住了或看不全时，后台不能跟着卡住，也不能以为一切正常。
    func testBrokenHelperNeitherBlocksNorCountsAsWorking() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        func helper(_ body: String) throws -> String {
            let path = folder.appendingPathComponent(UUID().uuidString).path
            try "#!/bin/sh\n[ \"$1\" = knock ] && exec /bin/sleep 1\n\(body)\n".write(toFile: path, atomically: true, encoding: .utf8)
            chmod(path, 0o755)
            return path
        }
        // 报“准备好了”，却什么也看不到，也不读输入。
        let deaf = try XCTUnwrap(FlowWatch(gid: 1, owner: getuid(), helper: helper("echo ready; exec /bin/sleep 30")))
        deaf.waitUntilReady(3)
        for _ in 0..<14 where !deaf.failed { deaf.prove(); usleep(300_000) }
        XCTAssertTrue(deaf.alive)
        XCTAssertFalse(deaf.working)
        XCTAssertFalse(deaf.covers(Date()))
        XCTAssertTrue(deaf.failed, "敲了三次都没看到，就换退路")
        let many = (0..<256).map { AddressBlock("203.0.\($0).113")! }, begin = Date()
        for _ in 0..<200 { deaf.ask(many) }
        XCTAssertLessThan(Date().timeIntervalSince(begin), 1, "写不进去就放弃，不等它")
        usleep(300_000)
        XCTAssertFalse(deaf.alive, "卡住的就结束掉，过一会儿重开")
        // 一开就退出，或者根本没有。
        let gone = try XCTUnwrap(FlowWatch(gid: 1, owner: getuid(), helper: helper("exit 69")))
        gone.waitUntilReady(0.5)
        usleep(200_000)
        gone.ask(many); gone.prove()
        XCTAssertFalse(gone.alive || gone.working)
        gone.stop()
        XCTAssertNil(FlowWatch(gid: 1, owner: getuid(), helper: folder.appendingPathComponent("none").path))
    }

    // MARK: 说给人听

    private func hit(_ source: ControlStatus.Shield.Hit.Source, app: String? = nil, tool: String? = nil, path: String? = nil, on interface: String? = "en0",
                     sites: [String] = ["claude.ai", "claude.com"], at date: Date = Date()) -> ControlStatus.Shield.Hit {
        .init(source, caller: source == .program ? .init(app: app, tool: tool, path: path) : nil, interface: interface, sites: sites, at: date)
    }

    private func caller(_ hit: ControlStatus.Shield.Hit) -> BlockedCaller {
        BlockedCaller(hit, browsers: ["ego lite.app", "Safari.app"], display: { ServiceCaller.appName($0) == "Terminal" ? "终端" : ServiceCaller.appName($0) })
    }

    func testEverySourceSaysWhoAndWhatToDo() {
        let labels = ["en0": "Wi-Fi"]
        let ego = caller(hit(.program, app: "/Applications/ego lite.app"))
        XCTAssertEqual(ego.kind, .browser)
        XCTAssertEqual(ego.title, "拦下了 ego lite")
        XCTAssertTrue(ego.detail(labels).hasPrefix("它不在保护里，想从 Wi-Fi 连 Claude，已拦住。"))
        XCTAssertTrue(ego.detail(labels).contains("插件"))
        let claude = caller(hit(.program, app: "/System/Applications/Utilities/Terminal.app", tool: "claude"))
        XCTAssertEqual(claude.title, "拦下了「终端」里的 claude")
        XCTAssertTrue(claude.detail(labels).contains("Claude Desktop 里的 Code"))
        XCTAssertTrue(caller(hit(.program, app: "/System/Applications/Utilities/Terminal.app", tool: "node")).detail(labels).contains("到「终端」里把它停掉"))
        XCTAssertEqual(caller(hit(.program, app: "/Applications/Cursor.app")).kind, .app)
        XCTAssertTrue(caller(hit(.program, tool: "syncer", path: "/usr/local/bin/syncer")).detail(labels).contains("/usr/local/bin/syncer"))
        XCTAssertTrue(caller(hit(.foreign)).detail(labels).contains("虚拟机"))
        XCTAssertTrue(caller(hit(.unknown)).detail(labels).contains("没查出是哪个"))
        XCTAssertTrue(caller(hit(.leftover)).detail(labels).contains("不用管"))
        // 只有一个网站用的地址，说得出是哪个；几个网站共用的，不假装知道。
        XCTAssertTrue(caller(hit(.program, app: "/Applications/Cursor.app", sites: ["downloads.claude.ai"])).detail(labels).contains("连 downloads.claude.ai"))
        XCTAssertTrue(ego.trace(labels).contains("Wi-Fi（en0） → claude.ai、claude.com 等共用的地址"))
        XCTAssertTrue(caller(hit(.program, app: "/A.app", on: "utun9")).trace([:]).contains("VPN 或系统隧道（utun9）"))
        XCTAssertTrue(caller(hit(.program, app: "/A.app", on: nil)).detail([:]).contains("想从别的线路连 Claude"))
        XCTAssertEqual(caller(hit(.program, app: "/Applications/微信.app")).title, "拦下了微信")
    }

    func testHomeOnlyMentionsWhatNeedsAttention() {
        let now = Date()
        var shield = ControlStatus.Shield()
        shield.verified = true
        shield.blockedPackets = 1
        shield.note(hit(.leftover, at: now))
        XCTAssertEqual(BlockedCaller.recent(shield, now: now), [])
        XCTAssertNil(HealthOverview.others(shield, app: "Claude", labels: [:], now: now), "收尾包不让首页变黄")
        XCTAssertEqual(Reminder.whileRunning(shield: shield, closedOutsideAt: nil, mode: .usb, around: .init(), now: now), [])
        shield.note(hit(.program, app: "/Applications/ego lite.app", at: now.addingTimeInterval(-60)))
        shield.note(hit(.program, app: "/Applications/ego lite.app", on: "utun4", at: now))
        XCTAssertEqual(BlockedCaller.recent(shield, now: now).map(\.name), ["ego lite"], "同一个软件走两条线路，只提一次")
        let reminder = Reminder.whileRunning(shield: shield, closedOutsideAt: nil, mode: .usb, around: .init(), now: now)
        XCTAssertEqual(reminder.map(\.title), ["拦下了 ego lite"])
        XCTAssertTrue(reminder[0].expanded, "怎么办直接写出来，不用点开")
        let open = Surroundings(otherClaude: 1)
        XCTAssertEqual(Reminder.whileRunning(shield: shield, closedOutsideAt: nil, mode: .usb, around: open, now: now).last?.id, "terminal")
        shield.note(hit(.program, app: "/System/Applications/Utilities/Terminal.app", tool: "claude", at: now))
        XCTAssertFalse(Reminder.whileRunning(shield: shield, closedOutsideAt: nil, mode: .usb, around: open, now: now).contains { $0.id == "terminal" }, "拦下时已经说了，不重复")
        XCTAssertEqual(BlockedCaller.recent(shield, now: now.addingTimeInterval(1801)), [], "半小时没再出现就不提了")
        XCTAssertNil(HealthOverview.others(shield, app: "Claude", labels: [:], now: now.addingTimeInterval(1801)))
    }

    func testDaemonEventsBecomeReadableNotes() {
        var shield = ControlStatus.Shield()
        let program = hit(.program, app: "/Applications/Cursor.app"), leftover = hit(.leftover)
        shield.note(program); shield.note(leftover)
        let named = DaemonNote(.init(kind: "shield", detail: "原话", hit: program.id), shield: shield, labels: ["en0": "Wi-Fi"])
        XCTAssertEqual(named.title, "拦下了 Cursor")
        XCTAssertEqual(named.kind, .blocked)
        XCTAssertTrue(named.notify)
        XCTAssertTrue(named.detail.contains("退出它"))
        let harmless = DaemonNote(.init(kind: "leftover", detail: "旧连接……最近断开的是 guardrelay，3 秒前", hit: leftover.id), shield: shield, labels: [:])
        XCTAssertEqual(harmless.kind, .progress, "只在「全部」里看得到")
        XCTAssertFalse(harmless.notify, "不弹通知")
        XCTAssertTrue(harmless.detail.contains("guardrelay"), "留下线索")
        // 对不上明细时退回原话。
        XCTAssertEqual(DaemonNote(.init(kind: "shield", detail: "原话", hit: "gone"), shield: shield, labels: [:]).title, "拦下保护外的连接")
        XCTAssertFalse(DaemonNote(.init(kind: "leftover", detail: "x"), shield: nil, labels: [:]).notify)
        XCTAssertFalse(DaemonNote(.init(kind: "udp", detail: "x"), shield: nil, labels: [:]).notify)
        XCTAssertFalse(DaemonNote(.init(kind: "update", detail: "x"), shield: nil, labels: [:]).notify)
        XCTAssertTrue(DaemonNote(.init(kind: "exit", detail: "x"), shield: nil, labels: [:]).notify)
    }

    /// 新界面读旧后台的状态：里面的 hits、programs 是老格式，不能因此读不出来。
    func testStatusFromPreviousDaemonStillDecodes() throws {
        var status = ControlStatus()
        status.shield = .init()
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(status)) as! [String: Any]
        var shield = object["shield"] as! [String: Any]
        shield["programs"] = ["ego"]
        shield["hits"] = [["program": "ego", "interface": "en0", "first": 0, "last": 1]]
        object["shield"] = shield
        object["events"] = [["id": UUID().uuidString, "date": 0, "kind": "shield", "detail": "x"]]
        let decoded = try JSONDecoder().decode(ControlStatus.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(decoded.shield?.caught)
        XCTAssertNil(decoded.shield?.traced)
        XCTAssertNil(decoded.events.first?.hit)
    }
}
