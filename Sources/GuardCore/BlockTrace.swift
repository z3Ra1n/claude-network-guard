import Foundation

/// 连往 Claude 地址的一条连接：guardflows 报来的一行。
public struct ServiceFlow: Equatable, Sendable {
    public let id: UInt64
    public let udp: Bool
    public let remote: AddressBlock
    public let interface: String?
    public let pid: pid_t
    /// 系统服务替别的程序连接时，是那个程序。
    public let owner: pid_t?
    public let state: String
    public let name: String

    public init(id: UInt64, udp: Bool, remote: AddressBlock, interface: String?, pid: pid_t, owner: pid_t? = nil, state: String = "-", name: String) {
        self.id = id; self.udp = udp; self.remote = remote; self.interface = interface
        self.pid = pid; self.owner = owner; self.state = state; self.name = name
    }

    public init?(_ line: String) {
        let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard fields.count == 10, fields[0] == "flow", let id = UInt64(fields[1]), ["tcp", "udp"].contains(fields[2]),
              let remote = AddressBlock(fields[3]), let pid = pid_t(fields[6]), let owner = pid_t(fields[7]) else { return nil }
        self.init(id: id, udp: fields[2] == "udp", remote: remote, interface: fields[5] == "-" ? nil : fields[5], pid: pid,
                  owner: owner > 0 && owner != pid ? owner : nil, state: fields[8], name: fields[9])
    }

    /// 还没连上，或者已经关了（关了就看不出连上过没有）。
    var pending: Bool { state == "SynSent" || state == "Closed" }
}

/// 连接背后的软件：哪个 App；不是 App 自己连的，还有是里面的哪个命令。
public struct ServiceCaller: Hashable, Sendable {
    /// 最外层那个 .app 的路径。
    public var app: String?
    /// 命令行工具或后台程序的名字。
    public var tool: String?
    /// 这个工具的路径。
    public var path: String?

    public init(app: String? = nil, tool: String? = nil, path: String? = nil) { self.app = app; self.tool = tool; self.path = path }

    public static func appName(_ path: String) -> String { ((path as NSString).lastPathComponent as NSString).deletingPathExtension }

    public var name: String {
        guard let tool else { return app.map(Self.appName) ?? "?" }
        return app.map { "\(Self.appName($0)) 里的 \(tool)" } ?? tool
    }

    /// 从进程认出软件。辅助进程算到它所在的 App 头上，系统代办的算到委托它的 App 头上。
    public static func identify(_ flow: ServiceFlow, path: (pid_t) -> String? = { ProcessAudit.path(of: $0) },
                                responsible: (pid_t) -> pid_t? = { ProcessAudit.responsible(for: $0) },
                                arguments: (pid_t) -> [String] = { ProcessAudit.arguments(of: $0) }) -> ServiceCaller {
        let file = path(flow.pid), own = file.flatMap(bundle)
        var host: String?
        for other in [flow.owner, responsible(flow.pid)] {
            if let other, other > 1, other != flow.pid, host == nil { host = path(other).flatMap(bundle) }
        }
        let system = file.map { $0.contains("/System/Library/") || $0.hasPrefix("/usr/libexec/") || $0.hasPrefix("/usr/sbin/") } ?? false
        if let host, system { return .init(app: host) }
        if let own { return .init(app: own) }
        return .init(app: host, tool: isClaude(flow, file: file, arguments: arguments) ? "claude" : flow.name, path: file)
    }

    private static func bundle(_ path: String) -> String? {
        // Xcode 自带的 git、python3 之类虽然装在 .app 里，却不是那个 App 在连。
        guard !path.contains("/Contents/Developer/"), !path.contains("/Python.framework/"), let range = path.range(of: ".app/") else { return nil }
        return path[..<range.lowerBound] + ".app"
    }

    /// 命令行里的 claude：官方安装的程序文件以版本号命名，npm 装的则由 node 运行。
    private static func isClaude(_ flow: ServiceFlow, file: String?, arguments: (pid_t) -> [String]) -> Bool {
        if flow.name == "claude" || file?.contains("/claude/versions/") == true { return true }
        return ["node", "bun"].contains(flow.name) && arguments(flow.pid).prefix(3).contains { $0 == "claude" || $0.hasSuffix("/claude") || $0.contains("/claude-code/") }
    }
}

/// 最近连过 Claude 地址的连接。防火墙只说“拦到了一个包”，是谁发的要到这里来对。
public struct FlowTable: Sendable {
    public struct Entry: Equatable, Sendable {
        public var flow: ServiceFlow
        public let caller: ServiceCaller
        /// 受保护的程序，或 Guard 自己的转发器。
        public let inside: Bool
        public var closedAt: Date?
    }

    public private(set) var entries: [UInt64: Entry] = [:]
    public init() {}

    /// 同一条连接会重报：只更新状态，是谁沿用第一次认出来的（程序这时可能已经退出）。
    public mutating func note(_ flow: ServiceFlow, identify: (ServiceFlow) -> (caller: ServiceCaller, inside: Bool)) {
        if entries[flow.id] != nil { entries[flow.id]?.flow = flow; return }
        guard entries.count < 2000 else { return }
        let found = identify(flow)
        entries[flow.id] = Entry(flow: flow, caller: found.caller, inside: found.inside)
    }

    public mutating func close(_ id: UInt64, at date: Date) {
        entries[id]?.closedAt = date
        entries = entries.filter { $0.value.closedAt.map { date.timeIntervalSince($0) < 90 } ?? true }
    }

    /// 可能发出这个包的保护外的连接。since 之前就关掉的不算；走 open 这块网卡的本来就放行，也不算。
    public func suspects(for block: ServiceShield.Block, except open: String?, since: Date) -> [Entry] {
        let fitting = entries.values.filter { entry in
            !entry.inside && (open == nil || entry.flow.interface != open) && block.network?.contains(entry.flow.remote) != false
                && (block.kind == nil || (block.kind == .other) == entry.flow.udp) && entry.closedAt.map { $0 >= since } != false
        }
        // 同一段地址上新旧连接都有时，只算和这个包对得上的那种。
        let exact = fitting.filter { block.kind == .new ? $0.flow.pending : block.kind == .old ? !$0.flow.pending : true }
        return (exact.isEmpty ? fitting : exact).sorted { $0.flow.id < $1.flow.id }
    }

    /// 最近断开的一条，用来说明收尾包可能是谁留下的。
    public func lastClosed(in block: ServiceShield.Block) -> Entry? {
        entries.values.filter { $0.closedAt != nil && block.network?.contains($0.flow.remote) != false }.max { $0.closedAt! < $1.closedAt! }
    }
}

/// 从规则计数的增长和连接表，推出每次拦下的是谁。
public struct BlockTracker: Sendable {
    public struct Finding: Equatable, Sendable {
        public let source: ControlStatus.Shield.Hit.Source
        public let caller: ServiceCaller?
        public let block: ServiceShield.Block
        public let interface: String?
        public let packets: UInt64
        public let date: Date
        /// 没对上时，最近断开的那条连接（受保护的也算），留作线索。
        public let last: FlowTable.Entry?
    }

    /// 拦到了、还在查是谁的包。since 是上一次读计数的时间，包是在它之后发的。
    private struct Catch: Sendable { let block: ServiceShield.Block; let since: Date; let date: Date; let interface: String?; var packets: UInt64 }
    private var counts: [ServiceShield.Block: UInt64] = [:]
    private var readAt: Date
    private var catches: [Catch] = []

    public init(at date: Date = Date()) { readAt = date }

    /// 规则重新装载，计数从零开始。还没查清的接着查。
    public mutating func reload(at date: Date) { counts = [:]; readAt = date }

    /// 读到新的计数；返回这次新拦下多少包。
    public mutating func count(_ next: [ServiceShield.Block: UInt64], interface: @autoclosure () -> String?, at now: Date) -> UInt64 {
        var total: UInt64 = 0
        for (block, packets) in next where packets > counts[block] ?? 0 {
            let fresh = packets - (counts[block] ?? 0)
            total += fresh
            if let index = catches.firstIndex(where: { $0.block == block }) { catches[index].packets += fresh }
            else { catches.append(Catch(block: block, since: readAt, date: now, interface: interface(), packets: fresh)) }
        }
        counts = next
        readAt = now
        return total
    }

    public var waiting: Bool { !catches.isEmpty }

    /// 给拦下的包找主人，找不到就等几秒再下结论。live：table 来自一直开着的 guardflows，而不是临时翻出来的。
    /// covers：从那时起的连接是不是都看得到。只有看得到，才能说“没有软件对得上”；否则老实说没认出来。
    public mutating func settle(_ table: FlowTable, live: Bool, covers: (Date) -> Bool, except open: String?, at now: Date) -> [Finding] {
        var found: [Finding] = []
        catches = catches.filter { item in
            func finding(_ source: ControlStatus.Shield.Hit.Source, _ entry: FlowTable.Entry? = nil, last: FlowTable.Entry? = nil) -> Finding {
                Finding(source: source, caller: entry?.caller, block: item.block, interface: entry?.flow.interface ?? item.interface, packets: item.packets, date: item.date, last: last)
            }
            let suspects = table.suspects(for: item.block, except: open, since: item.since)
            var told: Set<ServiceCaller> = []
            for entry in suspects where told.insert(entry.caller).inserted { found.append(finding(.program, entry)) }
            guard suspects.isEmpty else { return false }
            guard now.timeIntervalSince(item.date) >= (live ? 2.5 : 5) else { return true }
            guard live, covers(item.since), let kind = item.block.kind else { found.append(finding(.unknown)); return false }
            found.append(finding(kind == .old ? .leftover : .foreign, last: table.lastClosed(in: item.block)))
            return false
        }
        return found
    }
}
