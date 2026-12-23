import AppKit
import GuardCore

/// 拦下的一个来源，说成人话：是谁、想干什么、怎么让它不再出现。
struct BlockedCaller: Equatable {
    enum Kind: Equatable { case browser, claude, tool, app, background, foreign, unknown, leftover }

    let hit: ControlStatus.Shield.Hit
    let kind: Kind
    /// “ego lite”“「终端」里的 claude”。
    let name: String
    private let app: String?

    init(_ hit: ControlStatus.Shield.Hit, browsers: Set<String> = Self.browsers, display: (String) -> String = Self.displayName) {
        self.hit = hit
        app = hit.app.map(display)
        switch hit.source {
        case .leftover: kind = .leftover; name = "旧连接剩下的包"
        case .foreign: kind = .foreign; name = "来历不明的连接"
        case .unknown: kind = .unknown; name = "没认出的软件"
        case .program:
            if let tool = hit.tool {
                kind = tool == "claude" ? .claude : app == nil ? .background : .tool
                name = app.map { "「\($0)」里的 \(tool)" } ?? tool
            } else {
                kind = hit.app.map { browsers.contains(($0 as NSString).lastPathComponent) } == true ? .browser : .app
                name = app ?? hit.program ?? "没认出的软件"
            }
        }
    }

    var title: String {
        switch kind {
        case .foreign: "拦下了一个来历不明的连接"
        case .unknown: "拦下了一个连接，没认出是谁"
        case .leftover: "拦下了旧连接剩下的包"
        default: "拦下了" + Self.spaced(name, after: false)
        }
    }

    /// 为什么拦、怎么办。labels 是网卡名对应的叫法，如 en0 是 Wi-Fi。
    func detail(_ labels: [String: String]) -> String {
        let target = "想从\(Self.spaced(Self.line(hit.interface, labels, code: false)))连 \(hit.sites.count == 1 ? hit.sites[0] : "Claude")，已拦住"
        let outside = "它不在保护里，\(target)。"
        switch kind {
        case .browser: return outside + "多半是开着 claude.ai 网页，或装了 Claude 插件。关掉网页、移除插件，就不会再出现。"
        case .claude: return outside + "退出它（编辑器插件就停用），改用 Claude Desktop 里的 Code，那里受保护。"
        case .tool: return outside + "不需要它连 Claude 的话，到「\(app ?? "")」里把它停掉。"
        case .app: return outside + "到它的设置里关掉和 Claude 有关的功能，或者退出它。"
        case .background: return outside + "它是后台程序，不属于哪个 App" + (hit.path.map { "，文件在 \($0)" } ?? "") + "。看看是谁装的，不需要就停掉。"
        case .foreign: return "有东西\(target)，但这台 Mac 上没有软件对得上。多半是虚拟机，或借这台 Mac 上网的设备，到那边关掉 Claude。用 ping 测 Claude 的网址也会这样。"
        case .unknown: return "有软件\(target)，但这次没查出是哪个。先看浏览器有没有开着 claude.ai、装着 Claude 插件，再看终端和编辑器里有没有 claude。"
        case .leftover: return "之前的连接断开时剩下的，不属于任何正在运行的软件。已拦住，不用管。"
        }
    }

    /// 给「点开看」用的一行：哪条线路、哪个网站、什么时候。
    func trace(_ labels: [String: String]) -> String {
        let sites = hit.sites.count > 1 ? hit.sites.prefix(3).joined(separator: "、") + " 等共用的地址" : hit.sites.first ?? "Claude"
        let when = hit.first.formatted(date: .omitted, time: .standard) + (hit.last.timeIntervalSince(hit.first) >= 1 ? " 到 " + hit.last.formatted(date: .omitted, time: .standard) : "")
        return "\(Self.line(hit.interface, labels, code: true)) → \(sites) · \(when)"
    }

    /// 英文名字两边空一格，中文的不空。
    static func spaced(_ text: String, after: Bool = true) -> String {
        (text.first?.isASCII == true ? " " : "") + text + (after && text.last?.isASCII == true ? " " : "")
    }

    static func line(_ interface: String?, _ labels: [String: String], code: Bool) -> String {
        guard let interface else { return "别的线路" }
        guard let label = labels[interface] ?? (interface.hasPrefix("utun") ? "VPN 或系统隧道" : nil) else { return interface }
        return code ? "\(label)（\(interface)）" : label
    }

    /// 首页要提的：半小时内出现过、需要用户处理的。更早的在「记录」里。
    static func recent(_ shield: ControlStatus.Shield?, now: Date) -> [BlockedCaller] {
        (shield?.caught ?? []).filter { $0.source != .leftover && now.timeIntervalSince($0.last) < 1800 }.sorted { $0.last > $1.last }
            .map { BlockedCaller($0) }
            .reduce(into: []) { list, item in if !list.contains(where: { $0.name == item.name }) { list.append(item) } }
    }

    /// 能打开网页的 App 都算浏览器。只比文件名：Safari 在系统里有好几个路径。
    static let browsers: Set<String> = Set(NSWorkspace.shared.urlsForApplications(toOpen: URL(string: "https://example.com")!).map(\.lastPathComponent))

    static func displayName(_ path: String) -> String {
        let name = FileManager.default.displayName(atPath: path)
        return name.hasSuffix(".app") ? String(name.dropLast(4)) : name
    }
}

/// 后台组件报来的一件事：怎么记，要不要弹通知。
struct DaemonNote: Equatable {
    let title: String
    let detail: String
    let kind: RecordKind
    let notify: Bool

    init(_ event: ControlStatus.Event, shield: ControlStatus.Shield?, labels: @autoclosure () -> [String: String]) {
        guard let hit = shield?.caught?.first(where: { $0.id == event.hit }) else {
            let record = RecordKind.daemon(event.kind, detail: event.detail)
            title = record.title; detail = event.detail; kind = record.kind
            notify = !["udp", "update", "leftover"].contains(event.kind)
            return
        }
        let caller = BlockedCaller(hit), harmless = caller.kind == .leftover
        title = caller.title
        // 不用处理的那种，把后台留下的线索也记上。
        detail = harmless ? "不用管。" + event.detail : caller.detail(labels())
        kind = harmless ? .progress : .blocked
        notify = !harmless
    }
}
