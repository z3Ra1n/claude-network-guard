import BoundTransport
import Foundation
import GuardCore

/// 启动前对所选线路的一次检查。通过后由用户去网站核对，再决定认可不认可这个 IP。
struct LineCheck: Equatable, Sendable {
    static let lifetime: TimeInterval = 600

    let mode: NativeProtectionMode
    let date: Date
    var address: String?
    var country: String?
    /// 没有通过的原因；nil 表示 Guard 自己的检查都通过。
    var problem: String?
    /// 采样看到的全部出口（含 address）。手机运营商常同时用几个出口，按连接轮换。
    var addresses: [String] = []
    /// 这组出口共同的运营商（ASN · 名称）。
    var carrier: String?
    var asn: String?

    /// 认可时要放行的那一组。
    var group: [String] { addresses.isEmpty ? [address].compactMap { $0 } : addresses }
    func contains(_ value: String?) -> Bool { value.map(group.contains) ?? false }

    func usable(for mode: NativeProtectionMode, now: Date) -> Bool {
        self.mode == mode && problem == nil && address != nil && now.timeIntervalSince(date) < Self.lifetime
    }

    static let samePhoneDetail = "Wi‑Fi 连的是这台 iPhone 的热点，和数据线在同一网段。请关掉 Wi‑Fi 只用 USB，或连别的 Wi‑Fi，或改用热点模式。"

    /// Wi‑Fi 连着同一台 iPhone 的热点：默认线路不走 USB 网卡，网关却和 USB 一样。两块网卡同一网段，Mac 的路由会乱，USB 专线起不来。
    static func samePhone(route: Route?, interface: String, gateway: String) -> Bool {
        guard let route, route.interface != interface, let other = route.gateway else { return false }
        return other == gateway
    }

    /// 只经 USB 网卡读取，不碰 Mac 的默认线路。
    static func usb(lines: [USBLine], region: String?, route: Route? = NetworkCheck.route(to: "1.1.1.1")) async -> Self {
        await usb(links: lines.map { (interface: $0.interface, gateway: $0.gateway) }, region: region, route: route)
    }

    static func usb(links: [(interface: String, gateway: String)], region: String?, route: Route?) async -> Self {
        var check = Self(mode: .usb, date: Date())
        guard links.count == 1, let link = links.first else {
            check.problem = links.isEmpty ? "没有识别到 iPhone USB。请插好数据线、解锁手机并打开个人热点。" : "同时识别到多台 iPhone，请只保留一台。"
            return check
        }
        // 检查这一步就说清楚，不要先显示通过、点启动才被拒绝。
        if samePhone(route: route, interface: link.interface, gateway: link.gateway) {
            check.problem = samePhoneDetail
            return check
        }
        let group = await ExitGroup.sample(interface: link.interface)
        check.apply(group, region: region, missing: "USB 已连接，但没读到公网 IP。请检查手机信号。")
        return check
    }

    mutating func apply(_ group: ExitGroup, region: String?, missing: String) {
        address = group.primary ?? group.addresses.first
        addresses = group.addresses
        country = group.country
        carrier = group.carrier
        asn = group.asns.count == 1 ? group.asns.first : nil
        problem = group.problem(region: region, missing: missing)
    }
}

/// 一段时间内从同一条线路看到的全部出口 IP，以及它们各自的运营商和地区。
/// 只有全部属于同一运营商、同一地区，才允许整组认可。
struct ExitGroup: Equatable, Sendable {
    struct Item: Equatable, Sendable {
        let address: String
        var asn: String?
        var name: String?
        var country: String?
    }

    var items: [Item] = []
    /// Cloudflare 看到的出口（后台持续核对也用它）。
    var primary: String?
    /// 能互相核对的来源数（读到地址的次数）。
    var readings = 0

    var addresses: [String] { items.map(\.address) }
    var asns: Set<String> { Set(items.compactMap(\.asn)) }
    var countries: Set<String> { Set(items.compactMap(\.country)) }
    var country: String? { countries.count == 1 ? countries.first : nil }
    var carrier: String? {
        guard asns.count == 1, let asn = asns.first else { return nil }
        let name = items.first { $0.asn == asn && $0.name != nil }?.name
        return [asn, name].compactMap { $0 }.joined(separator: " · ")
    }

    func problem(region: String?, missing: String) -> String? {
        guard !items.isEmpty else { return missing }
        if readings < 2 { return "只有一个来源读到了公网 IP，没法互相核对。请再试一次。" }
        if unidentified { return "有出口查不到运营商或地区，没法确认是同一条线路。请再试一次。" }
        if asns.count > 1 { return "看到的 \(items.count) 个出口分属不同运营商，不能一起认可。" }
        if countries.count > 1 { return "看到的 \(items.count) 个出口分属不同地区，不能一起认可。" }
        if let region, country != region { return "出口地区是\(country ?? "未知")，和你要求的\(region)不一样。" }
        return nil
    }

    /// 有出口查不到运营商或地区：没法判断是不是同一条线路。
    var unidentified: Bool { items.contains { $0.asn == nil || $0.country == nil } }

    /// 和已认可的那组是不是同一运营商、同一地区。每个出口都要查到并且对上，有一个查不到就不算。
    func sameLine(asn: String?, country: String?) -> Bool {
        guard let asn, let country, !items.isEmpty else { return false }
        return items.allSatisfy { $0.asn == asn && $0.country == country }
    }

    static let sources = ["https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace", "https://checkip.amazonaws.com/",
                          "https://api.ipify.org/", "https://ipv4.icanhazip.com/"]

    /// 每轮从几个来源各读一次（每次都是新连接），连读几轮，把看到的出口都收集起来，再逐个查运营商和地区。
    static func sample(interface: String?, rounds: Int = 3) async -> Self {
        var group = Self()
        var seen: [String] = []
        for round in 0..<rounds {
            let found = await withTaskGroup(of: (Int, String?).self) { tasks in
                for (index, url) in sources.enumerated() {
                    tasks.addTask {
                        await Task.detached {
                            var body = [CChar](repeating: 0, count: 8192)
                            guard guard_https_get(url, interface, nil, 6000, &body, body.count) == 1 else { return (index, nil) }
                            let text = String(cString: body)
                            let raw = url.hasSuffix("/cdn-cgi/trace")
                                ? text.split(separator: "\n").first { $0.hasPrefix("ip=") }.map { String($0.dropFirst(3)) }
                                : text.trimmingCharacters(in: .whitespacesAndNewlines)
                            return (index, raw.flatMap(IPFamily.v4.normalizedAddress))
                        }.value
                    }
                }
                var values: [(Int, String?)] = []
                for await value in tasks { values.append(value) }
                return values.sorted { $0.0 < $1.0 }
            }
            for (index, address) in found {
                guard let address else { continue }
                group.readings += 1
                if index < 2, group.primary == nil { group.primary = address }
                if !seen.contains(address) { seen.append(address) }
            }
            if round < rounds - 1 { try? await Task.sleep(for: .milliseconds(700)) }
        }
        group.items = await withTaskGroup(of: Item.self) { tasks in
            for address in seen {
                tasks.addTask {
                    let origin = await NativeDiagnostics.origin(address)
                    return Item(address: address, asn: origin?.asn, name: origin?.name, country: origin?.country)
                }
            }
            var result: [Item] = []
            for await item in tasks { result.append(item) }
            return seen.compactMap { address in result.first { $0.address == address } }
        }
        return group
    }

    /// 测试用：直接给定结果。
    init(items: [Item] = [], primary: String? = nil, readings: Int = 0) {
        self.items = items; self.primary = primary; self.readings = readings
    }
}

/// 用户在网站上看过、亲自认可的一组出口 IP（同一运营商、同一地区）。每种线路记一组，24 小时内有效。
/// 组外的 IP 一律不算数；之后出现的新 IP 由用户逐个判断要不要加进来。
struct ApprovedLine: Codable, Equatable {
    static let lifetime: TimeInterval = 24 * 3600
    private static let key = "approvedLines"

    let mode: String
    let address: String
    let date: Date
    /// 整组出口；旧版只记了 address。
    var addresses: [String]? = nil
    var asn: String? = nil
    var carrier: String? = nil
    var country: String? = nil

    var group: [String] { addresses ?? [address] }
    /// 0.9.3 起认可时会记下运营商和地区；旧版认可没有，不能用来判断新 IP，要重新认可。
    var complete: Bool { asn != nil && country != nil }

    func covers(_ mode: NativeProtectionMode, _ address: String?, now: Date) -> Bool {
        guard let address else { return false }
        return complete && self.mode == mode.rawValue && group.contains(address) && now.timeIntervalSince(date) >= 0 && now.timeIntervalSince(date) < Self.lifetime
    }

    static func load(_ defaults: UserDefaults = .standard) -> [Self] {
        (defaults.data(forKey: key)).flatMap { try? JSONDecoder().decode([Self].self, from: $0) } ?? []
    }

    static func save(_ lines: [Self], _ defaults: UserDefaults = .standard) {
        defaults.set(try? JSONEncoder().encode(lines), forKey: key)
    }
}

extension LineExit {
    static func backups(interface: String) async -> [String] {
        await withTaskGroup(of: String?.self) { group in
            for url in ["https://checkip.amazonaws.com/", "https://api.ipify.org/"] {
                group.addTask {
                    await Task.detached {
                        var body = [CChar](repeating: 0, count: 256)
                        guard guard_https_get(url, interface, nil, 6000, &body, body.count) == 1 else { return nil }
                        return IPFamily.v4.normalizedAddress(String(cString: body).trimmingCharacters(in: .whitespacesAndNewlines))
                    }.value
                }
            }
            var result: [String] = []
            for await value in group { if let value { result.append(value) } }
            return result
        }
    }
}

enum SiteBrowser {
    /// 用来在 USB 里临时打开检测网站的浏览器。用全新的空白资料目录，不碰用户自己的窗口、登录和插件。
    static let candidates = ["Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium", "Vivaldi"]

    static func find() -> URL? {
        candidates.map { URL(fileURLWithPath: "/Applications/\($0).app") }.first { FileManager.default.fileExists(atPath: $0.path) }
    }

    static func arguments(profile: String) -> [String] {
        ["--user-data-dir=\(profile)", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions",
         "--disable-background-networking", "--disable-component-update", ThirdPartyCheck.url.absoluteString]
    }
}

/// 用户主动点了才做：从所选线路连一次 Claude，看它能不能用、看到的是哪个 IP。
struct ServiceProbe: Equatable, Sendable {
    enum Verdict: Equatable, Sendable { case usable, refused(Int), unreachable, differentExit }

    let address: String
    let date: Date
    let verdict: Verdict

    static func run(interface: String?, expected: String, group: [String] = []) async -> Self {
        await Task.detached(priority: .userInitiated) {
            var body = [CChar](repeating: 0, count: 8192)
            var seen: String?
            if guard_https_get("https://claude.ai/cdn-cgi/trace", interface, nil, 8000, &body, body.count) == 1 {
                seen = String(cString: body).split(separator: "\n").first { $0.hasPrefix("ip=") }.map { String($0.dropFirst(3)) }
            }
            let status = Int(guard_https_status("https://api.anthropic.com/v1/models", interface, nil, 8000, &body, body.count))
            return Self(address: expected, date: Date(), verdict: judge(seen: seen, expected: expected, status: status, body: String(cString: body), group: group))
        }.value
    }

    /// 没带密钥时，正常的回答是“需要密钥”（401）。
    /// group 是这条线路采样到的那组出口：Claude 看到其中任意一个都算对。
    static func judge(seen: String?, expected: String, status: Int, body: String, group: [String] = []) -> Verdict {
        let allowed = Set(group + [expected])
        if let seen, !allowed.contains(seen) { return .differentExit }
        if status == 0 { return .unreachable }
        if status == 401, body.contains("authentication_error"), let seen, allowed.contains(seen) { return .usable }
        if status == 401, seen == nil { return .unreachable }
        return .refused(status)
    }

    var text: String {
        switch verdict {
        case .usable: "能连上，看到的是这组 IP 里的"
        case .refused(let code): "被拒绝（HTTP \(code)），可能是地区或 IP 不允许"
        case .unreachable: "连不上或没读全"
        case .differentExit: "看到的是这组以外的 IP"
        }
    }

    var tone: StatusTone {
        switch verdict {
        case .usable: .positive
        case .refused, .differentExit: .failed
        case .unreachable: .warning
        }
    }
}
