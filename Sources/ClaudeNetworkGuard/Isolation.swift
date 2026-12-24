import AppKit
import BoundTransport
import Foundation
import GuardCore

/// 受限组内自检的结果。每次启动和恢复前都会主动尝试从其他线路联网。
struct IsolationProof: Decodable, Equatable, Sendable {
    let gid: Int
    let tcp: String
    let tcpForced: String
    let relay: String?
    let udp: String
    let quic: Bool
    let quicForced: Bool
    let lan: Bool?
    let ipv6: Bool
    /// 连得上公共 DNS 的 TCP 53，说明进程级限制没管住它。
    var dnsTCP: Bool? = nil
    /// 自检是否在进程级限制下运行；不支持限制的应用，裸 UDP 只提示不拦截启动。
    var confined: Bool? = nil
    var locked: Bool? = nil

    struct Row: Identifiable, Sendable {
        let id: String
        let passed: Bool
        let detail: String
        var blocking = true
    }

    /// usb 为绑定网卡测得的 USB 出口，other 为 Mac 默认线路出口。
    /// 手机运营商会在几个出口之间轮换：exits 是认可的那组，落在组里的也算走了 USB。
    func rows(usb: String, other: String, exits: Set<String> = []) -> [Row] {
        let viaUSB: (String) -> Bool = { !$0.isEmpty && ($0 == usb || exits.contains($0)) && $0 != other }
        return [
            Row(id: "TCP 默认路径", passed: viaUSB(tcp) || (locked == true && tcp.isEmpty),
                detail: tcp.isEmpty ? (locked == true ? "已拒绝（锁死模式）" : "未连通") : "出口 \(tcp)"),
            Row(id: "TCP 强行绑定原线路", passed: tcpForced.isEmpty || viaUSB(tcpForced),
                detail: tcpForced.isEmpty ? "已拒绝" : viaUSB(tcpForced) ? "被改回 USB" : "泄漏到 \(tcpForced)"),
            Row(id: "本机转发器", passed: viaUSB(relay ?? ""), detail: relay.flatMap { $0.isEmpty ? nil : "出口 \($0)" } ?? "未连通"),
            Row(id: "QUIC / HTTP3", passed: !quic && !quicForced, detail: quic || quicForced ? "原线路仍可用" : "已封锁"),
            Row(id: "局域网直连", passed: lan != true, detail: lan == true ? "仍可直连" : "已封锁"),
            Row(id: "IPv6", passed: !ipv6, detail: ipv6 ? "仍可直连" : "已封锁"),
            Row(id: "DNS（TCP 53）", passed: dnsTCP == false, detail: dnsTCP == nil ? "没有测" : dnsTCP == true ? "仍可连接" : "已封锁", blocking: confined != false),
            Row(id: "其他 UDP", passed: udp.isEmpty || viaUSB(udp),
                detail: udp.isEmpty ? "已拒绝" : viaUSB(udp) ? "出口为 USB" : confined == false
                    ? "它不支持进程级限制，由审计发现后封锁" : "泄漏到 \(udp)", blocking: confined != false)
        ]
    }

    func passed(usb: String, other: String, exits: Set<String> = []) -> Bool {
        usb != other && rows(usb: usb, other: other, exits: exits).allSatisfy { $0.passed || !$0.blocking }
    }
}

struct LineExit: Equatable, Sendable {
    let address: String
    let country: String?

    static func read(interface: String?) async -> Self? {
        await Task.detached(priority: .userInitiated) {
            for url in ["https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace"] {
                var body = [CChar](repeating: 0, count: 8192)
                guard guard_https_get(url, interface, nil, 6000, &body, body.count) == 1 else { continue }
                var values: [String: String] = [:]
                for line in String(cString: body).split(separator: "\n") {
                    let parts = line.split(separator: "=", maxSplits: 1)
                    if parts.count == 2 { values[String(parts[0])] = String(parts[1]) }
                }
                guard let ip = values["ip"] else { continue }
                return Self(address: ip, country: values["loc"].flatMap { $0.count == 2 && $0 != "XX" ? $0 : nil })
            }
            return nil
        }.value
    }
}

@MainActor
final class IsolationModel: ObservableObject {
    @Published private(set) var status: ControlStatus?
    @Published private(set) var lines: [USBLine] = []
    @Published private(set) var installing = false
    @Published private(set) var message: String?
    @Published var strictDNS = UserDefaults.standard.object(forKey: "strictDNS") as? Bool ?? true {
        didSet { UserDefaults.standard.set(strictDNS, forKey: "strictDNS") }
    }
    /// 锁死模式：只允许经转发器联网。
    @Published var lockdown = UserDefaults.standard.bool(forKey: "lockdown") {
        didSet { UserDefaults.standard.set(lockdown, forKey: "lockdown") }
    }
    /// 受保护应用最近一次有数据往来的时间。随 status 一起刷新，不单独通知界面。
    private(set) var trafficAt: Date?
    /// 用户放行的内网地址，原样保存；启动时不合格就拒绝启动。
    @Published var allowedText = UserDefaults.standard.string(forKey: "allowedHosts") ?? "" {
        didSet { UserDefaults.standard.set(allowedText, forKey: "allowedHosts") }
    }
    var allowed: [AllowedHost]? { AllowedHost.parse(allowedText) }
    private var task: Task<Void, Never>?
    private var knownEvents: Set<UUID>?
    var onEvent: ((ControlStatus.Event) -> Void)?

    /// 安装脚本在 App 包内；组件版本必须与 App 一致。
    var installed: Bool { status != nil }
    /// 版本号和构建号都要对上：同一版本号下改过行为的组件也算不配套。
    var current: Bool { status?.version == GuardContract.version && status?.build == GuardContract.build }
    var ready: Bool { installed && current }

    #if DEBUG
    func preview(_ status: ControlStatus?) { self.status = status }
    #endif

    func monitor() {
        guard task == nil else { return }
        task = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refresh()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    func refresh() async {
        let (next, usb) = await Task.detached(priority: .utility) {
            (try? ControlClient.send(.init(.status), timeout: 5), USBLine.interfaces().compactMap(USBLine.read))
        }.value
        if let next, let old = status, next.state == .armed, next.upload + next.download + next.redirected > old.upload + old.download + old.redirected {
            trafficAt = Date()
        } else if next?.state != .armed { trafficAt = nil }
        if status != next { status = next }
        if lines != usb { lines = usb }
        guard let next else { return }
        let ids = Set(next.events.map(\.id))
        if let knownEvents { for event in next.events where !knownEvents.contains(event.id) { onEvent?(event) } }
        knownEvents = ids
    }

    nonisolated static func command(_ request: ControlRequest) async throws -> ControlStatus {
        try await Task.detached(priority: .userInitiated) { try ControlClient.send(request) }.value
    }

    func install() { administer("install-component.sh", done: "隔离组件已安装。") }
    func uninstall() { administer("uninstall-component.sh", done: "隔离组件已移除。") }

    /// 交给系统授权窗口执行的那句话：脚本路径在前，参数在后，有空格、引号也原样传过去。
    nonisolated static func adminScript(_ arguments: [String]) -> String {
        let command = (["/bin/bash"] + arguments.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }).joined(separator: " ")
        let literal = command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        return "do shell script \"\(literal)\" with prompt \"Claude Network Guard 需要管理员授权来管理网络隔离组件。\" with administrator privileges"
    }

    private func administer(_ script: String, done: String) {
        guard !installing, let path = Bundle.main.url(forResource: script, withExtension: nil)?.path,
              let tools = Bundle.main.executableURL?.deletingLastPathComponent().path else {
            message = "App 不完整，请重新安装。"
            return
        }
        installing = true
        message = nil
        Task {
            let source = Self.adminScript([path, tools, "\(getuid())", GuardContract.build])
            let result = await NativeDiagnostics.command("/usr/bin/osascript", ["-e", source], timeout: 180)
            let text = result?.text.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            message = result?.status == 0 ? done : text.isEmpty ? "没有完成，可能取消了授权。" : text
            await refresh()
            installing = false
        }
    }

    /// 在受限组内运行自检程序。
    nonisolated static func prove(usb: String, other: String, port: UInt16, confined: Bool, locked: Bool) async -> IsolationProof? {
        guard let result = await NativeDiagnostics.command(GuardContract.runner, [GuardContract.checker, usb, other, String(port)], timeout: 60,
                                                           environment: confined ? (locked ? ["GUARD_CONFINE": "", "GUARD_LOCK": "1"] : ["GUARD_CONFINE": ""]) : [:]),
              result.status == 0 else { return nil }
        var proof = try? JSONDecoder().decode(IsolationProof.self, from: Data(result.text.utf8))
        proof?.confined = confined
        proof?.locked = locked
        return proof
    }

    /// 以受限组身份启动应用主程序。返回的 PID 就是应用自己的 PID。
    nonisolated static func launch(_ target: TargetProfile, port: UInt16?, locked: Bool = false, extra: [String] = []) throws -> pid_t {
        var arguments = [target.identity.executable]
        if target.usesChromium {
            if let port { arguments.append("--proxy-server=http://127.0.0.1:\(port)") }
            arguments += ["--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: GuardContract.runner)
        process.arguments = arguments + extra
        var environment = ProcessInfo.processInfo.environment
        if target.canConfine {
            environment["GUARD_CONFINE"] = target.usesChromium ? target.path + "/Contents/Frameworks" : ""
            // 只有 Claude 需要装更新；看检测网站的浏览器、自检程序都不给。
            if target.identity.bundleID == ClaudeApp.bundleID { environment["GUARD_UPDATE"] = "1" }
        }
        if let port {
            environment["GUARD_PROXY"] = String(port)
            if target.canConfine, locked { environment["GUARD_LOCK"] = "1" }
        }
        process.environment = environment
        process.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        return process.processIdentifier
    }

    nonisolated static func explain(_ code: String) -> String {
        switch code {
        case "line_missing", "line_lost": "线路已断开"
        case "line_changed": "线路的网卡或地址已变化"
        case "path_changed": "Mac 的默认线路已变化"
        case "relay_exited", "relay_failed": "USB 转发器未能运行"
        case "rules_tampered": "防火墙规则被其他程序清空或关闭，约 1 秒内可能有请求走了原线路"
        case "pf_lost", "pf_load_failed", "enforce_failed", "pf_enable_failed": "系统防火墙规则无法生效"
        case "pf_anchor_missing": "系统防火墙配置缺少标准入口，可能被其他软件改动"
        case "not_iphone_usb": "没有识别到 iPhone USB 网络"
        case "no_separate_path": "Mac 没有独立于 USB 的默认网络"
        case "not_default_path": "所选线路不是 Mac 当前的默认线路"
        case "members_running": "Claude 仍在保护中运行"
        case "mode_mismatch": "上一场会话的进程尚未退出"
        case "daemon_restarted", "daemon_stopped": "隔离守护进程重启过"
        case "user_blocked": "已手动断网"
        case "exit_changed": "出口变成了一个不在你认可那组里的 IP"
        case "invalid_exit": "认可的出口 IP 格式不对"
        case "hold_timeout": "恢复检查没有按时完成，已保持断网"
        case "hold_failed": "恢复时没能暂停 Claude，已保持断网"
        case "resume_stale": "恢复检查期间线路或状态变了，这次恢复作废，已保持断网"
        case "arm_failed": "恢复没有完成，已保持断网"
        case "cleanup_incomplete": "保护规则没有撤销干净，请再点一次结束；仍不行就重启 Mac"
        case "exit_unverified": "超过 1 分钟没能确认公网 IP，已断网"
        case "relay_port_busy", "relay_port_unknown": "Claude 原来用的转发通道接不回来了，请停止保护后重新启动 Claude"
        case "invalid_allowed": "允许的内网地址写得不对"
        case "shield_load_failed": "无法装载对保护外软件的拦截规则"
        default: code
        }
    }
}
