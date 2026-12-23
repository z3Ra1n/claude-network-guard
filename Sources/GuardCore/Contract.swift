import Darwin
import Foundation

/// 隔离组件与界面之间的约定。界面不参与执行：界面退出或崩溃后，守护进程和内核规则继续生效。
public enum GuardContract {
    public static let version = "0.9.3"
    /// 每次改动组件行为都要换。界面和安装脚本按它判断前后台是不是同一份构建，不只看版本号。
    public static let build = "0.9.3-6"
    public static let group = "appnetguard"
    public static let directory = "/Library/PrivilegedHelperTools/AppNetworkGuard"
    public static let runner = directory + "/guardrun"
    public static let checker = directory + "/guardcheck"
    public static let relay = directory + "/guardrelay"
    public static let flows = directory + "/guardflows"
    public static let stateDirectory = "/var/db/appnetworkguard"
    public static let ownerFile = stateDirectory + "/owner"
    public static let socket = "/var/run/appnetworkguard/control.sock"
    public static let label = "local.appnetworkguard.netd"
    public static let resolverMark = "# App Network Guard"
}

public enum IsolationMode: String, Codable, Sendable { case usb, pin }
public enum IsolationState: String, Codable, Sendable { case idle, armed, blocked }

public struct ControlRequest: Codable, Sendable {
    public enum Command: String, Codable, Sendable { /// permit：断网期间让用户在新线路上看检测网站，受保护应用仍然断网。
        /// resume：恢复时被暂停的受保护进程，在全部检查通过后继续运行。
        case status, arm, block, release, terminate, permit, resume }
    public var command: Command
    public var mode: IsolationMode?
    public var interface: String?
    public var domains: [String]?
    public var strictDNS: Bool?
    /// 目标应用是否以进程级限制启动（禁 UDP、禁系统代办）。
    public var confined: Bool?
    /// 用户认可、启动检查时又核对过的公网 IPv4 地址；会话期间持续核对，变了就断网。
    public var expectedExit: String?
    /// 用户认可的一组出口 IPv4（同一运营商、同一地区）。有它时以它为准，出口不在其中就断网。
    public var expectedExits: [String]?
    /// 用户放行的内网“地址:端口”。
    public var allowed: [String]?
    /// arm 时先暂停已在运行的受保护进程，直到 resume；检查失败转入断网时也会让它们继续（仍然断网）。
    public var hold: Bool?
    /// USB 恢复时，运行中的 Claude 启动时用的转发端口。必须沿用它，换端口 Claude 就接不回来。
    public var relayPort: UInt16?
    /// resume 时带上 arm 回复里的 holdID，证明是同一次恢复。
    public var holdID: String?
    /// Claude 主程序的路径。会话期间在保护外打开的 Claude，后台会关掉。
    public var app: String?

    public init(_ command: Command, mode: IsolationMode? = nil, interface: String? = nil, domains: [String]? = nil, strictDNS: Bool? = nil, confined: Bool? = nil, expectedExit: String? = nil, expectedExits: [String]? = nil, allowed: [String]? = nil, hold: Bool? = nil, relayPort: UInt16? = nil, holdID: String? = nil, app: String? = nil) {
        self.app = app
        self.holdID = holdID
        self.hold = hold
        self.relayPort = relayPort
        self.allowed = allowed
        self.expectedExit = expectedExit
        self.expectedExits = expectedExits
        self.strictDNS = strictDNS
        self.confined = confined
        self.command = command
        self.mode = mode
        self.interface = interface
        self.domains = domains
    }
}

public struct ControlStatus: Codable, Sendable, Equatable {
    public struct Member: Codable, Sendable, Equatable, Identifiable {
        public var id: Int32 { pid }
        public let pid: Int32
        public let name: String
        public init(pid: Int32, name: String) { self.pid = pid; self.name = name }
    }
    public struct Event: Codable, Sendable, Equatable, Identifiable {
        public let id: UUID
        public let date: Date
        public let kind: String
        public let detail: String
        /// 拦下的是 Shield.caught 里的哪一条。界面据此写出是谁、怎么办。
        public var hit: String?
        public init(kind: String, detail: String, hit: String? = nil, date: Date = Date(), id: UUID = UUID()) {
            self.kind = kind; self.detail = detail; self.hit = hit; self.date = date; self.id = id
        }
    }
    public struct Day: Codable, Sendable, Equatable, Identifiable {
        public var id: String { day }
        public let day: String
        public var upload: UInt64
        public var download: UInt64
        public init(day: String, upload: UInt64, download: UInt64) { self.day = day; self.upload = upload; self.download = download }
    }

    /// 服务拦截的现状。
    public struct Shield: Codable, Sendable, Equatable {
        /// 规则已装载，且用假地址验证过真的在拦。
        public var verified = false
        public var networks: [String] = []
        /// 落在共享 CDN 上、按地址拦会误伤其他网站的域名。
        public var uncovered: [String] = []
        public var blockedPackets: UInt64 = 0
        /// 拦下的东西，每个来源一条。旧组件叫 hits，内容不一样，所以换了名字。
        public var caught: [Hit]?
        /// 认软件用的 guardflows 工作正常（后台看到了自己发起的测试连接）。
        public var traced: Bool?

        public struct Hit: Codable, Sendable, Equatable, Identifiable {
            public enum Source: String, Codable, Sendable {
                /// 认出了软件。
                case program
                /// 旧连接断开时剩下的包，不属于任何正在运行的软件。
                case leftover
                /// 想连 Claude，但这台 Mac 上没有软件对得上：虚拟机、借这台 Mac 上网的设备，或 ping 之类。
                case foreign
                /// 当时认不了。
                case unknown
            }
            public var id: String { [source.rawValue, program ?? "", interface ?? ""].joined(separator: "|") }
            public let source: Source
            public let program: String?
            /// 所属 App 的路径。
            public let app: String?
            /// 是 App 里的命令行工具，或单独的后台程序时，它的名字和路径。
            public let tool: String?
            public let path: String?
            /// 认出软件时是它实际用的网卡；没认出时是当时的 Mac 默认网卡。
            public let interface: String?
            /// 那段地址上的网站，短的在前。多于一个时分不出是哪个。
            public var sites: [String]
            public let first: Date
            public var last: Date

            public init(_ source: Source, caller: ServiceCaller? = nil, interface: String?, sites: [String] = [], at date: Date) {
                self.source = source
                program = caller?.name; app = caller?.app; tool = caller?.tool; path = caller?.path
                self.interface = interface; self.sites = sites
                first = date; last = date
            }
        }

        public mutating func note(_ hit: Hit) {
            var list = caught ?? []
            if let index = list.firstIndex(where: { $0.id == hit.id }) {
                list[index].last = hit.last
                list[index].sites = hit.sites
            } else { list.append(hit) }
            caught = Array(list.suffix(20))
        }
        public init() {}
    }

    public var version = GuardContract.version
    /// 组件构建号。旧组件没有这一项。
    public var build: String? = GuardContract.build
    public var shield: Shield?
    public var exitCheckedAt: Date?
    public var state = IsolationState.idle
    public var mode: IsolationMode?
    public var interface: String?
    public var reason: String?
    public var relayPort: UInt16?
    public var members: [Member] = []
    public var events: [Event] = []
    public var upload: UInt64 = 0
    public var download: UInt64 = 0
    /// 未使用转发器、由内核直接改道到 USB 的字节数。
    public var redirected: UInt64 = 0
    public var days: [Day] = []
    public var protectedDomains: [String] = []
    /// 会话期间全机 DNS 由 USB 线路解析。
    public var strictDNS = false
    public var confined = false
    /// 会话期间是否正在影响其他应用：临时封锁 QUIC、临时关闭 TSO。
    public var quicFallback = false
    public var offloadDisabled = false
    /// 当前真正放行着的内网地址（VPN 没开时为空）。
    public var allowed: [String]?
    /// 受保护进程正被暂停，等待恢复检查结束。
    public var held: Bool?
    /// 带暂停的 arm 的编号，resume 时原样带回。
    public var holdID: String?
    public var error: String?

    public init() {}
}

public enum GuardNames {
    public static func interface(_ value: String) -> Bool {
        value.range(of: #"^(en|utun|ppp|ipsec)[0-9]{1,4}\z"#, options: .regularExpression) != nil
    }

    public static func domain(_ value: String) -> Bool {
        value.utf8.count <= 253 && value.range(
            of: #"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#,
            options: .regularExpression) != nil
    }
}

/// 后台这一侧的收发。对方不读、不发或一点点地发，都不能把后台拖住：到时间就放弃这个连接。
public enum ControlPeer {
    private static func limit(_ fd: Int32, _ option: Int32, until deadline: ContinuousClock.Instant) -> Bool {
        let left = ContinuousClock.now.duration(to: deadline) / .microseconds(1)
        guard left >= 1 else { return false }
        var value = timeval(tv_sec: Int(left) / 1_000_000, tv_usec: Int32(Int(left) % 1_000_000))
        return setsockopt(fd, SOL_SOCKET, option, &value, socklen_t(MemoryLayout<timeval>.size)) == 0
    }

    /// 读到换行为止；超时、断开或太长返回 nil。
    public static func readLine(_ fd: Int32, within time: Duration = .seconds(2), max: Int = 8192) -> Data? {
        let deadline = ContinuousClock.now.advanced(by: time)
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while !data.contains(10) {
            guard data.count < max, limit(fd, SO_RCVTIMEO, until: deadline) else { return nil }
            let count = read(fd, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return nil }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }

    @discardableResult
    public static func send(_ fd: Int32, _ data: Data, within time: Duration = .seconds(2)) -> Bool {
        let deadline = ContinuousClock.now.advanced(by: time)
        return data.withUnsafeBytes { bytes in
            var sent = 0
            while sent < bytes.count {
                guard limit(fd, SO_SNDTIMEO, until: deadline) else { return false }
                let count = write(fd, bytes.baseAddress! + sent, bytes.count - sent)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return false }
                sent += count
            }
            return true
        }
    }
}

public enum ControlClient {
    public enum Failure: Error { case unavailable, refused(String) }

    public static func send(_ request: ControlRequest, timeout: Int = 20, path: String = GuardContract.socket) throws -> ControlStatus {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.unavailable }
        defer { close(fd) }
        var limit = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        guard withUnixAddress(path, { connect(fd, $0, $1) }) == 0 else { throw Failure.unavailable }
        var payload = try JSONEncoder().encode(request)
        payload.append(10)
        guard payload.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == payload.count else { throw Failure.unavailable }
        var answer = Data()
        var buffer = [UInt8](repeating: 0, count: 16384)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count <= 0 { break }
            answer.append(contentsOf: buffer.prefix(count))
            if answer.count > 1 << 20 { throw Failure.unavailable }
        }
        guard let status = try? JSONDecoder().decode(ControlStatus.self, from: answer) else { throw Failure.unavailable }
        if let error = status.error { throw Failure.refused(error) }
        return status
    }

    public static func withUnixAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { target in
            let bytes = Array(path.utf8.prefix(target.count - 1))
            target.copyBytes(from: bytes)
        }
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }
}
