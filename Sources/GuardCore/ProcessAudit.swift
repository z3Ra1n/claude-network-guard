import Darwin
import Foundation

public struct ProcessEntry: Equatable, Sendable {
    public let pid: pid_t
    public let uid: uid_t
    public let gid: gid_t
    public let realGID: gid_t
    public let name: String
}

public struct InternetSocket: Equatable, Sendable, Hashable {
    public init(udp: Bool, local: String, localPort: UInt16 = 0, remote: String, remotePort: UInt16) {
        self.udp = udp; self.local = local; self.localPort = localPort; self.remote = remote; self.remotePort = remotePort
    }

    public let udp: Bool
    public let local: String
    public var localPort: UInt16 = 0
    public let remote: String
    public let remotePort: UInt16

    public var external: Bool {
        !(remote.isEmpty || remote == "0.0.0.0" || remote == "::" || remote == "::1" || remote.hasPrefix("127.") || remote.hasPrefix("::ffff:127."))
    }
}

public enum ProcessAudit {
    private typealias Responsible = @convention(c) (pid_t) -> pid_t
    private static let responsibleFunction: Responsible? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(symbol, to: Responsible.self)
    }()

    public static func responsible(for pid: pid_t) -> pid_t? { responsibleFunction.map { $0(pid) } }

    public static func processes() -> [ProcessEntry] {
        var pids = [pid_t](repeating: 0, count: 8192)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        return pids.prefix(max(0, Int(count))).compactMap(entry)
    }

    public static func entry(_ pid: pid_t) -> ProcessEntry? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size, info.pbsi_status != UInt32(SZOMB) else { return nil }
        let name = withUnsafeBytes(of: info.pbsi_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return ProcessEntry(pid: pid, uid: info.pbsi_uid, gid: info.pbsi_gid, realGID: info.pbsi_rgid, name: name)
    }

    /// 进程是否已停住（SIGSTOP 生效）。进程已不存在或已成僵尸时返回 nil。
    public static func stopped(_ pid: pid_t) -> Bool? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size, info.pbsi_status != UInt32(SZOMB) else { return nil }
        return info.pbsi_status == UInt32(SSTOP)
    }

    /// 已确认停住，或确认已经不存在（kill 0 返回 ESRCH）。读不到状态又不能确认退出时返回 false（按“没停住”处理）。
    public static func haltedOrGone(_ pid: pid_t) -> Bool {
        if let stopped = stopped(pid) { return stopped }
        return Darwin.kill(pid, 0) == -1 && errno == ESRCH
    }

    public static func members(of gid: gid_t, in all: [ProcessEntry]) -> [ProcessEntry] {
        all.filter { $0.gid == gid || $0.realGID == gid }
    }

    /// 保护期间不该出现的进程：在保护外运行的 Claude 主程序，以及更新装完后专门去打开 Claude 的那个进程。
    /// executable 是 Claude 主程序的路径。已在受限组内的一律不算。
    public static func outside(_ executable: String, gid: gid_t, uid: uid_t, in all: [ProcessEntry],
                               path: (pid_t) -> String? = { Self.path(of: $0) },
                               arguments: (pid_t) -> [String] = { Self.arguments(of: $0) }) -> (apps: [ProcessEntry], openers: [ProcessEntry]) {
        let parts = executable.components(separatedBy: "/Contents/MacOS/")
        guard parts.count == 2, executable.hasPrefix("/"), !parts[1].isEmpty else { return ([], []) }
        let mine = all.filter { $0.uid == uid && $0.gid != gid && $0.realGID != gid && !$0.name.isEmpty }
        let apps = mine.filter { parts[1].hasPrefix($0.name) && path($0.pid) == executable }
        // 安装程序叫 ShipIt。它自己装更新时不能动，只拦它另起的、带着这个记号去打开 Claude 的那个。
        let openers = mine.filter { entry in
            guard entry.name == "ShipIt" else { return false }
            let list = arguments(entry.pid)
            return list.contains("___launch___") && list.contains { $0 == parts[0] || $0.hasPrefix(parts[0] + "/") }
        }
        return (apps, openers)
    }

    public static func path(of pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        return proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
    }

    public static func arguments(of pid: pid_t) -> [String] {
        var query = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&query, 3, nil, &size, nil, 0) == 0, size > 4 else { return [] }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&query, 3, &bytes, &size, nil, 0) == 0, size > 4 else { return [] }
        // 开头 4 字节是参数个数，接着是程序路径，再往后才是各个参数。
        let count = Int(bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
        let texts = bytes[4..<size].split(separator: 0).map { String(decoding: $0, as: UTF8.self) }
        return Array(texts.dropFirst().prefix(max(0, count)))
    }

    /// 由受保护应用负责、却不在受限组内的进程（系统按需启动的 XPC、WebKit 网络进程、虚拟机等）。
    public static func outsiders(of members: [ProcessEntry], gid: gid_t, uid: uid_t, in all: [ProcessEntry],
                                 responsible: (pid_t) -> pid_t? = { Self.responsible(for: $0) }) -> [ProcessEntry] {
        let inside = Set(members.map(\.pid))
        guard !inside.isEmpty else { return [] }
        return all.filter { entry in
            entry.uid == uid && !inside.contains(entry.pid) && (responsible(entry.pid).map { inside.contains($0) } ?? false)
        }
    }

    public static func sockets(of pid: pid_t) -> [InternetSocket] {
        let needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard needed > 0 else { return [] }
        let stride = MemoryLayout<proc_fdinfo>.stride
        var table = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(needed) / stride + 32)
        let filled = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &table, Int32(table.count * stride))
        guard filled > 0 else { return [] }
        var result: [InternetSocket] = []
        for item in table.prefix(Int(filled) / stride) where item.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
            var info = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, item.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size else { continue }
            let family = info.psi.soi_family
            guard family == AF_INET || family == AF_INET6, [IPPROTO_TCP, IPPROTO_UDP].contains(info.psi.soi_protocol) else { continue }
            let udp = info.psi.soi_protocol == IPPROTO_UDP
            let net = udp ? info.psi.soi_proto.pri_in : info.psi.soi_proto.pri_tcp.tcpsi_ini
            let v6 = net.insi_vflag & UInt8(INI_IPV6) != 0
            result.append(InternetSocket(
                udp: udp,
                local: v6 ? text(net.insi_laddr.ina_6) : text(net.insi_laddr.ina_46.i46a_addr4),
                localPort: UInt16(truncatingIfNeeded: net.insi_lport).byteSwapped,
                remote: v6 ? text(net.insi_faddr.ina_6) : text(net.insi_faddr.ina_46.i46a_addr4),
                remotePort: UInt16(truncatingIfNeeded: net.insi_fport).byteSwapped))
        }
        return result
    }

    private static func text(_ value: in_addr) -> String {
        var value = value
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        return inet_ntop(AF_INET, &value, &buffer, socklen_t(buffer.count)) == nil ? "" : String(cString: buffer)
    }

    private static func text(_ value: in6_addr) -> String {
        var value = value
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return inet_ntop(AF_INET6, &value, &buffer, socklen_t(buffer.count)) == nil ? "" : String(cString: buffer)
    }
}
