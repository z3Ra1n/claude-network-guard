import Darwin
import Foundation

/// 看着有哪些程序在连 Claude 的地址（guardflows）。只用来认出拦下的是谁；它没开起来、卡住或退出时，拦截照旧。
public final class FlowWatch {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let ready = DispatchSemaphore(value: 0)
    private let gid: gid_t
    private let lock = NSLock()
    private var flows = FlowTable()
    private var readyAt: Date?
    private let owner: uid_t
    private let helper: String
    /// 只看得到这个用户自己的程序。
    public let limited: Bool
    /// 以普通用户身份去敲门的那个进程，和它的连接有没有看到：开着时、关掉后。
    private var knocker: Process?
    private var knocks = 0
    private var seenOpen = false
    private var seenClosed = false
    private var stopped = false
    private var asked: [AddressBlock] = []

    public init?(gid: gid_t, owner: uid_t, limited: Bool = false, helper: String = GuardContract.flows) {
        self.gid = gid
        self.owner = owner
        self.helper = helper
        self.limited = limited
        process.executableURL = URL(fileURLWithPath: helper)
        process.arguments = limited ? ["as", String(owner)] : []
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        // 它要是卡住不读，写不进去就算它坏了，不能连累后台一起卡住。
        let descriptor = input.fileHandleForWriting.fileDescriptor
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        _ = fcntl(descriptor, F_SETNOSIGPIPE, 1)
        do { try process.run() } catch { return nil }
        var pending = Data()
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard let self, !data.isEmpty else { handle.readabilityHandler = nil; return }
            pending.append(data)
            while let end = pending.firstIndex(of: 10) {
                self.take(String(decoding: pending[pending.startIndex..<end], as: UTF8.self))
                pending.removeSubrange(pending.startIndex...end)
            }
        }
    }

    private func take(_ line: String) {
        lock.lock()
        defer { lock.unlock() }
        if line == "ready" { readyAt = Date(); ready.signal(); return }
        if line.hasPrefix("gone\t") { if let id = UInt64(line.dropFirst(5)) { flows.close(id, at: Date()) }; return }
        guard let flow = ServiceFlow(line) else { return }
        if flow.pid == getpid() { return }
        if flow.pid == knocker?.processIdentifier {
            if flow.state == "Closed" { seenClosed = true } else { seenOpen = true }
            return
        }
        // 当场就认：有的程序连一下就退出了。
        flows.note(flow) { flow in
            let entry = ProcessAudit.entry(flow.pid)
            let caller = ServiceCaller.identify(flow)
            return (caller, entry?.gid == self.gid || entry?.realGID == self.gid || caller.path == GuardContract.relay)
        }
    }

    public var alive: Bool { process.isRunning }
    public var table: FlowTable { lock.lock(); defer { lock.unlock() }; return flows }
    /// 普通用户的测试连接，开着时和关掉后都看到了，才算真的在工作：权限不够时系统不报错，只是少给。
    public var working: Bool { lock.lock(); defer { lock.unlock() }; return seenOpen && seenClosed && process.isRunning }
    /// 在工作，而且所有用户的程序都看得到。
    public var complete: Bool { working && !limited }
    /// 敲了三次门都没看全。
    public var failed: Bool { knocks >= 3 && knocker?.isRunning != true && !working }
    /// 从那时起，所有程序的连接都看得到，“没有软件对得上”才说得出口。
    public func covers(_ date: Date) -> Bool { lock.lock(); defer { lock.unlock() }; return !limited && seenOpen && seenClosed && process.isRunning && readyAt.map { $0 <= date } == true }

    public func waitUntilReady(_ seconds: Double) { _ = ready.wait(timeout: .now() + seconds) }

    /// 按这组地址看，并把还开着的连接重报一遍。不给地址就沿用上一组。第一次问过之后它才算准备好。
    public func ask(_ networks: [AddressBlock] = []) {
        guard !stopped else { return }
        if !networks.isEmpty { asked = networks }
        let bytes = Array(((asked.map(\.description) + [ServiceShield.canary]).joined(separator: " ") + "\n").utf8)
        if Darwin.write(input.fileHandleForWriting.fileDescriptor, bytes, bytes.count) != bytes.count { stop() }
    }

    /// 让一个普通用户的进程去连文档专用的假地址，看报不报。这个包会被服务拦截的规则拦在本机。每秒叫一次，直到确认。
    public func prove() {
        guard !stopped, !working else { return }
        if let knocker, knocker.isRunning { return ask() }  // 开着的连接要问才报
        guard knocks < 3 else { return }
        knocks += 1
        let next = Process()
        next.executableURL = URL(fileURLWithPath: helper)
        next.arguments = ["knock", String(owner), ServiceShield.canary]
        next.standardInput = FileHandle.nullDevice
        next.standardOutput = FileHandle.nullDevice
        next.standardError = FileHandle.nullDevice
        guard (try? next.run()) != nil else { return }
        lock.lock()
        defer { lock.unlock() }
        knocker = next
    }

    public func stop() {
        guard !stopped else { return }
        stopped = true
        output.fileHandleForReading.readabilityHandler = nil
        try? input.fileHandleForWriting.close()
        if process.isRunning { process.terminate() }
        if let knocker, knocker.isRunning { knocker.terminate() }
    }
}
