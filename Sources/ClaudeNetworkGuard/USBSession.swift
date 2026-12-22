import AppKit
import Foundation
import GuardCore

private struct USBFailure: Error { let title: String; let detail: String; var vpn = false }

/// USB 专线会话：检查 → 内核规则生效 → 组内自检 → 启动 → 监视。
/// 断线后应用保留运行但被内核锁在本机，由用户决定恢复或停止，绝不自动换线。
extension GuardSession {
    func startUSB() {
        guard !active, !releasing, !checkingNetwork, let selection = target else { return }
        guard let acquired = AppSessionLock() else {
            refuseStart("已有受保护会话", "请先结束另一场会话。")
            return
        }
        guard NSRunningApplication.runningApplications(withBundleIdentifier: selection.identity.bundleID).isEmpty else {
            refuseStart("Claude 已在运行", "请先按 ⌘Q 退出 Claude，再从 Guard 启动。")
            return
        }
        let run = beginUSB(acquired)
        Task {
            do {
                _ = try await Task.detached(priority: .userInitiated) { try selection.checked() }.value
                let port = try await establish(selection, wanted: { self.usbRun(run) && !self.stopping })
                usbRelayPort = port
                guard usbRun(run), !stopping else { throw USBFailure(title: "启动已取消", detail: "没有打开 Claude。") }
                let app = try await Self.launchIsolated(selection, port: port, locked: isolation.lockdown)
                adopt(app, run: run)
                // 打开 Claude 的这段时间里用户点了取消：按停止会话处理，结束它并撤销规则。
                guard usbRun(run), !stopping else {
                    await stopNative(run, title: "启动已取消", detail: "已退出刚打开的 Claude，恢复普通模式。")
                    return
                }
                setState("USB 专线会话进行中", "\(selection.displayName) 只经 \(isolation.status?.interface ?? "USB") 联网，其他应用使用原来的网络。")
                await watchUSB(run)
            } catch {
                guard usbRun(run) else { return }
                let failure = error as? USBFailure ?? USBFailure(title: "USB 专线未启动", detail: Self.describe(error))
                finishUSB(failure.title, failure.detail, vpn: failure.vpn)
            }
        }
    }

    /// 检查线路并让规则生效，返回转发端口。任一项不通过即抛出。
    private func establish(_ selection: TargetProfile, requireApproval: Bool = true, wanted: @escaping () -> Bool = { true }) async throws -> UInt16 {
        // 只断自己这场会话：用户已取消或已开了新会话时，迟到的检查不能去动后台当前的会话。
        func blockIfOurs() async { if wanted() { _ = try? await IsolationModel.command(.init(.block)) } }
        await isolation.refresh()
        guard isolation.ready else { throw USBFailure(title: "隔离组件未就绪", detail: "请先在「设置」里安装或更新组件。") }
        if isolation.lockdown, !selection.canConfine {
            throw USBFailure(title: "它不支持锁死模式", detail: "它自带 App Sandbox，请在「设置」里关闭锁死模式。")
        }
        guard isolation.lines.count == 1, let line = isolation.lines.first else {
            throw USBFailure(title: "没有可用的 iPhone USB", detail: isolation.lines.isEmpty
                ? "请连接数据线、解锁手机并打开个人热点。" : "同时识别到多台 iPhone，请只保留一台。")
        }
        // Mac 另有一条线路（Wi‑Fi、VPN）时，拿它作对照，证明 Claude 从那条线出不去。
        // 只插 USB、不连别的网时没有可以泄漏的线路，跳过对照；之后再连上 Wi‑Fi，规则照样只放 Claude 走 USB。
        let route = NetworkCheck.route(to: "1.1.1.1")
        let path = route?.interface == line.interface ? nil : route?.interface
        // 检查之后才连上的同一台手机的热点，启动时再拦一次。
        if LineCheck.samePhone(route: route, interface: line.interface, gateway: line.gateway) {
            throw USBFailure(title: "Wi‑Fi 和 USB 是同一台手机", detail: LineCheck.samePhoneDetail)
        }
        // 开着整机 VPN 多半过不了自检，要等半分钟才知道：先说清楚。恢复时没有别的入口，照常交给自检判断。
        let tunnel = NetworkCheck.isTunnel(path)
        if tunnel, !isolation.lockdown, !ignoringVPN, !lineCut, !recovering {
            throw USBFailure(title: "整机 VPN 开着", detail: "没有打开 Claude。", vpn: true)
        }
        guard let allowed = isolation.allowed else { throw USBFailure(title: "允许的内网地址写得不对", detail: "请在「设置」里改成 10.1.2.3:22 这样的格式，或清空。") }
        setState("正在检查两条线路", "分别测量 USB 与 Mac 原线路的公网出口。")
        async let first = LineExit.read(interface: line.interface)
        async let second: LineExit? = path == nil ? nil : LineExit.read(interface: nil)
        let (usb, other) = await (first, second)
        usbExit = usb
        otherExit = other
        guard let usb else { throw USBFailure(title: "USB 没有联网", detail: "\(line.interface) 已连接，但无法访问外网。请检查手机信号和流量。") }
        // Wi‑Fi 暂时没网（还没连上、要网页登录）时同样没有可以泄漏的线路，不拿它作对照。
        if let other {
            let samePhone = usb.address == other.address || approvedGroup(.usb)?.contains(other.address) == true
            guard !samePhone else {
                throw USBFailure(title: "Wi‑Fi 和 USB 是同一台手机", detail: "Wi‑Fi 连的是这台 iPhone 的热点，分不出两条线。请关掉 Wi‑Fi 只用 USB，或连别的 Wi‑Fi，或改用热点模式。")
            }
        }
        let otherAddress = other?.address ?? ""
        // 自检时运营商可能换到组里另一个出口：认可的那组、刚才检查到的那组都算 USB。
        let exits = Set([usb.address] + (approvedGroup(.usb) ?? []) + (lineCheck?.mode == .usb ? lineCheck?.group ?? [] : []))
        usbExits = exits
        if !requiredRegion.isEmpty, usb.country != requiredRegion {
            throw USBFailure(title: "USB 出口地区不符", detail: "当前为 \(usb.country ?? "未知")，设定为 \(requiredRegion)。")
        }
        if requireApproval {
            guard approvedLine(.usb) != nil else {
                throw USBFailure(title: "这个 IP 还没认可", detail: lineCut || recovering
                    ? "现在的 USB 公网 IP 没有认可过。请先在「首页」检查线路、看网站、认可，再恢复。"
                    : "请在「首页」检查线路，去网站看过后点“认可这个 IP”。")
            }
            // 再从 USB 采样一次：全部在认可的那组里才继续；组外的新 IP 交给用户判断。
            setState("正在核对出口 IP", "从 USB 多读几次公网 IP，确认都在你认可的那组里。")
            if let problem = await checkGroup(.usb, interface: line.interface) {
                throw USBFailure(title: "出口 IP 不在认可的那组里", detail: problem)
            }
        }
        // 线路检查花了几秒：这期间会话可能已被取消或换掉，过期的任务不能再去改后台。
        guard wanted() else { throw USBFailure(title: "已取消", detail: "会话已经结束或换掉，没有改动保护。") }
        let status = try await IsolationModel.command(.init(.arm, mode: .usb, interface: line.interface,
                                                            domains: selection.serviceHosts, strictDNS: isolation.strictDNS && !isolation.lockdown, confined: selection.canConfine, expectedExit: usb.address, expectedExits: requireApproval ? approvedGroup(.usb) : (lineCheck?.mode == .usb ? lineCheck?.group : nil), allowed: requireApproval ? allowed.map(\.text) : [], hold: true,
                                                            relayPort: lineCut || recovering ? usbRelayPort : nil,
                                                            app: requireApproval ? selection.identity.executable : nil))
        guard let port = status.relayPort else {
            await blockIfOurs()
            throw USBFailure(title: "USB 转发器未就绪", detail: "请重试。")
        }
        setState("正在做隔离自检", "以受保护身份主动尝试其他线路，全部失败才会启动 Claude。" + (tunnel ? "开着 VPN 时可能要等半分钟。" : ""))
        // 规则刚生效或刚恢复时网络可能短暂抖动，最多重试一次。
        var evidence = await IsolationModel.prove(usb: line.interface, other: path ?? "none", port: port, confined: selection.canConfine, locked: isolation.lockdown)
        if evidence?.passed(usb: usb.address, other: otherAddress, exits: exits) != true {
            try? await Task.sleep(for: .seconds(1))
            evidence = await IsolationModel.prove(usb: line.interface, other: path ?? "none", port: port, confined: selection.canConfine, locked: isolation.lockdown)
        }
        proof = evidence
        proofAt = Date()
        guard let evidence, evidence.passed(usb: usb.address, other: otherAddress, exits: exits) else {
            await blockIfOurs()
            let failed = evidence?.rows(usb: usb.address, other: otherAddress, exits: exits).filter { !$0.passed && $0.blocking }.map(\.id) ?? ["自检程序未完成"]
            // 只有默认路径连不上、没有走到别的线路：是整机 VPN 让系统丢了回包，不是泄漏。
            if tunnel, evidence?.tcp.isEmpty == true, failed == ["TCP 默认路径"] {
                throw USBFailure(title: "整机 VPN 开着，自检没通过", detail: "请先断开 VPN 再试，成功后可以再连上。", vpn: true)
            }
            throw USBFailure(title: "隔离自检未通过", detail: "未通过：" + failed.joined(separator: "、") + "。没有放行 Claude。可以再试一次；还是不行，先关掉 VPN 和代理软件，再重新检查。")
        }
        // 让界面拿到生效后的状态，避免用旧的“已阻断”误判。
        await isolation.refresh()
        // 拦截规则要用假地址验证过真的在拦，才打开应用。
        for _ in 0..<12 where !selection.serviceHosts.isEmpty && isolation.status?.shield?.verified != true {
            try? await Task.sleep(for: .milliseconds(500))
            await isolation.refresh()
        }
        guard selection.serviceHosts.isEmpty || isolation.status?.shield?.verified == true else {
            await blockIfOurs()
            throw USBFailure(title: "服务拦截未生效", detail: "无法确认保护外的软件连不上 Claude，没有启动 Claude。")
        }
        // 检查期间用户取消、会话已换掉：不放行，保持断网。
        guard wanted() else {
            throw USBFailure(title: "已取消", detail: "恢复没有完成，Claude 仍然断网。")
        }
        // 全部检查通过：恢复时被暂停的 Claude 现在才继续运行。后台只认同一次 arm 的编号，
        // 且回复必须仍是生效、未暂停，才算放行；检查中又断线或超时，后台会拒绝。
        let resumed = try? await IsolationModel.command(.init(.resume, holdID: status.holdID))
        guard let resumed, resumed.state == .armed, resumed.held != true else {
            await blockIfOurs()
            throw USBFailure(title: "没能让 Claude 继续运行", detail: "检查期间线路或状态变了，已保持断网。请重试。")
        }
        return port
    }

    func recoverUSB() {
        guard usbSession, lineCut, !recovering, !stopping, let selection = target, let run = currentRun else { return }
        beginRecovery()
        Task {
            do {
                _ = try await establish(selection, wanted: { self.usbRun(run) && !self.stopping })
                guard usbRun(run), !stopping else { return }
                endRecovery(locked: false)
                setState("USB 专线已恢复", "重新检查和自检已通过，Claude 可以继续联网。")
            } catch {
                guard usbRun(run) else { return }
                endRecovery(locked: true)
                let failure = error as? USBFailure
                setState("Claude 仍然断网", (failure.map { $0.title + "。" + $0.detail } ?? Self.describe(error)) + " Claude 没有换到其他线路。")
            }
        }
    }

    /// 在隔离组里用空白资料的浏览器打开检测网站：走的是 USB，和之后的 Claude 同一条线路。不启动 Claude。
    func startUSBSiteTest() {
        guard !active, !releasing, !checkingNetwork, let target else { return }
        guard let check = lineCheck, check.usable(for: .usb, now: Date()) else { return siteProblem("请先点“检查线路”，通过后再打开网站。") }
        guard let url = SiteBrowser.find() else {
            return siteProblem("USB 首次认可需要 Chrome、Edge、Brave 这类 Chromium 浏览器（Safari 不行，它没法单独走 USB）。请先安装其中一个，再点“打开网站”。")
        }
        guard NSRunningApplication.runningApplications(withBundleIdentifier: target.identity.bundleID).isEmpty else {
            return siteProblem("请先按 ⌘Q 退出 \(target.displayName)，测完再从 Guard 启动。")
        }
        guard let acquired = AppSessionLock() else { return siteProblem("请先结束另一场会话。") }
        let run = beginUSB(acquired)
        setSiteTesting(true)
        let profile = FileManager.default.temporaryDirectory.appendingPathComponent("guard-site-\(UUID().uuidString)", isDirectory: true)
        Task {
            defer { try? FileManager.default.removeItem(at: profile) }
            do {
                var browser = try await Task.detached(priority: .userInitiated) { try TargetProfile.inspect(url) }.value
                guard browser.usesChromium else { throw USBFailure(title: "网站没有打开", detail: "这个浏览器不支持走 USB。") }
                browser.serviceHosts = target.serviceHosts
                let port = try await establish(browser, requireApproval: false, wanted: { self.usbRun(run) && !self.stopping })
                guard usbRun(run), !stopping else { throw USBFailure(title: "已取消", detail: "没有打开网站。") }
                guard check.contains(usbExit?.address) else { throw USBFailure(title: "网站没有打开", detail: "USB 的公网 IP 不在刚才检查到的那组里了，请重新检查。") }
                try FileManager.default.createDirectory(at: profile, withIntermediateDirectories: true)
                let app = try await Self.launchIsolated(browser, port: port, locked: isolation.lockdown, extra: SiteBrowser.arguments(profile: profile.path))
                adopt(app, run: run)
                siteOpened(usbExit?.address, line: "iPhone USB")
                setState("正在用 USB 打开检测网站", "看完回到 Guard，觉得可以就认可这个 IP，再点“看完了”。")
                while usbRun(run), !stopping, !app.isTerminated {
                    if let status = isolation.status, status.state != .armed {
                        // 检测时还没认可，后台核对的是刚才检查到的那组出口。
                        let why = status.reason == "exit_changed" ? "出口换成了刚才检查时没见过的 IP，请重新检查线路" : IsolationModel.explain(status.reason ?? "状态异常")
                        await stopNative(run, title: "检测已中断", detail: why + "。")
                        return
                    }
                    try? await Task.sleep(for: .seconds(1))
                }
                if usbRun(run), !stopping { finishUSB("检测窗口已关闭", "已恢复普通模式。") }
            } catch {
                guard usbRun(run) else { return }
                let failure = error as? USBFailure ?? USBFailure(title: "网站没有打开", detail: Self.describe(error))
                finishUSB(failure.title, failure.detail, vpn: failure.vpn)
            }
        }
    }

    private func watchUSB(_ run: UUID) async {
        var lost = 0
        while usbRun(run), !stopping {
            guard let app = runningApp else { return }
            if app.isTerminated {
                if await reopenIfRestarting(run, after: app) { continue }
                guard usbRun(run), !stopping else { return }
                await finishNativeWithProcessCheck("Claude 已退出", "USB 专线会话结束，已恢复普通模式。")
                return
            }
            closeUnprotectedInstances(except: app.processIdentifier)
            if let status = isolation.status {
                lost = 0
                if status.state != .armed, !lineCut, !recovering {
                    let reason = IsolationModel.explain(status.reason ?? "状态异常")
                    lockUSB()
                    let moved = status.reason == "exit_changed", unknown = status.reason == "exit_unverified"
                    let title = moved ? "USB 的公网 IP 变了，Claude 已断网" : unknown ? "读不到 USB 的公网 IP，Claude 已断网"
                        : ["line_lost", "line_changed", "relay_exited"].contains(status.reason ?? "") ? "USB 已断开，Claude 已断网" : "USB 专线中断，Claude 已断网"
                    let next = moved ? "确认新 IP 可以接受后" : unknown ? "手机信号恢复后" : "重新插好或排除问题后"
                    setState(title, reason + "。Claude 保持打开但无法联网，不会换到 Wi‑Fi 或 VPN。" + next + "点「检查并恢复」。")
                    GuardNotifications.shared.report(title: "USB 专线中断", detail: reason + "。Claude 已断网，未切换到其他线路。")
                }
            } else {
                lost += 1
                // 守护进程短暂重启时内核规则仍在；持续失联说明无法继续确认，结束会话。
                if lost >= 8 {
                    await stopNative(run, title: "隔离组件失联，已停止 Claude", detail: "无法确认保护状态。")
                    return
                }
            }
            try? await Task.sleep(for: .seconds(1))
        }
    }

    private func closeUnprotectedInstances(except pid: pid_t) {
        guard let id = target?.identity.bundleID else { return }
        for other in NSRunningApplication.runningApplications(withBundleIdentifier: id) where other.processIdentifier != pid && !other.isTerminated {
            other.forceTerminate()
            closedOutsideAt = Date()
            recordEntry("关掉了保护外打开的 Claude", detail: "PID \(other.processIdentifier)", kind: .blocked)
            GuardNotifications.shared.report(title: "已关闭未受保护的实例", detail: "Claude 在保护范围外重新启动，已将其关闭。请从 Guard 重新启动。")
        }
    }

    static func describe(_ error: Error) -> String {
        switch error as? ControlClient.Failure {
        case .refused(let code)?: IsolationModel.explain(code) + "。"
        case .unavailable?: "隔离组件没有响应。"
        case nil: error.localizedDescription
        }
    }
}
