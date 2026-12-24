import SwiftUI

/// 「说明」页和第一次打开时的提示共用的内容，两边说的是同一件事。每件事只说一次。
enum Guide {
    struct Item: Hashable {
        let text: String
        var detail: String?
    }

    static let covered = Item(text: "从 Guard 启动的 Claude Desktop", detail: "包括聊天、Code、内置浏览器、终端面板，以及它们运行的命令")

    static let notCovered = [
        "claude.ai 网页版、手机上的 Claude",
        "浏览器里的 Claude 插件（Claude in Chrome）",
        "不经 Guard、直接打开的 Claude Desktop",
        "你自己在终端或编辑器里运行的 claude",
        "Claude 打开的其他软件，如 Safari、Xcode、模拟器",
    ]

    static let scopeNote = "不管的这些用你当前的网络；USB 保护时，它们连 Claude 会被尽量拦下。"

    static let beforeStart = [
        Item(text: "⌘Q 完全退出 Claude Desktop"),
        Item(text: "停用或卸载每个浏览器里的 Claude 插件"),
        Item(text: "浏览器里的 claude.ai 退出登录"),
        Item(text: "退出终端里的 claude 和编辑器里的 Claude Code 插件", detail: "如 VS Code、JetBrains 里的"),
        Item(text: "关掉系统代理", detail: "如 Clash 里的“系统代理”开关；整机 VPN 只有用数据线时要先断开，启动后可以再连"),
        Item(text: "关掉带 DNS 代理的安全软件", detail: "多见于公司或学校的软件，在「系统设置 › 网络 › 过滤条件与代理」里看"),
    ]

    static let problems = [
        Item(text: "线断了", detail: "Claude 会断网，但不会退出。接好后点「检查并恢复」，不会自动恢复。"),
        Item(text: "IP 变了", detail: "手机常在几个出口 IP 之间轮换，检查时会把这一组找出来一起认可，组内轮换不影响使用。出现组外的新 IP 会断网：同运营商、同地区的由你决定放不放行，否则要重新检查并认可。真的换成组外 IP 时的断网还没验证过。"),
        Item(text: "要重新登录", detail: "登录会跳到外部浏览器，保护中会被拦。先停止保护；用 USB 的话再关掉 Wi‑Fi，让整台 Mac 走手机。登录好后打开 Wi‑Fi，再从 Guard 启动。这套流程还没完整走过一遍。"),
        Item(text: "Claude 要更新", detail: "在保护里直接更新。它退出装好后，Guard 先核对出口 IP，再在保护里重新打开。下载走所选线路，用手机会耗流量；信号差时下载会挤满线路，Guard 核对不到 IP 就会断网，等信号好些再更新。USB、热点保护中实测过真实更新，VPN 保护中还没实测。"),
        Item(text: "登录后有些页面打不开", detail: "多半是跳到了外部浏览器。把链接复制到 Claude 的内置浏览器里打开。"),
        Item(text: "Guard 闪退了", detail: "保护不受影响：断网和拦截由后台组件和系统内核执行。重开 Guard 接不回原来的会话，要先结束它再重新启动。"),
        Item(text: "在终端里用 claude", detail: "平时不受保护。USB 保护时，先在终端里运行 \"/Applications/Claude Network Guard.app/Contents/Resources/guard-shell.sh\"（带引号），之后在这个终端里运行的 claude 才走 USB。测过它能经 USB 连上 Claude 的服务器，但没有登录后实际用过，不保证都能用。VPN、热点保护时，它和其他软件一样走所选线路，断线后被拦。"),
    ]

    static let limits = [
        "线没断、对方悄悄换了 IP：要几秒到十几秒才发现并断网",
        "截图、网页、文件里写着的 IP：Claude 读到就知道",
        "苹果系统自己的请求，如推送、证书检查",
        "在 Anthropic 服务器上执行的操作，如联网搜索：本来就不经过这台 Mac",
        "不能让账号更安全，也不保证 Anthropic 怎么看待某个 IP",
    ]

    static let notes = [
        "第一次使用要安装后台组件，需要输一次管理员密码；组件更新时也要再输。",
        "USB 认可线路时，要用 Chrome、Edge、Brave 这类浏览器打开检测网站，Safari 不行。",
        "关掉窗口后 Guard 仍在菜单栏运行，点程序坞图标能叫回来；完全退出用菜单栏里的「退出 Guard」。",
    ]
}

/// 管什么、不管什么。
struct ScopeList: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.guardGreen).frame(width: 18).accessibilityLabel("管")
                VStack(alignment: .leading, spacing: 2) {
                    Text(Guide.covered.text).font(.callout.weight(.semibold))
                    if let detail = Guide.covered.detail { Text(detail).font(.caption).foregroundStyle(.secondary) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(Guide.notCovered, id: \.self) { text in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: "minus.circle").foregroundStyle(.secondary).frame(width: 18).accessibilityLabel("不管")
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            Text(Guide.scopeNote).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.top, 2)
        }
    }
}

/// 启动前要关掉的。
struct StartList: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(Guide.beforeStart, id: \.self) { GuideBullet(text: $0.text, detail: $0.detail) }
        }
    }
}

/// 遇到问题：默认收起，点开才看怎么办。
struct ProblemList: View {
    @StateObject private var opened = ViewState<Set<String>>([])

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Guide.problems, id: \.self) { item in
                let open = opened.value.contains(item.text)
                VStack(alignment: .leading, spacing: 6) {
                    Button {
                        withAnimation(.easeOut(duration: 0.15)) {
                            if open { opened.value.remove(item.text) } else { opened.value.insert(item.text) }
                        }
                    } label: {
                        HStack {
                            Text(item.text).font(.callout.weight(.medium)).foregroundStyle(.primary)
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                .rotationEffect(.degrees(open ? 90 : 0))
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityValue(open ? "已展开" : "已收起")
                    if open, let detail = item.detail {
                        Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .tableRow()
            }
        }
    }
}

/// 保护范围和启动前并排，两个框一样高。
struct ScopeAndStart: View {
    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            Panel(title: "保护范围") { ScopeList().frame(maxHeight: .infinity, alignment: .top) }
            Panel(title: "启动前") { StartList().frame(maxHeight: .infinity, alignment: .top) }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct GuideNotes: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(Guide.notes, id: \.self) { Text($0) }
        }
        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

struct GuideBullet: View {
    let text: String
    var detail: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Circle().fill(Color.secondary).frame(width: 4, height: 4).padding(.horizontal, 7).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(text).font(.callout)
                if let detail { Text(detail).font(.caption).foregroundStyle(.secondary) }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// 第一次打开时弹一次。这里的内容在「说明」页都能再找到。
struct IntroSheet: View {
    var openHelp: () -> Void
    var done: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top, spacing: 14) {
                GuardMark().frame(width: 44, height: 44)
                VStack(alignment: .leading, spacing: 4) {
                    Text("用之前先看一下").font(.system(size: 20, weight: .bold)).accessibilityAddTraits(.isHeader)
                    Group {
                        Text("只放行你认可过的 IP：断线或出现没认可过的 IP，Claude 立刻断网，不会偷偷换线。")
                        Text("不启动保护时什么都不做，Claude 和平时一样。")
                    }
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            ScopeAndStart()
            GuideNotes()
            HStack(spacing: 10) {
                Text("这些在「说明」里都能再看到。").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("看完整说明", action: openHelp)
                Button("我知道了", action: done).primaryButton().keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 780)
        .background(Color.paper)
        .tint(Color.guardAccent)
    }
}
