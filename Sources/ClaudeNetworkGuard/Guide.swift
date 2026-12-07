import SwiftUI

/// 「说明」页和第一次打开时的提示共用的内容，两边说的是同一件事。
enum Guide {
    static let covered = "从 Guard 启动的 Claude Desktop，包括聊天、Code、内置浏览器、终端面板，以及它们运行的命令"

    static let notCovered = [
        "claude.ai 网页版、手机上的 Claude",
        "浏览器里的 Claude 插件（Claude in Chrome）",
        "从程序坞直接打开的 Claude Desktop",
        "你自己在终端或编辑器里运行的 claude",
        "Claude 打开的其他软件，例如 Safari、Xcode、模拟器：它们用自己的网络",
    ]

    static let beforeStart = [
        "Claude Desktop：用 ⌘Q 完全退出。",
        "浏览器里的 Claude 插件（Claude in Chrome）：每个浏览器都停用或卸载。",
        "浏览器里的 claude.ai：退出登录。它和插件都不在保护里，没开保护时照常走当前网络，USB 保护时会被拦，并一直提醒。",
        "终端里的 claude，和 VS Code、JetBrains 里的 Claude Code 插件。",
        "系统代理（Clash 等软件里的“系统代理”开关）。整机 VPN 不用关。",
        "带“DNS 代理”的公司或学校安全软件。在「系统设置 › 网络 › 过滤条件与代理」里看。",
    ]

    static let notes = [
        "保护靠后台组件。第一次要安装，需要输一次管理员密码；组件更新时也要再输。",
        "USB 认可线路时，要用 Chrome、Edge、Brave 这类浏览器打开检测网站，Safari 不行。",
        "关掉窗口 Guard 仍在菜单栏运行，点程序坞图标就能叫回来。完全退出用菜单栏里的「退出 Guard」。",
    ]
}

/// 管 / 不管的一行。
struct GuideRow: View {
    let yes: Bool
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: yes ? "checkmark.circle.fill" : "minus.circle").foregroundStyle(yes ? Color.guardGreen : .secondary).frame(width: 18)
                .accessibilityLabel(yes ? "管" : "不管")
            Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct GuideBullet: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Circle().fill(Color.secondary).frame(width: 4, height: 4).padding(.horizontal, 7).accessibilityHidden(true)
            Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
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
            HStack(alignment: .top, spacing: 16) {
                Panel(title: "管什么，不管什么") {
                    VStack(alignment: .leading, spacing: 9) {
                        GuideRow(yes: true, text: Guide.covered)
                        ForEach(Guide.notCovered, id: \.self) { GuideRow(yes: false, text: $0) }
                    }
                }
                Panel(title: "启动前先关掉") {
                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(Guide.beforeStart, id: \.self) { GuideBullet(text: $0) }
                    }
                }
            }
            Panel(title: "另外") {
                VStack(alignment: .leading, spacing: 7) {
                    ForEach(Guide.notes, id: \.self) { GuideBullet(text: $0) }
                }
            }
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
