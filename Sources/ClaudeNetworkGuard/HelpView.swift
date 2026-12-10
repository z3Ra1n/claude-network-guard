import SwiftUI

/// App 内说明。和 README、BOUNDARIES.md 说的是同一件事，这里只留用的时候要知道的。
struct HelpView: View {
    var body: some View {
        PageHeading(title: "说明", subtitle: "它管什么、不管什么、遇到事情怎么办。")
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
        Panel(title: "另外") {
            VStack(alignment: .leading, spacing: 7) {
                ForEach(Guide.notes, id: \.self) { GuideBullet(text: $0) }
            }
        }
        Panel(title: "终端里的 claude") {
            VStack(alignment: .leading, spacing: 7) {
                Text("平时不受保护。USB 保护时会被拦住；VPN 和热点保护时，它和其他软件一样走这条线，断线后被拦。")
                Text("想受保护，要同时满足：正在用 USB 保护，而且在 `guard-shell.sh` 打开的那个窗口里运行。这个方式还没有完整实测。")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
        }
        Panel(title: "遇到事情怎么办") {
            VStack(alignment: .leading, spacing: 12) {
                item("要重新登录", "登录会跳到外部浏览器，保护中会被拦。先停止保护；用 USB 的话再关掉 Wi‑Fi，让整台 Mac 走手机；登录好，打开 Wi‑Fi，再从 Guard 启动。")
                item("线断了", "Claude 断网但不退出。接好后点“检查并恢复”，不会自动恢复。")
                item("IP 变了", "手机运营商常在几个出口 IP 之间轮换，检查时会把这一组都找出来一起认可。组内轮换不影响使用；出现组外的新 IP 会断网，同运营商、同地区的由你决定放不放行，否则要重新检查、看网站、认可。")
                item("Claude 要更新", "在保护里直接更新就行，不用切线路。它会退出装好，再由 Guard 在保护里重新打开。下载走的是所选线路，用手机会耗流量。")
                item("登录后某些页面打不开", "多半是它打开了外部浏览器。复制链接到 Claude 的内置浏览器里。")
                item("Guard 闪退了", "不影响。断网和拦截由后台组件和系统内核执行。没有安装组件时例外：会退出 Claude。")
            }
        }
        Panel(title: "防不住的") {
            VStack(alignment: .leading, spacing: 7) {
                GuideBullet(text: "线没断、对方悄悄换了 IP：约几秒到十几秒后才发现并断网。")
                GuideBullet(text: "写在截图、网页、文件里的 IP：Claude 读到就知道了。")
                GuideBullet(text: "苹果系统自己的请求，例如推送、检查证书。")
                GuideBullet(text: "在 Anthropic 服务器上执行的操作，例如联网搜索：本来就不经过这台 Mac。")
                GuideBullet(text: "它不能让账号“更安全”，也不保证 Anthropic 怎么看待某个 IP。")
            }
        }
        Text("非官方软件，与 Anthropic 无关。Claude 的名字和形象属于 Anthropic。").font(.caption).foregroundStyle(.secondary)
    }

    private func item(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.callout.weight(.semibold))
            Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}
