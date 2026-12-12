import SwiftUI

/// App 内说明。和 README、BOUNDARIES.md 说的是同一件事，这里只留用的时候要知道的。
struct HelpView: View {
    var body: some View {
        PageHeading(title: "说明", subtitle: "管什么、启动前做什么、遇到问题怎么办。")
        ScopeAndStart()
        Panel(title: "遇到问题", rows: true) { ProblemList() }
        Panel(title: "做不到的") {
            VStack(alignment: .leading, spacing: 7) {
                ForEach(Guide.limits, id: \.self) { GuideBullet(text: $0) }
            }
        }
        VStack(alignment: .leading, spacing: 4) {
            GuideNotes()
            Text("非官方软件，与 Anthropic 无关。Claude 的名字和形象属于 Anthropic。").font(.caption).foregroundStyle(.secondary)
        }
    }
}
