import AppKit
import SwiftUI

struct ActivityPanel: View {
    let network: [GuardModel.Event]
    let sessions: [GuardSession.Entry]

    /// 默认只看重要的；每一步的过程和网络变化在「全部」里。
    @StateObject private var showAll: ViewState<Bool>

    init(network: [GuardModel.Event], sessions: [GuardSession.Entry], showAll: Bool = false) {
        self.network = network
        self.sessions = sessions
        _showAll = StateObject(wrappedValue: ViewState(showAll))
    }

    var body: some View {
        let all = (sessions.map(Record.init) + network.map(Record.init(network:))).sorted { $0.date > $1.date }
        let shown = showAll.value ? all : all.filter { !$0.kind.isDetail }
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                Picker("显示哪些记录", selection: $showAll.value) {
                    Text("重要").tag(false)
                    Text("全部").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                Spacer()
                Button { copy(shown) } label: { Label("复制记录", systemImage: "doc.on.doc") }
                    .disabled(shown.isEmpty)
            }
            if shown.isEmpty {
                Panel {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("暂无记录", systemImage: "text.alignleft").font(.headline)
                        Text(all.isEmpty ? "启动、停止、检查和异常会记在这里。" : "「全部」里有 \(all.count) 条过程和网络变化。")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                ForEach(RecordList.days(shown)) { day in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(RecordList.dayTitle(day.start))
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            .padding(.horizontal, 4)
                            .accessibilityAddTraits(.isHeader)
                        Panel(rows: true) {
                            ForEach(day.rows) { RecordRowView(row: $0) }
                        }
                    }
                }
                if !showAll.value, all.count > shown.count {
                    Text("「全部」里还有 \(all.count - shown.count) 条过程和网络变化。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    private func copy(_ records: [Record]) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(records.map(\.line).joined(separator: "\n"), forType: .string)
    }
}

struct RecordRowView: View {
    let row: RecordRow

    var body: some View {
        let record = row.record
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(RecordList.time(record.date))
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                .frame(width: 38, alignment: .leading)
            Image(systemName: record.kind.symbol)
                .font(.system(size: 13)).foregroundStyle(record.kind.color)
                .frame(width: 16)
                .accessibilityLabel(record.kind.label)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(record.title).font(.subheadline)
                    if row.count > 1 {
                        Text("×\(row.count)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                if let detail = record.detail, !detail.isEmpty {
                    Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(record.kind == .blocked ? 3 : 1).truncationMode(.tail)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .top) { Rectangle().fill(Color.hairline).frame(height: 1) }
        .help(RecordList.tooltip(row))
        .accessibilityElement(children: .combine)
    }
}
