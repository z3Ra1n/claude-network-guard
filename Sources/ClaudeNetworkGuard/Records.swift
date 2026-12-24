import SwiftUI

/// 记录的种类：决定图标、颜色，以及「重要」里显示不显示。
enum RecordKind: String, Codable, CaseIterable, Sendable {
    case start, stop, ok, blocked, warning, problem, info, progress, network

    /// 每一步的过程和网络变化：只在「全部」里显示。
    var isDetail: Bool { self == .progress || self == .network }

    var symbol: String {
        switch self {
        case .start: "play.circle"
        case .stop: "stop.circle"
        case .ok: "checkmark.circle"
        case .blocked: "shield.lefthalf.filled"
        case .warning: "exclamationmark.circle"
        case .problem: "exclamationmark.triangle"
        case .info: "info.circle"
        case .progress: "ellipsis.circle"
        case .network: "network"
        }
    }

    var color: Color {
        switch self {
        case .start: .guardAccent
        case .ok: .guardGreen
        case .blocked, .warning: .guardAmber
        case .problem: .guardRed
        case .stop, .info, .progress, .network: .secondary
        }
    }

    var label: String {
        switch self {
        case .start: "开始"
        case .stop: "停止"
        case .ok: "正常"
        case .blocked: "拦截"
        case .warning: "注意"
        case .problem: "问题"
        case .info: "信息"
        case .progress: "过程"
        case .network: "网络变化"
        }
    }

    /// 没标种类的文字（状态标题、旧版本留下的记录）按字面判断。
    static func classify(_ text: String) -> RecordKind {
        if text.hasPrefix("正在") { return .progress }
        if NetworkEvent.allCases.contains(where: { $0.rawValue == text }) || text.hasPrefix("Mac 默认线路变为") { return .network }
        func has(_ words: [String]) -> Bool { words.contains { text.contains($0) } }
        if has(["拦截", "拦下", "已封锁", "关掉", "关闭了保护范围外"]) { return .blocked }
        if has(["断网", "断开", "未通过", "没有通过", "没通过", "未生效", "不可用", "失败", "不在认可", "无法", "尚未退出",
                "没有撤销", "需要更新", "已在运行", "已有受保护会话", "没有重新打开"]) { return .problem }
        if has(["没认可过", "仍有", "没能", "读不到"]) { return .warning }
        if has(["已恢复", "恢复正常", "通过", "已认可", "已放行"]) { return .ok }
        if has(["会话进行中", "会话监测中", "重新打开"]) { return .start }
        if has(["已停止", "已取消", "已结束", "已退出", "已关闭"]) { return .stop }
        return .info
    }

    /// 后台组件报来的事件：配一个短标题，原话留作细节。
    static func daemon(_ kind: String, detail: String) -> (title: String, kind: RecordKind) {
        switch kind {
        case "shield":
            if detail.contains("清掉") { return ("拦截规则被清掉，已重新装载", .warning) }
            if detail.contains("失败") { return ("拦截规则没能更新", .warning) }
            return ("拦下保护外的连接", .blocked)
        case "leftover": return ("拦下了旧连接剩下的包", .progress)
        case "outside": return ("关掉了保护外打开的 Claude", .blocked)
        case "update": return ("拦下保护外打开 Claude", .blocked)
        case "escape": return ("封锁了保护外的子程序联网", .blocked)
        case "udp": return ("封锁了一个 UDP 连接", .blocked)
        case "dns": return ("封锁了直接查 DNS", .blocked)
        case "repair": return ("阻断规则被改动，已重新装载", .warning)
        case "killed": return ("装不上阻断规则，已结束受保护的程序", .problem)
        case "exit": return ("核对不到公网 IP", .warning)
        default: return (detail, classify(detail))
        }
    }
}

/// 记录页上的一条。
struct Record: Identifiable, Equatable {
    let id: UUID
    let date: Date
    let title: String
    let detail: String?
    let kind: RecordKind

    init(_ entry: GuardSession.Entry) {
        id = entry.id
        date = entry.date
        // 旧版本把细节用“ · ”接在后面。
        if entry.detail == nil, entry.kind == nil, let range = entry.message.range(of: " · ") {
            title = String(entry.message[..<range.lowerBound])
            detail = String(entry.message[range.upperBound...])
        } else {
            title = entry.message
            detail = entry.detail
        }
        // 先看标题；标题看不出来（如“检查某线路 · 通过”），再看整句。
        let byTitle = RecordKind.classify(title)
        kind = entry.kind ?? (byTitle == .info ? RecordKind.classify(entry.message) : byTitle)
    }

    init(network event: GuardModel.Event) {
        id = event.id
        date = event.time
        title = event.message
        detail = nil
        kind = .network
    }

    init(title: String, detail: String? = nil, kind: RecordKind, date: Date, id: UUID = UUID()) {
        self.id = id
        self.date = date
        self.title = title
        self.detail = detail
        self.kind = kind
    }

    /// 复制出去的一行：完整时间、标题和细节。
    var line: String { RecordList.stamp(date) + "  " + title + (detail.map { " · " + $0 } ?? "") }
}

/// 连续几条一样的合成一行。
struct RecordRow: Identifiable, Equatable {
    var record: Record
    var count = 1
    var earliest: Date
    var id: UUID { record.id }
}

struct RecordDay: Identifiable, Equatable {
    let start: Date
    var rows: [RecordRow]
    var id: Date { start }
}

enum RecordList {
    /// 每一类各留最近 60 条，新的在前。合在一起算的话，网络变化一多，就会把「拦下了谁」挤掉。
    static func trimmed(_ entries: [GuardSession.Entry], each limit: Int = 60) -> [GuardSession.Entry] {
        var counts: [RecordKind: Int] = [:]
        return entries.filter { entry in
            let count = counts[Record(entry).kind, default: 0] + 1
            counts[Record(entry).kind] = count
            return count <= limit
        }
    }

    /// 按天分组，新的在前；同一天里连续几条标题、细节、种类都一样的合成一行。
    static func days(_ records: [Record], calendar: Calendar = .current) -> [RecordDay] {
        var days: [RecordDay] = []
        for record in records.sorted(by: { $0.date > $1.date }) {
            let start = calendar.startOfDay(for: record.date)
            if days.last?.start != start { days.append(RecordDay(start: start, rows: [])) }
            let day = days.count - 1
            if let last = days[day].rows.last, last.record.kind == record.kind, last.record.title == record.title, last.record.detail == record.detail {
                days[day].rows[days[day].rows.count - 1].count += 1
                days[day].rows[days[day].rows.count - 1].earliest = record.date
            } else {
                days[day].rows.append(RecordRow(record: record, earliest: record.date))
            }
        }
        return days
    }

    static func dayTitle(_ start: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        if calendar.isDate(start, inSameDayAs: now) { return "今天" }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(start, inSameDayAs: yesterday) { return "昨天" }
        let sameYear = calendar.isDate(start, equalTo: now, toGranularity: .year)
        return format(start, sameYear ? "M月d日 EEE" : "yyyy年M月d日 EEE", calendar: calendar)
    }

    static func time(_ date: Date, seconds: Bool = false, calendar: Calendar = .current) -> String {
        format(date, seconds ? "HH:mm:ss" : "HH:mm", calendar: calendar)
    }

    static func stamp(_ date: Date, calendar: Calendar = .current) -> String { format(date, "yyyy-MM-dd HH:mm:ss", calendar: calendar) }

    /// 鼠标停在一行上时显示：完整时间（合并的写出次数和起止），以及没截断的细节。
    static func tooltip(_ row: RecordRow, calendar: Calendar = .current) -> String {
        let when = row.count > 1
            ? "共 \(row.count) 次，\(time(row.earliest, seconds: true, calendar: calendar)) 到 \(time(row.record.date, seconds: true, calendar: calendar))"
            : stamp(row.record.date, calendar: calendar)
        return ([when, row.record.title] + [row.record.detail].compactMap { $0 }).joined(separator: "\n")
    }

    private static func format(_ date: Date, _ pattern: String, calendar: Calendar) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.calendar = calendar
        formatter.timeZone = calendar.timeZone
        formatter.dateFormat = pattern
        return formatter.string(from: date)
    }
}
