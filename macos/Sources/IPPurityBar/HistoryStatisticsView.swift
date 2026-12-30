import SwiftUI

extension L10n {
    func historySpan(_ stats: HistoryStatistics) -> String? {
        guard stats.ipCount >= 2, stats.last >= stats.ipStart else { return nil }
        let seconds = Int(stats.last.timeIntervalSince(stats.ipStart))
        if seconds == 0 { return en ? "Span <1s" : "观察跨度 不足1秒" }
        if seconds < 60 { return en ? "Span \(seconds)s" : "观察跨度 \(seconds)秒" }
        let units = [(seconds / 86400, en ? "d" : "天"),
                     (seconds / 3600 % 24, en ? "h" : "小时"),
                     (seconds / 60 % 60, en ? "m" : "分钟")]
        let duration = units.filter { $0.0 > 0 }.map { "\($0.0)\($0.1)" }.joined(separator: en ? " " : "")
        return (en ? "Span " : "观察跨度 ") + duration
    }

    func historyLocation(_ stats: HistoryStatistics) -> String? {
        guard stats.geoStreak > 0 else { return nil }
        let codes = stats.geoCandidates.joined(separator: " / ")
        let times = stats.geoStreak > 1
            ? (en ? "\(stats.geoStreak) consecutive runs" : "连续 \(stats.geoStreak) 次")
            : (en ? "This run" : "本次")
        let result = en ? "\(times) · \(codes) geolocation disagreement, excluded from country changes."
                        : "\(times)出现 \(codes) 定位分歧，未计入国家变化。"
        let missing = stats.geoMissingRuns
        guard missing > 0 else { return result }
        if en { return result + " \(missing) earlier \(missing == 1 ? "run" : "runs") lacked comparable location data." }
        return result + "早期 \(missing) 次缺少可比定位。"
    }

    func historyFraction(_ count: Int, _ total: Int) -> String {
        guard total > 0 else { return en ? "No responses" : "无有效响应" }
        let fraction = "\(count)/\(total)"
        guard total >= HistoryStatistics.minimumSamples else {
            return fraction + (en ? " (small sample)" : "（样本不足）")
        }
        let percent = (Double(count) / Double(total)).formatted(
            .percent.precision(.fractionLength(0...1)).locale(Locale(identifier: en ? "en_US" : "zh_CN")))
        return "\(fraction) (\(percent))"
    }
}

struct HistoryStatisticsView: View {
    let stats: HistoryStatistics
    let l: L10n

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            let style = Date.FormatStyle.dateTime.month().day().hour().minute()
                .locale(Locale(identifier: l.en ? "en_US" : "zh_CN"))
            let start = stats.ipStart.formatted(style)
            let note = stats.ipCount < HistoryStatistics.minimumSamples ? (l.en ? " · Collecting samples" : " · 样本积累中") : ""
            let period = l.historySpan(stats) ?? (l.en ? "Since \(start)" : "始于 \(start)")
            let count = l.en ? "Current IP · \(stats.ipCount) \(stats.ipCount == 1 ? "run" : "runs")" : "当前 IP \(stats.ipCount) 次"
            Text("\(count) · \(period)\(note)")
                .fontWeight(.medium)
            let ip = changes(stats.ipChanges, stats.pathCount)
            let asn = changes(stats.asnChanges, stats.asnObservations)
            let country = changes(stats.countryChanges, stats.countryObservations)
            let location = stats.geoStreak > 0 && stats.countryObservations < 2 ? ""
                : (l.en ? " · Country \(country)" : " · 国家 \(country)")
            Text((l.en ? "Same settings · \(stats.pathCount) runs · Changes   IP \(ip) · ASN \(asn)"
                       : "同配置 \(stats.pathCount) 次 · 出口变化   IP \(ip) · ASN \(asn)") + location)
            if let geo = l.historyLocation(stats) { Text(geo) }
            if stats.attempts > 0 {
                Text(l.en ? "Initial responses \(stats.responses)/\(stats.attempts)"
                          : "首次请求 \(stats.responses)/\(stats.attempts) 次收到响应")
            } else {
                Text(l.en ? "No comparable initial probes" : "首次请求暂无可比样本")
            }
            if stats.ipCount >= 2 {
                ForEach(stats.means) { mean in
                    let unit = mean.metric == "ttfb" ? "TTFB" : (l.en ? "Total" : "总耗时")
                    Text(l.en ? "\(mean.client) · \(unit) · \(mean.pairs) pairs · Mean cold \(mean.coldMs)ms, warm \(mean.warmMs)ms"
                              : "\(mean.client) · \(unit) · \(mean.pairs) 对 · 平均冷连 \(mean.coldMs)ms · 热连 \(mean.warmMs)ms")
                }
            }
            ForEach(stats.anomalies) { row in
                Text("\(label(row.endpoint)) (\(row.client)) · \(events(row, verbose: false))")
                    .fontWeight(.medium)
            }
            Text(l.en ? "Probe challenges cannot predict account verification frequency."
                      : "探测质询率不能推断账号验证频率。")
                .foregroundStyle(.secondary)
            if !stats.rows.isEmpty {
                DisclosureGroup(l.en ? "All endpoint details" : "全部端点明细") {
                    let range = [stats.pathStart, stats.last].map { $0.formatted(style) }.joined(separator: " – ")
                    if stats.ipCount >= 2 {
                        Text(l.en ? "Current IP since \(start)" : "当前 IP 始于 \(start)")
                    }
                    Text(range + (l.en ? " · Rates and P95 require 20 samples per group." : " · 各项满 20 个样本显示百分比或 P95。"))
                        .foregroundStyle(.secondary)
                    endpointDetails
                }
            }
        }
        .font(.caption2.monospacedDigit())
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }

    private var endpointDetails: some View {
        ForEach(stats.rows) { row in
            VStack(alignment: .leading, spacing: 4) {
                Divider()
                Text("\(label(row.endpoint)) · \(row.client)").fontWeight(.medium)
                Text(events(row, verbose: true))
                ForEach(row.timing.keys.sorted(), id: \.self) { key in
                    if let values = row.timing[key] {
                        let unit = key == "ttfb" ? "TTFB" : (l.en ? "Total" : "总耗时")
                        Text("\(unit) · \(l.en ? "Cold" : "冷连") \(summary(values.cold))")
                        Text("\(unit) · \(l.en ? "Warm" : "热连") \(summary(values.warm))")
                    }
                }
            }
        }
    }

    private func events(_ row: HistoryStatistics.Row, verbose: Bool) -> String {
        var parts: [String] = []
        if verbose || row.failures > 0 {
            parts.append((l.en ? "Connection failures " : "连接失败 ") + l.historyFraction(row.failures, row.attempts))
        }
        if verbose || row.challenges > 0 {
            let streak = row.challengeStreak
            let heading = streak > 1 ? (l.en ? "\(streak) consecutive challenges" : "连续 \(streak) 次触发质询")
                                     : (l.en ? "Challenges" : "探测质询")
            parts.append(heading + " " + l.historyFraction(row.challenges, row.responses))
        }
        for (code, count) in row.responseErrors.sorted(by: { $0.key < $1.key }) {
            let label: String
            switch code {
            case "SERVICE_RATE_LIMITED": label = l.en ? "Rate limited" : "限流"
            case "SERVICE_UNAVAILABLE": label = l.en ? "Service errors" : "服务异常"
            case "PROBE_ERROR": label = l.en ? "Unexpected responses" : "非预期响应"
            default: label = l.en ? "Access denied" : "访问被拒"
            }
            parts.append(l.en ? "\(label) \(count)" : "\(label) \(count) 次")
        }
        if row.secondFailures > 0 {
            parts.append(l.en ? "Second-request errors \(row.secondFailures)" : "第二次异常 \(row.secondFailures) 次")
        }
        return parts.joined(separator: " · ")
    }

    private func label(_ endpoint: String) -> String {
        switch endpoint {
        case "openai_web": return "ChatGPT Web"
        case "openai_api": return "OpenAI API"
        case "claude_web", "claude_web_safari": return "Claude Web"
        case "claude_api": return "Claude API"
        case "google_gemini_api": return l.en ? "Gemini gateway" : "Gemini 网关"
        case "google_oauth": return l.en ? "Google account entry" : "Google 账号入口"
        case "antigravity_api": return l.en ? "Antigravity gateway" : "Antigravity 网关"
        case "antigravity_daily": return "Antigravity Daily"
        default: return endpoint
        }
    }

    private func changes(_ count: Int, _ total: Int) -> String {
        total < 2 ? (l.en ? "Insufficient samples" : "样本不足") : "\(count) (n=\(total))"
    }

    private func summary(_ series: HistoryStatistics.Distribution) -> String {
        guard let median = series.median else { return l.en ? "No samples" : "无样本" }
        let tail = series.p95.map { " · P95 \($0)ms" } ?? ""
        let value = median.formatted(.number.grouping(.never).locale(Locale(identifier: l.en ? "en_US" : "zh_CN")))
        return (l.en ? "Median " : "中位 ") + "\(value)ms\(tail) (n=\(series.count))"
    }
}
