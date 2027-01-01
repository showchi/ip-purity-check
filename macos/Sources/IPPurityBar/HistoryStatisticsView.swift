import SwiftUI

extension L10n {
    func historyEndpointName(_ endpoint: String) -> String {
        switch endpoint {
        case "openai_web": return en ? "ChatGPT Web" : "ChatGPT 网页"
        case "openai_api": return "Codex · OpenAI API"
        case "claude_web", "claude_web_safari": return en ? "Claude Web" : "Claude 网页"
        case "claude_api": return "Claude API"
        case "google_gemini_api": return en ? "Gemini gateway" : "Gemini 网关"
        case "google_oauth": return en ? "Google account entry" : "Google 账号入口"
        case "antigravity_api": return en ? "Antigravity gateway" : "Antigravity 网关"
        case "antigravity_daily": return "Antigravity Daily"
        default: return endpoint
        }
    }

    func historySpan(_ stats: HistoryStatistics) -> String? {
        guard stats.ipCount >= 2, stats.last >= stats.ipStart else { return nil }
        return (en ? "Span " : "观察跨度 ") + historyDuration(stats.last.timeIntervalSince(stats.ipStart))
    }

    func historyDuration(_ span: TimeInterval) -> String {
        let seconds = Int(span)
        if seconds == 0 { return en ? "<1s" : "不足1秒" }
        if seconds < 60 { return en ? "\(seconds)s" : "\(seconds)秒" }
        let units = [(seconds / 86400, en ? "d" : "天"),
                     (seconds / 3600 % 24, en ? "h" : "小时"),
                     (seconds / 60 % 60, en ? "m" : "分钟")]
        return units.filter { $0.0 > 0 }.map { "\($0.0)\($0.1)" }.joined(separator: en ? " " : "")
    }

    func stabilitySummary(_ history: HistoryStatistics?, report: PurityReport? = nil) -> String {
        guard let history else {
            if let report {
                let reasons = Set(report.reasonCodes ?? [])
                let egress = report.primaryChecks.first { $0.checkId == "egress_ip" && $0.layer == "egress" }
                if reasons.contains("IP_SOURCE_MISMATCH") || egress?.meta?.egressState == "address_conflict"
                    || egress?.meta?.egressState == "conflict" {
                    return en ? "Excluded due to egress conflict" : "出口冲突，未计入稳定性统计"
                }
                if !report.ipv4.isEmpty && egress?.meta?.ipTrusted == false {
                    return en ? "Excluded while egress is unverified" : "出口未确认，暂不统计"
                }
            }
            return en ? "No comparable egress history" : "暂无可比出口记录"
        }
        let changes = [("IP", history.ipChanges), ("ASN", history.asnChanges),
                       (en ? "Country" : "国家", history.countryChanges)].compactMap { name, count -> String? in
            guard count > 0 else { return nil }
            return en ? "\(name) changed \(count)×" : "\(name) 变化 \(count) 次"
        }
        if !changes.isEmpty {
            let runs = en ? "\(history.pathCount) checks" : "同配置 \(history.pathCount) 次"
            return ([runs] + changes).joined(separator: " · ")
        }
        let count = history.stableCount
        guard count > 0 else { return en ? "Current ASN unverified" : "本次 ASN 未确认" }
        var parts = [en ? "Same IP/ASN \(count)×" : "同 IP 和 ASN \(count) 次"]
        if count > 1 { parts.append(historyDuration(history.stableSpan)) }
        if count < HistoryStatistics.minimumSamples {
            parts.append(en ? "Under 20 checks" : "不足 20 次")
        } else if history.stableSpan < HistoryStatistics.minimumStableSpan {
            parts.append(en ? "Under 24 hours" : "未满 24 小时")
        }
        return parts.joined(separator: " · ")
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

    func reputationHistory(_ stats: HistoryStatistics) -> String {
        let missing = stats.runsWithoutReputationTime
        guard !stats.reputationCounts.isEmpty else {
            return en ? "Reputation history lacks source timestamps" : "信誉历史缺少可追溯的来源和观测时间"
        }
        let counts = [("abuseipdb", "AbuseIPDB"), ("scamalytics", "Scamalytics"), ("ipqs", "IPQS")]
            .compactMap { key, title in stats.reputationCounts[key].map { "\(title) \($0)" } }
        var text = (en ? "Unique reputation observations · " : "信誉观测去重后 · ") + counts.joined(separator: " · ")
        if missing > 0 {
            text += en ? " · \(missing) checks without source timestamps" : " · \(missing) 次检测缺少来源时间"
        }
        return text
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

    private func historyValue(_ value: Double, signed: Bool = false) -> String {
        let number = value.formatted(.number.grouping(.never).precision(.fractionLength(0...1))
            .locale(Locale(identifier: en ? "en_US" : "zh_CN")))
        return (signed && value > 0 ? "+" : "") + number
    }

    func expectedResponseHistory(_ row: HistoryStatistics.Row) -> String {
        let current = row.recent, previous = row.previous
        let fraction = historyFraction(current.expectedResponses, current.attempts)
        let text = (en ? "Expected responses " : "预期响应 ") + fraction
        guard current.attempts >= HistoryStatistics.minimumSamples else { return text }
        guard previous.attempts >= HistoryStatistics.minimumSamples else {
            return text + (en ? " · Previous sample too small" : " · 前期样本不足")
        }
        let rate = Double(current.expectedResponses) * 100 / Double(current.attempts)
        let baseline = Double(previous.expectedResponses) * 100 / Double(previous.attempts)
        let change = historyValue(rate - baseline, signed: true)
        return text + (en ? " · \(change) pp vs. previous" : " · 较前期 \(change) 个百分点")
    }

    func historyTiming(_ series: HistoryStatistics.Distribution,
                       previous: HistoryStatistics.Distribution? = nil, compare: Bool = true) -> String {
        guard let median = series.median else { return en ? "No samples" : "无样本" }
        let count = "(n=\(series.count))"
        let first = "P50 \(historyValue(median))ms"
        guard let p95 = series.p95 else {
            return "\(first) \(count)" + (en ? " · Too few samples for P95" : " · P95 样本不足")
        }
        let summary = "\(first) · P95 \(p95)ms \(count)"
        guard compare else { return summary }
        guard let oldMedian = previous?.median, let oldP95 = previous?.p95 else {
            return summary + (en ? " · Previous sample too small" : " · 前期样本不足")
        }
        let delta = "P50 \(historyValue(median - oldMedian, signed: true))ms · P95 \(historyValue(Double(p95 - oldP95), signed: true))ms"
        return summary + (en ? "\nvs. previous · " : "\n较前期 · ") + delta
    }
}

struct HistoryStatisticsView: View {
    let stats: HistoryStatistics
    let l: L10n
    @Environment(\.colorScheme) private var colorScheme

    private var dateStyle: Date.FormatStyle {
        Date.FormatStyle.dateTime.month().day().hour().minute()
            .locale(Locale(identifier: l.en ? "en_US" : "zh_CN"))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            stabilityCard
            responseCard
            serviceHistoryCard
            if !stats.rows.isEmpty {
                DisclosureGroup(l.en ? "All endpoints · Last 30 days" : "全部端点明细 · 近 30 天") {
                    VStack(alignment: .leading, spacing: 6) {
                        let range = [stats.ipStart, stats.last].map { $0.formatted(dateStyle) }.joined(separator: " – ")
                        Text((l.en ? "Current IP · " : "当前 IP · ") + range
                             + (l.en ? " · Rates and P95 require 20 samples per group." : " · 各项满 20 个样本显示百分比或 P95。"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        endpointDetails
                    }
                    .padding(.top, 4)
                }
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .panelBackground()
            }
        }
        .font(.caption.monospacedDigit())
        .fixedSize(horizontal: false, vertical: true)
    }

    private func kvRow(_ title: String, _ value: String, help: String? = nil) -> some View {
        let row = HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title)
                .foregroundStyle(.secondary)
                .frame(width: l.en ? 92 : 70, alignment: .leading)
            Text(value)
                .monospacedDigit()
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        return Group {
            if let help { row.help(help) } else { row }
        }
    }

    private var stabilityCard: some View {
        let start = stats.ipStart.formatted(dateStyle)
        let period = l.historySpan(stats) ?? (l.en ? "Since \(start)" : "始于 \(start)")
        let countText = l.en
            ? "\(stats.ipCount) \(stats.ipCount == 1 ? "run" : "runs") · \(period)"
            : "\(stats.ipCount) 次 · \(period)"
        let ip = changes(stats.ipChanges, stats.pathCount)
        let asn = changes(stats.asnChanges, stats.asnObservations)
        let country = changes(stats.countryChanges, stats.countryObservations)
        let locationSuffix = stats.geoStreak > 0 && stats.countryObservations < 2 ? ""
            : (l.en ? " · Country \(country)" : " · 国家 \(country)")
        let changesText = (l.en ? "IP \(ip) · ASN \(asn)" : "IP \(ip) · ASN \(asn)") + locationSuffix

        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(l.en ? "Egress stability" : "出口稳定性")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(l.en ? "Last 30 days" : "近 30 天")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            kvRow(l.en ? "Current IP" : "当前 IP", countText)
            kvRow(l.en ? "Changes" : "同配置变化", changesText,
                  help: l.en ? "\(stats.pathCount) comparable runs on the same configuration"
                             : "按同一配置比较，共 \(stats.pathCount) 次可比观测")
            if stats.ipChanges == 0 && stats.asnChanges == 0 && stats.countryChanges == 0 {
                kvRow(l.en ? "Span" : "连续稳定", l.stabilitySummary(stats))
            }
            if let geo = l.historyLocation(stats) {
                kvRow(l.en ? "Region" : "地区核验", geo)
            }
            kvRow(l.en ? "Reputation" : "信誉观测",
                  l.reputationHistory(stats)
                    .replacingOccurrences(of: "信誉观测去重后 · ", with: "")
                    .replacingOccurrences(of: "Unique reputation observations · ", with: ""),
                  help: l.en ? "Same IP and settings. Each source timestamp counts once, including cache hits."
                             : "仅统计同配置、同 IP 的观测。每个来源的同一原始时间只计一次，重复读缓存不增加次数。")
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .panelBackground()
    }

    private var responseCard: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(l.en ? "Responses & challenges" : "响应与质询")
                .font(.subheadline.weight(.semibold))
            kvRow(l.en ? "Initial probes" : "首次请求",
                  stats.attempts > 0
                    ? (l.en ? "\(stats.responses)/\(stats.attempts) responded" : "\(stats.responses)/\(stats.attempts) 次收到响应")
                    : (l.en ? "No comparable probes" : "暂无可比样本"))
            if stats.ipCount >= 2 {
                ForEach(stats.means) { mean in
                    let unit = mean.metric == "ttfb" ? "TTFB" : (l.en ? "Total" : "总耗时")
                    let value = l.en
                        ? "\(unit) · \(mean.pairs) pairs · New \(mean.coldMs)ms · Reused \(mean.warmMs)ms"
                        : "\(unit) · \(mean.pairs) 对 · 新建 \(mean.coldMs)ms · 复用 \(mean.warmMs)ms"
                    kvRow(mean.client, value)
                }
            }
            ForEach(stats.anomalies) { row in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(SemanticPalette(colorScheme: colorScheme).warning)
                    Text("\(l.historyEndpointName(row.endpoint)) (\(row.client)) · \(events(row, verbose: false))")
                        .fontWeight(.medium)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Text(l.en ? "Probe challenges cannot predict account verification frequency."
                      : "探测质询率不能推断账号验证频率。")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .padding(.top, 1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .panelBackground()
    }

    @ViewBuilder
    private var serviceHistoryCard: some View {
        if !stats.serviceRows.isEmpty || !stats.missingPrimaryEndpoints.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                    Text(l.en ? "Primary probes" : "各服务主探测")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text(l.en ? "Last 7 days" : "近 7 天")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .help(l.en ? "Same IP and settings, per endpoint and client. Latest 20 attempts vs. the preceding 20. Rates and P95 need 20 samples per group. Changes need 20 in each period. Timings use expected responses only; gateway probes do not test model calls."
                                   : "同配置、同 IP，按端点和客户端比较最近 20 次与此前 20 次。各项满 20 个样本显示百分比和 P95，两期各满 20 个才比较变化。耗时只统计预期响应；网关探测未验证模型调用。")
                }
                Text(l.en ? "Rates and P95 require 20 samples. Gateway probes do not test model calls."
                          : "满 20 个样本显示百分比与 P95 · 网关探测未验证模型调用")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                ForEach(Array(stats.serviceRows.enumerated()), id: \.element.id) { idx, row in
                    if idx > 0 { Divider().opacity(0.6) }
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .firstTextBaseline) {
                            Text("\(l.historyEndpointName(row.endpoint)) · \(row.client)")
                                .fontWeight(.semibold)
                            Spacer()
                            Text(l.expectedResponseHistory(row))
                                .foregroundStyle(.secondary)
                        }
                        Text(sampleRange(row))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if row.recent.timing.isEmpty {
                            Text(l.en ? "No valid timing" : "暂无有效计时")
                                .foregroundStyle(.secondary)
                        }
                        ForEach(row.recent.timing.keys.sorted(), id: \.self) { key in
                            if let values = row.recent.timing[key] {
                                let metric = key == "ttfb" ? "TTFB" : (l.en ? "Total" : "总耗时")
                                let old = row.previous.timing[key]
                                kvRow("\(metric) · \(l.en ? "New" : "新建")", l.historyTiming(values.cold, previous: old?.cold))
                                kvRow("\(metric) · \(l.en ? "Reused" : "复用")", l.historyTiming(values.warm, previous: old?.warm))
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
                ForEach(stats.missingPrimaryEndpoints, id: \.self) { endpoint in
                    Divider().opacity(0.6)
                    Text(l.historyEndpointName(endpoint) + (l.en ? " · No comparable probes" : " · 暂无可比探测"))
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
            .panelBackground()
        }
    }

    private func sampleRange(_ row: HistoryStatistics.Row) -> String {
        let style = Date.FormatStyle.dateTime.month(.twoDigits).day(.twoDigits).hour().minute()
            .locale(Locale(identifier: l.en ? "en_US" : "zh_CN"))
        func period(_ window: HistoryStatistics.Window) -> String {
            guard let first = window.first, let last = window.last else { return l.en ? "None" : "无样本" }
            let range = first == last ? last.formatted(style) : "\(first.formatted(style)) – \(last.formatted(style))"
            return "\(range) (n=\(window.attempts))"
        }
        let recent = period(row.recent), previous = period(row.previous)
        return l.en ? "Recent \(recent)  ·  Previous \(previous)" : "近期 \(recent)  ·  前期 \(previous)"
    }

    private var endpointDetails: some View {
        ForEach(stats.rows) { row in
            VStack(alignment: .leading, spacing: 3) {
                Divider().opacity(0.6)
                Text("\(l.historyEndpointName(row.endpoint)) · \(row.client)").fontWeight(.medium)
                Text(events(row, verbose: true)).foregroundStyle(.secondary)
                if row.recent.challenges > 0 && row.recent.attempts < row.attempts {
                    Text(l.recentChallenges(row))
                }
                ForEach(row.timing.keys.sorted(), id: \.self) { key in
                    if let values = row.timing[key] {
                        let unit = key == "ttfb" ? "TTFB" : (l.en ? "Total" : "总耗时")
                        kvRow("\(unit) · \(l.en ? "New" : "新建")", l.historyTiming(values.cold, compare: false))
                        kvRow("\(unit) · \(l.en ? "Reused" : "复用")", l.historyTiming(values.warm, compare: false))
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

    private func changes(_ count: Int, _ total: Int) -> String {
        total < 2 ? (l.en ? "Insufficient samples" : "样本不足") : "\(count) (n=\(total))"
    }
}
