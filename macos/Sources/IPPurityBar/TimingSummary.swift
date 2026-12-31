import Foundation

extension ServiceReport {
    /// Only expected primary responses have comparable latency. The engine supplies the phase tiers.
    var measuredSpeed: ServiceSpeed? {
        guard reached, let speed, ["ttfb", "total"].contains(speed.metric),
              let cold = speed.coldMs, cold > 0 else { return nil }
        return speed
    }
}

extension ServiceSpeed {
    var reusedMs: Int? {
        guard let warmMs, warmMs > 0,
              !reasonCodes.contains(where: { ["WARM_PROBE_FAILED", "WARM_NOT_REUSED", "WARM_UNVERIFIED"].contains($0) })
        else { return nil }
        return warmMs
    }
}

extension L10n {
    struct TimingGroup: Identifiable {
        let id: String
        let tier: SpeedTier?
        let scope: String?
        var displayTier: SpeedTier? { scope == nil ? tier : nil }
        let summary: String
        let detail: String
    }

    /// TTFB and total duration each get their own range. Use the slowest observed tier within a group.
    func timingGroups(_ report: PurityReport) -> [TimingGroup] {
        let targets = report.targetServices
        func span(_ samples: [(Int?, String?)], detailed: Bool) -> String {
            let values = samples.compactMap { ms, tier in ms.map { ($0, tier) } }.sorted { $0.0 < $1.0 }
            guard let (low, first) = values.first, let (high, last) = values.last else {
                return en ? "unverified" : "未验证"
            }
            var label = low == high ? "\(low)ms" : "\(low)–\(high)ms"
            if detailed, let best = first.flatMap(SpeedTier.init), let worst = last.flatMap(SpeedTier.init) {
                label += " " + speedTierLabel(best)
                if best != worst { label += (en ? " to " : "至") + speedTierLabel(worst) }
            }
            if values.count < targets.count {
                let count = "\(values.count)/\(targets.count)"
                label += en ? " (\(count))" : "（\(count)）"
            }
            return label
        }
        return ["ttfb", "total"].compactMap { metric in
            let measured = targets.filter { $0.measuredSpeed?.metric == metric }
            let group = measured.compactMap(\.measuredSpeed)
            guard !group.isEmpty else { return nil }
            let cold = group.map { ($0.coldMs, $0.coldTier) }
            let warm = group.map { ($0.reusedMs, $0.warmTier) }
            func worstTier(_ samples: [(Int?, String?)]) -> SpeedTier? {
                let tiers = samples.filter { $0.0 != nil }.map { $0.1.flatMap(SpeedTier.init) }
                guard !tiers.isEmpty, !tiers.contains(nil) else { return nil }
                return [SpeedTier.sluggish, .slow, .smooth, .fast].first { tiers.contains($0) }
            }
            let scope: String?
            if measured.count < targets.count {
                if measured.count == 1, let title = measured.first?.title {
                    scope = en ? "\(title) only" : "仅 \(title)"
                } else {
                    scope = en ? "Partial" : "部分有效"
                }
            } else if warm.contains(where: { $0.0 == nil }) {
                scope = en ? "Partial reuse" : "复用不全"
            } else {
                scope = nil
            }
            // 全部服务复用连接均有效时，整体档位以复用连接（日常持续对话体验）为准，不因单次冷连偏慢一票否决。
            let worst: SpeedTier? = scope == nil ? worstTier(warm) : worstTier(cold + warm)
            let unit = metric == "ttfb" ? "TTFB" : (en ? "Total" : "总耗时")
            let title = metric == "ttfb" && !en ? "首字节" : unit
            let first = span(cold, detailed: false), reused = span(warm, detailed: false)
            let summary = en ? "\(title) · Reused \(reused) · New \(first)" : "\(title) · 复用 \(reused) · 新建 \(first)"
            let coldDetail = span(cold, detailed: true), warmDetail = span(warm, detailed: true)
            let detail = en ? "\(unit)  Cold \(coldDetail) · Warm \(warmDetail)"
                            : "\(unit)  冷连 \(coldDetail) · 热连 \(warmDetail)"
            return TimingGroup(id: metric, tier: worst, scope: scope, summary: summary, detail: detail)
        }
    }

    func timingSummary(_ report: PurityReport) -> String {
        let rows = timingGroups(report).map(\.detail)
        return rows.isEmpty ? (en ? "No valid timing" : "暂无有效计时") : rows.joined(separator: "\n")
    }
}
