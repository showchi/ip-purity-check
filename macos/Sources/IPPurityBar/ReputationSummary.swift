import Foundation

extension L10n {
    struct CompactRiskPresentation: Equatable {
        let badge: String
        let network: String
        let records: String
        let summary: String
        let detail: String
        let coverageShort: String
        let tooltip: String
    }

    /// 网络属性和风险库记录分开陈述。有效条数不能替代出口归属或共享情况。
    func compactRiskSummary(_ report: PurityReport) -> CompactRiskPresentation? {
        guard let risk = report.risk, let coverage = report.coverage else { return nil }
        let badge: String
        switch risk.level {
        case "low": badge = en ? "Low risk" : "低风险"
        case "elevated": badge = en ? "Elevated" : "轻度风险"
        case "high": badge = en ? "High risk" : "较高风险"
        case "critical": badge = en ? "Critical" : "高风险"
        default: badge = en ? "Unrated" : "风险未定"
        }

        let codes = Set(risk.reasonCodes)
        let type = networkTypePresentation(report)
        var parts = [en && report.ipType == "hosting" && !type.isConflict ? "Hosting" : type.label]
        if codes.contains("HOSTING_NETWORK") && (type.isConflict || report.ipType == "proxy/vpn") {
            parts.append(en ? "Hosting" : "机房特征")
        }
        if codes.contains("PROXY_TAGGED") && type.isConflict {
            parts.append(en ? "Proxy tagged" : "代理标记")
        }
        if codes.contains("TOR_EXIT") { parts.append(en ? "Tor exit" : "Tor 出口") }
        if codes.contains("ANONYMOUS_TUNNEL") { parts.append(en ? "Anonymous tunnel" : "匿名隧道") }
        switch risk.sharing {
        case "likely_shared": parts.append(en ? "Possibly shared" : "可能共享")
        case "not_flagged": parts.append(en ? "No sharing flag" : "未标记共享")
        default: parts.append(en ? "Sharing unknown" : "共享未知")
        }
        if codes.contains("EGRESS_UNVERIFIED") { parts.append(en ? "Check egress" : "出口归属待核") }
        let network = parts.joined(separator: " · ")
        let records: String
        switch risk.observation {
        case "no_alert": records = en ? "No abuse/fraud alert" : "举报与欺诈分无告警"
        case "warning": records = en ? "Reputation alert" : "风险库有告警"
        case "high": records = en ? "High-risk records" : "风险库有高危记录"
        default: records = en ? "No valid records" : "暂无有效信誉记录"
        }

        let facts = report.primaryChecks.filter(validReputation)
        let cached = facts.filter { $0.meta?.cached == true }.count
        let dbCount = "\(coverage.reputationSucceeded)/\(risk.providersTotal)"
        var coverageShort = en ? "DBs \(dbCount)" : "风险库 \(dbCount)"
        if cached > 0 { coverageShort += en ? " · \(cached) cached" : " · 缓存 \(cached) 项" }

        var tooltip = [
            riskLabel(risk),
            riskCoverage(risk, coverage: coverage, checks: facts),
            riskFacts(report), type.tooltip, networkContext(report)
        ]
        if let score = risk.score { tooltip.append(en ? "Reference \(score)/100" : "参考分 \(score)/100") }
        tooltip.append(en ? "Probes cannot predict account verification or restrictions."
                          : "探测无法预测账号验证频率和封控风险。")
        return CompactRiskPresentation(
            badge: badge, network: network, records: records, summary: network + " · " + records,
            detail: riskFacts(report, concise: true),
            coverageShort: coverageShort, tooltip: tooltip.filter { !$0.isEmpty }.joined(separator: "\n")
        )
    }

    struct AccountRecommendation {
        let action: String
        let reason: String
        var isFailure = false
        var includesBrowserCheck = false
    }

    /// 仅调整首屏复核提示。历史不修改引擎裁决、信誉等级或服务状态。
    func accountRecommendation(_ report: PurityReport, history: HistoryStatistics?) -> AccountRecommendation {
        let risk = report.risk
        let advice = report.usage?["account"]
        let review = en ? "Review first" : "建议优先复核"
        let observe = en ? "Keep monitoring" : "建议继续观察"
        let restricted = advice?.code == "restricted"
        let names = report.targetServices.filter { advice?.targets.contains($0.id) == true }.map(\.title)
        let affected = names.joined(separator: en ? ", " : "、")
        let restriction = en ? "Check region eligibility for \(affected)" : "核实 \(affected) 地区资格"
        if risk?.level == "critical" || risk?.level == "high" || risk?.observation == "high" || advice?.code == "high" {
            var reason = en ? "Check high-risk records" : "请先核实高危记录"
            if restricted {
                reason += unlistedServices(report) != nil ? (en ? " and region" : "与地区资格") : " · " + restriction
            }
            return .init(action: en ? "Pause use" : "暂不建议使用", reason: reason, isFailure: true)
        }
        if restricted { return .init(action: review, reason: restriction) }
        guard let risk, (report.coverage?.reputationSucceeded ?? 0) > 0, risk.observation != "unavailable" else {
            return .init(action: en ? "Insufficient evidence" : "证据不足，无法判断",
                         reason: en ? "Check reputation sources" : "请补查风险库")
        }
        if risk.observation == "warning" {
            return .init(action: review, reason: en ? "Check reputation alerts" : "请核实风险库告警")
        }
        if advice?.code == "route" || risk.reasonCodes.contains("EGRESS_UNVERIFIED") {
            return .init(action: review, reason: en ? "Check routing and region" : "请核实出口与地区")
        }
        if let history, history.recentIPChanges > 1 {
            let count = min(history.pathCount, HistoryStatistics.recentRunLimit)
            return .init(action: review, reason: en
                ? "\(history.recentIPChanges) IP changes in \(count) checks"
                : "最近 \(count) 次同配置出口变化 \(history.recentIPChanges) 次")
        }
        let checks = report.primaryChecks
        if checks.contains(where: {
            $0.hasEndpointEvidence && ($0.reasonCode == "WEB_ACCESS_DENIED" || $0.reasonCode == "API_ACCESS_DENIED")
        }) {
            return .init(action: review, reason: en ? "Check the access denial" : "请确认访问被拒的原因")
        }
        let challenges = checks.filter {
            $0.hasEndpointEvidence && ($0.reasonCode == "WEB_CHALLENGE" || $0.reasonCode == "API_CHALLENGE")
        }
        if let history, let repeated = challenges.first(where: { history.challengeStreak(for: $0) > 1 }) {
            let web = repeated.reasonCode == "WEB_CHALLENGE"
            let reason = web ? (en ? "Verify in your usual browser" : "请用日常浏览器确认是否反复验证")
                             : (en ? "Repeated API challenges" : "接口探测连续遇到验证")
            return .init(action: review, reason: reason, includesBrowserCheck: web)
        }
        if let history, let row = checks.lazy.compactMap(history.frequentlyChallenged).first {
            let fraction = "\(row.recent.challenges)/\(row.recent.responses)"
            var reason = en ? "Probe challenges \(fraction) in 7 days" : "近 7 天探测质询 \(fraction)"
            if row.isWebEntry { reason += en ? " · Check in your usual browser" : "，请用日常浏览器复核" }
            return .init(action: review, reason: reason, includesBrowserCheck: row.isWebEntry)
        }
        if risk.sharing == "likely_shared" {
            return .init(action: review, reason: en ? "Check possible IP sharing" : "请核实出口共享情况")
        }
        if risk.level == "elevated" || networkTypePresentation(report).isConflict {
            return .init(action: observe, reason: en ? "Check network type and sharing" : "核实网络属性与共享情况")
        }
        if !challenges.isEmpty {
            return .init(action: observe, reason: en ? "Recheck the challenged entry" : "复核遇到验证的入口")
        }
        if egressStatusHint(report) != nil {
            return .init(action: observe, reason: en ? "Verify the service route" : "核实服务实际出口")
        }
        if let history, history.hasStableEgress,
           risk.level == "low", risk.evidenceLevel == "full", risk.observation == "no_alert", risk.sharing == "not_flagged",
           advice?.code == "observe" {
            let span = historyDuration(history.stableSpan)
            return .init(action: en ? "No obvious risk observed" : "暂未发现明显风险",
                         reason: en ? "Same IP/ASN in \(history.stableCount) checks over \(span)"
                                    : "\(span)内 \(history.stableCount) 次 IP 和 ASN 一致")
        }
        return .init(action: observe, reason: en ? "Monitor IP stability and sharing" : "留意出口稳定性与共享情况")
    }
}
