import Foundation

/// 概览只取所选服务的可比探测。
extension L10n {
    func connectionSummary(_ report: PurityReport) -> String {
        let services = report.targetServices
        guard services.first?.probeScope != nil else { return "API \(report.apiPassSummary)" }
        return [false, true].compactMap { gateway -> String? in
            let group = services.filter { $0.gatewayOnly == gateway }
            guard !group.isEmpty else { return nil }
            let label = gateway ? (en ? "Gateway" : "网关") : (en ? "API" : "接口")
            return "\(label) \(group.filter(\.reached).count)/\(group.count)"
        }.joined(separator: " · ")
    }

    /// 菜单栏常驻极简文案：全部可达且地区已通过 HTTPS 核实时显示国家码（如 JP），否则显示可达计数（如 4/4、3/4）。
    func menuBarStatusText(_ report: PurityReport) -> String {
        let services = report.targetServices
        guard !services.isEmpty else { return "—" }
        let reached = services.filter(\.reached).count
        if reached == services.count {
            let reasons = Set(report.reasonCodes ?? [])
            let egress = report.primaryChecks.first { $0.checkId == "egress_ip" && $0.layer == "egress" }
            let country = report.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let isCleanCountry = country.utf8.count == 2
                && country.utf8.allSatisfy({ (65...90).contains($0) })
                && !reasons.contains("IP_SOURCE_MISMATCH")
                && !reasons.contains("GEO_DISAGREEMENT")
                && !reasons.contains("IPV6_COUNTRY_MISMATCH")
                && !reasons.contains("PROXY_ROUTE_EXCEPTION")
                && egress?.meta?.countryTrusted == true
                && egress?.meta?.sourceConflict != true
                && egressStatusHint(report) == nil
            if isCleanCountry { return country }
        }
        return "\(reached)/\(services.count)"
    }

    func agentSummary(_ report: PurityReport) -> String? {
        let services = report.targetServices
        if let advice = report.usage?["agent"], advice.code == "blocked", services.count > 1,
           Set(advice.targets) == Set(services.map(\.id)) {
            let primary = report.primaryChecks.filter(CheckClassification.isPrimaryAPI)
            if primary.count == services.count, primary.allSatisfy({ $0.reasonCode == "CONNECT_REFUSED" }) {
                return en ? "All \(services.count) connections refused" : "\(services.count) 项主探测连接被拒"
            }
            return en ? "All \(services.count) primary probes failed" : "\(services.count) 项主探测均未通过"
        }
        return usageLabel("agent", in: report)
    }

    func unlistedServices(_ report: PurityReport) -> String? {
        let names = report.targetServices.filter { $0.regionPolicy?.status == "unsupported" }.map(\.title)
        guard names.count > 1 else { return nil }
        return (en ? "Region unlisted · " : "未列入支持名单 · ") + names.joined(separator: en ? ", " : "、")
    }

    struct ChannelNotice: Equatable {
        enum Kind { case region, problem, challenge, slow }
        let kind: Kind
        let text: String
        let isFailure: Bool
        var priority: Int {
            if kind == .region { return 0 }
            if isFailure { return 1 }
            return kind == .slow ? 3 : 2
        }
    }

    /// 按入口遍历，Gemini 与 Antigravity 的 Google 账号入口只展示一次。
    func channelNotices(_ report: PurityReport, history: HistoryStatistics? = nil) -> [ChannelNotice] {
        let checks = report.primaryChecks
        let targets = Set(report.targetServices.map(\.id))
        var notices: [ChannelNotice] = []
        func regionDenial(_ title: String) -> ChannelNotice {
            let gap = title.last?.isASCII == true ? " " : ""
            let text = en ? "Observed · \(title) region denied" : "实际访问 · \(title)\(gap)拒绝当前地区"
            return .init(kind: .region, text: text, isFailure: true)
        }
        for service in report.targetServices {
            guard let id = CheckClassification.primaryAPIID(for: service.id),
                  checks.contains(where: { $0.checkId == id && $0.hasEndpointEvidence && $0.meta?.regionDenied == true })
            else { continue }
            notices.append(regionDenial("\(service.title) API"))
        }
        var slow: [String] = []
        var refused: [String] = []
        var timedOut: [String] = []
        var challenges: [(title: String, short: String, items: [CheckItem])] = []
        let google = en ? "Google sign-in" : "Google 账号入口"
        let groups = [
            (en ? "ChatGPT Web" : "ChatGPT 网页", "ChatGPT", ["openai_web"]),
            (en ? "Claude Web" : "Claude 网页", "Claude", ["claude_web", "claude_web_safari"]),
            (google, google, ["google_oauth"]),
            ("Antigravity Daily", "Daily", ["antigravity_daily"])
        ]
        for (title, short, ids) in groups {
            guard let main = ids.first, !targets.isDisjoint(with: CheckClassification.serviceIds(forEndpointID: main))
            else { continue }
            let items = ids.compactMap { id in checks.first { $0.checkId == id } }
            let challenged = items.filter {
                $0.hasEndpointEvidence && $0.reasonCode == "WEB_CHALLENGE" && $0.meta?.regionDenied != true
            }
            if !challenged.isEmpty { challenges.append((title, short, challenged)) }
            for item in items where item.status != "pass" {
                let isWebKit = item.checkId == "claude_web_safari"
                let label = isWebKit ? "\(title) (WebKit)" : title
                if item.hasEndpointEvidence && item.meta?.regionDenied == true {
                    notices.append(regionDenial(label))
                    continue
                }
                if item.hasEndpointEvidence && item.reasonCode == "WEB_CHALLENGE" { continue }
                if item.reasonCode == "SLOW_RESPONSE", item.hasEndpointEvidence, main != "antigravity_daily" {
                    let duration = item.latencyMs.map { ms in
                        " " + String(format: "%.1f", Double(ms) / 1000) + (en ? "s" : " 秒")
                    } ?? ""
                    slow.append(short + (isWebKit ? " (WebKit)" : "") + duration)
                    continue
                }
                if item.status == "fail" && item.reasonCode == "CONNECT_REFUSED" {
                    refused.append(label)
                    continue
                }
                if item.status == "fail" && ["WEB_TIMEOUT", "CONNECT_TIMEOUT", "API_TIMEOUT"].contains(item.reasonCode) {
                    timedOut.append(label)
                    continue
                }
                let text = channelLabel(label, status: item.status, item: item)
                notices.append(.init(kind: .problem, text: text, isFailure: item.status == "fail"))
            }
            if report.supportsEgressHistory, !items.contains(where: \.hasEndpointEvidence),
               !report.checks.contains(where: { $0.checkId == main }) {
                notices.append(.init(kind: .problem, text: title + (en ? " unverified" : " 未验证"), isFailure: false))
            }
        }
        // 多个入口首次质询时只列一次渠道。失败和连续记录各自保留独立的严重度和次数。
        if challenges.count > 1, challenges.flatMap(\.items).allSatisfy({
            $0.status == "warn" && (history?.challengeStreak(for: $0) ?? 0) <= 1
        }) {
            let sites = challenges.map { verificationText($0.short, items: $0.items, history: history, short: true) }
            let text = (en ? "Verification · " : "人机验证 · ") + sites.joined(separator: en ? ", " : "、")
            notices.append(.init(kind: .challenge, text: text, isFailure: false))
        } else {
            for challenge in challenges {
                let text = verificationText(challenge.title, items: challenge.items, history: history)
                notices.append(.init(kind: .challenge, text: text, isFailure: challenge.items.contains { $0.status == "fail" }))
            }
        }
        for (failed, issue) in [(refused, en ? "Connection refused" : "连接被拒"),
                                (timedOut, en ? "Timed out" : "连接超时")] where !failed.isEmpty {
            let text = failed.count == 1 && !en
                ? failed[0] + issue
                : issue + " · " + failed.joined(separator: en ? ", " : "、")
            notices.append(.init(kind: .problem, text: text, isFailure: true))
        }
        if !slow.isEmpty {
            notices.append(.init(kind: .slow, text: ([en ? "Slow web" : "网页偏慢"] + slow).joined(separator: " · "), isFailure: false))
        }
        for item in checks where item.status == "pass" || item.reasonCode == "SLOW_RESPONSE" {
            guard let row = history?.frequentlyChallenged(item) else { continue }
            let client = row.client == "webkit" ? "WebKit" : row.client
            let name = "\(historyEndpointName(row.endpoint)) (\(client))"
            let text = name + (en ? " recovered · " : " 本次已恢复 · ") + recentChallenges(row)
            notices.append(.init(kind: row.isWebEntry ? .challenge : .problem, text: text, isFailure: false))
        }
        return notices.sorted { $0.priority < $1.priority }
    }

    func recentChallenges(_ row: HistoryStatistics.Row) -> String {
        let recent = row.recent
        let fraction = "\(recent.challenges)/\(recent.responses)"
        return en ? "Latest \(recent.attempts) probes within 7 days · \(fraction) responses challenged"
                  : "近 7 天内最近 \(recent.attempts) 次探测 · \(fraction) 次响应为质询"
    }

    /// 连续次数相同时共用一句描述，不把多个客户端的次数相加。
    private func verificationText(_ title: String, items: [CheckItem], history: HistoryStatistics?, short: Bool = false) -> String {
        let observations = items.map { item in
            let client = item.clientMode == "webkit" || item.checkId == "claude_web_safari"
                ? "WebKit" : (item.clientMode ?? "")
            return (client: client, count: history?.challengeStreak(for: item) ?? 0)
        }
        let streak = observations.first?.count ?? 0
        let shared = streak > 1 && observations.allSatisfy { $0.count == streak }
        let clients = observations.compactMap { entry -> String? in
            guard !entry.client.isEmpty else { return nil }
            if shared || entry.count < 2 { return entry.client }
            return en ? "\(entry.client) \(entry.count)× in a row" : "\(entry.client) 连续 \(entry.count) 次"
        }.joined(separator: " / ")
        let suffix = clients.isEmpty ? "" : (en ? " (\(clients))" : "（\(clients)）")
        if short { return title + suffix }
        if shared {
            return (en ? "\(title) challenged \(streak)× in a row" : "\(title)连续 \(streak) 次探测遇到人机验证") + suffix
        }
        return (en ? "\(title) probe challenged" : "\(title)探测遇到人机验证") + suffix
    }
}

extension HistoryStatistics {
    func frequentlyChallenged(_ item: CheckItem) -> Row? {
        guard item.hasEndpointEvidence else { return nil }
        return rows.first {
            $0.includesCurrent && $0.endpoint == item.checkId && $0.client == item.clientMode
                && $0.recent.frequentChallenges
        }
    }

    func challengeStreak(for item: CheckItem) -> Int {
        guard item.hasEndpointEvidence, ["WEB_CHALLENGE", "API_CHALLENGE"].contains(item.reasonCode) else { return 0 }
        return rows.first { $0.endpoint == item.checkId && $0.client == item.clientMode }?.challengeStreak ?? 0
    }
}

extension HistoryStatistics.Row {
    var isWebEntry: Bool {
        ["openai_web", "claude_web", "claude_web_safari", "google_oauth"].contains(endpoint)
    }
}
