import Foundation

struct PurityReport: Codable {
    let proxyUsed: String
    let proxySource: String
    let ipv4: String
    let country: String
    let region: String
    let city: String
    let asn: String
    let isp: String
    let org: String
    let ipType: String
    let timezone: String
    let ipv6: String
    let ipv6Country: String
    let score: Int
    let verdict: String
    let verdictLabel: String
    let checks: [CheckItem]
    let recommendations: [String]
    let manualLinks: [ManualLink]
    let elapsedMs: Int

    enum CodingKeys: String, CodingKey {
        case proxyUsed = "proxy_used"
        case proxySource = "proxy_source"
        case ipv4, country, region, city, asn, isp, org
        case ipType = "ip_type"
        case timezone, ipv6
        case ipv6Country = "ipv6_country"
        case score, verdict
        case verdictLabel = "verdict_label"
        case checks, recommendations
        case manualLinks = "manual_links"
        case elapsedMs = "elapsed_ms"
    }

    var locationSummary: String {
        [country, city].filter { !$0.isEmpty }.joined(separator: " ")
    }

    var providerSummary: String {
        let name = isp.isEmpty ? org : isp
        return [asn, name].filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// 汇总 Codex / Claude / Gemini / Antigravity 四大 Agent 平台的即时状态
    func agentStatuses(l10n: L10n) -> [AgentServiceStatus] {
        [
            buildAgentStatus(
                id: "codex",
                title: "Codex",
                apiId: "openai_api",
                apiName: "服务: OpenAI / Codex API",
                webId: "openai_web",
                webName: "服务: ChatGPT Web",
                webShortHint: l10n.agentWebSlow,
                l10n: l10n
            ),
            buildAgentStatus(
                id: "claude",
                title: "Claude",
                apiId: "claude_api",
                apiName: "服务: Anthropic / Claude API",
                webId: "claude_web",
                webName: "服务: Claude Web",
                webShortHint: l10n.agentWebChallenge,
                l10n: l10n
            ),
            buildAgentStatus(
                id: "gemini",
                title: "Gemini",
                apiId: "google_gemini_api",
                apiName: "服务: Google / Gemini API",
                webId: "google_oauth",
                webName: "服务: Google OAuth",
                webShortHint: l10n.agentOAuthSlow,
                l10n: l10n
            ),
            buildAgentStatus(
                id: "antigravity",
                title: "Antigravity",
                apiId: "antigravity_api",
                apiName: "服务: Antigravity API",
                webId: "antigravity_daily",
                webName: "服务: Antigravity Daily",
                webShortHint: l10n.agentDailySlow,
                l10n: l10n
            ),
        ]
    }

    private func buildAgentStatus(
        id: String,
        title: String,
        apiId: String,
        apiName: String,
        webId: String,
        webName: String,
        webShortHint: String,
        l10n: L10n
    ) -> AgentServiceStatus {
        let api = checks.first { $0.checkId == apiId || $0.name == apiName }
        let web = checks.first { $0.checkId == webId || $0.name == webName }
        let apiLatency = api?.extractedLatencyMs
        let latencyText = apiLatency.map { "\($0)ms" }

        guard let api else {
            return AgentServiceStatus(id: id, title: title, status: "skip", detail: l10n.agentNotChecked)
        }
        if api.status == "unknown" {
            return AgentServiceStatus(id: id, title: title, status: "unknown", detail: l10n.agentUnknown)
        }
        if api.status == "fail" {
            return AgentServiceStatus(id: id, title: title, status: "fail", detail: l10n.agentAPIBlocked)
        }
        if let web, web.status == "fail" {
            let failHint: String
            if id == "gemini" {
                failHint = l10n.agentOAuthFailed
            } else if id == "antigravity" {
                failHint = l10n.agentDailyBlocked
            } else {
                failHint = l10n.agentWebBlocked
            }
            return AgentServiceStatus(id: id, title: title, status: "fail", detail: failHint)
        }
        if let web, web.status == "unknown" {
            let detail = latencyText.map { "\($0) · \(l10n.agentUnknown)" } ?? l10n.agentUnknown
            return AgentServiceStatus(id: id, title: title, status: "unknown", detail: detail)
        }
        if let web, web.status == "warn" {
            let hint = web.isChallenge ? l10n.agentWebVerify : webShortHint
            let detail = latencyText.map { "\($0) · \(hint)" } ?? hint
            return AgentServiceStatus(id: id, title: title, status: "warn", detail: detail)
        }
        if api.status == "warn" {
            return AgentServiceStatus(id: id, title: title, status: "warn", detail: latencyText ?? l10n.agentSlow)
        }
        if api.status == "pass" {
            if let web, web.status != "pass" && web.status != "skip" {
                return AgentServiceStatus(id: id, title: title, status: "unknown", detail: l10n.agentUnknown)
            }
            return AgentServiceStatus(id: id, title: title, status: "pass", detail: latencyText ?? l10n.agentOK)
        }
        return AgentServiceStatus(id: id, title: title, status: "unknown", detail: l10n.agentUnknown)
    }
}

struct AgentServiceStatus: Identifiable {
    let id: String
    let title: String
    let status: String // "pass" | "warn" | "fail" | "skip"
    let detail: String
}

struct CheckItem: Codable, Identifiable {
    let checkId: String?
    let name: String
    let status: String
    let summary: String
    let details: String
    let penalty: Int
    let critical: Bool

    enum CodingKeys: String, CodingKey {
        case checkId = "id"
        case name, status, summary, details, penalty, critical
    }

    init(
        checkId: String? = nil,
        name: String,
        status: String,
        summary: String,
        details: String,
        penalty: Int,
        critical: Bool
    ) {
        self.checkId = checkId
        self.name = name
        self.status = status
        self.summary = summary
        self.details = details
        self.penalty = penalty
        self.critical = critical
    }

    var id: String {
        if let checkId, !checkId.isEmpty {
            return checkId
        }
        return "\(name)-\(summary)"
    }

    var isChallenge: Bool {
        summary.contains("Cloudflare") || summary.contains("人机验证")
    }

    var extractedLatencyMs: Int? {
        guard let range = summary.range(of: #"(\d+)ms"#, options: .regularExpression) else {
            return nil
        }
        let digits = summary[range].dropLast(2)
        return Int(digits)
    }
}

struct ManualLink: Codable, Identifiable {
    let name: String
    let url: String

    var id: String { url }

    var shortName: String {
        if let idx = name.firstIndex(of: " ") {
            return String(name[..<idx])
        }
        return name
    }
}

struct HistorySnapshot: Codable, Identifiable {
    let id: UUID
    let timestamp: Date
    let ipv4: String
    let asn: String
    let country: String
    let score: Int
    let verdict: String

    init(
        id: UUID = UUID(),
        timestamp: Date,
        ipv4: String,
        asn: String,
        country: String,
        score: Int,
        verdict: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.ipv4 = ipv4
        self.asn = asn
        self.country = country
        self.score = score
        self.verdict = verdict
    }
}

enum RefreshInterval: Int, CaseIterable, Identifiable {
    case manual = 0
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case thirtyMinutes = 1800

    var id: Int { rawValue }
}
