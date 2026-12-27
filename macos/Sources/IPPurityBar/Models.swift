import Foundation

enum SpeedTier: String, Equatable {
    case fast
    case smooth
    case slow
    case sluggish

    static func from(networkScore: Int?) -> SpeedTier? {
        guard let score = networkScore else { return nil }
        if score >= 90 { return .fast }
        if score >= 80 { return .smooth }
        if score >= 60 { return .slow }
        return .sluggish
    }
}

struct DimensionScore: Codable {
    let score: Int?
    let status: String
    let evidenceLevel: String
    let reasonCodes: [String]

    enum CodingKeys: String, CodingKey {
        case score, status
        case evidenceLevel = "evidence_level"
        case reasonCodes = "reason_codes"
    }
}

struct ServiceReport: Codable, Identifiable {
    let id: String
    let title: String
    let status: String
    let layer: String
    let latencyMs: Int?
    let reasonCodes: [String]
    let detail: String
    let detailCodes: [String]?
    let target: Bool

    enum CodingKeys: String, CodingKey {
        case id, title, status, layer
        case latencyMs = "latency_ms"
        case reasonCodes = "reason_codes"
        case detail
        case detailCodes = "detail_codes"
        case target
    }

    init(
        id: String,
        title: String,
        status: String,
        layer: String,
        latencyMs: Int?,
        reasonCodes: [String],
        detail: String,
        detailCodes: [String]? = nil,
        target: Bool
    ) {
        self.id = id
        self.title = title
        self.status = status
        self.layer = layer
        self.latencyMs = latencyMs
        self.reasonCodes = reasonCodes
        self.detail = detail
        self.detailCodes = detailCodes
        self.target = target
    }
}

struct CoverageInfo: Codable {
    let corePassed: Int
    let coreTotal: Int
    let ipv6Verified: Bool
    let reputationConfigured: Int
    let reputationSucceeded: Int

    enum CodingKeys: String, CodingKey {
        case corePassed = "core_passed"
        case coreTotal = "core_total"
        case ipv6Verified = "ipv6_verified"
        case reputationConfigured = "reputation_configured"
        case reputationSucceeded = "reputation_succeeded"
    }
}

struct PurityReport: Codable {
    let proxyUsed: String
    let proxySource: String
    let schemaVersion: Int?
    let scoringVersion: String?
    let assessmentMode: String?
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
    let score: Int?
    let verdict: String
    let verdictLabel: String
    let reasonCodes: [String]?
    let dimensions: [String: DimensionScore]?
    let services: [ServiceReport]?
    let coverage: CoverageInfo?
    let checks: [CheckItem]
    let recommendations: [String]
    let manualLinks: [ManualLink]
    let elapsedMs: Int

    enum CodingKeys: String, CodingKey {
        case proxyUsed = "proxy_used"
        case proxySource = "proxy_source"
        case schemaVersion = "schema_version"
        case scoringVersion = "scoring_version"
        case assessmentMode = "assessment_mode"
        case ipv4, country, region, city, asn, isp, org
        case ipType = "ip_type"
        case timezone, ipv6
        case ipv6Country = "ipv6_country"
        case score, verdict
        case verdictLabel = "verdict_label"
        case reasonCodes = "reason_codes"
        case dimensions, services, coverage
        case checks, recommendations
        case manualLinks = "manual_links"
        case elapsedMs = "elapsed_ms"
    }

    var primaryChecks: [CheckItem] { checks.filter { $0.layer != "supplemental" } }
    var supplementalChecks: [CheckItem] { checks.filter { $0.layer == "supplemental" } }
    var speedTier: SpeedTier? { SpeedTier.from(networkScore: dimensions?["network"]?.score) }

    var locationSummary: String {
        [country, city].filter { !$0.isEmpty }.joined(separator: " ")
    }

    var providerSummary: String {
        let name = isp.isEmpty ? org : isp
        return [asn, name].filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// 优先使用 Python v2 统一输出的 services；旧版 v1 报告自动回退本地推导
    func agentStatuses(l10n: L10n) -> [AgentServiceStatus] {
        if let v2Services = services, !v2Services.isEmpty {
            return v2Services.map { svc in
                let detail = CheckLocalization.localizedServiceDetail(for: svc, l10n: l10n)
                return AgentServiceStatus(id: svc.id, title: svc.title, status: svc.status, detail: detail)
            }
        }
        return [
            buildAgentStatus(
                id: "codex", title: "Codex",
                apiId: "openai_api", apiName: "服务: OpenAI / Codex API",
                webId: "openai_web", webName: "服务: ChatGPT Web",
                webShortHint: l10n.agentWebSlow, l10n: l10n
            ),
            buildAgentStatus(
                id: "claude", title: "Claude",
                apiId: "claude_api", apiName: "服务: Anthropic / Claude API",
                webId: "claude_web", webName: "服务: Claude Web",
                webShortHint: l10n.agentWebChallenge, l10n: l10n
            ),
            buildAgentStatus(
                id: "gemini", title: "Gemini",
                apiId: "google_gemini_api", apiName: "服务: Google / Gemini API",
                webId: "google_oauth", webName: "服务: Google OAuth",
                webShortHint: l10n.agentOAuthSlow, l10n: l10n
            ),
            buildAgentStatus(
                id: "antigravity", title: "Antigravity",
                apiId: "antigravity_api", apiName: "服务: Antigravity API",
                webId: "antigravity_daily", webName: "服务: Antigravity Daily",
                webShortHint: l10n.agentDailySlow, l10n: l10n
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
        let api = checks.first { $0.isComparable && ($0.checkId == apiId || $0.name == apiName) }
        let web = checks.first { $0.isComparable && ($0.checkId == webId || $0.name == webName) }
        let apiLatency = api?.latencyMs ?? api?.extractedLatencyMs
        let latencyText = apiLatency.map { "\($0)ms" }

        guard let api, api.status != "skip" else {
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
        // 与 Python 聚合一致，Safari 可补足缺失的 Web 结果，明确失败优先于普通告警。
        let safari = id == "claude" ? checks.first { $0.checkId == "claude_web_safari" && $0.isComparable } : nil
        if let web, !["pass", "warn", "skip"].contains(web.status),
           safari?.hasEndpointEvidence != true, api.reasonCode != "PROXY_AUTH_REQUIRED" {
            let detail = latencyText.map { "\($0) · \(l10n.agentUnknown)" } ?? l10n.agentUnknown
            return AgentServiceStatus(id: id, title: title, status: "unknown", detail: detail)
        }
        if let safari, safari.status == "fail" {
            let isNetErr = safari.reasonCode.map { CheckLocalization.transportFailCodes.contains($0) } ?? false
            return AgentServiceStatus(id: id, title: title, status: "fail",
                                      detail: isNetErr ? l10n.agentSafariNetworkError : l10n.agentSafariBlocked)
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
            if let safari, safari.status == "warn" {
                let hint = safari.isChallenge ? l10n.agentWebVerify : l10n.agentSafariWarning
                let detail = latencyText.map { "\($0) · \(hint)" } ?? hint
                return AgentServiceStatus(id: id, title: title, status: "warn", detail: detail)
            }
            return AgentServiceStatus(id: id, title: title, status: "pass", detail: latencyText ?? l10n.agentOK)
        }
        return AgentServiceStatus(id: id, title: title, status: "unknown", detail: l10n.agentUnknown)
    }
}

struct AgentServiceStatus: Identifiable {
    let id: String
    let title: String
    let status: String // "pass" | "warn" | "fail" | "unknown" | "skip"
    let detail: String
}

struct ProbeTiming: Codable, Equatable {
    let connectMs: Int?
    let tlsMs: Int?
    let ttfbMs: Int?
    let totalMs: Int?
    let warmTtfbMs: Int?
    let warmMs: Int?
    let reused: Bool?

    enum CodingKeys: String, CodingKey {
        case connectMs = "connect_ms"
        case tlsMs = "tls_ms"
        case ttfbMs = "ttfb_ms"
        case totalMs = "total_ms"
        case warmTtfbMs = "warm_ttfb_ms"
        case warmMs = "warm_ms"
        case reused
    }

    /// 仅当第二次请求实际复用了 TCP/TLS 连接时返回热连接 TTFB（或热总耗时）。
    var effectiveWarmMs: Int? {
        guard reused == true else { return nil }
        if let ttfb = warmTtfbMs, ttfb >= 0 { return ttfb }
        if let total = warmMs, total >= 0 { return total }
        return nil
    }

    func compactSummary(l10n: L10n) -> String? {
        var parts: [String] = []
        if let c = connectMs, c >= 0 { parts.append("TCP \(c)ms") }
        if let t = tlsMs, t >= 0 { parts.append("TLS \(t)ms") }
        if let ttfb = ttfbMs, ttfb >= 0 { parts.append("TTFB \(ttfb)ms") }
        if let warm = effectiveWarmMs {
            parts.append(l10n.warmLatencyLabel(warm))
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

struct CheckMeta: Codable, Equatable {
    let httpStatus: Int?
    let score: Int?
    let reports: Int?
    let unconfigured: Bool?
    let missingIPv4: Bool?
    let invalidResponse: Bool?
    let apiError: Bool?
    let regionDenied: Bool?
    let incompleteResponse: Bool?
    let partialResponse: Bool?
    let unexpectedStatus: Bool?
    let error: String?
    let risk: String?
    let apiMessage: String?
    let invalidURL: String?
    let egressState: String?
    let ipv6State: String?
    let safariState: String?
    let flags: [String]?

    enum CodingKeys: String, CodingKey {
        case httpStatus = "http_status"
        case score, reports, unconfigured
        case missingIPv4 = "missing_ipv4"
        case invalidResponse = "invalid_response"
        case apiError = "api_error"
        case regionDenied = "region_denied"
        case incompleteResponse = "incomplete_response"
        case partialResponse = "partial_response"
        case unexpectedStatus = "unexpected_status"
        case error, risk
        case apiMessage = "api_message"
        case invalidURL = "invalid_url"
        case egressState = "egress_state"
        case ipv6State = "ipv6_state"
        case safariState = "safari_state"
        case flags
    }

    init(
        httpStatus: Int? = nil,
        score: Int? = nil,
        reports: Int? = nil,
        unconfigured: Bool? = nil,
        missingIPv4: Bool? = nil,
        invalidResponse: Bool? = nil,
        apiError: Bool? = nil,
        regionDenied: Bool? = nil,
        incompleteResponse: Bool? = nil,
        partialResponse: Bool? = nil,
        unexpectedStatus: Bool? = nil,
        error: String? = nil,
        risk: String? = nil,
        apiMessage: String? = nil,
        invalidURL: String? = nil,
        egressState: String? = nil,
        ipv6State: String? = nil,
        safariState: String? = nil,
        flags: [String]? = nil
    ) {
        self.httpStatus = httpStatus
        self.score = score
        self.reports = reports
        self.unconfigured = unconfigured
        self.missingIPv4 = missingIPv4
        self.invalidResponse = invalidResponse
        self.apiError = apiError
        self.regionDenied = regionDenied
        self.incompleteResponse = incompleteResponse
        self.partialResponse = partialResponse
        self.unexpectedStatus = unexpectedStatus
        self.error = error
        self.risk = risk
        self.apiMessage = apiMessage
        self.invalidURL = invalidURL
        self.egressState = egressState
        self.ipv6State = ipv6State
        self.safariState = safariState
        self.flags = flags
    }

    var isEmpty: Bool {
        httpStatus == nil && score == nil && reports == nil && unconfigured == nil
            && missingIPv4 == nil && invalidResponse == nil && apiError == nil
            && regionDenied == nil && incompleteResponse == nil && partialResponse == nil
            && unexpectedStatus == nil && error == nil && risk == nil && apiMessage == nil
            && invalidURL == nil && egressState == nil && ipv6State == nil
            && safariState == nil && flags == nil
    }
}

struct CheckItem: Codable, Identifiable {
    let checkId: String?
    let name: String
    let status: String
    let summary: String
    let details: String
    let penalty: Int?
    let critical: Bool?
    let reasonCode: String?
    let latencyMs: Int?
    let layer: String?
    let clientMode: String?
    let timing: ProbeTiming?
    let meta: CheckMeta?

    enum CodingKeys: String, CodingKey {
        case checkId = "id"
        case name, status, summary, details, penalty, critical
        case reasonCode = "reason_code"
        case latencyMs = "latency_ms"
        case layer
        case clientMode = "client_mode"
        case timing, meta
    }

    init(
        checkId: String? = nil,
        name: String,
        status: String,
        summary: String,
        details: String,
        penalty: Int? = 0,
        critical: Bool? = false,
        reasonCode: String? = nil,
        latencyMs: Int? = nil,
        layer: String? = nil,
        clientMode: String? = nil,
        timing: ProbeTiming? = nil,
        meta: CheckMeta? = nil
    ) {
        self.checkId = checkId
        self.name = name
        self.status = status
        self.summary = summary
        self.details = details
        self.penalty = penalty
        self.critical = critical
        self.reasonCode = reasonCode
        self.latencyMs = latencyMs
        self.layer = layer
        self.clientMode = clientMode
        self.timing = timing
        self.meta = meta
    }

    var id: String {
        if let checkId, !checkId.isEmpty {
            return checkId
        }
        return "\(name)-\(summary)"
    }

    fileprivate var isComparable: Bool {
        layer != "supplemental" && reasonCode != "PROBE_CANCELLED"
    }

    fileprivate var hasEndpointEvidence: Bool {
        isComparable && ["pass", "warn", "fail"].contains(status) && layer != "detector"
            && !["NETWORK_OFFLINE", "PROXY_AUTH_REQUIRED", "CLIENT_UNAVAILABLE", "PROXY_UNSUPPORTED"].contains(reasonCode ?? "")
    }

    var isChallenge: Bool {
        reasonCode == "WEB_CHALLENGE" || reasonCode == "API_CHALLENGE"
            || summary.contains("Cloudflare") || summary.contains("人机验证")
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
    let score: Int?
    let verdict: String
    let scoringVersion: String?
    let proxyMode: String?
    let proxyIdentity: String?

    init(
        id: UUID = UUID(),
        timestamp: Date,
        ipv4: String,
        asn: String,
        country: String,
        score: Int?,
        verdict: String,
        scoringVersion: String? = nil,
        proxyMode: String? = nil,
        proxyIdentity: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.ipv4 = ipv4
        self.asn = asn
        self.country = country
        self.score = score
        self.verdict = verdict
        self.scoringVersion = scoringVersion
        self.proxyMode = proxyMode
        self.proxyIdentity = proxyIdentity
    }
}

enum RefreshInterval: Int, CaseIterable, Identifiable {
    case manual = 0
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case thirtyMinutes = 1800

    var id: Int { rawValue }
}
