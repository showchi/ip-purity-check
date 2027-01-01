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

struct IPRisk: Codable, Equatable {
    let level: String
    let score: Int?
    let evidenceLevel: String
    let reasonCodes: [String]
    let providersTotal: Int
    var observation: String?
    var networkTypes: [String: String]?
    var sharing: String?

    enum CodingKeys: String, CodingKey {
        case level, score, observation, sharing
        case networkTypes = "network_types"
        case evidenceLevel = "evidence_level"
        case reasonCodes = "reason_codes"
        case providersTotal = "providers_total"
    }
}

struct RegionPolicy: Codable, Equatable {
    let status: String
    let source: String
    let checkedAt: String
    let basis: String
    var candidates: [String]?

    enum CodingKeys: String, CodingKey {
        case status, source, basis, candidates
        case checkedAt = "checked_at"
    }
}

struct ServiceSpeed: Codable, Equatable {
    let score: Int?
    let metric: String
    let coldMs: Int?
    let warmMs: Int?
    let evidenceLevel: String
    let reasonCodes: [String]
    var coldTier: String?
    var warmTier: String?

    enum CodingKeys: String, CodingKey {
        case score, metric
        case coldMs = "cold_ms"
        case warmMs = "warm_ms"
        case coldTier = "cold_tier"
        case warmTier = "warm_tier"
        case evidenceLevel = "evidence_level"
        case reasonCodes = "reason_codes"
    }
}

struct ServiceReport: Codable, Identifiable {
    let id: String
    let title: String
    var status: String
    var layer: String
    let latencyMs: Int?
    var reasonCodes: [String]
    var detail: String
    var detailCodes: [String]?
    let target: Bool
    let apiStatus: String?
    let evidenceLevel: String?
    let regionPolicy: RegionPolicy?
    var advice: String?
    let speed: ServiceSpeed?
    var probeScope: String?
    var expectedResponse: Bool?

    var reached: Bool { expectedResponse ?? (apiStatus == "pass") }
    var gatewayOnly: Bool { probeScope.map { $0 == "gateway" } ?? ["gemini", "antigravity"].contains(id) }

    enum CodingKeys: String, CodingKey {
        case id, title, status, layer
        case latencyMs = "latency_ms"
        case reasonCodes = "reason_codes"
        case detail
        case detailCodes = "detail_codes"
        case target
        case apiStatus = "api_status"
        case probeScope = "probe_scope"
        case expectedResponse = "expected_response"
        case evidenceLevel = "evidence_level"
        case regionPolicy = "region_policy"
        case advice, speed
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
        target: Bool,
        apiStatus: String? = nil,
        evidenceLevel: String? = nil,
        regionPolicy: RegionPolicy? = nil,
        advice: String? = nil,
        speed: ServiceSpeed? = nil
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
        self.apiStatus = apiStatus
        self.evidenceLevel = evidenceLevel
        self.regionPolicy = regionPolicy
        self.advice = advice
        self.speed = speed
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

struct ClientCheck: Codable, Equatable {
    let status: String
    let elapsedMs: Int
    var reason: String?
    enum CodingKeys: String, CodingKey {
        case status
        case elapsedMs = "elapsed_ms"
        case reason
    }
}

struct SpurObservation: Codable, Equatable {
    let status: String
    let ipv4: String
    let clientCount: Int?
    let networkType: String?
    let anonymousTunnel: Bool?
    enum CodingKeys: String, CodingKey {
        case status, ipv4
        case clientCount = "client_count"
        case networkType = "network_type"
        case anonymousTunnel = "anonymous_tunnel"
    }
}

struct UsageAdvice: Codable, Equatable {
    let code: String
    let targets: [String]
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
    var verdict: String
    var verdictLabel: String
    var reasonCodes: [String]?
    let dimensions: [String: DimensionScore]?
    var services: [ServiceReport]?
    let coverage: CoverageInfo?
    var checks: [CheckItem]
    var recommendations: [String]
    let manualLinks: [ManualLink]
    let elapsedMs: Int
    var risk: IPRisk?
    var clientChecks: [String: ClientCheck]?
    var spur: SpurObservation?
    var usage: [String: UsageAdvice]?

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
        case dimensions, services, coverage, risk, spur, usage
        case clientChecks = "client_checks"
        case checks, recommendations
        case manualLinks = "manual_links"
        case elapsedMs = "elapsed_ms"
    }

    var isV3: Bool { schemaVersion == 3 }
    var supportsEgressHistory: Bool { isV3 && scoringVersion != "3.0" }
    var targetServices: [ServiceReport] { (services ?? []).filter(\.target) }
    var apiPassCount: Int { targetServices.filter { $0.apiStatus == "pass" }.count }
    var apiPassSummary: String { "\(apiPassCount)/\(targetServices.count)" }
    var probeSummary: String { "\(targetServices.filter(\.reached).count)/\(targetServices.count)" }
    var primaryChecks: [CheckItem] {
        guard isV3 else { return checks.filter { $0.layer != "supplemental" } }
        let targets = Set(targetServices.map(\.id))
        return checks.filter { check in
            let ids = CheckClassification.serviceIds(for: check)
            return check.isComparable && (ids.isEmpty || !targets.isDisjoint(with: ids))
        }
    }
    var supplementalChecks: [CheckItem] { checks.filter { $0.layer == "supplemental" } }
    var speedTier: SpeedTier? { isV3 ? nil : SpeedTier.from(networkScore: dimensions?["network"]?.score) }

    var locationSummary: String {
        if let regions = targetServices.first?.regionPolicy?.candidates, regions.count > 1 {
            return regions.joined(separator: " / ")
        }
        return [country, city].filter { !$0.isEmpty }.joined(separator: " ")
    }

    var providerSummary: String {
        let name = isp.isEmpty ? org : isp
        return [asn, name].filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// 优先使用 Python v2 统一输出的 services；旧版 v1 报告自动回退本地推导
    func agentStatuses(l10n: L10n) -> [AgentServiceStatus] {
        if isV3 || services?.isEmpty == false {
            return (isV3 ? targetServices : (services ?? [])).map { svc in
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
    var warmHTTPStatus: Int?
    var warmExitCode: Int?
    var warmReasonCode: String?

    enum CodingKeys: String, CodingKey {
        case connectMs = "connect_ms"
        case tlsMs = "tls_ms"
        case ttfbMs = "ttfb_ms"
        case totalMs = "total_ms"
        case warmTtfbMs = "warm_ttfb_ms"
        case warmMs = "warm_ms"
        case reused
        case warmHTTPStatus = "warm_http_status"
        case warmExitCode = "warm_exit_code"
        case warmReasonCode = "warm_reason_code"
    }

    /// 仅当第二次请求实际复用了 TCP/TLS 连接时返回热连接 TTFB（或热总耗时）。
    var effectiveWarmMs: Int? {
        guard reused == true, (warmExitCode ?? 0) == 0, (warmReasonCode ?? "").isEmpty else { return nil }
        if let ttfb = warmTtfbMs, ttfb >= 0 { return ttfb }
        if let total = warmMs, total >= 0 { return total }
        return nil
    }

    func compactSummary(l10n: L10n, diagnosticsOnly: Bool = false) -> String? {
        var parts: [String] = []
        if let c = connectMs, c >= 0 { parts.append("TCP \(c)ms") }
        if let t = tlsMs, t >= 0 { parts.append("TLS \(t)ms") }
        if let ttfb = ttfbMs, ttfb >= 0 { parts.append("TTFB \(ttfb)ms") }
        if diagnosticsOnly {
            if let code = warmHTTPStatus, code > 0 {
                parts.append(l10n.en ? "Reused HTTP \(code)" : "复用 HTTP \(code)")
            }
            if let code = warmExitCode, code != 0 {
                parts.append(l10n.en ? "Reused curl error \(code)" : "复用 curl 错误 \(code)")
            }
            if let reason = warmReasonCode, !reason.isEmpty {
                parts.append(l10n.warmFailure(reason))
            }
        } else if let warm = effectiveWarmMs {
            parts.append(l10n.warmLatencyLabel(warm))
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

struct IPSource: Codable, Equatable {
    let source: String
    let ipv4: String
    let country: String
    var probeRoute: String?

    enum CodingKeys: String, CodingKey {
        case source, ipv4, country
        case probeRoute = "probe_route"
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
    let cached: Bool?
    let observedAt: Int?
    let countryTrusted: Bool?
    let sourceConflict: Bool?
    var ipSources: [IPSource]?
    var ipTrusted: Bool?
    var networkType: String?
    var sharedConnection: Bool?
    var isTor: Bool?
    var responseIssue: String?
    var probeRoute: String?
    var proxyConnectionFailed: Bool?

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
        case flags, cached
        case observedAt = "observed_at"
        case countryTrusted = "country_trusted"
        case sourceConflict = "source_conflict"
        case ipSources = "ip_sources"
        case ipTrusted = "ip_trusted"
        case networkType = "network_type"
        case sharedConnection = "shared_connection"
        case isTor = "is_tor"
        case responseIssue = "response_issue"
        case probeRoute = "probe_route"
        case proxyConnectionFailed = "proxy_connection_failed"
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
        flags: [String]? = nil,
        cached: Bool? = nil,
        observedAt: Int? = nil,
        countryTrusted: Bool? = nil,
        sourceConflict: Bool? = nil,
        responseIssue: String? = nil,
        probeRoute: String? = nil,
        proxyConnectionFailed: Bool? = nil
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
        self.cached = cached
        self.observedAt = observedAt
        self.countryTrusted = countryTrusted
        self.sourceConflict = sourceConflict
        self.responseIssue = responseIssue
        self.probeRoute = probeRoute
        self.proxyConnectionFailed = proxyConnectionFailed
    }

    var isEmpty: Bool {
        httpStatus == nil && score == nil && reports == nil && unconfigured == nil
            && missingIPv4 == nil && invalidResponse == nil && apiError == nil
            && regionDenied == nil && incompleteResponse == nil && partialResponse == nil
            && unexpectedStatus == nil && error == nil && risk == nil && apiMessage == nil
            && invalidURL == nil && egressState == nil && ipv6State == nil
            && safariState == nil && flags == nil
            && cached == nil && observedAt == nil && countryTrusted == nil && sourceConflict == nil
            && ipSources == nil && ipTrusted == nil
            && networkType == nil && sharedConnection == nil && isTor == nil
            && responseIssue == nil && probeRoute == nil && proxyConnectionFailed == nil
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

    var isComparable: Bool {
        layer != "supplemental" && reasonCode != "PROBE_CANCELLED"
    }

    var hasEndpointEvidence: Bool {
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
    let endpointSamples: [EndpointSample]?
    let addressVerified: Bool?
    let locationVerified: Bool?
    var proxyBypassDigest: String?
    var proxyAccountDigest: String?
    var geoCandidates: [String]?
    /// 原始风险库查询时间（Unix 秒）。旧快照缺少此字段时不推算。
    var reputationObservedAt: [String: Int]?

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
        proxyIdentity: String? = nil,
        endpointSamples: [EndpointSample]? = nil,
        addressVerified: Bool? = nil,
        locationVerified: Bool? = nil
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
        self.endpointSamples = endpointSamples
        self.addressVerified = addressVerified
        self.locationVerified = locationVerified
    }
}

enum RefreshInterval: Int, CaseIterable, Identifiable {
    case manual = 0
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case thirtyMinutes = 1800

    var id: Int { rawValue }
}
