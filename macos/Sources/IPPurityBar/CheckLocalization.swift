import Foundation

/// 展示层只读本地化：基于结构化字段 (`checkId`, `meta`, `detailCodes`, `reasonCode`, `status`)
/// 实时生成显示文案，绝不改写原始报告模型或影响 `--recompute` 协议。
enum CheckLocalization {
    private static let englishCheckNames: [String: String] = [
        "egress_ip": "Egress IP & Region",
        "ip_type": "IP Type",
        "ipv6_leak": "IPv6 Leak Check",
        "abuseipdb": "AbuseIPDB",
        "scamalytics": "Scamalytics",
        "ipqs": "IPQualityScore",
        "openai_web": "ChatGPT Web",
        "openai_api": "OpenAI / Codex API",
        "claude_web": "Claude Web",
        "claude_web_safari": "Claude Web (Safari)",
        "claude_api": "Anthropic / Claude API",
        "google_gemini_api": "Google / Gemini API",
        "google_oauth": "Google OAuth",
        "antigravity_api": "Antigravity API",
        "antigravity_daily": "Antigravity Daily",
    ]

    private static let legacyNameToId: [String: String] = [
        "出口 IP 与地区": "egress_ip",
        "IP 类型": "ip_type",
        "IPv6 泄漏检测": "ipv6_leak",
        "AbuseIPDB 滥用库": "abuseipdb",
        "Scamalytics 欺诈分": "scamalytics",
        "IPQualityScore 欺诈分": "ipqs",
        "服务: ChatGPT Web": "openai_web",
        "服务: OpenAI / Codex API": "openai_api",
        "服务: Claude Web": "claude_web",
        "服务: Claude Web (Safari 内核)": "claude_web_safari",
        "服务: Anthropic / Claude API": "claude_api",
        "服务: Google / Gemini API": "google_gemini_api",
        "服务: Google OAuth": "google_oauth",
        "服务: Antigravity API": "antigravity_api",
        "服务: Antigravity Daily": "antigravity_daily",
    ]

    static let transportFailCodes: Set<String> = [
        "API_TIMEOUT", "WEB_TIMEOUT", "CONNECT_TIMEOUT",
        "DNS_FAILURE", "TLS_FAILURE", "CONNECT_REFUSED", "CONNECTION_RESET",
    ]

    private static let capabilityErrorCodes: Set<String> = [
        "PROXY_UNSUPPORTED", "CLIENT_UNAVAILABLE",
    ]

    /// Python urllib / curl 回退路径可能产生少量中文错误原文，在英文展示层做结构化映射
    private static let knownChineseErrors: [String: String] = [
        "标准库不支持 SOCKS 代理，请确保系统已安装 curl": "stdlib urllib does not support SOCKS proxy; install curl",
        "HTTPS 请求发生协议降级": "HTTPS protocol downgrade",
        "重定向未完成": "redirect incomplete",
        "响应正文读取中断": "response body truncated",
        "无 curl，跳过 IPv6 专项探测": "curl unavailable; IPv6 probe skipped",
    ]

    // MARK: - Check Name

    static func localizedName(for item: CheckItem, l10n: L10n) -> String {
        if item.checkId == "claude_web_safari", item.clientMode == "webkit" {
            return l10n.en ? "Claude Web (temporary WebKit)" : "Claude 网页（临时 WebKit）"
        }
        guard l10n.en else { return item.name }
        if let cid = item.checkId, let mapped = englishCheckNames[cid] {
            return mapped
        }
        if let inferred = legacyNameToId[item.name], let mapped = englishCheckNames[inferred] {
            return mapped
        }
        if item.name.hasPrefix("服务: ") {
            return String(item.name.dropFirst("服务: ".count))
        }
        return item.name
    }

    // MARK: - Check Summary

    static func localizedSummary(for item: CheckItem, in report: PurityReport, l10n: L10n) -> String {
        let cid = item.checkId ?? legacyNameToId[item.name] ?? ""
        if report.isV3 {
            if let issue = l10n.responseIssue(item) {
                let code = item.meta?.httpStatus.map { "HTTP \($0) · " } ?? ""
                return code + issue + (l10n.en ? " · Excluded from timing" : " · 未计入测速")
            }
            if cid == "ip_type" { return l10n.ipTypeSignal(report.ipType) }
            if cid == "claude_web_safari" {
                if l10n.en { return localizeSafariSummary(item).replacingOccurrences(of: "Safari", with: "WebKit") }
                if item.summary.isEmpty { return l10n.channelLabel("WebKit", status: item.status, item: item) }
                return item.summary.replacingOccurrences(of: "Safari 内核", with: "WebKit")
            }
            if cid == "ipv6_leak", resolveIPv6State(item, report: report) == "no_ipv6" {
                return l10n.ipv6Label(report)
            }
        }
        guard l10n.en else { return item.summary }
        switch cid {
        case "egress_ip":
            return localizeEgressSummary(item, report: report)
        case "ip_type":
            return localizeIPTypeSummary(item, report: report)
        case "ipv6_leak":
            return localizeIPv6Summary(item, report: report)
        case "abuseipdb":
            return localizeAbuseIPDBSummary(item, isV3: report.isV3)
        case "scamalytics":
            return localizeScamalyticsSummary(item, isV3: report.isV3)
        case "ipqs":
            return localizeIPQSSummary(item, isV3: report.isV3)
        case "claude_web_safari":
            return localizeSafariSummary(item)
        case "openai_web", "openai_api", "claude_web", "claude_api",
             "google_gemini_api", "google_oauth", "antigravity_api", "antigravity_daily":
            let gateway = ["antigravity_api", "antigravity_daily"].contains(cid)
                || (report.isV3 && cid == "google_gemini_api")
            return localizeServiceProbeSummary(item, gateway: gateway)
        default:
            return item.summary
        }
    }

    // MARK: - Agent Service Card Detail (Aligned with policy.py)

    static func warningDetailCode(for reasonCode: String?, layer: String?, scope: String) -> String {
        let normalizedScope = scope.lowercased()
        switch reasonCode ?? "" {
        case "WEB_CHALLENGE", "API_CHALLENGE":
            return "\(normalizedScope):challenge"
        case "PROBE_ERROR" where layer == "detector":
            return "\(normalizedScope):probe_error"
        case "SERVICE_RATE_LIMITED":
            return "\(normalizedScope):rate_limited"
        case "SERVICE_UNAVAILABLE":
            return "\(normalizedScope):service_unavailable"
        case "SLOW_RESPONSE":
            return "\(normalizedScope):slow"
        case "PROXY_AUTH_REQUIRED":
            return "\(normalizedScope):proxy_auth"
        case "NETWORK_OFFLINE":
            return "\(normalizedScope):offline"
        default:
            return "\(normalizedScope):warning"
        }
    }

    static func renderDetailCodes(_ codes: [String], latencyMs: Int?, l10n: L10n) -> String {
        codes.compactMap { translateDetailCode($0, latencyMs: latencyMs, l10n: l10n) }
            .joined(separator: " · ")
    }

    static func localizedServiceDetail(for service: ServiceReport, l10n: L10n) -> String {
        if let codes = service.detailCodes, !codes.isEmpty {
            let rendered = renderDetailCodes(codes, latencyMs: service.latencyMs, l10n: l10n)
            if !rendered.isEmpty {
                return rendered
            }
        }

        if service.detail.isEmpty {
            return service.latencyMs.map { "\($0)ms" } ?? l10n.agentUnknown
        }

        guard l10n.en else {
            return service.detail
        }

        // 旧版 CLI (未输出 detail_codes) 的兼容回退：先归一化为标准 detailCode 再复用翻译表
        return service.detail
            .components(separatedBy: " · ")
            .map { segment -> String in
                let trimmed = segment.trimmingCharacters(in: .whitespaces)
                if let canonical = legacySegmentToDetailCode(trimmed),
                   let translated = translateDetailCode(canonical, latencyMs: service.latencyMs, l10n: l10n) {
                    return translated
                }
                return trimmed
            }
            .joined(separator: " · ")
    }

    private static func translateDetailCode(_ code: String, latencyMs: Int?, l10n: L10n) -> String? {
        switch code {
        case "latency":
            return latencyMs.map { "\($0)ms" }
        case "not_checked":
            return l10n.agentNotChecked
        case "unknown":
            return l10n.agentUnknown
        case "ok":
            return l10n.agentOK
        case "gateway_ok":
            return l10n.en ? "Gateway" : "网关可达"
        case "network_error":
            return l10n.en ? "Network error" : "网络异常"
        case "proxy_auth":
            return l10n.en ? "Proxy auth" : "代理需要认证"
        default:
            break
        }

        let parts = code.split(separator: ":", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return nil }
        let scope = formatScope(parts[0])
        switch parts[1] {
        case "blocked": return l10n.en ? "\(scope) blocked" : "\(scope) 受阻"
        case "network_error": return l10n.en ? "\(scope) net err" : "\(scope) 网络异常"
        case "proxy_auth": return l10n.en ? "\(scope) proxy auth" : "\(scope) 代理需要认证"
        case "challenge": return l10n.en ? "\(scope) verify" : "\(scope) 需验证"
        case "probe_error": return l10n.en ? "\(scope) probe err" : "\(scope) 检测异常"
        case "rate_limited": return l10n.en ? "\(scope) limit" : "\(scope) 限流"
        case "service_unavailable": return l10n.en ? "\(scope) error" : "\(scope) 服务异常"
        case "slow": return l10n.en ? "\(scope) slow" : "\(scope) 响应偏慢"
        case "unexpected_status": return l10n.en ? "\(scope) unexpected HTTP response" : "\(scope) 状态码异常"
        case "warm_failed": return l10n.en ? "\(scope) warm probe failed" : "\(scope) 热连探测失败"
        case "offline": return l10n.en ? "\(scope) offline" : "\(scope) 本地网络离线"
        case "warning": return l10n.en ? "\(scope) warn" : "\(scope) 异常"
        default: return nil
        }
    }

    private static func legacySegmentToDetailCode(_ segment: String) -> String? {
        let bareMap: [String: String] = [
            "未检测": "not_checked",
            "未知": "unknown",
            "正常": "ok",
            "网关可达": "gateway_ok",
            "网络异常": "network_error",
            "代理需要认证": "proxy_auth",
        ]
        if let mapped = bareMap[segment] {
            return mapped
        }
        let suffixMap: [String: String] = [
            "受阻": "blocked",
            "网络异常": "network_error",
            "代理需要认证": "proxy_auth",
            "需验证": "challenge",
            "检测异常": "probe_error",
            "限流": "rate_limited",
            "服务异常": "service_unavailable",
            "响应偏慢": "slow",
            "本地网络离线": "offline",
            "异常": "warning",
        ]
        for scope in ["API", "Web", "OAuth", "Daily", "Safari"] {
            let prefix = "\(scope) "
            if segment.hasPrefix(prefix) {
                let rest = String(segment.dropFirst(prefix.count))
                if let kind = suffixMap[rest] {
                    return "\(scope.lowercased()):\(kind)"
                }
            }
        }
        return nil
    }

    private static func formatScope(_ raw: String) -> String {
        switch raw.lowercased() {
        case "api": return "API"
        case "web": return "Web"
        case "oauth": return "OAuth"
        case "daily": return "Daily"
        case "safari": return "Safari"
        default: return raw
        }
    }

    // MARK: - Per-Check English Summaries

    private static func formatIPLocation(_ report: PurityReport) -> String {
        let loc = [report.country, report.city].filter { !$0.isEmpty }.joined(separator: " ")
        if !report.ipv4.isEmpty && !loc.isEmpty {
            return "\(report.ipv4) (\(loc))"
        }
        return report.ipv4
    }

    private static func resolveEgressState(_ item: CheckItem) -> String? {
        if let state = item.meta?.egressState {
            return state
        }
        switch item.reasonCode ?? "" {
        case "COUNTRY_RESTRICTED": return "restricted"
        case "COUNTRY_UNVERIFIED_HTTP": return "restricted_http_only"
        case "IP_SOURCE_MISMATCH": return "preferred_conflict"
        case "COUNTRY_UNLISTED": return "unlisted"
        case "COUNTRY_UNKNOWN": return "country_unknown"
        case "IPV4_UNAVAILABLE":
            if item.status == "fail" { return "missing_ipv4_offline" }
            if item.status == "warn" { return "missing_ipv4_services_ok" }
            return "missing_ipv4_unconfirmed"
        default:
            return item.status == "pass" ? "preferred" : nil
        }
    }

    private static func localizeEgressSummary(_ item: CheckItem, report: PurityReport) -> String {
        let ipLoc = formatIPLocation(report)
        let prefix = ipLoc.isEmpty ? "" : "\(ipLoc) — "
        guard let state = resolveEgressState(item) else {
            return item.summary
        }
        switch state {
        case "verified":
            return "\(prefix)Egress location verified"
        case "unverified":
            return "\(prefix)Egress location unverified"
        case "conflict":
            return "\(prefix)Egress sources conflict"
        case "address_conflict":
            return "\(prefix)Different IPv4 addresses observed"
        case "geo_disagreement":
            return "\(report.ipv4) · \(report.locationSummary) · Same IP, different locations"
        case "preferred":
            return "\(prefix)Major supported region"
        case "preferred_conflict":
            return "\(prefix)Major supported region (source conflict)"
        case "unlisted":
            return "\(prefix)Non-major region; verify platform support"
        case "restricted":
            return "\(prefix)Restricted region for AI services"
        case "restricted_http_only":
            return "\(prefix)Restricted region via HTTP only (not marked FAIL)"
        case "restricted_recompute_unverified":
            return "\(prefix)Insufficient egress evidence for restricted region"
        case "country_unknown":
            let ipPrefix = report.ipv4.isEmpty ? "" : "\(report.ipv4) — "
            return "\(ipPrefix)Region unavailable; compliance unverified"
        case "invalid_egress_evidence":
            return "\(prefix)Egress evidence missing, invalid, or conflicting"
        case "missing_ipv4_offline":
            return "Unable to determine IPv4 egress (proxy or network may be offline)"
        case "missing_ipv4_services_ok":
            return "IP lookup failed or rate-limited (target AI services reachable)"
        case "missing_ipv4_cap_limited":
            return "Probe capability limited; unable to verify IPv4 egress & services"
        case "missing_ipv4_no_evidence":
            return "Insufficient probe evidence to verify IPv4 egress"
        case "missing_ipv4_unconfirmed":
            return "Insufficient failure evidence to confirm egress outage"
        default:
            return item.summary
        }
    }

    private static func localizeIPTypeSummary(_ item: CheckItem, report: PurityReport) -> String {
        switch report.ipType {
        case "isp/residential": return "ISP / Residential tendency (ideal)"
        case "mobile": return "Mobile cellular tendency (ideal)"
        case "hosting": return "Datacenter / Cloud IP (IDC) (proxy trait, not abuse)"
        case "proxy/vpn": return "Flagged as Proxy / VPN (check abuse DBs too)"
        case "unknown": return "Unable to determine IP type"
        default:
            switch item.reasonCode ?? "" {
            case "HOSTING_NETWORK": return "Datacenter / Cloud IP (IDC) (proxy trait, not abuse)"
            case "PROXY_TAGGED": return "Flagged as Proxy / VPN (check abuse DBs too)"
            case "ASN_UNKNOWN": return "Unable to determine IP type"
            default: return item.summary
            }
        }
    }

    private static func resolveIPv6State(_ item: CheckItem, report: PurityReport) -> String? {
        if let state = item.meta?.ipv6State {
            return state
        }
        if item.reasonCode == "IPV6_COUNTRY_MISMATCH" { return "mismatch" }
        if item.reasonCode == "IPV6_UNVERIFIED" || item.status == "unknown" {
            return report.ipv6.isEmpty ? "unverified_probe" : "unverified_no_country"
        }
        if item.status == "pass" {
            return report.ipv6.isEmpty ? "no_ipv6" : "match"
        }
        return nil
    }

    private static func localizeIPv6Summary(_ item: CheckItem, report: PurityReport) -> String {
        guard let state = resolveIPv6State(item, report: report) else {
            return item.summary
        }
        switch state {
        case "no_ipv6":
            return "No IPv6 egress detected (no IPv6 leak risk)"
        case "unverified_probe":
            return "IPv6 probe failed or unavailable; leak status unverified"
        case "unverified_location":
            return "IPv4 location uncertain. IPv6 region match unverified."
        case "unverified_no_country":
            return "IPv6 egress detected, but region unavailable; consistency unverified"
        case "unverified_missing_ipv6":
            return "No IPv6 address provided; prior region mismatch unverified"
        case "mismatch":
            let ipv4Region = (report.targetServices.first?.regionPolicy?.candidates).flatMap {
                $0.count > 1 ? $0.joined(separator: " / ") : nil
            } ?? report.country
            return "IPv6 region differs from IPv4 (IPv4: \(ipv4Region), IPv6: \(report.ipv6Country))"
        case "match":
            return report.ipv6Country.isEmpty
                ? "IPv6 matches IPv4 region"
                : "IPv6 matches IPv4 region (\(report.ipv6Country))"
        default:
            return item.summary
        }
    }

    private static func localizeCommonReputationError(
        _ item: CheckItem,
        unconfiguredMessage: String,
        authHint: String? = nil
    ) -> String? {
        let meta = item.meta
        if meta?.unconfigured == true || item.status == "skip" {
            return unconfiguredMessage
        }
        if meta?.missingIPv4 == true {
            return "Skipped: IPv4 unavailable"
        }
        if let err = meta?.error {
            return "Network request failed (\(localizedErrorDetail(err)))"
        }
        if let code = meta?.httpStatus {
            if code == 429 { return "API rate limited (HTTP 429)" }
            if let authHint, (code == 401 || code == 403) {
                return "API authentication failed (HTTP \(code)); \(authHint)"
            }
            return "API query failed (HTTP \(code))"
        }
        if meta?.invalidResponse == true {
            return "Invalid API response format"
        }
        return nil
    }

    private static func localizeAbuseIPDBSummary(_ item: CheckItem, isV3: Bool) -> String {
        if let common = localizeCommonReputationError(
            item,
            unconfiguredMessage: "ABUSEIPDB_API_KEY not configured (web lookup link provided)",
            authHint: "check API key"
        ) {
            return common
        }
        if let score = item.meta?.score, let reports = item.meta?.reports {
            let reportWord = reports == 1 ? "report" : "reports"
            if isV3 && reports == 0 && item.status == "pass" {
                return "No reports in the last 90 days (confidence \(score))"
            }
            if isV3 && reports > 0 && item.status != "fail" {
                return "Prior reports (confidence \(score), \(reports) \(reportWord))"
            }
            switch item.status {
            case "fail": return "High risk (confidence \(score), \(reports) \(reportWord))"
            case "warn": return "Moderate history (confidence \(score), \(reports) \(reportWord))"
            default: return "Clean (confidence \(score), \(reports) \(reportWord))"
            }
        }
        return fallbackReputationSummary(item)
    }

    private static func localizeScamalyticsSummary(_ item: CheckItem, isV3: Bool) -> String {
        if item.meta?.invalidURL == "non_https" {
            return "SCAMALYTICS_API_URL must use https://"
        }
        if item.meta?.invalidURL == "has_query" {
            return "SCAMALYTICS_API_URL must not include query parameters"
        }
        if let common = localizeCommonReputationError(
            item,
            unconfiguredMessage: "SCAMALYTICS_API_URL / KEY not configured (web lookup link provided)",
            authHint: "check key/URL"
        ) {
            return common
        }
        if item.meta?.apiError == true {
            return "API returned error"
        }
        if let score = item.meta?.score {
            let riskSuffix = item.meta?.risk.map { ", risk: \($0)" } ?? ""
            if item.status == "fail" {
                return "High risk (score \(score)/100\(riskSuffix))"
            }
            if item.status == "warn" {
                let label = isV3 ? "Risk signal" : ((item.penalty ?? 0) >= 12 ? "Elevated risk" : "Moderate risk")
                return "\(label) (score \(score)/100\(riskSuffix))"
            }
            return "Low risk (score \(score)/100\(riskSuffix))"
        }
        return fallbackReputationSummary(item)
    }

    private static func localizeIPQSSummary(_ item: CheckItem, isV3: Bool) -> String {
        if let common = localizeCommonReputationError(
            item,
            unconfiguredMessage: "IPQS_API_KEY not configured (Scamalytics link provided)"
        ) {
            return common
        }
        if let msg = item.meta?.apiMessage, !msg.isEmpty {
            return localizedErrorDetail(msg)
        }
        if item.meta?.apiError == true {
            return "API returned failure"
        }
        if let score = item.meta?.score {
            let flags = item.meta?.flags ?? []
            let flagText = flags.isEmpty ? "none" : flags.joined(separator: ", ")
            if item.status == "fail" {
                return "High risk (score \(score)/100, flags: \(flagText))"
            }
            if item.status == "warn" {
                let label = isV3 ? "Risk signal" : ((item.penalty ?? 0) >= 12 ? "Elevated risk" : "Moderate risk / proxy signals")
                return "\(label) (score \(score)/100, flags: \(flagText))"
            }
            return "Low risk (score \(score)/100, flags: \(flagText))"
        }
        return fallbackReputationSummary(item)
    }

    private static func fallbackReputationSummary(_ item: CheckItem) -> String {
        if !containsCJK(item.summary) {
            return item.summary
        }
        if item.reasonCode == "DATA_QUALITY" {
            return item.status == "unknown" ? "Query unavailable or invalid response" : "Reputation lookup failed"
        }
        switch item.status {
        case "fail": return "High risk"
        case "warn": return "Risk warning"
        case "pass": return "Clean / low risk"
        default: return "Unavailable"
        }
    }

    private static func localizeServiceProbeSummary(_ item: CheckItem, gateway: Bool) -> String {
        let meta = item.meta
        let reason = item.reasonCode ?? ""
        let ms = item.latencyMs ?? item.extractedLatencyMs
        let msSuffix = ms.map { "\($0)ms" }
        let code = meta?.httpStatus

        if reason == "PROXY_AUTH_REQUIRED" {
            if code == 407, let msSuffix {
                return "HTTP 407 proxy auth required (\(msSuffix))"
            }
            let detail = meta?.error.map(localizedErrorDetail) ?? "HTTP 407"
            return "Proxy auth required (\(detail))"
        }

        if reason == "PROBE_ERROR" {
            if meta?.partialResponse == true, let code {
                let errText = meta?.error.map(localizedErrorDetail) ?? "timeout"
                return "Received HTTP \(code) but response incomplete (\(errText))"
            }
            if meta?.incompleteResponse == true, let code {
                return "HTTP \(code) incomplete or unparseable response; region unverified"
            }
            if meta?.unexpectedStatus == true, let code {
                return msSuffix.map { "Unexpected status HTTP \(code) (\($0))" } ?? "Unexpected status HTTP \(code)"
            }
            if meta?.invalidResponse == true || item.layer == "detector" {
                return "Response parse error; unable to verify"
            }
            if let err = meta?.error {
                let errText = localizedErrorDetail(err)
                return item.status == "fail" ? "Connection failed (\(errText))" : "Probe error (\(errText))"
            }
            return msSuffix.map { "Probe error (\($0))" } ?? "Probe error"
        }

        if capabilityErrorCodes.contains(reason) {
            let detail = meta?.error.map(localizedErrorDetail) ?? reason
            return "Probe capability limited (\(detail))"
        }

        if transportFailCodes.contains(reason) {
            let detail = meta?.error.map(localizedErrorDetail) ?? "timeout"
            return "Connection failed (\(detail))"
        }

        if reason == "WEB_CHALLENGE" || reason == "API_CHALLENGE" {
            let mode = (item.clientMode?.isEmpty == false ? item.clientMode! : "curl")
            let codePart = code.map { "HTTP \($0)" }
            let detail = [codePart, msSuffix].compactMap { $0 }.joined(separator: ", ")
            let paren = detail.isEmpty ? "" : " (\(detail))"
            if item.status == "warn" {
                return "Cloudflare challenge\(paren) [\(mode) TLS]"
            }
            return "Cloudflare verification triggered\(paren)"
        }

        if reason == "SERVICE_RATE_LIMITED" {
            return msSuffix.map { "HTTP 429 rate limited (\($0))" } ?? "HTTP 429 rate limited"
        }

        if reason == "SERVICE_UNAVAILABLE" {
            let codeStr = code.map { "HTTP \($0) " } ?? ""
            return msSuffix.map { "\(codeStr)service unavailable (\($0))" } ?? "\(codeStr)service unavailable"
        }

        if reason == "API_ACCESS_DENIED" || reason == "WEB_ACCESS_DENIED" {
            let codeStr = code.map { "HTTP \($0) " } ?? ""
            let verb = meta?.regionDenied == true ? "region blocked" : "blocked"
            return msSuffix.map { "\(codeStr)\(verb) (\($0))" } ?? "\(codeStr)\(verb)"
        }

        if item.status == "pass" || reason == "SLOW_RESPONSE" {
            let statusDesc = reachableStatusDescription(code: code, gateway: gateway)
            let parts = [statusDesc, msSuffix].compactMap { $0 }
            if !parts.isEmpty {
                return "Reachable (\(parts.joined(separator: ", ")))"
            }
            return "Reachable"
        }

        return item.summary
    }

    private static func reachableStatusDescription(code: Int?, gateway: Bool) -> String? {
        guard let code else { return nil }
        switch code {
        case 400: return "HTTP 400, missing params expected"
        case 401: return "HTTP 401, unauthenticated expected"
        case 404:
            return gateway
                ? "HTTP 404, gateway reachable only"
                : "HTTP 404, empty root expected"
        case 405: return "HTTP 405, GET expected"
        default: return "HTTP \(code)"
        }
    }

    private static func resolveSafariState(_ item: CheckItem) -> String {
        if let state = item.meta?.safariState {
            return state
        }
        switch item.reasonCode ?? "" {
        case "PROXY_UNSUPPORTED": return "https_proxy_skipped"
        case "PROBE_CANCELLED": return "cancelled"
        case "WEB_TIMEOUT": return "timeout"
        case "PROXY_AUTH_REQUIRED": return "proxy_auth"
        case "WEB_CHALLENGE": return "challenge"
        case "WEB_ACCESS_DENIED": return item.meta?.regionDenied == true ? "region_denied" : "access_denied"
        case "SERVICE_RATE_LIMITED": return "rate_limited"
        case "SERVICE_UNAVAILABLE": return "service_unavailable"
        case "SLOW_RESPONSE": return "slow"
        case "WEB_OK": return "ok"
        default:
            if transportFailCodes.contains(item.reasonCode ?? "") { return "connect_failed" }
            return item.status == "pass" ? "ok" : "probe_error"
        }
    }

    private static func localizeSafariSummary(_ item: CheckItem) -> String {
        let ms = item.latencyMs ?? item.extractedLatencyMs
        let msPart = ms.map { " (\($0)ms)" } ?? ""
        switch resolveSafariState(item) {
        case "https_proxy_skipped":
            return "Safari probe skipped: HTTPS custom proxy unsupported"
        case "timeout":
            return "Connection timed out\(msPart) [Safari]"
        case "invalid_url":
            return "Invalid URL [Safari]"
        case "cancelled":
            return "Probe cancelled\(msPart) [Safari]"
        case "load_failed":
            return "Page load failed\(msPart) [Safari]"
        case "connect_failed":
            return "Connection failed\(msPart) [Safari]"
        case "proxy_auth":
            return "Proxy auth required\(msPart) [Safari]"
        case "unverified_host":
            return "Unable to confirm Claude host\(msPart) [Safari]"
        case "challenge":
            return "Verification challenge triggered\(msPart) [Safari]"
        case "region_denied":
            return item.meta?.regionDenied == true ? "Region denied\(msPart) [Safari]" : "Blocked by region or policy\(msPart) [Safari]"
        case "access_denied":
            return "Access denied\(msPart) [Safari]"
        case "json_invalid":
            return "Incomplete or invalid JSON response\(msPart) [Safari]"
        case "rate_limited":
            return "Rate limited\(msPart) [Safari]"
        case "service_unavailable":
            return "Service unavailable\(msPart) [Safari]"
        case "empty_page":
            return "Unable to confirm page state\(msPart) [Safari]"
        case "unexpected_status":
            let codeStr = item.meta?.httpStatus.map { "HTTP \($0), " } ?? ""
            let detail = ms.map { " (\(codeStr)\($0)ms)" } ?? (item.meta?.httpStatus.map { " (HTTP \($0))" } ?? "")
            return "Unexpected status\(detail) [Safari]"
        case "slow":
            return "Slow response\(msPart) [Safari]"
        case "ok":
            return "Reachable, no challenge\(msPart) [Safari]"
        default:
            return "Probe error\(msPart) [Safari]"
        }
    }

    private static func localizedErrorDetail(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let mapped = knownChineseErrors[trimmed] {
            return mapped
        }
        return trimmed
    }

    private static func containsCJK(_ text: String) -> Bool {
        text.unicodeScalars.contains { scalar in
            (0x4E00...0x9FFF).contains(scalar.value)
                || (0x3400...0x4DBF).contains(scalar.value)
                || (0x3000...0x303F).contains(scalar.value)
        }
    }
}
