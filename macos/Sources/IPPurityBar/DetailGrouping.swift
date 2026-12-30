import Foundation

/// 评分维度键（与 Python scoring.py / dimensionsRow 顺序一致）。
enum DetailDimension: String, CaseIterable, Identifiable, Equatable {
    case reputation
    case services
    case network
    case consistency

    var id: String { rawValue }
}

/// 详情区的单一视图状态机，统一协调「详情横条」与「顶部四维卡片」两个入口。
enum DetailMode: Equatable {
    case collapsed
    case all
    case dimension(DetailDimension)

    var isExpanded: Bool { self != .collapsed }

    var activeDimension: DetailDimension? {
        if case .dimension(let dim) = self { return dim }
        return nil
    }

    /// 点击「展开 / 收起检测详情」横条：折叠态展开全部，展开态（含单维聚焦）收起。
    func togglingDetailsRow() -> DetailMode {
        switch self {
        case .collapsed:
            return .all
        case .all, .dimension:
            return .collapsed
        }
    }

    /// 点击顶部维度卡片：再次点击已选中维度即收起，否则直接展开并聚焦到该维度。
    func togglingDimension(_ dim: DetailDimension) -> DetailMode {
        if self == .dimension(dim) {
            return .collapsed
        }
        return .dimension(dim)
    }
}

/// 3+1 证据分组结构（仅用于展示层组织，不改变底层评分）。
struct ReportDetailGroups {
    /// 计分组 1：IP 信誉（ip_type + 已配置且计分的风险库）
    let reputation: [CheckItem]
    /// 计分组 2：目标服务可达性与网络（全量视图下合并展示，避免主 API 重复出现）
    let servicesAndNetwork: [CheckItem]
    /// 计分组 3：出口与一致性（egress_ip + ipv6_leak）
    let consistency: [CheckItem]
    /// 仅参与「网络质量」维度的核心 API 列表（用于单点网络卡片聚焦）
    let networkPrimaryAPIs: [CheckItem]
    /// 网络维度有效核心 API 的平均延迟（毫秒，排除传输失败与未计分项）
    let networkAverageLatencyMs: Int?
    /// 网络维度有效核心 API 的热连接复用平均延迟（仅统计 reused == true 的真实复用样本）
    let networkWarmAverageLatencyMs: Int?
    /// 第 4 组中需要显性提示的异常补充项（仅限独立路径 supplemental 且为 fail/warn，非取消）
    let notableSupplementalAlerts: [CheckItem]
    /// 第 4 组中默认折叠的未计分/跳过/取消/非目标服务/普通补充项
    let collapsedUnscored: [CheckItem]

    /// 聚焦单一维度时应展示的计分项与该维度下的未计分项（已拆分显性告警与默认折叠项）。
    struct DimensionSlice {
        let scored: [CheckItem]
        let notableAlerts: [CheckItem]
        let collapsedUnscored: [CheckItem]
        let averageLatencyMs: Int?
        let warmAverageLatencyMs: Int?
    }

    func slice(for dimension: DetailDimension) -> DimensionSlice {
        let matches: (CheckItem) -> Bool
        switch dimension {
        case .reputation:
            matches = { CheckClassification.bucket(for: $0) == .reputation }
            return DimensionSlice(
                scored: reputation,
                notableAlerts: notableSupplementalAlerts.filter(matches),
                collapsedUnscored: collapsedUnscored.filter(matches),
                averageLatencyMs: nil,
                warmAverageLatencyMs: nil
            )
        case .services:
            matches = { CheckClassification.bucket(for: $0) == .services }
            return DimensionSlice(
                scored: servicesAndNetwork,
                notableAlerts: notableSupplementalAlerts.filter(matches),
                collapsedUnscored: collapsedUnscored.filter(matches),
                averageLatencyMs: nil,
                warmAverageLatencyMs: nil
            )
        case .network:
            matches = { CheckClassification.isPrimaryAPI($0) }
            return DimensionSlice(
                scored: networkPrimaryAPIs,
                notableAlerts: notableSupplementalAlerts.filter(matches),
                collapsedUnscored: collapsedUnscored.filter(matches),
                averageLatencyMs: networkAverageLatencyMs,
                warmAverageLatencyMs: networkWarmAverageLatencyMs
            )
        case .consistency:
            matches = { CheckClassification.bucket(for: $0) == .consistency }
            return DimensionSlice(
                scored: consistency,
                notableAlerts: notableSupplementalAlerts.filter(matches),
                collapsedUnscored: collapsedUnscored.filter(matches),
                averageLatencyMs: nil,
                warmAverageLatencyMs: nil
            )
        }
    }

    static func build(from report: PurityReport) -> ReportDetailGroups {
        let targetServiceIds: Set<String>? = {
            guard let svcs = report.services, !svcs.isEmpty else { return nil }
            return Set(svcs.filter(\.target).map(\.id))
        }()

        var rep: [CheckItem] = []
        var svc: [CheckItem] = []
        var con: [CheckItem] = []
        var netAPIs: [CheckItem] = []
        var notable: [CheckItem] = []
        var collapsed: [CheckItem] = []

        for item in report.checks {
            let isNonTargetService: Bool = {
                guard let targetServiceIds else { return false }
                let svcIds = CheckClassification.serviceIds(for: item)
                guard !svcIds.isEmpty else { return false }
                return !svcIds.contains { targetServiceIds.contains($0) }
            }()

            let isUnscored = item.layer == "supplemental"
                || item.reasonCode == "PROBE_CANCELLED"
                || item.status == "skip"
                || isNonTargetService

            if isUnscored {
                // 仅将真正的独立路径 supplemental 告警（如 Safari 不同代理路径检测到拦截/人机验证）显性提示；
                // 非目标服务、已取消、skip 等统一收进默认折叠区，避免与补充提示混淆。
                let isNotableAlert = item.layer == "supplemental"
                    && !isNonTargetService
                    && item.reasonCode != "PROBE_CANCELLED"
                    && (item.status == "fail" || item.status == "warn")
                if isNotableAlert {
                    notable.append(item)
                } else {
                    collapsed.append(item)
                }
                continue
            }

            switch CheckClassification.bucket(for: item) {
            case .reputation:
                rep.append(item)
            case .services:
                svc.append(item)
                if CheckClassification.isPrimaryAPI(item) {
                    netAPIs.append(item)
                }
            case .consistency:
                con.append(item)
            case .other:
                collapsed.append(item)
            }
        }

        let allowLegacyLatencyFallback = (report.schemaVersion ?? 1) < 2
        var validLatencies: [Int] = []
        var validWarmLatencies: [Int] = []
        // V3 只展示由引擎统一口径后的逐服务测速，避免将失败响应或不同指标平均在一起。
        for item in netAPIs where !report.isV3 {
            guard let ms = CheckClassification.validNetworkLatencyMs(
                for: item,
                allowLegacyFallback: allowLegacyLatencyFallback
            ) else { continue }
            validLatencies.append(ms)
            if let warmMs = item.timing?.effectiveWarmMs {
                validWarmLatencies.append(warmMs)
            }
        }
        func roundedAverage(_ values: [Int]) -> Int? {
            guard !values.isEmpty else { return nil }
            return Int((Double(values.reduce(0, +)) / Double(values.count)).rounded())
        }
        let avgLatency = roundedAverage(validLatencies)
        let warmAvgLatency = roundedAverage(validWarmLatencies)

        return ReportDetailGroups(
            reputation: rep,
            servicesAndNetwork: svc,
            consistency: con,
            networkPrimaryAPIs: netAPIs,
            networkAverageLatencyMs: avgLatency,
            networkWarmAverageLatencyMs: warmAvgLatency,
            notableSupplementalAlerts: notable,
            collapsedUnscored: collapsed
        )
    }
}

enum CheckBucket: Equatable {
    case reputation
    case services
    case consistency
    case other
}

enum CheckClassification {
    private static let reputationIds: Set<String> = [
        "ip_type", "abuseipdb", "scamalytics", "ipqs",
    ]
    private static let consistencyIds: Set<String> = [
        "egress_ip", "ipv6_leak",
    ]
    private static let primaryAPIIds: Set<String> = [
        "openai_api", "claude_api", "google_gemini_api", "antigravity_api",
    ]
    private static let endpointToServices: [String: [String]] = [
        "openai_api": ["codex"],
        "openai_web": ["codex"],
        "claude_api": ["claude"],
        "claude_web": ["claude"],
        "claude_web_safari": ["claude"],
        "google_gemini_api": ["gemini"],
        "google_oauth": ["gemini", "antigravity"],
        "antigravity_api": ["antigravity"],
        "antigravity_daily": ["antigravity"],
    ]
    private static let primaryAPINames: Set<String> = [
        "服务: OpenAI / Codex API",
        "服务: Anthropic / Claude API",
        "服务: Google / Gemini API",
        "服务: Antigravity API",
    ]
    private static let reputationNames: Set<String> = [
        "IP 类型",
        "AbuseIPDB 滥用库",
        "Scamalytics 欺诈分",
        "IPQualityScore 欺诈分",
    ]
    private static let consistencyNames: Set<String> = [
        "出口 IP 与地区",
        "IPv6 泄漏检测",
    ]
    private static let transportFailCodes: Set<String> = [
        "API_TIMEOUT", "WEB_TIMEOUT", "CONNECT_TIMEOUT",
        "DNS_FAILURE", "TLS_FAILURE", "CONNECT_REFUSED", "CONNECTION_RESET",
    ]
    private static let localOrProxyCodes: Set<String> = [
        "PROXY_UNSUPPORTED", "CLIENT_UNAVAILABLE", "PROXY_AUTH_REQUIRED", "NETWORK_OFFLINE",
    ]

    static func bucket(for item: CheckItem) -> CheckBucket {
        if let cid = item.checkId, !cid.isEmpty {
            if reputationIds.contains(cid) { return .reputation }
            if consistencyIds.contains(cid) { return .consistency }
            if endpointToServices[cid] != nil { return .services }
        }
        switch item.layer {
        case "reputation": return .reputation
        case "egress": return .consistency
        case "L1", "L2", "detector": return .services
        default: break
        }
        if reputationNames.contains(item.name) || item.name.hasPrefix("风险库:") {
            return .reputation
        }
        if consistencyNames.contains(item.name) {
            return .consistency
        }
        if item.name.hasPrefix("服务:") {
            return .services
        }
        return .other
    }

    static func isPrimaryAPI(_ item: CheckItem) -> Bool {
        if let cid = item.checkId, !cid.isEmpty {
            return primaryAPIIds.contains(cid)
        }
        return primaryAPINames.contains(item.name)
    }

    static func primaryAPIID(for serviceID: String) -> String? {
        primaryAPIIds.first { endpointToServices[$0]?.contains(serviceID) == true }
    }

    static func serviceIds(for item: CheckItem) -> [String] {
        if let cid = item.checkId, let svcs = endpointToServices[cid] {
            return svcs
        }
        switch item.name {
        case "服务: OpenAI / Codex API", "服务: ChatGPT Web":
            return ["codex"]
        case "服务: Anthropic / Claude API", "服务: Claude Web",
             "服务: Claude Web (Safari 内核)", "服务: Claude Web (Safari)":
            return ["claude"]
        case "服务: Google / Gemini API":
            return ["gemini"]
        case "服务: Google OAuth":
            return ["gemini", "antigravity"]
        case "服务: Antigravity API", "服务: Antigravity Daily":
            return ["antigravity"]
        default:
            return []
        }
    }

    static func serviceIds(forEndpointID id: String) -> [String] {
        endpointToServices[id] ?? []
    }

    /// 与 Python score_network 口径对齐：仅统计取得端点响应的延迟，排除传输失败、取消探测和本地/代理错误。
    /// v2+ 报告严格读取结构化 latencyMs；仅 v1 旧报告回退从 summary 提取毫秒值。
    static func validNetworkLatencyMs(for item: CheckItem, allowLegacyFallback: Bool = false) -> Int? {
        guard ["pass", "warn", "fail"].contains(item.status) else { return nil }
        guard item.layer != "detector", item.layer != "supplemental" else { return nil }
        let code = item.reasonCode ?? ""
        if code == "PROBE_CANCELLED" || transportFailCodes.contains(code) || localOrProxyCodes.contains(code) {
            return nil
        }
        if item.status == "fail" && code == "PROBE_ERROR" {
            return nil
        }
        let ms = allowLegacyFallback ? (item.latencyMs ?? item.extractedLatencyMs) : item.latencyMs
        guard let ms, ms >= 0 else { return nil }
        return ms
    }

    static func hasValidNetworkLatency(_ item: CheckItem, allowLegacyFallback: Bool = false) -> Bool {
        validNetworkLatencyMs(for: item, allowLegacyFallback: allowLegacyFallback) != nil
    }
}
