import Foundation

/// 一个 endpoint 在一次检测中的观测。出口、路径身份、版本与时间由所属快照记录。
/// 只保存结构化白名单字段。原始响应、URL、summary、details 与自由文本错误不入历史。
struct EndpointSample: Codable, Equatable {
    let endpointID: String
    let serviceIDs: [String]
    let clientMode: String
    let layer: String
    let status: String
    let reasonCode: String?
    let httpStatus: Int?
    let latencyMs: Int?
    let timing: ProbeTiming?
    let speedMetric: String?
    let coldMs: Int?
    let warmMs: Int?
    var secondFailed: Bool?
    var unexpectedStatus: Bool?
    var expectedResponse: Bool?
    var responseIssue: String?

    private static let reasons: Set<String> = CheckLocalization.transportFailCodes.union([
        "API_ACCESS_DENIED", "API_CHALLENGE", "WEB_ACCESS_DENIED", "WEB_CHALLENGE", "WEB_OK",
        "PROXY_AUTH_REQUIRED", "PROXY_UNSUPPORTED", "NETWORK_OFFLINE", "CLIENT_UNAVAILABLE",
        "SERVICE_UNAVAILABLE", "SERVICE_RATE_LIMITED", "PROBE_ERROR", "SLOW_RESPONSE",
    ])

    static func capture(_ report: PurityReport) -> [EndpointSample] {
        let targets = report.targetServices
        let targetIDs = Set(targets.map(\.id))
        var seen: Set<String> = []
        return report.checks.compactMap { item in
            guard let id = item.checkId, item.reasonCode != "PROBE_CANCELLED",
                  item.meta?.partialResponse != true, item.meta?.incompleteResponse != true,
                  item.meta?.invalidResponse != true,
                  ["pass", "warn", "fail", "unknown"].contains(item.status) else { return nil }
            let ids = CheckClassification.serviceIds(forEndpointID: id)
            // OAuth 同时服务 Gemini 与 Antigravity，但一次请求只生成一条观测。
            guard !targetIDs.isDisjoint(with: ids), seen.insert(id).inserted else { return nil }
            let client = item.clientMode ?? ""
            let layer = item.layer ?? ""
            var timing = item.timing
            if let reason = timing?.warmReasonCode, !reasons.contains(reason) {
                timing?.warmReasonCode = nil
            }
            let primary = CheckClassification.isPrimaryAPI(item) ? targets.first { ids.contains($0.id) } : nil
            let issue = item.meta?.responseIssue.flatMap { ["origin", "content"].contains($0) ? $0 : nil }
            let speed = item.hasEndpointEvidence && item.status != "fail" && primary?.expectedResponse != false
                && issue == nil ? primary?.speed : nil
            return EndpointSample(
                endpointID: id, serviceIDs: ids,
                clientMode: ["curl", "browser-tls", "urllib", "webkit"].contains(client) ? client : "unknown",
                layer: ["L1", "L2", "detector", "supplemental"].contains(layer) ? layer : "unknown",
                status: item.status,
                reasonCode: item.reasonCode.flatMap { reasons.contains($0) ? $0 : nil },
                httpStatus: item.meta?.httpStatus, latencyMs: item.latencyMs, timing: timing,
                speedMetric: (speed?.metric).flatMap { ["ttfb", "total", "none"].contains($0) ? $0 : nil },
                coldMs: speed?.coldMs, warmMs: speed?.reusedMs,
                secondFailed: speed?.reasonCodes.contains("WARM_PROBE_FAILED"),
                unexpectedStatus: item.meta?.unexpectedStatus == true ? true : nil,
                expectedResponse: primary?.expectedResponse, responseIssue: issue
            )
        }
    }
}
