import XCTest
@testable import IPPurityBar

final class DetailGroupingTests: XCTestCase {
    private func makeReport(
        checks: [CheckItem],
        services: [ServiceReport]? = nil,
        schemaVersion: Int? = 2
    ) -> PurityReport {
        PurityReport(
            proxyUsed: "",
            proxySource: "direct",
            schemaVersion: schemaVersion,
            scoringVersion: "2.0",
            assessmentMode: "basic",
            ipv4: "1.2.3.4",
            country: "US",
            region: "CA",
            city: "San Jose",
            asn: "AS12345",
            isp: "Example ISP",
            org: "Example Org",
            ipType: "isp/residential",
            timezone: "America/Los_Angeles",
            ipv6: "",
            ipv6Country: "",
            score: 96,
            verdict: "PASS",
            verdictLabel: "推荐",
            reasonCodes: [],
            dimensions: [
                "reputation": DimensionScore(score: 100, status: "pass", evidenceLevel: "basic", reasonCodes: []),
                "services": DimensionScore(score: 96, status: "pass", evidenceLevel: "full", reasonCodes: []),
                "network": DimensionScore(score: 100, status: "pass", evidenceLevel: "full", reasonCodes: []),
                "consistency": DimensionScore(score: 100, status: "pass", evidenceLevel: "full", reasonCodes: []),
            ],
            services: services,
            coverage: nil,
            checks: checks,
            recommendations: [],
            manualLinks: [],
            elapsedMs: 900
        )
    }

    func testDetailModeStateTransitions() {
        var mode: DetailMode = .collapsed
        XCTAssertFalse(mode.isExpanded)
        XCTAssertNil(mode.activeDimension)

        // 默认折叠 -> 点详情横条展开全部 -> 再点收起
        mode = mode.togglingDetailsRow()
        XCTAssertEqual(mode, .all)
        XCTAssertTrue(mode.isExpanded)
        mode = mode.togglingDetailsRow()
        XCTAssertEqual(mode, .collapsed)

        // 折叠态点维度卡片直接展开并聚焦；点另一张原地切换；再点同一张收起
        mode = mode.togglingDimension(.reputation)
        XCTAssertEqual(mode, .dimension(.reputation))
        XCTAssertEqual(mode.activeDimension, .reputation)
        mode = mode.togglingDimension(.network)
        XCTAssertEqual(mode, .dimension(.network))
        mode = mode.togglingDimension(.network)
        XCTAssertEqual(mode, .collapsed)

        // 单维聚焦态：点详情横条收起
        mode = mode.togglingDimension(.services)
        XCTAssertEqual(mode.togglingDetailsRow(), .collapsed)

        // 全量展开态点维度卡片直接聚焦该维度
        mode = .all
        XCTAssertEqual(mode.togglingDimension(.consistency), .dimension(.consistency))
    }

    func testThreePlusOneGroupingAndUnscoredSeparation() {
        let checks: [CheckItem] = [
            CheckItem(checkId: "egress_ip", name: "出口 IP 与地区", status: "pass", summary: "US", details: "", layer: "egress"),
            CheckItem(checkId: "ip_type", name: "IP 网络类型", status: "pass", summary: "isp/residential", details: "", layer: "reputation"),
            CheckItem(checkId: "ipv6_leak", name: "IPv6 泄露检查", status: "pass", summary: "无 IPv6", details: "", layer: "egress"),
            CheckItem(checkId: "abuseipdb", name: "风险库: AbuseIPDB", status: "warn", summary: "Score 30", details: "", penalty: 10, layer: "reputation"),
            CheckItem(checkId: "scamalytics", name: "风险库: Scamalytics", status: "skip", summary: "未配置", details: "", layer: "reputation"),
            CheckItem(checkId: "ipqs", name: "风险库: IPQualityScore", status: "skip", summary: "未配置", details: "", layer: "reputation"),
            CheckItem(checkId: "openai_api", name: "服务: OpenAI / Codex API", status: "pass", summary: "HTTP 401 (200ms)", details: "", latencyMs: 200, layer: "L2"),
            CheckItem(checkId: "openai_web", name: "服务: ChatGPT Web", status: "pass", summary: "HTTP 200 (300ms)", details: "", latencyMs: 300, layer: "L2"),
            CheckItem(checkId: "claude_api", name: "服务: Anthropic / Claude API", status: "pass", summary: "HTTP 401 (400ms)", details: "", latencyMs: 400, layer: "L2"),
            CheckItem(checkId: "claude_web_safari", name: "服务: Claude Web (Safari)", status: "warn", summary: "独立路径人机验证", details: "", penalty: 0, reasonCode: "WEB_CHALLENGE", layer: "supplemental"),
        ]

        let groups = ReportDetailGroups.build(from: makeReport(checks: checks))

        XCTAssertEqual(groups.reputation.map(\.checkId), ["ip_type", "abuseipdb"])
        XCTAssertEqual(groups.servicesAndNetwork.map(\.checkId), ["openai_api", "openai_web", "claude_api"])
        XCTAssertEqual(groups.networkPrimaryAPIs.map(\.checkId), ["openai_api", "claude_api"])
        XCTAssertEqual(groups.networkAverageLatencyMs, 300)
        XCTAssertEqual(groups.consistency.map(\.checkId), ["egress_ip", "ipv6_leak"])
        XCTAssertEqual(groups.notableSupplementalAlerts.map(\.checkId), ["claude_web_safari"])
        XCTAssertEqual(groups.collapsedUnscored.map(\.checkId), ["scamalytics", "ipqs"])

        let netSlice = groups.slice(for: .network)
        XCTAssertEqual(netSlice.scored.map(\.checkId), ["openai_api", "claude_api"])
        XCTAssertEqual(netSlice.averageLatencyMs, 300)

        let repSlice = groups.slice(for: .reputation)
        XCTAssertEqual(repSlice.scored.map(\.checkId), ["ip_type", "abuseipdb"])
        XCTAssertTrue(repSlice.notableAlerts.isEmpty)
        XCTAssertEqual(repSlice.collapsedUnscored.map(\.checkId), ["scamalytics", "ipqs"])

        let svcSlice = groups.slice(for: .services)
        XCTAssertEqual(svcSlice.notableAlerts.map(\.checkId), ["claude_web_safari"])
        XCTAssertTrue(svcSlice.collapsedUnscored.isEmpty)
    }

    func testNetworkAverageLatencyExcludesTransportAndProxyFailures() {
        let checks: [CheckItem] = [
            CheckItem(checkId: "openai_api", name: "OpenAI", status: "pass", summary: "200ms", details: "", latencyMs: 200, layer: "L2"),
            CheckItem(checkId: "claude_api", name: "Claude", status: "fail", summary: "连接重置 (80ms)", details: "", reasonCode: "CONNECTION_RESET", latencyMs: 80, layer: "L1"),
            CheckItem(checkId: "google_gemini_api", name: "Gemini", status: "warn", summary: "HTTP 407 (50ms)", details: "", reasonCode: "PROXY_AUTH_REQUIRED", latencyMs: 50, layer: "L1"),
            CheckItem(checkId: "antigravity_api", name: "Antigravity", status: "pass", summary: "400ms", details: "", latencyMs: 400, layer: "L2"),
        ]

        let groups = ReportDetailGroups.build(from: makeReport(checks: checks))
        XCTAssertEqual(groups.networkPrimaryAPIs.count, 4)
        XCTAssertEqual(groups.networkAverageLatencyMs, 300)

        let cancelled = CheckItem(checkId: "openai_api", name: "OpenAI", status: "warn", summary: "120ms", details: "", reasonCode: "PROBE_CANCELLED", latencyMs: 120, layer: "L2")
        XCTAssertFalse(CheckClassification.hasValidNetworkLatency(cancelled))

        // v2 报告中 latencyMs 为 nil 时，不从 summary 文本回退解析 ms
        let v2NoLatency = CheckItem(checkId: "openai_api", name: "OpenAI", status: "pass", summary: "阈值 1500ms 内正常", details: "", latencyMs: nil, layer: "L2")
        XCTAssertNil(CheckClassification.validNetworkLatencyMs(for: v2NoLatency, allowLegacyFallback: false))
        XCTAssertNil(ReportDetailGroups.build(from: makeReport(checks: [v2NoLatency], schemaVersion: 2)).networkAverageLatencyMs)
    }

    func testNonTargetServicesAndCancelledProbesMoveToUnscored() {
        let services: [ServiceReport] = [
            ServiceReport(id: "codex", title: "Codex", status: "pass", layer: "L2", latencyMs: 180, reasonCodes: [], detail: "180ms", target: true),
            ServiceReport(id: "claude", title: "Claude", status: "fail", layer: "L2", latencyMs: 220, reasonCodes: ["API_ACCESS_DENIED"], detail: "API 受阻", target: false),
        ]
        let checks: [CheckItem] = [
            CheckItem(checkId: "openai_api", name: "OpenAI", status: "pass", summary: "180ms", details: "", latencyMs: 180, layer: "L2"),
            CheckItem(checkId: "claude_api", name: "Claude", status: "fail", summary: "HTTP 403", details: "", penalty: 12, reasonCode: "API_ACCESS_DENIED", latencyMs: 220, layer: "L2"),
            CheckItem(checkId: "claude_web_safari", name: "Safari", status: "unknown", summary: "已取消", details: "", reasonCode: "PROBE_CANCELLED", layer: "L2"),
        ]

        let groups = ReportDetailGroups.build(from: makeReport(checks: checks, services: services))
        XCTAssertEqual(groups.servicesAndNetwork.map(\.checkId), ["openai_api"])
        XCTAssertEqual(groups.networkPrimaryAPIs.map(\.checkId), ["openai_api"])
        // 非目标服务即使为 fail，也不得进入 notableSupplementalAlerts，应归入默认折叠区
        XCTAssertTrue(groups.notableSupplementalAlerts.isEmpty)
        XCTAssertEqual(groups.collapsedUnscored.map(\.checkId), ["claude_api", "claude_web_safari"])
    }

    func testSharedGoogleOAuthStaysScoredWhenOnlyAntigravityIsTarget() {
        let services: [ServiceReport] = [
            ServiceReport(id: "gemini", title: "Gemini", status: "pass", layer: "L1", latencyMs: 120, reasonCodes: [], detail: "120ms", target: false),
            ServiceReport(id: "antigravity", title: "Antigravity", status: "warn", layer: "L2", latencyMs: 140, reasonCodes: ["WEB_CHALLENGE"], detail: "140ms · OAuth 需验证", target: true),
        ]
        let checks: [CheckItem] = [
            CheckItem(checkId: "google_gemini_api", name: "服务: Google / Gemini API", status: "pass", summary: "120ms", details: "", latencyMs: 120, layer: "L1"),
            CheckItem(checkId: "google_oauth", name: "服务: Google OAuth", status: "warn", summary: "OAuth 需验证", details: "", penalty: 4, reasonCode: "WEB_CHALLENGE", latencyMs: 150, layer: "L2"),
            CheckItem(checkId: "antigravity_api", name: "服务: Antigravity API", status: "pass", summary: "140ms", details: "", latencyMs: 140, layer: "L1"),
            CheckItem(checkId: "antigravity_daily", name: "服务: Antigravity Daily", status: "pass", summary: "160ms", details: "", latencyMs: 160, layer: "L1"),
        ]

        let groups = ReportDetailGroups.build(from: makeReport(checks: checks, services: services))
        XCTAssertEqual(groups.servicesAndNetwork.map(\.checkId), ["google_oauth", "antigravity_api", "antigravity_daily"])
        XCTAssertEqual(groups.collapsedUnscored.map(\.checkId), ["google_gemini_api"])

        // 当 gemini 与 antigravity 均为非目标（含残缺 services 列表）时，google_oauth 移入未计分区
        let onlyCodexServices: [ServiceReport] = [
            ServiceReport(id: "codex", title: "Codex", status: "pass", layer: "L2", latencyMs: 100, reasonCodes: [], detail: "100ms", target: true),
            ServiceReport(id: "gemini", title: "Gemini", status: "pass", layer: "L1", latencyMs: 120, reasonCodes: [], detail: "120ms", target: false),
        ]
        let codexChecks: [CheckItem] = [
            CheckItem(checkId: "openai_api", name: "服务: OpenAI / Codex API", status: "pass", summary: "100ms", details: "", latencyMs: 100, layer: "L2"),
            CheckItem(checkId: "google_oauth", name: "服务: Google OAuth", status: "warn", summary: "OAuth 需验证", details: "", penalty: 4, reasonCode: "WEB_CHALLENGE", latencyMs: 150, layer: "L2"),
        ]
        let codexGroups = ReportDetailGroups.build(from: makeReport(checks: codexChecks, services: onlyCodexServices))
        XCTAssertEqual(codexGroups.servicesAndNetwork.map(\.checkId), ["openai_api"])
        XCTAssertEqual(codexGroups.collapsedUnscored.map(\.checkId), ["google_oauth"])
    }

    func testLegacyV1ChecksFallbackByRealCLINames() {
        let checks: [CheckItem] = [
            CheckItem(checkId: nil, name: "出口 IP 与地区", status: "pass", summary: "US", details: ""),
            CheckItem(checkId: nil, name: "IP 类型", status: "pass", summary: "ISP", details: ""),
            CheckItem(checkId: nil, name: "IPv6 泄漏检测", status: "pass", summary: "无 IPv6", details: ""),
            CheckItem(checkId: nil, name: "AbuseIPDB 滥用库", status: "warn", summary: "Score 25", details: "", penalty: 10),
            CheckItem(checkId: nil, name: "Scamalytics 欺诈分", status: "skip", summary: "未配置", details: ""),
            CheckItem(checkId: nil, name: "IPQualityScore 欺诈分", status: "skip", summary: "未配置", details: ""),
            CheckItem(checkId: nil, name: "服务: OpenAI / Codex API", status: "pass", summary: "HTTP 401 (250ms)", details: ""),
            CheckItem(checkId: nil, name: "服务: ChatGPT Web", status: "pass", summary: "HTTP 200 (310ms)", details: ""),
            CheckItem(checkId: nil, name: "服务: Claude Web (Safari 内核)", status: "warn", summary: "人机验证", details: "", layer: "supplemental"),
        ]

        let groups = ReportDetailGroups.build(from: makeReport(checks: checks, schemaVersion: nil))
        XCTAssertEqual(groups.consistency.map(\.name), ["出口 IP 与地区", "IPv6 泄漏检测"])
        XCTAssertEqual(groups.reputation.map(\.name), ["IP 类型", "AbuseIPDB 滥用库"])
        XCTAssertEqual(groups.servicesAndNetwork.map(\.name), ["服务: OpenAI / Codex API", "服务: ChatGPT Web"])
        XCTAssertEqual(groups.networkPrimaryAPIs.map(\.name), ["服务: OpenAI / Codex API"])
        XCTAssertEqual(groups.networkAverageLatencyMs, 250)
        XCTAssertEqual(groups.notableSupplementalAlerts.map(\.name), ["服务: Claude Web (Safari 内核)"])
        XCTAssertEqual(groups.collapsedUnscored.map(\.name), ["Scamalytics 欺诈分", "IPQualityScore 欺诈分"])
    }

    func testAppVersionDisplayFormatting() {
        XCTAssertEqual(AppVersion.displayString(infoDictionary: ["CFBundleShortVersionString": "0.2.2"]), "v0.2.2")
        XCTAssertEqual(AppVersion.displayString(infoDictionary: ["CFBundleShortVersionString": "v0.2.2"]), "v0.2.2")
        XCTAssertEqual(AppVersion.displayString(infoDictionary: ["CFBundleShortVersionString": "   "]), "dev")
        XCTAssertEqual(AppVersion.displayString(infoDictionary: nil), "dev")
    }

    func testProbeTimingDecodingAndWarmAverageCalculation() throws {
        let json = """
        {
          "id": "openai_api",
          "name": "服务: OpenAI / Codex API",
          "status": "pass",
          "summary": "可达 (HTTP 401, 340ms)",
          "details": "",
          "penalty": 0,
          "critical": false,
          "reason_code": "",
          "latency_ms": 340,
          "layer": "L1",
          "client_mode": "curl",
          "timing": {
            "connect_ms": 82,
            "tls_ms": 145,
            "ttfb_ms": 320,
            "total_ms": 340,
            "warm_ttfb_ms": 112,
            "warm_ms": 120,
            "reused": true
          }
        }
        """
        let decoded = try JSONDecoder().decode(CheckItem.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.timing?.effectiveWarmMs, 112)
        XCTAssertEqual(decoded.timing?.compactSummary(l10n: L10n(en: false)), "TCP 82ms · TLS 145ms · TTFB 320ms · 热连 112ms")
        XCTAssertEqual(decoded.timing?.compactSummary(l10n: L10n(en: true)), "TCP 82ms · TLS 145ms · TTFB 320ms · Warm 112ms")

        let notReusedTiming = ProbeTiming(connectMs: 90, tlsMs: 130, ttfbMs: 300, totalMs: 310, warmTtfbMs: 290, warmMs: 305, reused: false)
        XCTAssertNil(notReusedTiming.effectiveWarmMs)
        XCTAssertEqual(notReusedTiming.compactSummary(l10n: L10n(en: false)), "TCP 90ms · TLS 130ms · TTFB 300ms")

        let checks: [CheckItem] = [
            decoded,
            CheckItem(
                checkId: "claude_api", name: "Claude", status: "pass", summary: "460ms", details: "",
                latencyMs: 460, layer: "L1",
                timing: ProbeTiming(connectMs: 100, tlsMs: 160, ttfbMs: 440, totalMs: 460, warmTtfbMs: 148, warmMs: 155, reused: true)
            ),
            CheckItem(
                checkId: "google_gemini_api", name: "Gemini", status: "pass", summary: "310ms", details: "",
                latencyMs: 310, layer: "L1",
                timing: notReusedTiming
            ),
        ]
        let groups = ReportDetailGroups.build(from: makeReport(checks: checks))
        XCTAssertEqual(groups.networkAverageLatencyMs, 370)
        XCTAssertEqual(groups.networkWarmAverageLatencyMs, 130) // (112 + 148) / 2, excludes reused=false
        XCTAssertEqual(groups.slice(for: .network).warmAverageLatencyMs, 130)
    }

    func testSpeedTierMappingAndLocalization() {
        XCTAssertNil(SpeedTier.from(networkScore: nil))
        XCTAssertEqual(SpeedTier.from(networkScore: 95), .fast)
        XCTAssertEqual(SpeedTier.from(networkScore: 80), .smooth)
        XCTAssertEqual(SpeedTier.from(networkScore: 79), .slow)
        XCTAssertEqual(SpeedTier.from(networkScore: 60), .slow)
        XCTAssertEqual(SpeedTier.from(networkScore: 52), .sluggish)

        let zh = L10n(en: false)
        let en = L10n(en: true)
        XCTAssertEqual(zh.speedTierLabel(.fast), "极速")
        XCTAssertEqual(zh.speedTierLabel(.sluggish), "卡顿")
        XCTAssertEqual(en.speedTierLabel(.smooth), "Smooth")
        XCTAssertEqual(en.speedTierLabel(.slow), "Slow")
    }
}
