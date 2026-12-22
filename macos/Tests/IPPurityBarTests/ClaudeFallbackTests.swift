import XCTest
@testable import IPPurityBar

final class ClaudeFallbackTests: XCTestCase {
    private func report(api: String = "pass", web: String = "pass", proxyAuth: Bool = false,
                        legacy: Bool = false) -> PurityReport {
        let webBlocked = web == "fail"
        let status = proxyAuth || api == "fail" || api == "unknown" ? api : web
        let webReasons = webBlocked ? ["WEB_ACCESS_DENIED"] : (web == "unknown" ? ["CLIENT_UNAVAILABLE"] : [])
        let webDetail = webBlocked ? "Web 受阻" : (status == "unknown" ? "未知" : "100ms")
        let service = ServiceReport(
            id: "claude", title: "Claude", status: status,
            layer: webBlocked ? "L2" : "L1", latencyMs: proxyAuth ? nil : 100,
            reasonCodes: proxyAuth ? ["PROXY_AUTH_REQUIRED"] + webReasons : webReasons,
            detail: proxyAuth ? "代理需要认证" : webDetail, target: true
        )
        return PurityReport(
            proxyUsed: "", proxySource: "", schemaVersion: 2, scoringVersion: "2.0",
            assessmentMode: nil, ipv4: "192.0.2.1", country: "US", region: "", city: "",
            asn: "", isp: "", org: "", ipType: "", timezone: "", ipv6: "", ipv6Country: "",
            score: proxyAuth ? nil : 100, verdict: proxyAuth ? "UNKNOWN" : (webBlocked ? "WARN" : "PASS"), verdictLabel: "",
            reasonCodes: [], dimensions: nil, services: legacy ? nil : [service], coverage: nil,
            checks: [
                CheckItem(checkId: "claude_api", name: "API", status: api, summary: "", details: "",
                          reasonCode: proxyAuth ? "PROXY_AUTH_REQUIRED" : nil),
                CheckItem(checkId: "claude_web", name: "Web", status: web, summary: "", details: ""),
                CheckItem(name: "Other", status: "fail", summary: "", details: "", layer: "supplemental")
            ], recommendations: [], manualLinks: [], elapsedMs: 0
        )
    }

    @MainActor
    func testChallengePreservesWebBlock() async throws {
        let probe = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 2, reasonCode: "WEB_CHALLENGE")
        let result = CheckerService.applyingClaudeProbe(probe, to: report(web: "fail"), l10n: L10n(en: false))
        let service = try XCTUnwrap(result.services?.first)
        XCTAssertEqual(service.status, "fail")
        XCTAssertEqual(service.detail, "Web 受阻")
        XCTAssertEqual(service.reasonCodes, ["WEB_ACCESS_DENIED", "WEB_CHALLENGE"])
    }

    @MainActor
    func testSafariFallbackWithUnknownWeb() async throws {
        for (api, safari, code, expected) in [
            ("pass", "pass", "WEB_OK", "pass"),
            ("pass", "warn", "WEB_CHALLENGE", "warn"),
            ("pass", "fail", "WEB_ACCESS_DENIED", "fail"),
            ("warn", "pass", "WEB_OK", "warn"),
            ("unknown", "fail", "WEB_ACCESS_DENIED", "unknown"),
            ("fail", "pass", "WEB_OK", "fail")
        ] {
            let probe = ClaudeWebProbeResult(status: safari, summary: "", details: "", penalty: 0, reasonCode: code)
            let result = CheckerService.applyingClaudeProbe(
                probe, to: report(api: api, web: "unknown"), l10n: L10n(en: false)
            )
            let service = try XCTUnwrap(result.services?.first)
            XCTAssertEqual(service.status, expected, "API \(api), Safari \(safari)")
            XCTAssertEqual(service.reasonCodes, ["CLIENT_UNAVAILABLE", code])
            XCTAssertEqual(result.checks.first { $0.checkId == "claude_web" }?.status, "unknown")
            if api == "pass" {
                XCTAssertEqual(service.layer, safari == "pass" ? "L1" : "L2")
                XCTAssertNotEqual(service.detail, "未知")
            }
        }
    }

    @MainActor
    func testLocalProbeWarningCannotReplaceUnknownWeb() async throws {
        for code in ["NETWORK_OFFLINE", "PROBE_ERROR"] {
            let probe = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 0,
                                             reasonCode: code, layer: "detector")
            let result = CheckerService.applyingClaudeProbe(probe, to: report(web: "unknown"), l10n: L10n(en: false))
            let service = try XCTUnwrap(result.services?.first)
            XCTAssertEqual(service.status, "unknown")
            XCTAssertEqual(service.reasonCodes, ["CLIENT_UNAVAILABLE", code])
            XCTAssertEqual(result.verdict, "WARN")
            XCTAssertEqual(result.checks.first { $0.checkId == "claude_web_safari" }?.reasonCode, code)
        }
    }

    @MainActor
    func testSafariPassPreservesProxyAuthDetail() async throws {
        let probe = ClaudeWebProbeResult(status: "pass", summary: "", details: "", penalty: 0, reasonCode: "WEB_OK")
        let result = CheckerService.applyingClaudeProbe(
            probe, to: report(api: "warn", web: "unknown", proxyAuth: true), l10n: L10n(en: false)
        )
        let service = try XCTUnwrap(result.services?.first)
        XCTAssertEqual(service.status, "warn")
        XCTAssertEqual(service.detail, "代理需要认证")
        XCTAssertNil(service.latencyMs)
        let blocked = ClaudeWebProbeResult(status: "fail", summary: "", details: "", penalty: 12, reasonCode: "WEB_ACCESS_DENIED")
        let merged = CheckerService.applyingClaudeProbe(
            blocked, to: report(api: "warn", web: "unknown", proxyAuth: true), l10n: L10n(en: false)
        )
        let failed = try XCTUnwrap(merged.services?.first)
        XCTAssertEqual(failed.status, "fail")
        XCTAssertEqual(failed.detail, "Safari 受阻 · API 代理需要认证")
        XCTAssertEqual(merged.verdict, "UNKNOWN")
    }

    @MainActor
    func testProbeLayerAndReasons() async throws {
        for (status, code, layer) in [("warn", "NETWORK_OFFLINE", "detector"), ("fail", "CONNECTION_RESET", "L1")] {
            let probe = ClaudeWebProbeResult(status: status, summary: "", details: "", penalty: 0, reasonCode: code, layer: layer)
            let result = CheckerService.applyingClaudeProbe(probe, to: report(), l10n: L10n(en: false))
            let service = try XCTUnwrap(result.services?.first)
            XCTAssertEqual(service.status, status)
            XCTAssertEqual(service.layer, layer)
            XCTAssertEqual(service.reasonCodes, [code])
            XCTAssertEqual(result.reasonCodes, [code])
            XCTAssertNil(result.score)
        }
    }

    @MainActor
    func testLegacyCardCombinesSafariBeforeReturningWarnings() async throws {
        let l10n = L10n(en: false)
        for (api, web, safari, reason, layer, expected) in [
            ("pass", "warn", "fail", "WEB_ACCESS_DENIED", "L2", "fail"),
            ("pass", "unknown", "fail", "WEB_TIMEOUT", "L1", "fail"),
            ("warn", "pass", "fail", "WEB_ACCESS_DENIED", "L2", "fail"),
            ("unknown", "pass", "fail", "WEB_ACCESS_DENIED", "L2", "unknown"),
            ("pass", "unknown", "pass", "WEB_OK", "L2", "pass"),
            ("pass", "unknown", "warn", "WEB_CHALLENGE", "L2", "warn"),
            ("pass", "unknown", "warn", "PROBE_ERROR", "detector", "unknown"),
            ("pass", "unknown", "warn", "PROXY_AUTH_REQUIRED", "L1", "unknown"),
            ("pass", "warn", "fail", "WEB_ACCESS_DENIED", "supplemental", "warn"),
            ("pass", "warn", "fail", "PROBE_CANCELLED", "L2", "warn"),
            ("pass", "fail", "pass", "WEB_OK", "L2", "fail")
        ] {
            let probe = ClaudeWebProbeResult(status: safari, summary: "", details: "", penalty: 0,
                                             reasonCode: reason, layer: layer)
            let merged = CheckerService.applyingClaudeProbe(
                probe, to: report(api: api, web: web, legacy: true), l10n: l10n
            )
            let card = try XCTUnwrap(merged.agentStatuses(l10n: l10n).first { $0.id == "claude" })
            XCTAssertEqual(card.status, expected, "\(api) \(web) \(reason) \(layer)")
            if reason == "WEB_TIMEOUT" { XCTAssertEqual(card.detail, l10n.agentSafariNetworkError) }
        }
    }

    func testSupplementalFailureIsSeparate() {
        let result = report()
        XCTAssertEqual(result.primaryChecks.map(\.status), ["pass", "pass"])
        XCTAssertEqual(result.supplementalChecks.map(\.status), ["fail"])
    }
}
