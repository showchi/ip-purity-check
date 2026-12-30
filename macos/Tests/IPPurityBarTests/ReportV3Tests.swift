import XCTest
@testable import IPPurityBar

final class ReportV3Tests: XCTestCase {
    private func report(
        ipv4: String = "192.0.2.100",
        api: String = "pass",
        claudeTarget: Bool = true,
        advice: String = "reachable",
        verdict: String = "PASS"
    ) throws -> PurityReport {
        let region: [String: Any] = [
            "basis": "egress", "source": "https://example.invalid/regions",
            "checked_at": "2026-12-01", "status": advice == "policy_risk" ? "unsupported" : "supported"
        ]
        let speed: [String: Any] = [
            "score": 95, "metric": "ttfb", "cold_ms": 173, "warm_ms": 95,
            "reason_codes": [], "evidence_level": "full"
        ]
        let services: [[String: Any]] = ["claude", "codex"].map { id in
            [
                "id": id, "title": id.capitalized, "target": id == "claude" ? claudeTarget : !claudeTarget,
                "status": api, "api_status": api, "layer": "L1", "latency_ms": 210,
                "detail": "210ms", "detail_codes": ["latency"], "reason_codes": [],
                "evidence_level": "full", "region_policy": region, "advice": advice, "speed": speed
            ]
        }
        let checks: [[String: Any]] = [
            [
                "id": "egress_ip", "name": "IP", "summary": "出口", "details": "", "layer": "egress",
                "status": "pass", "meta": ["country_trusted": true, "source_conflict": false, "egress_state": "verified"]
            ],
            [
                "id": "scamalytics", "name": "Scamalytics", "layer": "reputation",
                "summary": "cached", "details": "", "status": "pass",
                "meta": ["cached": true, "observed_at": 1_795_000_000, "score": 0]
            ],
            [
                "id": "claude_api", "name": "API", "summary": "private-string", "details": "private-string",
                "status": api, "layer": "L1", "client_mode": "curl", "latency_ms": 210,
                "reason_code": api == "fail" ? "API_TIMEOUT" : "",
                "timing": ["ttfb_ms": 173, "total_ms": 210, "warm_ttfb_ms": 95, "warm_ms": 110,
                           "reused": true, "warm_http_status": 405, "warm_exit_code": 0],
                "meta": ["http_status": 405, "error": "private-string"]
            ],
            [
                "id": "claude_web", "name": "Web", "summary": "ok", "details": "", "status": "pass",
                "layer": "L1", "client_mode": "curl", "meta": ["http_status": 200]
            ],
            [
                "id": "openai_api", "name": "API", "summary": "", "details": "", "status": "pass",
                "layer": "L1", "client_mode": "curl", "meta": ["http_status": 401]
            ]
        ]
        let payload: [String: Any] = [
            "schema_version": 3, "scoring_version": "3.0", "score": NSNull(), "dimensions": [:],
            "proxy_used": "http://user:private-string@example.invalid:1234", "proxy_source": "system/TUN",
            "ipv4": ipv4, "country": "JP", "region": "", "city": "", "ip_type": "isp/residential",
            "asn": "AS64500", "isp": "", "org": "", "ipv6": "", "ipv6_country": "", "timezone": "",
            "verdict": verdict, "verdict_label": "private-string", "elapsed_ms": 1000, "reason_codes": [],
            "services": services, "checks": checks, "manual_links": [], "recommendations": ["private-string"],
            "risk": ["level": "unknown", "score": NSNull(), "evidence_level": "partial",
                     "reason_codes": ["REPUTATION_PARTIAL"], "providers_total": 3],
            "coverage": ["core_passed": 4, "core_total": 4, "ipv6_verified": false,
                         "reputation_configured": 3, "reputation_succeeded": 1]
        ]
        let data = try JSONSerialization.data(withJSONObject: payload)
        return try JSONDecoder().decode(PurityReport.self, from: data)
    }

    private func fields<T: Encodable>(_ value: T) throws -> [String: Any] {
        let data = try JSONEncoder().encode(value)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    @MainActor
    func testAmbiguousProxyCredentialsDoNotBecomeHistoryIdentitiesOrDrift() async throws {
        let ambiguous = ["http://sample_user:123#456@proxy.invalid:3128",
                         "http://sample_user:123/456@proxy.invalid:3128",
                         "sample_user:123?456@proxy.invalid:3128", "http://a@b@proxy.invalid", "***", "http://***"]
        for proxy in ambiguous {
            XCTAssertEqual(CheckerService.proxyIdentity(for: proxy), "custom:unparsed")
        }
        XCTAssertEqual(CheckerService.proxyIdentity(for: "http://sample_user:123%23456@PROXY.invalid:3128/path?q=1"),
                       "http://proxy.invalid:3128")
        let service = CheckerService(credentials: StoredCredentials())
        for (index, proxy) in ["***", "http://***"].enumerated() {
            var data = try fields(report(ipv4: "192.0.2.\(index + 1)"))
            data["proxy_source"] = "env (ALL_PROXY)"
            data["proxy_used"] = proxy
            let input = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: data))
            await service.runChecks(using: { _ in input }, persist: { _ in })
        }
        XCTAssertEqual(service.history.count, 2)
        XCTAssertTrue(service.history.allSatisfy { $0.proxyIdentity == "custom:unparsed" })
        XCTAssertNil(service.driftMessage)
    }

    func testRejectsContradictoryV3TargetsAndMissingPrimaryEvidence() throws {
        let base = try fields(report())
        let services = try XCTUnwrap(base["services"] as? [[String: Any]])
        let checks = try XCTUnwrap(base["checks"] as? [[String: Any]])
        func replacing(_ key: String, _ value: Any) throws -> Data {
            var changed = base
            changed[key] = value
            return try JSONSerialization.data(withJSONObject: changed)
        }
        XCTAssertThrowsError(try CheckerService.decodeReport(replacing("services", services + [services[0]])))
        var unknown = services
        unknown[0]["id"] = "unsupported"
        XCTAssertThrowsError(try CheckerService.decodeReport(replacing("services", unknown)))
        XCTAssertThrowsError(try CheckerService.decodeReport(replacing("checks", checks + [checks[2]])))
        XCTAssertThrowsError(try CheckerService.decodeReport(replacing("checks", [])))
        XCTAssertThrowsError(try CheckerService.decodeReport(replacing("checks", checks.filter { $0["id"] as? String != "claude_api" })))
        for (key, value) in [("status", "warn"), ("layer", "supplemental"), ("layer", "detector"), ("reason_code", "PROBE_CANCELLED")] {
            var changed = checks
            changed[2][key] = value
            XCTAssertThrowsError(try CheckerService.decodeReport(replacing("checks", changed)))
        }
        var missing = try report(ipv4: "", api: "unknown", advice: "unverified", verdict: "UNKNOWN")
        missing.checks = []
        XCTAssertNoThrow(try CheckerService.decodeReport(JSONEncoder().encode(missing)))
    }

    func testRecomputeCannotDropObservationMetadataOrTiming() throws {
        let original = try report()
        let data = try fields(original)
        for (index, key) in [(1, "meta"), (2, "meta"), (2, "timing")] {
            var modified = data
            var checks = try XCTUnwrap(data["checks"] as? [[String: Any]])
            checks[index][key] = [:]
            modified["checks"] = checks
            XCTAssertThrowsError(try CheckerService.decodeReport(
                JSONSerialization.data(withJSONObject: modified), recomputing: original
            ))
        }
    }

    @MainActor
    func testSuccessfulSafariFallbackIdentifiesUnrecomputedData() async throws {
        var original = try report(advice: "unverified", verdict: "WARN")
        original.services?[0].status = "warn"
        original.checks[3] = CheckItem(checkId: "claude_web", name: "Web", status: "unknown", summary: "",
                                      details: "", reasonCode: "CLIENT_UNAVAILABLE", layer: "detector")
        let success = ClaudeWebProbeResult(status: "pass", summary: "", details: "", penalty: 0,
                                           reasonCode: "WEB_OK", httpStatus: 200, safariState: "ok")
        for l in [L10n(en: false), L10n(en: true)] {
            let merged = CheckerService.applyingClaudeProbe(success, to: original, l10n: l)
            XCTAssertEqual(merged.verdict, original.verdict)
            XCTAssertEqual(merged.targetServices.first?.advice, "unverified")
            XCTAssertEqual(merged.verdictLabel, l.readinessLabel(merged.verdict))
            XCTAssertTrue(merged.recommendations.isEmpty)
            XCTAssertTrue(merged.reasonCodes?.contains("RECOMPUTE_UNAVAILABLE") == true)
            XCTAssertTrue(l.readinessNotes(merged).contains { $0.contains(l.en ? "Recalculation failed" : "重算失败") })
        }
    }

    func testHistoricalAbuseReportsAndWarmFailureRemainVisible() throws {
        let input = try report()
        for status in ["pass", "warn"] {
            let item = CheckItem(checkId: "abuseipdb", name: "", status: status, summary: "", details: "",
                                 meta: CheckMeta(score: 0, reports: 1))
            let label = CheckLocalization.localizedSummary(for: item, in: input, l10n: L10n(en: true))
            XCTAssertFalse(label.contains("Clean"))
            XCTAssertTrue(label.contains("1 report"))
            XCTAssertFalse(label.contains("Moderate"))
        }
        let failed = ServiceSpeed(score: nil, metric: "none", coldMs: nil, warmMs: nil, evidenceLevel: "none",
                                  reasonCodes: ["NO_VALID_TIMING", "WARM_PROBE_FAILED"])
        for l in [L10n(en: false), L10n(en: true)] {
            XCTAssertTrue(l.speedLabel(failed).contains(l.en ? "Warm probe failed" : "热连失败"))
            XCTAssertTrue(l.speedLabel(failed).contains(l.en ? "No valid speed sample" : "暂无有效测速样本"))
            XCTAssertNil(l.speedScoreLabel(failed))
        }
    }

    func testRoundTripPreservesV3EvidenceAndTargets() throws {
        let input = try report()
        let result = try fields(input)
        let risk = try XCTUnwrap(result["risk"] as? [String: Any])
        XCTAssertEqual(risk["providers_total"] as? Int, 3)
        let services = try XCTUnwrap(result["services"] as? [[String: Any]])
        XCTAssertEqual(services.count, 2)
        XCTAssertEqual(services.first?["api_status"] as? String, "pass")
        XCTAssertEqual(services.first?["advice"] as? String, "reachable")
        XCTAssertEqual((services.first?["speed"] as? [String: Any])?["cold_ms"] as? Int, 173)
        XCTAssertEqual((services.first?["region_policy"] as? [String: Any])?["basis"] as? String, "egress")
        let checks = try XCTUnwrap(result["checks"] as? [[String: Any]])
        XCTAssertEqual((checks[0]["meta"] as? [String: Any])?["country_trusted"] as? Bool, true)
        XCTAssertEqual((checks[0]["meta"] as? [String: Any])?["source_conflict"] as? Bool, false)
        XCTAssertEqual((checks[1]["meta"] as? [String: Any])?["cached"] as? Bool, true)
        XCTAssertEqual((checks[1]["meta"] as? [String: Any])?["observed_at"] as? Int, 1_795_000_000)
        XCTAssertEqual((checks[2]["timing"] as? [String: Any])?["warm_http_status"] as? Int, 405)
        XCTAssertEqual((checks[2]["timing"] as? [String: Any])?["warm_exit_code"] as? Int, 0)
        XCTAssertEqual(input.agentStatuses(l10n: L10n(en: true)).map(\.id), ["claude"])
    }

    @MainActor
    func testFallbackPreservesAPIAndRegionAndOnlyWarnsForAuxiliaryFailure() async throws {
        let probe = ClaudeWebProbeResult(status: "fail", summary: "", details: "", penalty: 10,
                                         reasonCode: "WEB_ACCESS_DENIED", httpStatus: 403)
        for advice in ["reachable", "policy_risk", "unverified", "blocked"] {
            let api = advice == "blocked" ? "fail" : "pass"
            let input = try report(api: api, advice: advice, verdict: api == "fail" ? "FAIL" : "PASS")
            let merged = CheckerService.applyingClaudeProbe(probe, to: input, l10n: L10n(en: true))
            let svc = try XCTUnwrap(merged.services?.first)
            XCTAssertEqual(svc.status, api == "fail" ? "fail" : "warn")
            XCTAssertEqual(merged.verdict, api == "fail" ? "FAIL" : "WARN")
            XCTAssertEqual(merged.checks.first { $0.checkId == "claude_web_safari" }?.penalty, 0)
            XCTAssertFalse(merged.recommendations.contains("private-string"))
            let result = try fields(svc)
            XCTAssertEqual(result["api_status"] as? String, api)
            XCTAssertEqual(result["advice"] as? String, advice == "reachable" ? "caution" : advice)
            XCTAssertNotNil(result["region_policy"])
            XCTAssertNotNil(result["speed"])
            XCTAssertNotNil(try fields(merged)["risk"])
        }
        let nonTarget = CheckerService.applyingClaudeProbe(
            probe, to: try report(claudeTarget: false), l10n: L10n(en: true)
        )
        XCTAssertEqual(nonTarget.verdict, "PASS")
        XCTAssertFalse(nonTarget.reasonCodes?.contains("WEB_ACCESS_DENIED") == true)
    }

    @MainActor
    func testHistoryRecordsSingleAttemptWithoutIPv4AndOmitsRawData() async throws {
        let input = try report(ipv4: "", api: "fail", advice: "blocked", verdict: "FAIL")
        let service = CheckerService(credentials: StoredCredentials())
        var saves = 0
        await service.runChecks(using: { _ in
            let probe = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 2, reasonCode: "WEB_CHALLENGE")
            return CheckerService.applyingClaudeProbe(probe, to: input, l10n: L10n(en: true))
        }, persist: { _ in saves += 1 })
        XCTAssertEqual(saves, 1)
        XCTAssertEqual(service.history.count, 1)
        let snapshot = try XCTUnwrap(service.history.first)
        let json = String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self)
        XCTAssertTrue(json.contains("claude_api"))
        XCTAssertTrue(json.contains("claude_web_safari"))
        XCTAssertTrue(json.contains("API_TIMEOUT"))
        XCTAssertTrue(json.contains("WEB_CHALLENGE"))
        XCTAssertFalse(json.contains("private-string"))
        XCTAssertNil(service.driftMessage)
    }

    @MainActor
    func testRejectDowngradeOrLostEvidenceAndKeepOldSchema() async throws {
        let input = try report()
        let original = try JSONEncoder().encode(input)
        XCTAssertNoThrow(try CheckerService.decodeReport(original, recomputing: input))
        let otherTarget = try JSONEncoder().encode(report(claudeTarget: false))
        XCTAssertNoThrow(try CheckerService.decodeReport(otherTarget))
        XCTAssertThrowsError(try CheckerService.decodeReport(otherTarget, recomputing: input))
        let withSafari = CheckerService.insertingClaudeProbe(
            ClaudeWebProbeResult(status: "pass", summary: "", details: "", penalty: 0, reasonCode: "WEB_OK"),
            into: input
        )
        XCTAssertThrowsError(try CheckerService.decodeReport(original, recomputing: withSafari))
        var data = try fields(input)
        data["risk"] = nil
        XCTAssertThrowsError(try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: data)))
        data["schema_version"] = 2
        data["scoring_version"] = "2.1"
        data["score"] = 93
        let old = try JSONSerialization.data(withJSONObject: data)
        XCTAssertThrowsError(try CheckerService.decodeReport(old, recomputing: input))
        let service = CheckerService(credentials: StoredCredentials())
        service.report = try CheckerService.decodeReport(old)
        XCTAssertEqual(service.menuBarTitle, "93")
        service.report = try CheckerService.decodeReport(original)
        XCTAssertEqual(service.menuBarTitle, "API 1/1")
    }

    @MainActor
    func testSeparatePathAndCancellationDoNotAffectVerdictOrInflateHistory() async throws {
        let input = try report()
        let separate = CheckerService.insertingClaudeProbe(
            ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 10, reasonCode: "WEB_CHALLENGE"),
            into: input, comparable: false
        )
        XCTAssertEqual(separate.verdict, "PASS")
        XCTAssertEqual(separate.services?.first?.status, "pass")
        let samples = EndpointSample.capture(separate)
        XCTAssertEqual(samples.map(\.endpointID), ["claude_api", "claude_web", "claude_web_safari"])
        XCTAssertEqual(samples.first?.coldMs, 173)
        XCTAssertEqual(samples.first?.warmMs, 95)
        XCTAssertEqual(samples.last?.layer, "supplemental")
        XCTAssertEqual(samples.last?.clientMode, "webkit")
        let cancelled = CheckerService.applyingClaudeProbe(
            ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 0, reasonCode: "PROBE_CANCELLED"),
            to: separate, l10n: L10n(en: false)
        )
        XCTAssertEqual(cancelled.verdict, "PASS")
        XCTAssertEqual(EndpointSample.capture(cancelled).map(\.endpointID), ["claude_api", "claude_web"])
        XCTAssertEqual(cancelled.checks.filter { $0.checkId == "claude_web_safari" }.count, 1)
    }

    func testNewEnglishMetadataAvoidsLegacyInference() throws {
        let input = try report()
        let en = L10n(en: true)
        let gateway = CheckItem(checkId: "google_gemini_api", name: "API", status: "pass",
                                summary: "", details: "", meta: CheckMeta(httpStatus: 404))
        XCTAssertTrue(CheckLocalization.localizedSummary(for: gateway, in: input, l10n: en).contains("gateway"))
        for provider in ["ipqs", "scamalytics"] {
            let item = CheckItem(checkId: provider, name: "", status: "warn", summary: "", details: "",
                                 penalty: 0, meta: CheckMeta(score: 85))
            let label = CheckLocalization.localizedSummary(for: item, in: input, l10n: en)
            XCTAssertFalse(label.contains("Moderate"))
            XCTAssertTrue(label.contains("85/100"))
        }
        for (state, fragment) in [("verified", "verified"), ("unverified", "unverified"), ("conflict", "conflict")] {
            let item = CheckItem(checkId: "egress_ip", name: "IP", status: "warn", summary: "出口", details: "",
                                 meta: CheckMeta(egressState: state))
            let label = CheckLocalization.localizedSummary(for: item, in: input, l10n: en)
            XCTAssertTrue(label.contains(fragment), label)
            XCTAssertFalse(label.contains("supported"), label)
        }
        for key in ["api:warm_failed", "api:unexpected_status"] {
            let english = CheckLocalization.renderDetailCodes([key], latencyMs: nil, l10n: en)
            let chinese = CheckLocalization.renderDetailCodes([key], latencyMs: nil, l10n: L10n(en: false))
            XCTAssertFalse(english.isEmpty)
            XCTAssertFalse(chinese.isEmpty)
            XCTAssertNotEqual(english, chinese)
        }
    }

    func testWarmChallengeRemainsDiagnosticAfterRoundTrip() throws {
        let json = #"{"warm_http_status":200,"warm_exit_code":0,"warm_reason_code":"API_CHALLENGE","reused":true,"warm_ttfb_ms":11}"#
        let timing = try JSONDecoder().decode(ProbeTiming.self, from: Data(json.utf8))
        XCTAssertEqual(try fields(timing)["warm_reason_code"] as? String, "API_CHALLENGE")
        let text = try XCTUnwrap(timing.compactSummary(l10n: L10n(en: true), diagnosticsOnly: true))
        XCTAssertTrue(text.contains("challenge"))
        XCTAssertFalse(text.contains("11ms"))
        XCTAssertTrue(timing.compactSummary(l10n: L10n(en: false), diagnosticsOnly: true)?.contains("质询") == true)
    }

    func testIPAndIPv6EvidenceDoesNotReuseDefinitiveLegacyClaims() throws {
        let input = try report()
        let isp = CheckItem(checkId: "ip_type", name: "", status: "pass", summary: "住宅宽带", details: "")
        let ipv6 = CheckItem(checkId: "ipv6_leak", name: "", status: "pass", summary: "无 IPv6 泄漏风险", details: "",
                             meta: CheckMeta(ipv6State: "no_ipv6"))
        for l in [L10n(en: true), L10n(en: false)] {
            let type = CheckLocalization.localizedSummary(for: isp, in: input, l10n: l)
            XCTAssertEqual(type, l.en ? "ISP signal" : "ISP 特征")
            let state = CheckLocalization.localizedSummary(for: ipv6, in: input, l10n: l)
            XCTAssertEqual(state, l.en ? "IPv6 unverified" : "IPv6 未验证")
        }
    }

    func testMeasurementsAndCoverageAreExplicitInBothLanguages() throws {
        let input = try report()
        let svc = try XCTUnwrap(input.services?.first)
        let risk = try XCTUnwrap(input.risk)
        let coverage = try XCTUnwrap(input.coverage)
        for en in [true, false] {
            let l = L10n(en: en)
            let text = l.speedLabel(svc.speed)
            XCTAssertTrue(text.contains("TTFB"))
            XCTAssertTrue(text.contains("173ms") && text.contains("95ms"))
            XCTAssertFalse(text.contains("210ms"))
            let incomplete = ServiceSpeed(score: 91, metric: "total", coldMs: 210, warmMs: nil,
                                          evidenceLevel: "partial", reasonCodes: ["WARM_PROBE_FAILED"])
            XCTAssertTrue(l.speedLabel(incomplete).contains(en ? "Warm probe failed" : "热连失败"))
            XCTAssertFalse(l.speedLabel(incomplete).contains("TTFB"))
            XCTAssertTrue(l.speedScoreLabel(incomplete)?.contains(en ? "Cold only" : "仅冷连") == true)
            XCTAssertFalse(l.speedScoreLabel(svc.speed)?.contains(en ? "Cold only" : "仅冷连") == true)
            XCTAssertNil(l.speedScoreLabel(nil))
            XCTAssertTrue(l.riskCoverage(risk, coverage: coverage).contains("1/3"))
            XCTAssertTrue(l.riskLabel(risk).contains(en ? "unknown" : "未定"))
            XCTAssertTrue(l.ipv6Label(input).contains(en ? "unverified" : "未验证"))
            XCTAssertTrue(l.probeScope.contains("L3"))
            XCTAssertTrue(l.serviceChannels(svc, in: input).contains(en ? "Web reachable" : "Web 可达"))
            XCTAssertFalse(l.readinessNotes(input).contains("private-string"))
            XCTAssertTrue(l.policyLabel(RegionPolicy(status: "supported", source: "", checkedAt: "", basis: "account"))
                .contains(en ? "Verify account" : "账号待核"))
        }
    }

    @MainActor
    func testFailedRefreshInvalidatesActiveResultOnly() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        let sample = try report()
        let errors: [Error] = [
            CheckerService.CLIExecutionError.incompatibleReport,
            ProcessRunnerError.timedOut(isRecompute: false),
            DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "invalid test input"))
        ]
        for (index, error) in errors.enumerated() {
            await service.runChecks(using: { _ in sample }, persist: { _ in })
            XCTAssertEqual(service.menuBarTitle, "API 1/1")
            service.copiedIP = true
            await service.runChecks(using: { _ in throw error }, persist: { _ in XCTFail("Failed check saved") })
            XCTAssertNil(service.report)
            XCTAssertNil(service.lastUpdated)
            XCTAssertFalse(service.copiedIP)
            XCTAssertNotNil(service.errorMessage)
            XCTAssertEqual(service.menuBarTitle, "—")
            XCTAssertEqual(service.history.count, index + 1)
        }
    }

    @MainActor
    func testSupersededFailureCannotClearReplacement() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        let replacement = try report()
        var attempts = 0
        var saves = 0
        await service.runChecks(using: { _ in
            attempts += 1
            if attempts == 1 {
                service.requestCheckAfterSave()
                throw CheckerService.CLIExecutionError.incompatibleReport
            }
            XCTAssertNil(service.activeError)
            return replacement
        }, persist: { _ in saves += 1 })
        XCTAssertEqual(attempts, 2)
        XCTAssertEqual(saves, 1)
        XCTAssertNil(service.activeError)
        XCTAssertEqual(service.report?.ipv4, replacement.ipv4)
    }

    @MainActor
    func testHistoryKeepsLegacyRowsBoundsRetentionAndDropsFreeText() async throws {
        let old = HistorySnapshot(timestamp: Date(), ipv4: "192.0.2.111", asn: "", country: "JP",
                                  score: 99, verdict: "PASS", scoringVersion: "2.1")
        let decoded = try JSONDecoder().decode(HistorySnapshot.self, from: JSONEncoder().encode(old))
        XCTAssertEqual(decoded.score, 99)
        XCTAssertNil(decoded.endpointSamples)

        var data = try fields(report())
        data["proxy_source"] = "env (ALL_PROXY)"
        data["proxy_used"] = "http://user:private-string@proxy.invalid:3128/private-string?token={{TOKEN_h7jmom6v}}"
        var checks = try XCTUnwrap(data["checks"] as? [[String: Any]])
        checks[2]["timing"] = ["warm_reason_code": "private-string"]
        checks[2]["reason_code"] = "private-string"
        checks[2]["client_mode"] = "private-string"
        data["checks"] = checks
        let input = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: data))
        let service = CheckerService(credentials: StoredCredentials())
        service.history = [decoded, HistorySnapshot(timestamp: Date.distantPast, ipv4: "", asn: "", country: "",
                                                   score: 12, verdict: "FAIL")]
        await service.runChecks(using: { _ in input }, persist: { _ in })
        XCTAssertEqual(service.history.count, 2)
        XCTAssertEqual(service.history.first?.proxyIdentity, "http://proxy.invalid:3128")
        let json = String(decoding: try JSONEncoder().encode(service.history), as: UTF8.self)
        XCTAssertFalse(json.contains("private-string"))
        XCTAssertFalse(json.contains("token="))
        XCTAssertNil(service.driftMessage)
        for _ in 0..<1000 {
            await service.runChecks(using: { _ in input }, persist: { _ in })
        }
        XCTAssertEqual(service.history.count, 1000)
        XCTAssertTrue(service.history.allSatisfy { $0.endpointSamples != nil })
    }

    @MainActor
    func testV31LocalizationFidelityAndForwardVersionHistory() async throws {
        let zh = L10n(en: false), en = L10n(en: true)
        var raw = try fields(report())
        raw["ipv6"] = "2001:db8::1"
        raw["ipv6_country"] = "GB"
        var rawServices = try XCTUnwrap(raw["services"] as? [[String: Any]])
        rawServices[0]["id"] = "gemini"
        rawServices[0]["title"] = "Gemini"
        rawServices[0]["probe_scope"] = "gateway"
        rawServices[0]["region_policy"] = [
            "status": "supported", "source": "https://example.invalid",
            "checked_at": "2026-12-30", "basis": "egress", "candidates": ["US", "CA"]
        ]
        raw["services"] = rawServices
        var input = try JSONDecoder().decode(PurityReport.self, from: JSONSerialization.data(withJSONObject: raw))
        input.reasonCodes = ["CLIENT_CHECK_UNVERIFIED", "GEO_DISAGREEMENT", "IPV6_COUNTRY_MISMATCH"]
        input.clientChecks = ["gemini": ClientCheck(status: "missing", elapsedMs: 12)]
        input.spur = SpurObservation(status: "no_token", ipv4: "", clientCount: nil, networkType: nil, anonymousTunnel: nil)
        input.checks.append(contentsOf: [
            CheckItem(checkId: "google_gemini_api", name: "Gemini", status: "pass", summary: "", details: "",
                      layer: "L1", meta: CheckMeta(httpStatus: 404)),
            CheckItem(checkId: "google_oauth", name: "OAuth", status: "warn", summary: "", details: "",
                      reasonCode: "SERVICE_RATE_LIMITED", layer: "L2", meta: CheckMeta(httpStatus: 429)),
            CheckItem(checkId: "abuseipdb", name: "Abuse", status: "warn", summary: "", details: "",
                      layer: "reputation", meta: CheckMeta(score: 55, reports: 1)),
            CheckItem(checkId: "ipqs", name: "IPQS", status: "fail", summary: "", details: "",
                      reasonCode: "REPUTATION_HIGH_RISK", layer: "reputation",
                      meta: CheckMeta(score: 0, flags: ["recent_abuse"])),
            CheckItem(checkId: "ipv6_leak", name: "IPv6", status: "warn", summary: "", details: "",
                      reasonCode: "IPV6_COUNTRY_MISMATCH", layer: "egress", meta: CheckMeta(ipv6State: "mismatch"))
        ])
        let gemini = try XCTUnwrap(input.targetServices.first)
        XCTAssertTrue(zh.serviceChannels(gemini, in: input).contains("Google 账号入口 限流"))
        XCTAssertTrue(en.serviceChannels(gemini, in: input).contains("Google entry rate limited"))
        XCTAssertTrue(zh.readinessNotes(input).contains { $0.contains("本机客户端版本") })
        XCTAssertTrue(en.readinessNotes(input).contains { $0.contains("local client version") })
        XCTAssertEqual(zh.clientCheckLabel("missing"), "未找到客户端")
        XCTAssertEqual(en.clientCheckLabel("timeout"), "Client timed out")
        XCTAssertEqual(en.warmFailure("PROXY_AUTH_REQUIRED"), "Warm proxy auth required")
        XCTAssertTrue(en.riskFacts(input).contains("1 report in 90 days (confidence 55)"))
        XCTAssertTrue(en.riskFacts(input).contains("IPQS 0/100 (recent_abuse)"))
        XCTAssertTrue(zh.networkContext(input).contains("SPUR_TOKEN"))
        let ipv6Item = try XCTUnwrap(input.checks.first { $0.checkId == "ipv6_leak" })
        XCTAssertTrue(CheckLocalization.localizedSummary(for: ipv6Item, in: input, l10n: en).contains("US / CA"))

        var data = try fields(report())
        data["scoring_version"] = "3.2"
        data["asn"] = "invalid-asn"
        var checks = try XCTUnwrap(data["checks"] as? [[String: Any]])
        checks[0]["meta"] = ["country_trusted": true, "ip_trusted": true, "source_conflict": false, "egress_state": "verified"]
        data["checks"] = checks
        let futureReport = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: data))
        XCTAssertTrue(futureReport.supportsEgressHistory)
        let service = CheckerService(credentials: StoredCredentials())
        service.history = [HistorySnapshot(timestamp: Date().addingTimeInterval(3600), ipv4: "192.0.2.50",
                                           asn: "AS64500", country: "JP", score: nil, verdict: "PASS", scoringVersion: "3.2")]
        await service.runChecks(using: { _ in futureReport }, persist: { _ in })
        XCTAssertEqual(service.history.count, 1)
        XCTAssertEqual(service.history.first?.addressVerified, true)
        XCTAssertEqual(service.history.first?.asn, "")
    }

    @MainActor
    func testSystemMacOSProxyHistoryPathBypassAndSafariComparability() async throws {
        let zh = L10n(en: false), en = L10n(en: true)
        var sysData = try fields(report())
        sysData["scoring_version"] = "3.1"
        sysData["proxy_source"] = "system (macOS)"
        sysData["proxy_used"] = "http://127.0.0.1:7890"
        var checks = try XCTUnwrap(sysData["checks"] as? [[String: Any]])
        checks[0]["meta"] = ["country_trusted": true, "ip_trusted": true, "source_conflict": false, "egress_state": "verified"]
        sysData["checks"] = checks
        var sysReport = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: sysData))

        let fixedSys = CheckerService.SystemProxyBypassInfo(
            exceptions: ["*.local", "127.0.0.1"], excludeSimple: true, pacEnabled: false, hasFixedProxy: true,
            httpProxy: "http://127.0.0.1:7890", httpsProxy: "http://127.0.0.1:7890"
        )
        let httpOnlySys = CheckerService.SystemProxyBypassInfo(
            exceptions: [], excludeSimple: false, pacEnabled: false, hasFixedProxy: true,
            httpProxy: "http://127.0.0.1:7890"
        )
        let socksSys = CheckerService.SystemProxyBypassInfo(
            exceptions: [], excludeSimple: false, pacEnabled: false, hasFixedProxy: true,
            httpProxy: "http://127.0.0.1:7890", socksProxy: "socks5h://127.0.0.1:1080"
        )
        let pacSys = CheckerService.SystemProxyBypassInfo(
            exceptions: [], excludeSimple: false, pacEnabled: true, hasFixedProxy: false
        )
        XCTAssertTrue(CheckerService.isSafariPathComparable(report: sysReport, customProxy: "", env: [:], systemBypass: fixedSys))
        XCTAssertTrue(CheckerService.isSafariPathComparable(report: sysReport, customProxy: "", env: [:], systemBypass: socksSys))
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: sysReport, customProxy: "", env: [:], systemBypass: httpOnlySys))
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: sysReport, customProxy: "", env: [:], systemBypass: pacSys))
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: sysReport, customProxy: "", env: ["ALL_PROXY": "http://127.0.0.1:7890"], systemBypass: fixedSys))

        let tunReport = try report()
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: tunReport, customProxy: "", env: [:], systemBypass: fixedSys))
        XCTAssertTrue(CheckerService.isSafariPathComparable(report: tunReport, customProxy: "", env: [:], systemBypass: .empty))

        let d1 = CheckerService.bypassDigest([:], systemMode: "system (macOS)", systemBypass: fixedSys)
        let d2 = CheckerService.bypassDigest([:], systemMode: "system (macOS)", systemBypass: CheckerService.SystemProxyBypassInfo(
            exceptions: ["private-bypass.invalid"], excludeSimple: true, pacEnabled: false, hasFixedProxy: true,
            httpProxy: "http://127.0.0.1:7890", httpsProxy: "http://127.0.0.1:7890"
        ))
        let dHttpOnly = CheckerService.bypassDigest([:], systemMode: "system (macOS)", systemBypass: httpOnlySys)
        let dHttpAndSocks = CheckerService.bypassDigest([:], systemMode: "system (macOS)", systemBypass: socksSys)
        XCTAssertNotNil(d1)
        XCTAssertNotEqual(d1, d2)
        XCTAssertNotNil(dHttpOnly)
        XCTAssertNotNil(dHttpAndSocks)
        XCTAssertNotEqual(dHttpOnly, dHttpAndSocks)
        XCTAssertFalse(d2?.contains("private-bypass.invalid") ?? true)

        let service = CheckerService(credentials: StoredCredentials())
        await service.runChecks(using: { _ in sysReport }, persist: { _ in })
        XCTAssertEqual(service.history.first?.proxyMode, "system (macOS)")
        XCTAssertEqual(service.history.first?.proxyIdentity, "http://127.0.0.1:7890")
        XCTAssertNotNil(HistoryStatistics(service.history, targets: ["claude"]))

        sysReport.reasonCodes = ["CONNECT_REFUSED", "IPV6_COUNTRY_MISMATCH"]
        let zhNotes = zh.readinessNotes(sysReport)
        let enNotes = en.readinessNotes(sysReport)
        XCTAssertTrue(zhNotes.contains { $0.contains("代理端口拒绝连接") && !$0.contains("--direct") })
        XCTAssertTrue(enNotes.contains { $0.contains("macOS system proxy refused connections") && !$0.contains("--direct") })
        XCTAssertTrue(zhNotes.contains { $0.contains("终端未设置代理环境变量") })
        XCTAssertTrue(zhNotes.contains { $0.contains("出口观测不一致") })

        sysData["proxy_source"] = "system (macOS PAC)"
        sysData["proxy_used"] = "none"
        var pacReport = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: sysData))
        pacReport.reasonCodes = ["IPV6_COUNTRY_MISMATCH"]
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: pacReport, customProxy: "", env: [:], systemBypass: .empty))
        XCTAssertTrue(zh.readinessNotes(pacReport).contains { $0.contains("PAC 自动代理") })
        XCTAssertTrue(en.readinessNotes(pacReport).contains { $0.contains("PAC auto-proxy") })
    }

    func testParseSystemProxySettingsHandlesIPv6InvalidPortsAndBooleans() {
        let validRaw: [String: Any] = [
            kCFNetworkProxiesExceptionsList as String: [" *.local ", "127.0.0.1", "*.local", ""],
            kCFNetworkProxiesExcludeSimpleHostnames as String: NSNumber(value: 1),
            kCFNetworkProxiesProxyAutoConfigEnable as String: NSNumber(value: 0),
            kCFNetworkProxiesHTTPEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesHTTPProxy as String: "2001:DB8::1",
            kCFNetworkProxiesHTTPPort as String: NSNumber(value: 7890),
            kCFNetworkProxiesHTTPSEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesHTTPSProxy as String: "[::1]",
            kCFNetworkProxiesHTTPSPort as String: NSNumber(value: 8443),
            kCFNetworkProxiesSOCKSEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesSOCKSProxy as String: "Proxy.LOCAL",
            kCFNetworkProxiesSOCKSPort as String: NSNumber(value: 1080),
        ]
        let parsed = CheckerService.parseSystemProxySettings(validRaw)
        XCTAssertEqual(parsed.exceptions, ["*.local", "127.0.0.1"])
        XCTAssertTrue(parsed.excludeSimple)
        XCTAssertFalse(parsed.pacEnabled)
        XCTAssertTrue(parsed.hasFixedProxy)
        XCTAssertTrue(parsed.supportsHTTPSProxy)
        XCTAssertEqual(parsed.httpProxy, "http://[2001:db8::1]:7890")
        XCTAssertEqual(parsed.httpsProxy, "http://[::1]:8443")
        XCTAssertEqual(parsed.socksProxy, "socks5h://proxy.local:1080")

        // 拒绝 CFBoolean 端口、越界端口、非法 IPv6 及危险字符；host 非空但端口非法时 hasFixedProxy 保守为 true
        let invalidRaw: [String: Any] = [
            kCFNetworkProxiesHTTPEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPPort as String: kCFBooleanTrue as Any,
            kCFNetworkProxiesHTTPSEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesHTTPSProxy as String: "[not-ipv6]",
            kCFNetworkProxiesHTTPSPort as String: NSNumber(value: 70000),
            kCFNetworkProxiesSOCKSEnable as String: NSNumber(value: 1),
            kCFNetworkProxiesSOCKSProxy as String: "127.0.0.1/bad",
            kCFNetworkProxiesSOCKSPort as String: NSNumber(value: 0),
        ]
        let invalid = CheckerService.parseSystemProxySettings(invalidRaw)
        XCTAssertEqual(invalid.httpProxy, "")
        XCTAssertEqual(invalid.httpsProxy, "")
        XCTAssertEqual(invalid.socksProxy, "")
        XCTAssertFalse(invalid.supportsHTTPSProxy)
        XCTAssertTrue(invalid.hasFixedProxy)
    }

    @MainActor
    func testProxyAccountDigestIsolatesSameGatewayAccountsWithoutPersistingSecrets() async throws {
        let accountUS = "http://account-us%2F1:secret-one@gate.invalid:7777"
        let accountJP = "http://account-jp:secret-two@gate.invalid:7777"
        let dUS = CheckerService.proxyAccountDigest(for: accountUS)
        let dJP = CheckerService.proxyAccountDigest(for: accountJP)
        XCTAssertNotNil(dUS)
        XCTAssertNotNil(dJP)
        XCTAssertNotEqual(dUS, dJP)
        XCTAssertEqual(dUS, CheckerService.proxyAccountDigest(for: "http://account-us%2f1:different-pass@gate.invalid:7777"))
        XCTAssertNil(CheckerService.proxyAccountDigest(for: "http://gate.invalid:7777"))
        XCTAssertNil(CheckerService.proxyAccountDigest(for: "http://:only-pass@gate.invalid:7777"))
        XCTAssertNil(CheckerService.proxyAccountDigest(for: "http://a@b:pass@gate.invalid:7777"))
        XCTAssertEqual(
            CheckerService.proxyAccountDigest(mode: "env (ALL_PROXY)", customProxy: "", env: ["ALL_PROXY": accountUS]),
            dUS
        )
        XCTAssertNil(CheckerService.proxyAccountDigest(mode: "direct (--direct)", customProxy: accountUS, env: [:]))

        let service = CheckerService(credentials: StoredCredentials())
        let originalProxy = service.customProxy
        defer {
            service.customProxy = originalProxy
            _ = service.saveCredentials(save: { _ in 0 })
        }

        func makeGatewayReport(ipv4: String, asn: String, country: String) throws -> PurityReport {
            var data = try fields(report(ipv4: ipv4))
            data["scoring_version"] = "3.1"
            data["asn"] = asn
            data["country"] = country
            data["proxy_source"] = "cli (--proxy)"
            data["proxy_used"] = "http://gate.invalid:7777"
            var checks = try XCTUnwrap(data["checks"] as? [[String: Any]])
            checks[0]["meta"] = ["country_trusted": true, "ip_trusted": true, "source_conflict": false, "egress_state": "verified"]
            data["checks"] = checks
            return try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: data))
        }

        let rUS = try makeGatewayReport(ipv4: "198.51.100.1", asn: "AS64510", country: "US")
        let rJP = try makeGatewayReport(ipv4: "203.0.113.9", asn: "AS64520", country: "JP")

        service.customProxy = accountUS
        XCTAssertTrue(service.saveCredentials(save: { _ in 0 }))
        await service.runChecks(using: { _ in rUS }, persist: { _ in })
        service.customProxy = accountJP
        XCTAssertTrue(service.saveCredentials(save: { _ in 0 }))
        await service.runChecks(using: { _ in rJP }, persist: { _ in })

        XCTAssertEqual(service.history.count, 2)
        XCTAssertEqual(service.history[0].proxyIdentity, "http://gate.invalid:7777")
        XCTAssertEqual(service.history[1].proxyIdentity, "http://gate.invalid:7777")
        XCTAssertNotEqual(service.history[0].proxyAccountDigest, service.history[1].proxyAccountDigest)
        // 不同代理用户名在同一网关上不得触发出口漂移或混入同一路径统计
        XCTAssertNil(service.driftMessage)
        let stats = try XCTUnwrap(HistoryStatistics(service.history, targets: ["claude"]))
        XCTAssertEqual(stats.pathCount, 1)
        XCTAssertEqual(stats.ipChanges, 0)
        // 序列化后的历史不得包含任何明文用户名或密码
        let encoded = try XCTUnwrap(String(data: JSONEncoder().encode(service.history), encoding: .utf8))
        XCTAssertFalse(encoded.contains("account-us"))
        XCTAssertFalse(encoded.contains("account-jp"))
        XCTAssertFalse(encoded.contains("secret-one"))
        XCTAssertFalse(encoded.contains("secret-two"))
    }
}
