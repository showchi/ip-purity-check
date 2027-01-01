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

    func testVerificationPlanIsExplicitAndChecksExactlyTheSelectedResults() throws {
        XCTAssertEqual(VerificationPlan().arguments, [])
        XCTAssertEqual(VerificationPlan().timeout, 60)
        let plan = VerificationPlan([.gemini, .codex, .gemini, .antigravity, .claude])
        XCTAssertEqual(plan.arguments, ["--verify", "codex,claude,gemini,antigravity"])
        XCTAssertGreaterThan(plan.timeout, 60 + 4 * 45)
        let single = VerificationPlan([.claude])
        var result = try report()
        XCTAssertFalse(single.accepts(result))
        XCTAssertTrue(VerificationPlan().accepts(result))
        for status in ["verified", "missing", "timeout", "failed", "unexpected", "unavailable"] {
            result.clientChecks = ["claude": ClientCheck(status: status, elapsedMs: 30)]
            XCTAssertTrue(single.accepts(result))
            XCTAssertFalse(VerificationPlan().accepts(result))
            XCTAssertFalse(plan.accepts(result))
        }
        for (name, status, ms) in [("codex", "verified", 10), ("claude", "injected", 1),
                                   ("claude", "verified", -1), ("claude", "verified", Int(Int32.max) + 1)] {
            result.clientChecks = [name: ClientCheck(status: status, elapsedMs: ms)]
            XCTAssertFalse(single.accepts(result))
            XCTAssertFalse(VerificationPlan([.codex]).accepts(result), "Codex was not a target")
        }
    }

    func testProcessArgumentsOnlyVerifyOnManualLaunchUsingIsolatedStub() throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let stub = root.appendingPathComponent("src/ip_purity_check")
        try manager.createDirectory(at: stub, withIntermediateDirectories: true)
        defer { try? manager.removeItem(at: root) }
        try Data().write(to: stub.appendingPathComponent("__init__.py"))
        try """
            import json,sys
            print(json.dumps(sys.argv[1:]))
            """.write(to: stub.appendingPathComponent("__main__.py"), atomically: true, encoding: .utf8)
        for plan in [VerificationPlan(), VerificationPlan([.gemini, .codex])] {
            let data = try CheckerService.executeCLI(repoPath: root.path, proxy: "", abuseIPDBKey: "",
                                                      scamalyticsURL: "", scamalyticsKey: "", ipqsKey: "",
                                                      verification: plan)
            XCTAssertEqual(try JSONDecoder().decode([String].self, from: data), ["--json"] + plan.arguments)
            let replay = try CheckerService.recomputeViaCLI(inputData: Data("{}".utf8), repoPath: root.path)
            XCTAssertEqual(try JSONDecoder().decode([String].self, from: replay), ["--recompute"])
        }
    }

    func testMissingClientDoesNotReportACompletedRunOrSuggestSignIn() throws {
        var input = try report()
        input.clientChecks = ["claude": ClientCheck(status: "missing", elapsedMs: 2)]
        input.usage = ["agent": UsageAdvice(code: "client", targets: ["claude"])]
        let zh = L10n(en: false), en = L10n(en: true)
        let missing = try XCTUnwrap(input.clientChecks?["claude"])
        XCTAssertEqual(zh.clientResult(missing), "未找到客户端 · 请核对安装位置和 PATH")
        XCTAssertFalse(zh.clientResult(missing).contains("ms"))
        XCTAssertTrue(zh.clientResult(.init(status: "verified", elapsedMs: 978)).contains("978ms（含启动）"))
        XCTAssertEqual(zh.agentSummary(input), "未找到 Claude 客户端，请核对安装位置和 PATH")
        XCTAssertEqual(en.agentSummary(input), "Claude client not found; check install and PATH")
        XCTAssertFalse(zh.agentSummary(input)?.contains("登录") ?? true)
        XCTAssertFalse(en.agentSummary(input)?.contains("sign-in") ?? true)
        input.clientChecks = ["claude": ClientCheck(status: "failed", elapsedMs: 800)]
        XCTAssertEqual(zh.agentSummary(input), "Claude 客户端实测未通过，请核对登录和配置")
    }

    @MainActor
    func testManualVerificationIsConsumedOnceEvenIfSupersededOrInterrupted() async throws {
        for interrupted in [false, true] {
            let service = CheckerService(credentials: StoredCredentials())
            let plain = try report()
            var verified = plain
            verified.clientChecks = ["claude": ClientCheck(status: "verified", elapsedMs: 4321)]
            var calls: [[String]] = []
            var writes = 0
            await service.runChecks(verifying: [.claude], using: { input in
                calls.append(input.verification.arguments)
                if calls.count == 1 {
                    XCTAssertTrue(service.isVerifying)
                    XCTAssertFalse(service.canStartVerification)
                    XCTAssertFalse(service.startVerification([.codex]))
                    await service.runChecks(verifying: [.gemini], using: { _ in XCTFail(); return plain }, persist: { _ in XCTFail() })
                    service.requestCheckAfterSave()
                    if interrupted { throw CancellationError() }
                    return verified
                }
                XCTAssertFalse(service.isVerifying)
                return plain
            }, persist: { _ in writes += 1 })
            XCTAssertEqual(calls, [["--verify", "claude"], []])
            XCTAssertEqual(writes, 1)
            XCTAssertFalse(service.isVerifying)
            XCTAssertNil(service.report?.clientChecks)
            XCTAssertNil(service.activeError)
        }
    }

    @MainActor
    func testVerificationDoesNotLeakIntoHistoryOrSubsequentRefresh() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        let plain = try report()
        XCTAssertFalse(service.canStartVerification)
        service.report = plain
        XCTAssertTrue(service.canStartVerification)
        XCTAssertFalse(service.startVerification([]))
        XCTAssertFalse(service.isChecking)
        var verified = plain
        verified.clientChecks = ["claude": ClientCheck(status: "verified", elapsedMs: 4321)]
        await service.runChecks(verifying: [.claude], using: { input in
            XCTAssertEqual(input.verification.arguments, ["--verify", "claude"])
            return verified
        }, persist: { saved in
            guard let data = try? JSONEncoder().encode(saved) else { return XCTFail() }
            let json = String(decoding: data, as: UTF8.self)
            for key in ["clientChecks", "client_checks", "verification", "--verify"] {
                XCTAssertFalse(json.contains(key))
            }
        })
        XCTAssertEqual(service.report?.clientChecks?["claude"]?.status, "verified")
        await service.runChecks(using: { input in
            XCTAssertTrue(input.verification.arguments.isEmpty)
            return plain
        }, persist: { _ in })
        XCTAssertNil(service.report?.clientChecks)
        for missing in [false, true] {
            await service.runChecks(verifying: [.claude], using: { _ in
                if missing { return plain }
                throw CheckerService.CLIExecutionError.failed(exitCode: 1, detail: "private client output")
            }, persist: { _ in XCTFail() })
            XCTAssertNil(service.report)
            XCTAssertEqual(service.activeError, .verificationIncomplete)
            XCTAssertFalse(service.errorMessage?.contains("private client output") ?? true)
        }
    }

    @MainActor
    func testReputationHistoryKeepsOnlyValidSourceTimestamps() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        var input = try report()
        input.checks.append(CheckItem(checkId: "ipqs", name: "IPQS", status: "warn", summary: "", details: "",
            reasonCode: "DATA_QUALITY", layer: "reputation", meta: CheckMeta(observedAt: 1_795_000_001)))
        input.checks.append(CheckItem(checkId: "abuseipdb", name: "AbuseIPDB", status: "pass", summary: "", details: "",
            layer: "reputation", meta: CheckMeta(score: 0, reports: 0)))
        await service.runChecks(using: { _ in input }, persist: { _ in })
        let stored = try fields(XCTUnwrap(service.history.first))
        XCTAssertEqual(stored["reputationObservedAt"] as? [String: Int], ["scamalytics": 1_795_000_000])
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
            XCTAssertTrue(l.speedLabel(failed).contains(l.en ? "Reuse probe failed" : "复用探测失败"))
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
        XCTAssertEqual(service.menuBarTitle, "JP")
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
            XCTAssertTrue(l.speedLabel(incomplete).contains(en ? "Reuse probe failed" : "复用探测失败"))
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
            XCTAssertEqual(service.menuBarTitle, "JP")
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
        XCTAssertEqual(en.warmFailure("PROXY_AUTH_REQUIRED"), "Reused proxy auth required")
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
        XCTAssertTrue(zhNotes.contains { $0.contains("拒绝连接的位置") })
        XCTAssertTrue(enNotes.contains { $0.contains("source of the refusal") })
        XCTAssertFalse(zh.proxyRoutePresentation(sysReport).isWarning)
        XCTAssertTrue(zhNotes.contains { $0.contains("终端未设置代理环境变量") })
        XCTAssertTrue(zhNotes.contains { $0.contains("出口观测不一致") })

        let index = try XCTUnwrap(sysReport.checks.firstIndex { $0.checkId == "claude_api" })
        for bypass in [true, false] {
            sysReport.checks[index] = CheckItem(checkId: "claude_api", name: "Claude", status: "fail",
                summary: "", details: "", reasonCode: "CONNECT_REFUSED", layer: "L1", clientMode: "curl",
                meta: CheckMeta(probeRoute: bypass ? "system_bypass" : "system_proxy",
                                proxyConnectionFailed: bypass ? nil : true))
            XCTAssertEqual(zh.proxyRoutePresentation(sysReport).isWarning, !bypass)
            XCTAssertEqual(zh.readinessNotes(sysReport).contains { $0.contains("代理端口连接失败") }, !bypass)
            let row = zh.serviceTableRow(try XCTUnwrap(sysReport.targetServices.first), in: sysReport)
            XCTAssertEqual(row.tooltip.contains("绕过系统代理"), bypass)
        }

        sysData["proxy_source"] = "system (macOS PAC)"
        sysData["proxy_used"] = "none"
        var pacReport = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: sysData))
        pacReport.reasonCodes = ["IPV6_COUNTRY_MISMATCH"]
        XCTAssertFalse(CheckerService.isSafariPathComparable(report: pacReport, customProxy: "", env: [:], systemBypass: .empty))
        XCTAssertTrue(zh.readinessNotes(pacReport).contains { $0.contains("PAC 自动代理") })
        XCTAssertTrue(en.readinessNotes(pacReport).contains { $0.contains("PAC auto-proxy") })
    }

    func testUnexpectedAPIOriginAndHTMLStayUnverifiedInBothLanguages() throws {
        var input = try report(api: "unknown", advice: "unverified", verdict: "UNKNOWN")
        let index = try XCTUnwrap(input.checks.firstIndex { $0.checkId == "claude_api" })
        for issue in ["origin", "content"] {
            input.checks[index] = CheckItem(checkId: "claude_api", name: "Claude", status: "unknown",
                summary: "", details: "", reasonCode: "PROBE_ERROR", layer: "detector",
                meta: CheckMeta(httpStatus: 200, responseIssue: issue, probeRoute: "system_proxy"))
            let replay = try CheckerService.decodeReport(JSONEncoder().encode(input), recomputing: input)
            let service = try XCTUnwrap(replay.targetServices.first)
            let zh = L10n(en: false).serviceTableRow(service, in: replay)
            let en = L10n(en: true).serviceTableRow(service, in: replay)
            XCTAssertEqual(zh.scopeLabel, "响应异常")
            XCTAssertEqual(zh.newConnText, "—")
            XCTAssertTrue(zh.tooltip.contains(issue == "origin" ? "来源不符" : "内容不符"))
            XCTAssertTrue(en.tooltip.contains(issue == "origin" ? "origin" : "content"))
        }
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

    func testCompactPopoverPresentationsReconcileConflictsAndExplainEgressAndRoute() throws {
        let zh = L10n(en: false), en = L10n(en: true)
        var raw = try fields(report(ipv4: "45.192.201.215"))
        raw["ip_type"] = "mobile"
        raw["proxy_source"] = "system (macOS)"
        raw["proxy_used"] = "http://127.0.0.1:7890"
        raw["reason_codes"] = ["EGRESS_UNVERIFIED", "HOSTING_NETWORK"]
        raw["risk"] = [
            "level": "elevated",
            "observation": "no_alert",
            "evidence_level": "partial",
            "providers_total": 3,
            "reason_codes": ["HOSTING_NETWORK", "EGRESS_UNVERIFIED"],
            "sharing": "unknown",
            "network_types": ["abuseipdb": "datacenter"],
        ]
        var checks = try XCTUnwrap(raw["checks"] as? [[String: Any]])
        checks[0]["meta"] = [
            "country_trusted": false,
            "ip_trusted": false,
            "source_conflict": false,
            "egress_state": "unverified",
            "ip_sources": [["source": "ip-api.com", "ipv4": "45.192.201.215", "country": "JP"]],
        ]
        checks.append([
            "id": "abuseipdb", "name": "AbuseIPDB", "layer": "reputation",
            "summary": "", "details": "", "status": "pass",
            "meta": ["score": 0, "reports": 0],
        ])
        raw["checks"] = checks
        let rep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: raw))

        // 1. 网络属性分歧：ip-api 移动网络 vs AbuseIPDB 机房特征
        let zhNet = zh.networkTypePresentation(rep)
        let enNet = en.networkTypePresentation(rep)
        XCTAssertTrue(zhNet.isConflict)
        XCTAssertEqual(zhNet.label, "属性分歧")
        XCTAssertTrue(zhNet.tooltip.contains("移动网络特征") && zhNet.tooltip.contains("AbuseIPDB：机房特征"))
        XCTAssertEqual(enNet.label, "Mixed type")

        // 一致时无分歧；proxy/vpn + datacenter 兼容保留「代理 / VPN 特征」
        raw["ip_type"] = "hosting"
        let consistentRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: raw))
        XCTAssertFalse(zh.networkTypePresentation(consistentRep).isConflict)
        XCTAssertEqual(zh.networkTypePresentation(consistentRep).label, "机房特征")
        raw["ip_type"] = "proxy/vpn"
        let proxyHostingRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: raw))
        XCTAssertFalse(zh.networkTypePresentation(proxyHostingRep).isConflict)
        XCTAssertEqual(zh.networkTypePresentation(proxyHostingRep).label, "代理 / VPN 特征")
        XCTAssertTrue(zh.networkTypePresentation(proxyHostingRep).tooltip.contains("AbuseIPDB：机房特征"))

        // 2. 代理路径紧凑展示与凭据零回显（含正常凭据、歧义凭据、IPv6、PAC）
        XCTAssertEqual(zh.proxyRoutePresentation(consistentRep).label, "系统代理 :7890")
        XCTAssertEqual(en.proxyRoutePresentation(consistentRep).label, "macOS proxy :7890")
        XCTAssertFalse(zh.proxyRoutePresentation(consistentRep).isWarning)

        var secretRaw = raw
        secretRaw["proxy_source"] = "cli (--proxy)"
        secretRaw["proxy_used"] = "http://alice:super-secret@proxy.invalid:3128"
        let secretRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: secretRaw))
        let secretRoute = zh.proxyRoutePresentation(secretRep)
        XCTAssertEqual(secretRoute.label, "手动代理 proxy.invalid:3128")
        XCTAssertFalse(secretRoute.tooltip.contains("super-secret"))
        XCTAssertFalse(secretRoute.tooltip.contains("alice"))

        var ambigRaw = raw
        ambigRaw["proxy_source"] = "cli (--proxy)"
        ambigRaw["proxy_used"] = "http://sample_user:123#456@proxy.invalid:3128"
        let ambigRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: ambigRaw))
        let ambigRoute = zh.proxyRoutePresentation(ambigRep)
        XCTAssertFalse(ambigRoute.label.contains("sample_user"))
        XCTAssertFalse(ambigRoute.tooltip.contains("sample_user"))
        XCTAssertTrue(ambigRoute.tooltip.contains("***"))

        var ipv6Raw = raw
        ipv6Raw["proxy_source"] = "system (macOS)"
        ipv6Raw["proxy_used"] = "http://[2001:db8::1]:7890"
        let ipv6Rep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: ipv6Raw))
        XCTAssertEqual(zh.proxyRoutePresentation(ipv6Rep).label, "系统代理 [2001:db8::1]:7890")

        raw["proxy_source"] = "system (macOS PAC)"
        raw["proxy_used"] = "none"
        let pacRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: raw))
        XCTAssertTrue(zh.proxyRoutePresentation(pacRep).isWarning)
        XCTAssertEqual(zh.proxyRoutePresentation(pacRep).label, "PAC 未执行")
        raw["proxy_source"] = "system/TUN (未检测到代理环境变量)"
        let tunRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: raw))
        XCTAssertEqual(zh.proxyRoutePresentation(tunRep).label, "默认网络 / TUN")
        XCTAssertTrue(zh.proxyRoutePresentation(tunRep).tooltip.contains("未验证 TUN"))
        XCTAssertEqual(en.proxyRoutePresentation(tunRep).label, "Default / TUN")

        // 3. 出口待核原因矩阵：仅明文 HTTP、GEO_DISAGREEMENT(含 source_conflict=true)、IPV6_COUNTRY_MISMATCH 不误伤、api.ipify.org、PAC 可达
        let zhHint = try XCTUnwrap(zh.egressStatusHint(tunRep))
        let enHint = try XCTUnwrap(en.egressStatusHint(tunRep))
        XCTAssertTrue(zhHint.label.contains("HTTP"))
        XCTAssertTrue(zhHint.tooltip.contains("ip-api.com"))
        XCTAssertTrue(enHint.label.contains("ip-api.com"))

        // GEO_DISAGREEMENT 带真实 source_conflict=true 时必须命中定位分歧而非 IPv4 冲突
        var geoRaw = try fields(report(ipv4: "192.0.2.10"))
        geoRaw["reason_codes"] = ["GEO_DISAGREEMENT"]
        var geoChecks = try XCTUnwrap(geoRaw["checks"] as? [[String: Any]])
        geoChecks[0]["reason_code"] = "GEO_DISAGREEMENT"
        geoChecks[0]["meta"] = ["country_trusted": false, "ip_trusted": true, "source_conflict": true, "egress_state": "geo_disagreement"]
        geoRaw["checks"] = geoChecks
        let geoRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: geoRaw))
        XCTAssertEqual(zh.egressStatusHint(geoRep)?.label, "多源地区标注不一致，仅作参考")

        // IPv4 已由 HTTPS 验证但风控带 EGRESS_UNVERIFIED（如 IPV6_COUNTRY_MISMATCH）时不得误报 IPv4 地区待核
        var v6MisRaw = try fields(report(ipv4: "192.0.2.10"))
        v6MisRaw["reason_codes"] = ["IPV6_COUNTRY_MISMATCH", "EGRESS_UNVERIFIED"]
        var v6Checks = try XCTUnwrap(v6MisRaw["checks"] as? [[String: Any]])
        v6Checks[0]["reason_code"] = ""
        v6Checks[0]["meta"] = ["country_trusted": true, "ip_trusted": true, "source_conflict": false, "egress_state": "verified",
                               "ip_sources": [["source": "ipinfo.io", "ipv4": "192.0.2.10", "country": "JP"]]]
        v6MisRaw["checks"] = v6Checks
        let v6MisRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: v6MisRaw))
        XCTAssertNil(zh.egressStatusHint(v6MisRep))
        XCTAssertEqual(zh.menuBarStatusText(v6MisRep), "1/1")

        // PAC 启用且默认网络已 HTTPS 验证 IPv4 时，仍应提示 PAC 未执行且菜单栏不显示干净国家码
        v6MisRaw["proxy_source"] = "system (macOS PAC)"
        let pacVerifiedRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: v6MisRaw))
        XCTAssertTrue(zh.egressStatusHint(pacVerifiedRep)?.label.contains("PAC 未执行") == true)
        XCTAssertEqual(zh.menuBarStatusText(pacVerifiedRep), "1/1")

        // 仅 api.ipify.org（无 country）成功时不得宣称“单源定位/双源交叉核验”
        var ipifyRaw = try fields(report(ipv4: "192.0.2.10"))
        var ipifyChecks = try XCTUnwrap(ipifyRaw["checks"] as? [[String: Any]])
        ipifyChecks[0]["reason_code"] = "COUNTRY_UNKNOWN"
        ipifyChecks[0]["meta"] = ["country_trusted": false, "ip_trusted": true, "source_conflict": false, "egress_state": "country_unknown",
                                  "ip_sources": [["source": "api.ipify.org", "ipv4": "192.0.2.10", "country": ""]]]
        ipifyRaw["checks"] = ipifyChecks
        let ipifyRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: ipifyRaw))
        let ipifyHint = try XCTUnwrap(zh.egressStatusHint(ipifyRep))
        XCTAssertTrue(ipifyHint.label.contains("未返回地区信息"))
        XCTAssertFalse(ipifyHint.tooltip.contains("双源"))

        // 4. 网络属性、共享证据和信誉记录分别展示，悬停能追溯来源
        let compactRisk = try XCTUnwrap(zh.compactRiskSummary(tunRep))
        XCTAssertEqual(compactRisk.badge, "轻度风险")
        XCTAssertTrue(compactRisk.summary.contains("机房特征"))
        XCTAssertTrue(compactRisk.summary.contains("共享未知"))
        XCTAssertTrue(compactRisk.summary.contains("举报与欺诈分无告警"))
        XCTAssertTrue(compactRisk.detail.contains("近 90 天举报 0 次"))
        XCTAssertTrue(compactRisk.tooltip.contains("AbuseIPDB 近 90 天举报 0 次"))
        XCTAssertTrue(compactRisk.tooltip.contains("AbuseIPDB · 机房特征"))
        XCTAssertFalse(compactRisk.detail.contains("共享程度未知"))
        XCTAssertFalse(compactRisk.detail.contains("IPv6 未验证"))
        XCTAssertTrue(compactRisk.tooltip.contains("共享程度未知"))
        XCTAssertTrue(compactRisk.tooltip.contains("验证频率"))

        // 5. 合并 Claude Web (curl + webkit) 重复质询文案（含不等连击数不跨客户端归因）与四列对比表边界
        var tableRaw = try fields(report(ipv4: "45.192.201.215"))
        tableRaw["verdict"] = "WARN"
        tableRaw["usage"] = [
            "agent": ["code": "cold_slow", "targets": ["claude"]],
            "browser": ["code": "challenge", "targets": ["claude_web", "claude_web_safari"]],
            "account": ["code": "route", "targets": []],
        ]
        var tChecks = try XCTUnwrap(tableRaw["checks"] as? [[String: Any]])
        tChecks.removeAll { ["claude_web", "openai_api"].contains($0["id"] as? String ?? "") }
        tChecks.append(contentsOf: [
            ["id": "claude_web", "name": "Claude Web", "layer": "L2", "status": "warn",
             "reason_code": "WEB_CHALLENGE", "client_mode": "curl", "summary": "", "details": "",
             "meta": ["http_status": 403]],
            ["id": "claude_web_safari", "name": "Claude Safari", "layer": "L2", "status": "warn",
             "reason_code": "WEB_CHALLENGE", "client_mode": "webkit", "summary": "", "details": "",
             "meta": ["http_status": 403, "safari_state": "challenge"]],
            ["id": "google_gemini_api", "name": "Gemini", "layer": "L1", "status": "pass",
             "summary": "", "details": "", "meta": ["http_status": 404]],
            ["id": "antigravity_api", "name": "Antigravity", "layer": "L1", "status": "pass",
             "summary": "", "details": "", "meta": ["http_status": 404]],
            ["id": "antigravity_daily", "name": "Antigravity Daily", "layer": "L2", "status": "warn",
             "reason_code": "SLOW_RESPONSE", "summary": "", "details": "", "latency_ms": 3500],
            ["id": "google_oauth", "name": "Google OAuth", "layer": "L2", "status": "fail",
             "reason_code": "WEB_ACCESS_DENIED", "summary": "", "details": "", "meta": ["http_status": 403]],
            ["id": "openai_api", "name": "OpenAI", "layer": "L1", "status": "warn",
             "reason_code": "SERVICE_RATE_LIMITED", "summary": "", "details": "", "meta": ["http_status": 429]],
        ])
        tableRaw["checks"] = tChecks
        var tServices = try XCTUnwrap(tableRaw["services"] as? [[String: Any]])
        tServices[0]["speed"] = ["score": 95, "metric": "ttfb", "cold_ms": 988, "warm_ms": 145,
                                 "cold_tier": "slow", "warm_tier": "fast", "evidence_level": "full", "reason_codes": []]
        tServices[1]["id"] = "gemini"
        tServices[1]["title"] = "Gemini"
        tServices[1]["target"] = true
        tServices[1]["probe_scope"] = "gateway"
        tServices[1]["speed"] = ["score": 95, "metric": "ttfb", "cold_ms": 290, "warm_ms": 160,
                                 "cold_tier": "fast", "warm_tier": "fast", "evidence_level": "full", "reason_codes": []]
        var antiSvc = tServices[1]
        antiSvc["id"] = "antigravity"
        antiSvc["title"] = "Antigravity"
        antiSvc["status"] = "fail"
        antiSvc["region_policy"] = ["status": "supported", "source": "https://example.invalid",
                                    "checked_at": "2026-12-30", "basis": "account"]
        var codexSvc = tServices[0]
        codexSvc["id"] = "codex"
        codexSvc["title"] = "Codex"
        codexSvc["status"] = "warn"
        codexSvc["api_status"] = "warn"
        codexSvc["expected_response"] = false
        codexSvc["region_policy"] = ["status": "unsupported", "source": "https://example.invalid",
                                     "checked_at": "2026-12-30", "basis": "egress"]
        tServices.append(contentsOf: [antiSvc, codexSvc])
        tableRaw["services"] = tServices
        let tableRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: tableRaw))

        let notices = zh.channelNotices(tableRep)
        XCTAssertEqual(notices.filter { $0.text.contains("Google 账号入口") }.count, 1)
        XCTAssertEqual(notices.first?.text, "Google 账号入口 受阻")
        XCTAssertTrue(notices.first?.isFailure == true)
        XCTAssertTrue(notices.contains { $0.text.contains("Daily 仅网关可达，偏慢") })
        XCTAssertEqual(notices.filter { $0.kind == .challenge }.map(\.text), ["Claude 网页探测遇到人机验证（curl / WebKit）"])
        XCTAssertEqual(en.channelNotices(tableRep).first { $0.kind == .challenge }?.text, "Claude Web probe challenged (curl / WebKit)")

        // curl 连续 3 次而 Safari 仅 1 次时，不得把 3 次误归因到 Safari
        let now = Date()
        let streakHistory: [HistorySnapshot] = (0..<3).map { idx in
            var samples = [EndpointSample(endpointID: "claude_web", serviceIDs: ["claude"], clientMode: "curl",
                                          layer: "L2", status: "warn", reasonCode: "WEB_CHALLENGE", httpStatus: 403,
                                          latencyMs: nil, timing: nil, speedMetric: nil, coldMs: nil, warmMs: nil)]
            if idx == 0 {
                samples.append(EndpointSample(endpointID: "claude_web_safari", serviceIDs: ["claude"], clientMode: "webkit",
                                              layer: "L2", status: "warn", reasonCode: "WEB_CHALLENGE", httpStatus: 403,
                                              latencyMs: nil, timing: nil, speedMetric: nil, coldMs: nil, warmMs: nil))
            }
            return HistorySnapshot(timestamp: now.addingTimeInterval(Double(-idx * 60)), ipv4: "45.192.201.215",
                                   asn: "AS401615", country: "JP", score: nil, verdict: "WARN", scoringVersion: "3.1",
                                   proxyMode: "system/TUN", proxyIdentity: "", endpointSamples: samples,
                                   addressVerified: true, locationVerified: true)
        }
        let streakStats = try XCTUnwrap(HistoryStatistics(streakHistory, targets: ["claude"], now: now))
        let split = zh.channelNotices(tableRep, history: streakStats)
        XCTAssertEqual(split.first { $0.kind == .challenge }?.text, "Claude 网页探测遇到人机验证（curl 连续 3 次 / WebKit）")
        let equal = try XCTUnwrap(HistoryStatistics([streakHistory[0], streakHistory[0]], targets: ["claude"], now: now))
        let same = zh.channelNotices(tableRep, history: equal)
        XCTAssertEqual(same.first { $0.kind == .challenge }?.text, "Claude 网页连续 2 次探测遇到人机验证（curl / WebKit）")

        let claudeRow = zh.serviceTableRow(try XCTUnwrap(tableRep.targetServices.first { $0.id == "claude" }), in: tableRep)
        XCTAssertEqual(claudeRow.scopeLabel, "接口可达")
        XCTAssertEqual(claudeRow.scopeTone, "pass")
        XCTAssertTrue(claudeRow.tooltip.contains("Web 质询"))
        XCTAssertEqual(claudeRow.newConnText, "988ms")
        XCTAssertEqual(claudeRow.newConnTone, "warn")
        XCTAssertEqual(claudeRow.reusedConnText, "145ms")
        XCTAssertEqual(claudeRow.reusedConnTone, "fast")

        // google_oauth 是 Gemini 与 Antigravity 共享入口；入口受阻不能改变网关的实测结果
        let geminiRow = zh.serviceTableRow(try XCTUnwrap(tableRep.targetServices.first { $0.id == "gemini" }), in: tableRep)
        XCTAssertEqual(geminiRow.scopeLabel, "仅网关可达")
        XCTAssertEqual(geminiRow.scopeTone, "gateway")
        XCTAssertTrue(geminiRow.tooltip.contains("Google 账号入口 受阻"))
        XCTAssertEqual(geminiRow.newConnText, "290ms")
        XCTAssertEqual(geminiRow.newConnTone, "fast")

        // Antigravity: Daily 偏慢与 OAuth 拒绝都保留在明细，主表保留「账号关联地区待核」
        let antiRow = zh.serviceTableRow(try XCTUnwrap(tableRep.targetServices.first { $0.id == "antigravity" }), in: tableRep)
        XCTAssertEqual(antiRow.scopeLabel, "仅网关可达")
        XCTAssertEqual(antiRow.scopeTone, "gateway")
        XCTAssertTrue(antiRow.tooltip.contains("Daily 仅网关可达，偏慢"))
        XCTAssertTrue(antiRow.tooltip.contains("Google 账号入口 受阻"))
        XCTAssertEqual(antiRow.regionNote, "账号关联地区待核")
        XCTAssertFalse(antiRow.regionNoteIsAlert)

        // Codex: 主 API 429 限流（apiStatus=warn, reached=false）必须显示橙色「接口限流」而非灰色「未确认」，并展示地区未列红标
        let codexRow = zh.serviceTableRow(try XCTUnwrap(tableRep.targetServices.first { $0.id == "codex" }), in: tableRep)
        XCTAssertEqual(codexRow.scopeLabel, "接口限流")
        XCTAssertEqual(codexRow.scopeTone, "warn")
        XCTAssertEqual(codexRow.regionNote, "地区未列入支持名单")
        XCTAssertTrue(codexRow.regionNoteIsAlert)

        // 干净网关与主 API 慢响应（SLOW_RESPONSE 不得误染为绿灯）
        var cleanRaw = tableRaw
        var cleanChecks = try XCTUnwrap(cleanRaw["checks"] as? [[String: Any]])
        cleanChecks.removeAll { ["google_oauth", "claude_api", "claude_web", "claude_web_safari"].contains($0["id"] as? String ?? "") }
        cleanChecks.append(contentsOf: [
            ["id": "google_oauth", "name": "Google OAuth", "layer": "L2", "status": "pass",
             "summary": "", "details": "", "meta": ["http_status": 200]],
            ["id": "claude_api", "name": "Claude API", "layer": "L1", "status": "warn",
             "reason_code": "SLOW_RESPONSE", "summary": "", "details": "", "latency_ms": 2800,
             "meta": ["http_status": 405]],
        ])
        cleanRaw["checks"] = cleanChecks
        var cleanServices = try XCTUnwrap(cleanRaw["services"] as? [[String: Any]])
        cleanServices[0]["status"] = "warn"
        cleanServices[0]["api_status"] = "warn"
        cleanServices[0]["expected_response"] = true
        cleanRaw["services"] = cleanServices
        let cleanRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: cleanRaw))

        let cleanGemini = zh.serviceTableRow(try XCTUnwrap(cleanRep.targetServices.first { $0.id == "gemini" }), in: cleanRep)
        XCTAssertEqual(cleanGemini.scopeLabel, "仅网关可达")
        XCTAssertEqual(cleanGemini.scopeTone, "gateway")

        let slowClaude = zh.serviceTableRow(try XCTUnwrap(cleanRep.targetServices.first { $0.id == "claude" }), in: cleanRep)
        XCTAssertEqual(slowClaude.scopeLabel, "接口可达 · 偏慢")
        XCTAssertEqual(slowClaude.scopeTone, "warn")

        // 覆盖 API_CHALLENGE(fail)、NETWORK_OFFLINE(unknown)、PROXY_AUTH_REQUIRED、browser-tls fail 质询、
        // Antigravity 双 warn 严重度排序（限流优先于偏慢）以及 WARM_PROBE_FAILED / WARM_NOT_REUSED
        var edgeRaw = try fields(report(ipv4: "192.0.2.50"))
        edgeRaw["verdict"] = "FAIL"
        var edgeChecks = try XCTUnwrap(edgeRaw["checks"] as? [[String: Any]])
        edgeChecks.removeAll { ["claude_api", "claude_web", "openai_api"].contains($0["id"] as? String ?? "") }
        edgeChecks.append(contentsOf: [
            ["id": "claude_api", "name": "Claude API", "layer": "L1", "status": "fail",
             "reason_code": "API_CHALLENGE", "summary": "", "details": "", "meta": ["http_status": 403]],
            ["id": "openai_api", "name": "OpenAI", "layer": "L1", "status": "warn",
             "reason_code": "NETWORK_OFFLINE", "summary": "", "details": "", "meta": ["error": "NETWORK_OFFLINE"]],
            ["id": "google_gemini_api", "name": "Gemini", "layer": "L1", "status": "warn",
             "reason_code": "PROXY_AUTH_REQUIRED", "summary": "", "details": "", "meta": ["http_status": 407]],
            ["id": "antigravity_api", "name": "Antigravity", "layer": "L1", "status": "pass",
             "summary": "", "details": "", "meta": ["http_status": 404]],
            ["id": "antigravity_daily", "name": "Daily", "layer": "L2", "status": "warn",
             "reason_code": "SLOW_RESPONSE", "summary": "", "details": "", "latency_ms": 3400],
            ["id": "google_oauth", "name": "OAuth", "layer": "L2", "status": "warn",
             "reason_code": "SERVICE_RATE_LIMITED", "summary": "", "details": "", "meta": ["http_status": 429]],
        ])
        edgeRaw["checks"] = edgeChecks
        var edgeServices = try XCTUnwrap(edgeRaw["services"] as? [[String: Any]])
        edgeServices[0]["status"] = "fail"
        edgeServices[0]["api_status"] = "fail"
        edgeServices[0]["speed"] = ["score": 80, "metric": "ttfb", "cold_ms": 420,
                                    "evidence_level": "partial", "reason_codes": ["WARM_PROBE_FAILED"], "cold_tier": "smooth"]
        edgeServices[1]["target"] = true
        edgeServices[1]["status"] = "unknown"
        edgeServices[1]["api_status"] = "unknown"
        edgeServices[1]["expected_response"] = false
        edgeServices[1]["speed"] = ["score": 80, "metric": "ttfb", "cold_ms": 510,
                                    "evidence_level": "partial", "reason_codes": ["WARM_NOT_REUSED"], "cold_tier": "smooth"]
        var gemProxySvc = edgeServices[1]
        gemProxySvc["id"] = "gemini"
        gemProxySvc["title"] = "Gemini"
        gemProxySvc["probe_scope"] = "gateway"
        var antiWarnSvc = edgeServices[0]
        antiWarnSvc["id"] = "antigravity"
        antiWarnSvc["title"] = "Antigravity"
        antiWarnSvc["status"] = "warn"
        antiWarnSvc["api_status"] = "pass"
        antiWarnSvc["probe_scope"] = "gateway"
        antiWarnSvc["expected_response"] = true
        edgeServices.append(contentsOf: [gemProxySvc, antiWarnSvc])
        edgeRaw["services"] = edgeServices
        let edgeRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: edgeRaw))

        let chalClaude = zh.serviceTableRow(try XCTUnwrap(edgeRep.targetServices.first { $0.id == "claude" }), in: edgeRep)
        XCTAssertEqual(chalClaude.scopeLabel, "接口质询")
        XCTAssertEqual(chalClaude.scopeTone, "fail")
        XCTAssertEqual(chalClaude.reusedConnText, "失败")
        XCTAssertEqual(chalClaude.reusedConnTone, "warn")

        let offlineCodex = zh.serviceTableRow(try XCTUnwrap(edgeRep.targetServices.first { $0.id == "codex" }), in: edgeRep)
        XCTAssertEqual(offlineCodex.scopeLabel, "本地离线")
        XCTAssertEqual(offlineCodex.scopeTone, "warn")
        XCTAssertEqual(offlineCodex.reusedConnText, "未复用")

        let authGemini = zh.serviceTableRow(try XCTUnwrap(edgeRep.targetServices.first { $0.id == "gemini" }), in: edgeRep)
        XCTAssertEqual(authGemini.scopeLabel, "需代理认证")
        XCTAssertEqual(authGemini.scopeTone, "warn")

        let warnAnti = zh.serviceTableRow(try XCTUnwrap(edgeRep.targetServices.first { $0.id == "antigravity" }), in: edgeRep)
        XCTAssertEqual(warnAnti.scopeLabel, "仅网关可达")
        XCTAssertEqual(warnAnti.scopeTone, "gateway")
        XCTAssertTrue(warnAnti.tooltip.contains("Google 账号入口 限流"))

        // 离线空 IPv4 不得误报 IPv4 地区待核；未知首库应回退次库网络属性
        var emptyIPRaw = try fields(report(ipv4: ""))
        emptyIPRaw["reason_codes"] = ["EGRESS_UNVERIFIED"]
        emptyIPRaw["ip_type"] = ""
        emptyIPRaw["risk"] = [
            "level": "unknown", "observation": "unknown", "evidence_level": "none",
            "providers_total": 3, "reason_codes": ["EGRESS_UNVERIFIED"],
            "network_types": ["abuseipdb": "future_unknown_type", "ipqs": "datacenter"],
        ]
        let emptyIPRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: emptyIPRaw))
        XCTAssertNil(zh.egressStatusHint(emptyIPRep))
        XCTAssertEqual(zh.networkTypePresentation(emptyIPRep).label, "机房特征")

        // 网页 5xx、Daily 偏慢及 browser-tls 质询不覆盖主接口状态
        var prioRaw = cleanRaw
        prioRaw["verdict"] = "WARN"
        var prioChecks = try XCTUnwrap(prioRaw["checks"] as? [[String: Any]])
        prioChecks.removeAll { ["google_oauth", "claude_web", "claude_web_safari", "openai_api", "openai_web"].contains($0["id"] as? String ?? "") }
        prioChecks.append(contentsOf: [
            ["id": "google_oauth", "name": "Google OAuth", "layer": "L2", "status": "warn",
             "reason_code": "SERVICE_UNAVAILABLE", "summary": "", "details": "", "meta": ["http_status": 503]],
            ["id": "claude_web", "name": "Claude Web", "layer": "L2", "status": "warn",
             "reason_code": "SERVICE_UNAVAILABLE", "summary": "", "details": "", "meta": ["http_status": 503]],
            ["id": "openai_api", "name": "OpenAI", "layer": "L1", "status": "pass",
             "summary": "", "details": "", "meta": ["http_status": 401]],
            ["id": "openai_web", "name": "ChatGPT Web", "layer": "L2", "status": "fail",
             "reason_code": "WEB_CHALLENGE", "client_mode": "browser-tls", "summary": "", "details": "", "meta": ["http_status": 403]],
        ])
        prioRaw["checks"] = prioChecks
        var prioServices = try XCTUnwrap(prioRaw["services"] as? [[String: Any]])
        if let idx = prioServices.firstIndex(where: { ($0["id"] as? String) == "codex" }) {
            prioServices[idx]["status"] = "fail"
            prioServices[idx]["api_status"] = "pass"
            prioServices[idx]["expected_response"] = true
        }
        prioRaw["services"] = prioServices
        let prioRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: prioRaw))

        let anti5xxRow = zh.serviceTableRow(try XCTUnwrap(prioRep.targetServices.first { $0.id == "antigravity" }), in: prioRep)
        XCTAssertEqual(anti5xxRow.scopeLabel, "仅网关可达")
        XCTAssertEqual(anti5xxRow.scopeTone, "gateway")
        XCTAssertTrue(anti5xxRow.tooltip.contains("Google 账号入口 服务异常"))

        let claude5xxRow = zh.serviceTableRow(try XCTUnwrap(prioRep.targetServices.first { $0.id == "claude" }), in: prioRep)
        XCTAssertEqual(claude5xxRow.scopeLabel, "接口可达 · 偏慢")
        XCTAssertEqual(claude5xxRow.scopeTone, "warn")
        XCTAssertTrue(claude5xxRow.tooltip.contains("Web 服务异常"))

        let codexFailChalRow = zh.serviceTableRow(try XCTUnwrap(prioRep.targetServices.first { $0.id == "codex" }), in: prioRep)
        XCTAssertEqual(codexFailChalRow.scopeLabel, "接口可达")
        XCTAssertEqual(codexFailChalRow.scopeTone, "pass")
        XCTAssertTrue(codexFailChalRow.tooltip.contains("Web 质询"))
    }

    func testHeaderWarningSummaryPrioritizesSpecificReasons() throws {
        let zh = L10n(en: false), en = L10n(en: true)
        let passRep = try report(verdict: "PASS")
        XCTAssertNil(zh.headerWarningSummary(passRep))
        let failRep = try report(api: "fail", verdict: "FAIL")
        XCTAssertNil(zh.headerWarningSummary(failRep))

        var warnRep = try report(verdict: "WARN")
        warnRep.reasonCodes = ["SLOW_RESPONSE", "WEB_CHALLENGE", "REGION_UNKNOWN", "PROXY_ROUTE_EXCEPTION"]
        warnRep.risk = IPRisk(level: "elevated", score: nil, evidenceLevel: "partial",
                              reasonCodes: ["HOSTING_NETWORK"], providersTotal: 3,
                              observation: "no_alert", networkTypes: nil, sharing: "unknown")
        let zhWarn = try XCTUnwrap(zh.headerWarningSummary(warnRep))
        XCTAssertEqual(zhWarn.short, "代理分流待核")
        XCTAssertTrue(zhWarn.detail.contains("代理分流待核 · 触发质询 · IP 轻度风险 · 响应偏慢"))
        XCTAssertFalse(zhWarn.detail.contains("地区待核"))
        let enWarn = try XCTUnwrap(en.headerWarningSummary(warnRep))
        XCTAssertEqual(enWarn.short, "Proxy bypass")
        XCTAssertTrue(enWarn.detail.contains("Challenged"))

        var regionWarn = warnRep
        regionWarn.reasonCodes = ["SLOW_RESPONSE", "REGION_UNSUPPORTED"]
        XCTAssertEqual(zh.headerWarningSummary(regionWarn)?.short, "地区受限")
        XCTAssertEqual(en.headerWarningSummary(regionWarn)?.short, "Region unlisted")

        var transportWarn = try report(verdict: "WARN")
        transportWarn.reasonCodes = ["WEB_TIMEOUT"]
        XCTAssertEqual(zh.headerWarningSummary(transportWarn)?.short, "入口连接失败")
        XCTAssertEqual(en.headerWarningSummary(transportWarn)?.short, "Entry network error")
        XCTAssertTrue(zh.headerWarningSummary(transportWarn)?.detail.contains("入口连接失败 · 风险库不全") == true)

        var fallbackRaw = try fields(report(verdict: "WARN"))
        fallbackRaw["coverage"] = ["core_passed": 4, "core_total": 4, "ipv6_verified": true,
                                   "reputation_configured": 3, "reputation_succeeded": 3]
        fallbackRaw["reason_codes"] = ["RECOMPUTE_UNAVAILABLE"]
        let fallbackWarn = try JSONDecoder().decode(PurityReport.self,
                                                    from: JSONSerialization.data(withJSONObject: fallbackRaw))
        XCTAssertEqual(zh.headerWarningSummary(fallbackWarn)?.short, "本地保守合并")
        XCTAssertEqual(en.headerWarningSummary(fallbackWarn)?.short, "Local fallback")
    }

    func testFirstPrinciplesPresentationShowsConflictSourcesReusedSpeedAndCompactMenuBar() throws {
        let zh = L10n(en: false), en = L10n(en: true)

        // 1. 出口冲突直接列出冲突来源与 IP，且菜单栏不误报国家码，稳定性说明未入库原因
        var conflictRaw = try fields(report(ipv4: "13.208.78.90", verdict: "WARN"))
        conflictRaw["reason_codes"] = ["IP_SOURCE_MISMATCH"]
        var conflictChecks = try XCTUnwrap(conflictRaw["checks"] as? [[String: Any]])
        conflictChecks[0]["reason_code"] = "IP_SOURCE_MISMATCH"
        conflictChecks[0]["meta"] = [
            "country_trusted": false, "ip_trusted": false, "source_conflict": true,
            "egress_state": "address_conflict",
            "ip_sources": [
                ["source": "ipinfo.io", "ipv4": "13.208.78.90", "country": "JP", "probe_route": "default"],
                ["source": "ip-api.com", "ipv4": "203.0.113.5", "country": "CN", "probe_route": "default"],
            ],
        ]
        conflictRaw["checks"] = conflictChecks
        let conflictRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: conflictRaw))
        let conflictHint = try XCTUnwrap(zh.egressStatusHint(conflictRep))
        XCTAssertTrue(conflictHint.isConflict)
        XCTAssertEqual(conflictHint.label, "出口冲突 · ipinfo.io 13.208.78.90 (JP) ≠ ip-api.com 203.0.113.5 (CN)")
        XCTAssertTrue(en.egressStatusHint(conflictRep)?.label.contains("Egress conflict · ipinfo.io 13.208.78.90 (JP) ≠ ip-api.com 203.0.113.5 (CN)") == true)
        XCTAssertEqual(zh.menuBarStatusText(conflictRep), "1/1")
        XCTAssertEqual(zh.stabilitySummary(nil, report: conflictRep), "出口冲突，未计入稳定性统计")

        // 2. 地区标注分歧有 ip_sources 时直接展示分歧来源
        var geoSrcRaw = try fields(report(ipv4: "192.0.2.10", verdict: "WARN"))
        geoSrcRaw["reason_codes"] = ["GEO_DISAGREEMENT"]
        var geoSrcChecks = try XCTUnwrap(geoSrcRaw["checks"] as? [[String: Any]])
        geoSrcChecks[0]["reason_code"] = "GEO_DISAGREEMENT"
        geoSrcChecks[0]["meta"] = [
            "country_trusted": true, "ip_trusted": true, "source_conflict": true,
            "egress_state": "geo_disagreement",
            "ip_sources": [
                ["source": "ipinfo.io", "ipv4": "192.0.2.10", "country": "JP"],
                ["source": "ip-api.com", "ipv4": "192.0.2.10", "country": "US"],
            ],
        ]
        geoSrcRaw["checks"] = geoSrcChecks
        let geoSrcRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: geoSrcRaw))
        XCTAssertEqual(zh.egressStatusHint(geoSrcRep)?.label, "地区标注分歧 · ipinfo.io JP ≠ ip-api.com US")
        XCTAssertEqual(zh.menuBarStatusText(geoSrcRep), "1/1")

        // 3. 复用连接全部流畅但单个冷连卡顿时，网速主档位以复用为准（流畅，而非卡顿）
        var speedRaw = try fields(report(ipv4: "13.208.78.90", verdict: "WARN"))
        speedRaw["services"] = [
            [
                "id": "codex", "title": "Codex", "target": true, "status": "pass", "api_status": "pass",
                "probe_scope": "api", "expected_response": true, "layer": "L1", "latency_ms": 1160,
                "detail": "", "detail_codes": [], "reason_codes": [], "evidence_level": "full",
                "region_policy": ["basis": "egress", "source": "https://example.invalid", "checked_at": "2026-12-30", "status": "supported"],
                "advice": "reachable",
                "speed": ["score": 78, "metric": "ttfb", "cold_ms": 1160, "warm_ms": 314,
                          "cold_tier": "slow", "warm_tier": "smooth", "reason_codes": [], "evidence_level": "full"],
            ],
            [
                "id": "antigravity", "title": "Antigravity", "target": true, "status": "warn", "api_status": "pass",
                "probe_scope": "gateway", "expected_response": true, "layer": "L1", "latency_ms": 2263,
                "detail": "", "detail_codes": [], "reason_codes": ["SLOW_RESPONSE"], "evidence_level": "full",
                "region_policy": ["basis": "account", "source": "https://example.invalid", "checked_at": "2026-12-30", "status": "unknown"],
                "advice": "caution",
                "speed": ["score": 55, "metric": "ttfb", "cold_ms": 2263, "warm_ms": 194,
                          "cold_tier": "sluggish", "warm_tier": "fast", "reason_codes": [], "evidence_level": "full"],
            ],
        ]
        var speedChecks = try XCTUnwrap(speedRaw["checks"] as? [[String: Any]])
        speedChecks.append([
            "id": "antigravity_api", "name": "Antigravity", "summary": "", "details": "", "status": "pass",
            "layer": "L1", "client_mode": "curl", "meta": ["http_status": 404],
        ])
        speedRaw["checks"] = speedChecks
        let speedRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: speedRaw))
        let group = try XCTUnwrap(zh.timingGroups(speedRep).first)
        XCTAssertNil(group.scope)
        XCTAssertEqual(group.displayTier, .smooth)
        XCTAssertEqual(group.summary, "首字节 · 复用 194–314ms · 新建 1160–2263ms")
        XCTAssertEqual(zh.menuBarStatusText(speedRep), "JP")

        // 4. 目标未全部可达时，菜单栏显示可达计数而非国家码
        let failedRep = try report(api: "fail", verdict: "FAIL")
        XCTAssertEqual(zh.menuBarStatusText(failedRep), "0/1")

        // 5. 出口冲突下 Antigravity 仍保留「账号关联地区待核」；ipSources 单源绕过亦会阻止国家码并展示 probeRoute
        var antiConflictRaw = speedRaw
        antiConflictRaw["reason_codes"] = ["IP_SOURCE_MISMATCH"]
        var antiChecks = try XCTUnwrap(antiConflictRaw["checks"] as? [[String: Any]])
        antiChecks[0]["reason_code"] = "IP_SOURCE_MISMATCH"
        antiChecks[0]["meta"] = [
            "country_trusted": false, "ip_trusted": false, "source_conflict": true,
            "egress_state": "address_conflict",
            "ip_sources": [
                ["source": "ipinfo.io", "ipv4": "13.208.78.90", "country": "JP", "probe_route": "system_bypass"],
                ["source": "ip-api.com", "ipv4": "203.0.113.5", "country": "CN", "probe_route": "system_proxy"],
            ],
        ]
        antiConflictRaw["checks"] = antiChecks
        let antiConflictRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: antiConflictRaw))
        let antiRow = zh.serviceTableRow(try XCTUnwrap(antiConflictRep.targetServices.first { $0.id == "antigravity" }),
                                         in: antiConflictRep)
        XCTAssertEqual(antiRow.regionNote, "账号关联地区待核")
        XCTAssertEqual(zh.ipSourceEvidenceLine(IPSource(source: "ipinfo.io", ipv4: "13.208.78.90", country: "JP", probeRoute: "system_bypass")),
                       "ipinfo.io 13.208.78.90 (JP) · 绕过系统代理")
        XCTAssertEqual(en.ipSourceEvidenceLine(IPSource(source: "ipinfo.io", ipv4: "13.208.78.90", country: "JP", probeRoute: "system_bypass")),
                       "ipinfo.io 13.208.78.90 (JP) · Bypassed macOS proxy")

        var bypassOnlyRaw = speedRaw
        var bypassChecks = try XCTUnwrap(bypassOnlyRaw["checks"] as? [[String: Any]])
        bypassChecks[0]["meta"] = [
            "country_trusted": true, "ip_trusted": true, "source_conflict": false,
            "egress_state": "verified",
            "ip_sources": [
                ["source": "ipinfo.io", "ipv4": "13.208.78.90", "country": "JP", "probe_route": "system_bypass"],
            ],
        ]
        bypassOnlyRaw["checks"] = bypassChecks
        let bypassOnlyRep = try CheckerService.decodeReport(JSONSerialization.data(withJSONObject: bypassOnlyRaw))
        XCTAssertEqual(zh.menuBarStatusText(bypassOnlyRep), "2/2")
    }

    @MainActor
    func testClientInventoryDetectsInstalledCLIsDesktopAppsAndFallsBackCleanly() async throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let stub = root.appendingPathComponent("src/ip_purity_check")
        try manager.createDirectory(at: stub, withIntermediateDirectories: true)
        defer { try? manager.removeItem(at: root) }
        try Data().write(to: stub.appendingPathComponent("__init__.py"))
        try """
            import json, sys, os
            assert sys.argv[1:] == ["--detect-clients", "--json"], sys.argv[1:]
            assert "ABUSEIPDB_API_KEY" not in os.environ
            print(json.dumps({
                "clients": {
                    "codex": {"cli_installed": False, "cli_command": "codex", "cli_source": None,
                              "desktop_apps": ["ChatGPT.app", "Codex.app"], "verifiable": False},
                    "claude": {"cli_installed": True, "cli_command": "claude", "cli_source": "local-bin",
                               "desktop_apps": ["Claude.app"], "verifiable": True},
                    "gemini": {"cli_installed": False, "cli_command": "gemini", "cli_source": None,
                               "desktop_apps": [], "verifiable": False},
                    "antigravity": {"cli_installed": True, "cli_command": "agy", "cli_source": "nvm",
                                    "desktop_apps": [], "verifiable": True}
                }
            }))
            """.write(to: stub.appendingPathComponent("__main__.py"), atomically: true, encoding: .utf8)

        let inventory = try CheckerService.detectInstalledClients(repoPath: root.path)
        XCTAssertEqual(inventory.verifiableClients, [.claude, .antigravity])
        XCTAssertEqual(inventory.desktopOnlyClients.map(\.client), [.codex])
        XCTAssertEqual(inventory.desktopOnlyClients.first?.apps, ["ChatGPT.app", "Codex.app"])
        XCTAssertEqual(inventory.missingClients, [.gemini])
        XCTAssertEqual(inventory.sourceLabel(for: .claude, en: false), "~/.local/bin")
        XCTAssertEqual(inventory.sourceLabel(for: .antigravity, en: true), "nvm")
        XCTAssertEqual(inventory.desktopApps(for: .claude), ["Claude.app"])

        let service = CheckerService(credentials: StoredCredentials())
        await service.scanInstalledClients(using: { _ in inventory })
        XCTAssertEqual(service.clientInventory, inventory)
        XCTAssertFalse(service.clientScanFallback)
        await service.scanInstalledClients(using: { _ in throw CheckerService.CLIExecutionError.incompatibleReport })
        XCTAssertNil(service.clientInventory)
        XCTAssertTrue(service.clientScanFallback)

        // 取消不应触发 fallback 提示；扫描中修改 repoPath 并重扫须自动补跑最新配置
        await service.scanInstalledClients(using: { _ in inventory })
        XCTAssertFalse(service.clientScanFallback)
        await service.scanInstalledClients(using: { _ in throw CancellationError() })
        XCTAssertFalse(service.clientScanFallback)
        XCTAssertEqual(service.clientInventory, inventory)

        let originalRepoPath = service.repoPath
        defer {
            service.repoPath = originalRepoPath
            _ = service.saveCredentials(save: { _ in errSecSuccess })
        }
        service.repoPath = "/repoA"
        XCTAssertTrue(service.saveCredentials(save: { _ in errSecSuccess }))
        var seenRepos: [String] = []
        await service.scanInstalledClients(using: { repo in
            seenRepos.append(repo)
            if seenRepos.count == 1 {
                XCTAssertTrue(service.isScanningClients)
                service.repoPath = "/repoB"
                XCTAssertTrue(service.saveCredentials(save: { _ in errSecSuccess }))
                await service.scanInstalledClients(using: { _ in XCTFail("re-entrant call must coalesce"); return inventory })
                return ClientInventory(clients: [:])
            }
            return inventory
        })
        XCTAssertEqual(seenRepos, ["/repoA", "/repoB"])
        XCTAssertFalse(service.isScanningClients)
        XCTAssertFalse(service.clientScanFallback)
        XCTAssertEqual(service.clientInventory, inventory)
    }

    func testClientFailureReasonsWarningPriorityChannelDetailsAndExpandedRowPolish() throws {
        let zh = L10n(en: false), en = L10n(en: true)

        // 1. ClientCheck.reason localization + usageLabel + VerificationPlan validation
        var rep = try report(verdict: "WARN")
        rep.services = ["codex", "claude", "gemini", "antigravity"].map { id in
            ServiceReport(
                id: id, title: id.capitalized, status: "pass", layer: "L1", latencyMs: 210,
                reasonCodes: [], detail: "", detailCodes: [], target: true,
                apiStatus: "pass", evidenceLevel: "full",
                regionPolicy: RegionPolicy(status: "supported", source: "https://example.invalid/regions",
                                           checkedAt: "2026-12-30", basis: id == "antigravity" ? "account" : "egress"),
                advice: "reachable",
                speed: ServiceSpeed(score: 95, metric: "ttfb", coldMs: 688, warmMs: 256,
                                    evidenceLevel: "full", reasonCodes: [])
            )
        }
        rep.clientChecks = [
            "codex": ClientCheck(status: "verified", elapsedMs: 1200),
            "claude": ClientCheck(status: "verified", elapsedMs: 900),
            "antigravity": ClientCheck(status: "failed", elapsedMs: 411, reason: "invalid_flag"),
        ]
        rep.usage = ["agent": UsageAdvice(code: "client", targets: ["antigravity"])]
        rep.reasonCodes = ["WEB_CHALLENGE", "CLIENT_CHECK_UNVERIFIED"]
        XCTAssertTrue(zh.clientResult(rep.clientChecks!["antigravity"]!).contains("参数不兼容"))
        XCTAssertTrue(en.clientResult(rep.clientChecks!["antigravity"]!).contains("Incompatible CLI flag"))
        XCTAssertTrue(zh.usageLabel("agent", in: rep)?.contains("参数不兼容") == true)
        XCTAssertTrue(en.usageLabel("agent", in: rep)?.contains("flags incompatible") == true)

        let plan = VerificationPlan([.codex, .claude, .antigravity])
        XCTAssertTrue(plan.accepts(rep))
        var badReason = rep
        badReason.clientChecks?["antigravity"]?.reason = "raw stderr"
        XCTAssertFalse(plan.accepts(badReason))
        var nonFailedReason = rep
        nonFailedReason.clientChecks?["codex"]?.reason = "invalid_flag"
        XCTAssertFalse(plan.accepts(nonFailedReason))

        // 2. clientScope distinguishes uninstalled vs untested when inventory is known
        let inv = ClientInventory(clients: [
            "codex": InstalledClientInfo(cliInstalled: true, cliCommand: "codex", cliSource: "homebrew", desktopApps: [], verifiable: true),
            "claude": InstalledClientInfo(cliInstalled: true, cliCommand: "claude", cliSource: "homebrew", desktopApps: [], verifiable: true),
            "gemini": InstalledClientInfo(cliInstalled: false, cliCommand: "gemini", cliSource: nil, desktopApps: [], verifiable: false),
            "antigravity": InstalledClientInfo(cliInstalled: true, cliCommand: "agy", cliSource: "homebrew", desktopApps: [], verifiable: true),
        ])
        XCTAssertTrue(zh.clientScope(rep, inventory: inv).contains("Gemini 未安装"))
        XCTAssertTrue(en.clientScope(rep, inventory: inv).contains("Gemini not installed"))
        XCTAssertTrue(zh.clientScope(rep, inventory: nil).contains("其余 1 项未测"))
        let desktopOnlyInv = ClientInventory(clients: [
            "codex": InstalledClientInfo(cliInstalled: true, cliCommand: "codex", cliSource: "homebrew", desktopApps: [], verifiable: true),
            "claude": InstalledClientInfo(cliInstalled: true, cliCommand: "claude", cliSource: "homebrew", desktopApps: [], verifiable: true),
            "gemini": InstalledClientInfo(cliInstalled: false, cliCommand: "gemini", cliSource: nil, desktopApps: ["Gemini.app"], verifiable: false),
            "antigravity": InstalledClientInfo(cliInstalled: true, cliCommand: "agy", cliSource: "homebrew", desktopApps: [], verifiable: true),
        ])
        XCTAssertTrue(zh.clientScope(rep, inventory: desktopOnlyInv).contains("Gemini 无 CLI"))
        XCTAssertTrue(en.clientScope(rep, inventory: desktopOnlyInv).contains("Gemini has no CLI"))
        XCTAssertFalse(zh.clientScope(rep, inventory: desktopOnlyInv).contains("Gemini 未安装"))

        // 3. headerWarningSummary ranks client failure & reputation alert above web challenge
        XCTAssertEqual(zh.headerWarningSummary(rep)?.short, "客户端未通过")
        XCTAssertEqual(en.headerWarningSummary(rep)?.short, "Client failed")
        var riskAlert = try report(verdict: "WARN")
        riskAlert.reasonCodes = ["WEB_CHALLENGE"]
        riskAlert.risk = IPRisk(level: "elevated", score: 50, evidenceLevel: "partial",
                                reasonCodes: ["HOSTING_NETWORK"], providersTotal: 3,
                                observation: "warning", networkTypes: nil, sharing: "unknown")
        XCTAssertEqual(zh.headerWarningSummary(riskAlert)?.short, "风险库告警")
        XCTAssertEqual(en.headerWarningSummary(riskAlert)?.short, "Reputation alert")

        // 4. channelLabel surfaces HTTP status / truncation / partial response instead of bare warning
        let metaWithHTTP = try JSONDecoder().decode(CheckMeta.self, from: Data(#"{"http_status":302}"#.utf8))
        let oauthWarn = CheckItem(checkId: "google_oauth", name: "Google OAuth", status: "warn",
                                  summary: "", details: "", reasonCode: "PROBE_ERROR", layer: "L1", meta: metaWithHTTP)
        XCTAssertEqual(zh.channelLabel("Google 账号入口", status: "warn", item: oauthWarn), "Google 账号入口 响应异常（HTTP 302）")
        XCTAssertEqual(en.channelLabel("Google sign-in", status: "warn", item: oauthWarn), "Google sign-in response error (HTTP 302)")
        let truncated = CheckItem(checkId: "google_oauth", name: "Google OAuth", status: "warn",
                                  summary: "", details: "", reasonCode: "PROBE_ERROR", layer: "detector",
                                  meta: try JSONDecoder().decode(CheckMeta.self, from: Data(#"{"incomplete_response":true}"#.utf8)))
        XCTAssertEqual(zh.channelLabel("Google 账号入口", status: "warn", item: truncated), "Google 账号入口 响应超出限制")

        // 5. Expanded row uses 新建/复用 terminology, drops duplicate ms, and exposes https link
        let codex = try XCTUnwrap(rep.targetServices.first { $0.id == "codex" })
        let row = zh.serviceTableRow(codex, in: rep)
        XCTAssertFalse(row.detailText.contains("冷 "))
        XCTAssertFalse(row.detailText.contains("热 "))
        XCTAssertFalse(row.tooltip.contains("冷 "))
        XCTAssertFalse(row.tooltip.contains("热 "))
        XCTAssertEqual(row.policySourceURL?.scheme, "https")
    }
}
