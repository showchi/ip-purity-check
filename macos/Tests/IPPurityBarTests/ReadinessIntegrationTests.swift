import XCTest
@testable import IPPurityBar

/// 只使用 Python 测试中合成的网络响应。将真实 CLI 的 JSON 经过 Swift Safari 补测后离线重算。
final class ReadinessIntegrationTests: XCTestCase {
    func testGatewayBadgeIsLimitedToSuccessfulGatewayProbes() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, observe
            from dataclasses import asdict
            import json
            reports = [history_sample(), observe(responses_override={"google_oauth": (451, 600, None, None)}),
                       observe(responses_override={"google_gemini_api": (403, 600, None, None)})]
            print(json.dumps([asdict(r) for r in reports]))
            """])
        let reports = try JSONDecoder().decode([PurityReport].self, from: data)
        let zh = L10n(en: false), en = L10n(en: true)
        let badges = reports[0].targetServices.compactMap { zh.gatewayBadge($0) }
        XCTAssertEqual(badges, ["仅网关", "仅网关"])
        XCTAssertEqual(reports[0].targetServices.compactMap { en.gatewayBadge($0) }, ["Gateway only", "Gateway only"])
        XCTAssertTrue(reports[1].targetServices.compactMap { zh.gatewayBadge($0) }.isEmpty)
        let failed = try XCTUnwrap(reports[2].targetServices.first { $0.id == "gemini" })
        XCTAssertEqual(failed.status, "fail")
        XCTAssertNil(en.gatewayBadge(failed))
        XCTAssertEqual(reports[0].probeSummary, "4/4")
    }

    func testFullDatabaseCoverageDoesNotResolveEgressConflict() throws {
        let report = try CheckerService.decodeReport(runPython(["-c", """
            from test_v31 import observe
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(observe(address="192.0.2.18"))))
            """]))
        let risk = try XCTUnwrap(report.risk), coverage = try XCTUnwrap(report.coverage)
        let zh = L10n(en: false)
        XCTAssertTrue(zh.riskObservation(risk).contains("出口归属待核"))
        XCTAssertFalse(zh.riskObservation(risk).contains("暂未发现明显风险"))
        XCTAssertEqual(zh.riskCoverage(risk, coverage: coverage), "证据完整度 部分 · 风险库 3/3")
    }

    @MainActor
    func testPartialRiskAndCurrentChallengeStreakAgreeWithTerminal() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        let zh = L10n(en: false), en = L10n(en: true)
        let data = try runPython(["-c", """
            from test_v31 import history_sample
            from dataclasses import asdict
            import json
            print(json.dumps([asdict(history_sample(i)) for i in range(3)]))
            """])
        let runs = try JSONDecoder().decode([PurityReport].self, from: data)
        for report in runs {
            await service.runChecks(using: { _ in report }, persist: { _ in })
        }
        let report = try XCTUnwrap(service.report)
        let risk = try XCTUnwrap(report.risk), coverage = try XCTUnwrap(report.coverage)
        XCTAssertEqual(risk.level, "unknown")
        XCTAssertEqual(zh.riskObservation(risk), "暂未发现明显风险")
        XCTAssertEqual(zh.riskCoverage(risk, coverage: coverage, checks: report.primaryChecks), "证据完整度 部分（2/3） · 缓存 2 项")
        XCTAssertTrue(en.riskCoverage(risk, coverage: coverage, checks: report.primaryChecks).contains("Partial (2/3)"))
        XCTAssertFalse(zh.riskCoverage(risk, coverage: coverage, checks: runs[0].primaryChecks).contains("缓存"))
        XCTAssertTrue(zh.riskFacts(report).contains("IPQS 额度不足"))
        XCTAssertTrue(zh.networkContext(report).contains("共享程度未知"))
        XCTAssertTrue(zh.networkContext(report).contains("IPv6 未验证"))
        let stats = try XCTUnwrap(HistoryStatistics(service.history, targets: Set(report.targetServices.map(\.id))))
        XCTAssertEqual(stats.means.first?.pairs, 12)
        let phrase = "Claude Web 连续 3 次 curl 探测触发质询"
        XCTAssertTrue(zh.usageLabel("browser", in: report, history: stats)?.contains(phrase) == true)
        let prompt = "请优先确认日常浏览器是否也反复要求验证"
        XCTAssertTrue(zh.usageLabel("browser", in: report, history: stats)?.contains(prompt) == true)
        XCTAssertTrue(en.usageLabel("browser", in: report, history: stats)?.contains("3 times in a row") == true)
        XCTAssertTrue(en.usageLabel("browser", in: report, history: stats)?.contains("repeated verification prompts") == true)
        let notes = zh.readinessNotes(report, history: stats).joined()
        XCTAssertTrue(notes.contains(phrase))
        XCTAssertTrue(notes.contains(prompt))
        XCTAssertTrue(notes.contains("验证频率"))
        XCTAssertFalse(notes.contains("单次探测"))
        XCTAssertFalse(zh.usageLabel("browser", in: report)?.contains("连续") == true)
        XCTAssertFalse(zh.usageLabel("browser", in: report)?.contains("反复要求验证") == true)

        let probe = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 0,
                                         reasonCode: "WEB_CHALLENGE", httpStatus: 403, safariState: "challenge")
        let merged = CheckerService.applyingClaudeProbe(probe, to: report, l10n: zh)
        let browser = try XCTUnwrap(zh.usageLabel("browser", in: merged, history: stats))
        XCTAssertTrue(browser.contains(phrase))
        XCTAssertTrue(browser.contains("Claude Web（webkit）触发质询"))
        XCTAssertFalse(browser.contains("连续 3 次 webkit"))
    }

    @MainActor
    func testSafariResponseFlagsAndRegionEvidenceSurviveFallbackAndRecompute() async throws {
        let report = try CheckerService.decodeReport(runPython(["-c", """
            from test_v31 import history_sample
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(history_sample(challenge=False))))
            """]))
        let accountFailure = #"{"error":{"code":"unsupported_country"}}"#
        for (code, body, issue, restricted) in [
            (404, "Page", "PROBE_ERROR", false), (403, "Access denied", "WEB_ACCESS_DENIED", false),
            (429, "Slow down", "SERVICE_RATE_LIMITED", false), (503, "Down", "SERVICE_UNAVAILABLE", false),
            (403, accountFailure, "WEB_ACCESS_DENIED", true), (200, accountFailure, "WEB_ACCESS_DENIED", true)
        ] {
            let response = HTTPURLResponse(url: URL(string: "https://claude.ai/")!, statusCode: code,
                                           httpVersion: nil, headerFields: nil)
            let probe = ClaudeWebProbe.classifyPage(response, title: "", text: body, ms: 100)
            let merged = CheckerService.applyingClaudeProbe(probe, to: report, l10n: L10n(en: false))
            let item = try XCTUnwrap(merged.primaryChecks.first { $0.checkId == "claude_web_safari" })
            XCTAssertEqual(item.meta?.unexpectedStatus == true, code == 404)
            XCTAssertEqual(item.meta?.regionDenied == true, restricted)
            XCTAssertEqual(merged.usage?["account"]?.code, restricted ? "restricted" : "observe")
            let output = try runPython(["-m", "ip_purity_check", "--recompute"], input: JSONEncoder().encode(merged))
            let replay = try CheckerService.decodeReport(output, recomputing: merged)
            XCTAssertEqual(replay.usage, merged.usage)
            let service = CheckerService(credentials: StoredCredentials())
            await service.runChecks(using: { _ in replay }, persist: { _ in })
            let stats = try XCTUnwrap(HistoryStatistics(service.history, targets: ["claude"]))
            XCTAssertEqual(stats.responses, 3)
            XCTAssertEqual(stats.anomalies.first?.responseErrors, [issue: 1])
        }
    }

    @MainActor
    func testTwoRunHistoryAndScenarioAdviceMatchCLI() async throws {
        let service = CheckerService(credentials: StoredCredentials())
        let zh = L10n(en: false), en = L10n(en: true)
        for index in 0...1 {
            let data = try runPython(["-c", """
                from test_v31 import history_sample
                from dataclasses import asdict
                import json
                print(json.dumps(asdict(history_sample(\(index)))))
                """])
            let report = try CheckerService.decodeReport(data)
            XCTAssertEqual(report.usage?["browser"]?.targets, ["claude_web"])
            XCTAssertTrue(zh.usageLabel("agent", in: report)?.contains("Antigravity 首次连接偏慢") == true)
            XCTAssertTrue(zh.usageLabel("browser", in: report)?.contains("Claude Web（curl）") == true)
            XCTAssertTrue(en.usageLabel("account", in: report)?.contains("sharing") == true)
            XCTAssertTrue(zh.riskFacts(report).contains("近 90 天举报 0 次"))
            XCTAssertTrue(en.riskFacts(report).contains("Scamalytics 0/100"))
            XCTAssertTrue(zh.commonPolicy(report)?.contains("候选地区均在列") == true)
            let replay = try runPython(["-m", "ip_purity_check", "--recompute"], input: JSONEncoder().encode(report))
            XCTAssertEqual(try CheckerService.decodeReport(replay, recomputing: report).usage, report.usage)
            await service.runChecks(using: { _ in report }, persist: { _ in })
        }
        let report = try XCTUnwrap(service.report)
        let history = try JSONDecoder().decode([HistorySnapshot].self, from: JSONEncoder().encode(service.history))
        let stats = try XCTUnwrap(HistoryStatistics(history, targets: Set(report.targetServices.map(\.id))))
        XCTAssertEqual(stats.geoCandidates, ["US", "CA"])
        XCTAssertEqual(stats.geoStreak, 2)
        XCTAssertEqual(stats.countryObservations, 0)
        XCTAssertEqual(stats.attempts, 16)
        XCTAssertEqual(stats.responses, 16)
        XCTAssertEqual(stats.anomalies.map(\.id), ["claude_web/curl"])
        XCTAssertEqual(stats.anomalies.first?.challengeStreak, 2)
        XCTAssertEqual(stats.means.count, 1)
        XCTAssertEqual(stats.means.first?.pairs, 8)
        XCTAssertEqual(stats.means.first?.coldMs, 844)
        XCTAssertEqual(stats.means.first?.warmMs, 258)
        XCTAssertEqual(zh.historyFraction(2, 2), "2/2（样本不足）")
        XCTAssertFalse(en.historyFraction(19, 19).contains("%"))
        XCTAssertTrue(en.historyFraction(19, 20).contains("95%"))
    }

    @MainActor
    func testSafariFallbackCannotLeaveStaleBrowserAdvice() async throws {
        let report = try CheckerService.decodeReport(runPython(["-c", """
            from test_v31 import history_sample
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(history_sample(challenge=False))))
            """]))
        XCTAssertEqual(report.usage?["browser"]?.code, "responded")
        let probe = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 0,
                                         reasonCode: "WEB_CHALLENGE", httpStatus: 403, safariState: "challenge")
        let merged = CheckerService.applyingClaudeProbe(probe, to: report, l10n: L10n(en: false))
        XCTAssertEqual(merged.usage?["browser"]?.code, "challenge")
        XCTAssertEqual(merged.usage?["browser"]?.targets, ["claude_web_safari"])
        XCTAssertTrue(L10n(en: true).usageLabel("browser", in: merged)?.contains("webkit") == true)
        let supplemental = CheckerService.insertingClaudeProbe(probe, into: report, comparable: false)
        XCTAssertEqual(supplemental.usage, report.usage)
        for input in [merged, supplemental] {
            let output = try runPython(["-m", "ip_purity_check", "--recompute"], input: JSONEncoder().encode(input))
            XCTAssertEqual(try CheckerService.decodeReport(output, recomputing: input).usage, input.usage)
        }
    }

    @MainActor
    func testOptionalEvidenceSurvivesSwiftWithoutStartingClients() async throws {
        let data = try runPython(["-c", """
            from test_v31 import observe, cli
            from dataclasses import asdict
            import json
            report = observe(ipqs={"connection_type":"Residential","shared_connection":True},
                             abuse={"usageType":"Fixed Line ISP","isTor":False})
            value = dict(asdict(report),
                         spur=dict(status="observed",ipv4=report.ipv4,client_count=82,anonymous_tunnel=True),
                         client_checks={"codex":{"status":"verified","elapsed_ms":810}})
            print(json.dumps(asdict(cli.recompute_report_from_dict(value))))
            """])
        let report = try CheckerService.decodeReport(data)
        let output = try runPython(["-m", "ip_purity_check", "--recompute"], input: JSONEncoder().encode(report))
        let replay = try CheckerService.decodeReport(output, recomputing: report)
        XCTAssertEqual(replay.risk?.level, "elevated")
        XCTAssertTrue(replay.reasonCodes?.contains("SHARED_CONNECTION") == true)
        XCTAssertTrue(replay.reasonCodes?.contains("ANONYMOUS_TUNNEL") == true)
        let risk = try XCTUnwrap(replay.risk)
        let headline = L10n(en: false).riskObservation(risk)
        XCTAssertTrue(headline.contains("匿名隧道"))
        XCTAssertTrue(headline.contains("可能共享"))
        XCTAssertFalse(headline.contains("未见明显异常"))
        XCTAssertTrue(L10n(en: true).riskObservation(risk).contains("Anonymous tunnel"))
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
        let clients = try XCTUnwrap(payload["client_checks"] as? [String: [String: Any]])
        XCTAssertEqual(clients["codex"]?["status"] as? String, "verified")
        XCTAssertEqual((payload["spur"] as? [String: Any])?["client_count"] as? Int, 82)
    }

    @MainActor
    func testPartialWarmSummaryShowsSampleCoverage() async throws {
        let data = try runPython(["-c", """
            from test_v31 import observe, cli
            from dataclasses import asdict
            import json
            data = asdict(observe("US"))
            for c in data["checks"]:
                if c["id"] in ("claude_api", "google_gemini_api", "antigravity_api"):
                    c["timing"].update(warm_http_status=429, warm_reason_code="SERVICE_RATE_LIMITED")
            print(json.dumps(asdict(cli.recompute_report_from_dict(data))))
            """])
        let report = try CheckerService.decodeReport(data)
        XCTAssertTrue(L10n(en: false).timingSummary(report).contains("热连 306ms 流畅（1/4）"))
        XCTAssertTrue(L10n(en: true).timingSummary(report).contains("Warm 306ms Smooth (1/4)"))
    }

    @MainActor
    func testV31GeoDisagreementAndThreeAnswersSurviveRecompute() async throws {
        let data = try runPython(["-c", """
            from test_v31 import observe
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(observe(partial=True))))
            """])
        let original = try CheckerService.decodeReport(data)
        let probe = ClaudeWebProbeResult(status: "pass", summary: "", details: "", penalty: 0,
                                         reasonCode: "WEB_OK", httpStatus: 200, safariState: "ok")
        let supplemented = CheckerService.insertingClaudeProbe(probe, into: original)
        let output = try runPython(["-m", "ip_purity_check", "--recompute"],
                                   input: JSONEncoder().encode(supplemented))
        let replay = try CheckerService.decodeReport(output, recomputing: supplemented)
        XCTAssertEqual(replay.scoringVersion, "3.1")
        XCTAssertEqual(replay.targetServices.map(\.regionPolicy), original.targetServices.map(\.regionPolicy))
        XCTAssertTrue(replay.targetServices.allSatisfy { $0.regionPolicy?.status == "supported" })
        XCTAssertTrue(replay.reasonCodes?.contains("GEO_DISAGREEMENT") == true)
        let codex = try XCTUnwrap(replay.targetServices.first)
        let zh = L10n(en: false)
        XCTAssertTrue(zh.speedLabel(codex.speed).contains("1186ms 偏慢"))
        XCTAssertTrue(zh.speedLabel(codex.speed).contains("306ms 流畅"))
        XCTAssertTrue(zh.timingSummary(replay).contains("1155–1240ms 偏慢"))
        XCTAssertTrue(zh.timingSummary(replay).contains("248–306ms 极速至流畅"))
        XCTAssertTrue(zh.serviceChannels(codex, in: replay).contains("Web 可达，偏慢（6610ms）"))
        let gemini = try XCTUnwrap(replay.targetServices.first { $0.id == "gemini" })
        XCTAssertTrue(zh.serviceChannels(gemini, in: replay).contains("Google 账号入口 可达，偏慢（7529ms）"))
        XCTAssertTrue(L10n(en: true).serviceChannels(gemini, in: replay).contains("Google entry reachable, slow (7529ms)"))
        XCTAssertTrue(zh.policyLabel(codex.regionPolicy).contains("候选地区均在列"))
        XCTAssertTrue(L10n(en: true).policyLabel(codex.regionPolicy).contains("All candidates listed"))
    }

    private func runPython(_ arguments: [String], input: Data? = nil, expectedExit: Int32 = 0) throws -> Data {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let process = Process()
        process.currentDirectoryURL = root
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["python3", "-B", "-s"] + arguments
        process.environment = ["PATH": ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin",
                               "PYTHONPATH": "src:tests", "PYTHONUTF8": "1"]
        let output = try ProcessRunner.run(process, input: input, timeout: 15)
        XCTAssertEqual(process.terminationStatus, expectedExit, String(decoding: output.stderr, as: UTF8.self))
        return output.stdout
    }

    @MainActor
    func testRecomputedMissingEvidenceAndAbsentColdTiming() async throws {
        let args = ["-m", "ip_purity_check", "--recompute"]
        let sample = try runPython(["-c", """
            from test_readiness import sample
            import json
            data = sample("JP", targets=["codex"])
            api = next(c for c in data["checks"] if c["id"] == "openai_api")
            api["latency_ms"] = None
            api["timing"] = {"warm_http_status": 403, "warm_exit_code": 0, "warm_reason_code": "API_ACCESS_DENIED"}
            print(json.dumps(data))
            """])
        var first = try CheckerService.decodeReport(runPython(args, input: sample))
        let speed = try XCTUnwrap(first.targetServices.first?.speed)
        XCTAssertEqual(first.verdict, "WARN")
        XCTAssertNil(speed.score)
        XCTAssertTrue(L10n(en: false).speedLabel(speed).contains("热连失败"))
        XCTAssertTrue(L10n(en: true).speedLabel(speed).contains("Warm probe failed"))
        let index = try XCTUnwrap(first.checks.firstIndex { $0.checkId == "openai_api" })
        first.checks[index] = CheckItem(checkId: "openai_api", name: "API", status: "fail", summary: "", details: "",
                                        reasonCode: "API_ACCESS_DENIED", layer: "L2", meta: CheckMeta(httpStatus: 403))
        let blocked = try CheckerService.decodeReport(
            runPython(args, input: JSONEncoder().encode(first), expectedExit: 2), recomputing: first
        )
        XCTAssertEqual(blocked.verdict, "FAIL")
        XCTAssertEqual(blocked.targetServices.first?.apiStatus, "fail")
        first.checks = []
        let empty = try CheckerService.decodeReport(runPython(args, input: JSONEncoder().encode(first), expectedExit: 3))
        XCTAssertEqual(empty.verdict, "UNKNOWN")
        XCTAssertEqual(empty.apiPassSummary, "0/1")
        XCTAssertEqual(empty.targetServices.first?.apiStatus, "unknown")
        let replay = try CheckerService.decodeReport(
            runPython(args, input: JSONEncoder().encode(empty), expectedExit: 3), recomputing: empty
        )
        XCTAssertEqual(replay.verdict, "UNKNOWN")
    }

    @MainActor
    func testWarmChallengeSurvivesSwiftAndCLIRecompute() async throws {
        let sample = try runPython(["-c", """
            from test_readiness import sample
            import json
            data = sample("JP", targets=["codex"])
            api = next(c for c in data["checks"] if c["id"] == "openai_api")
            api["timing"].update(warm_http_status=200, warm_reason_code="API_CHALLENGE")
            print(json.dumps(data))
            """])
        let args = ["-m", "ip_purity_check", "--recompute"]
        let original = try CheckerService.decodeReport(runPython(args, input: sample))
        let replay = try CheckerService.decodeReport(
            runPython(args, input: JSONEncoder().encode(original)), recomputing: original
        )
        let codex = try XCTUnwrap(replay.targetServices.first)
        XCTAssertEqual(codex.apiStatus, "pass")
        XCTAssertEqual(codex.status, "warn")
        XCTAssertEqual(codex.advice, "caution")
        XCTAssertEqual(codex.speed?.coldMs, 510)
        XCTAssertNil(codex.speed?.warmMs)
        let endpoint = try XCTUnwrap(EndpointSample.capture(replay).first { $0.endpointID == "openai_api" })
        XCTAssertEqual(endpoint.timing?.warmReasonCode, "API_CHALLENGE")
        XCTAssertNil(endpoint.warmMs)
    }

    @MainActor
    func testOfflineCLIToSwiftSafariAndBack() async throws {
        let sample = try runPython(["-c", "from test_readiness import sample; import json; print(json.dumps(sample()))"])
        let args = ["-m", "ip_purity_check", "--recompute"]
        let original = try CheckerService.decodeReport(runPython(args, input: sample))
        XCTAssertTrue(original.isV3)
        XCTAssertEqual(original.verdict, "WARN")
        XCTAssertNil(original.score)
        XCTAssertEqual(original.apiPassSummary, "4/4")
        XCTAssertEqual(original.targetServices.first { $0.id == "claude" }?.advice, "policy_risk")
        let probe = ClaudeWebProbeResult(status: "warn", summary: "需验证", details: "", penalty: 2,
                                         reasonCode: "WEB_CHALLENGE", httpStatus: 403, safariState: "challenge")
        let withSafari = CheckerService.insertingClaudeProbe(probe, into: original)
        let payload = try JSONEncoder().encode(withSafari)
        let merged = try CheckerService.decodeReport(runPython(args, input: payload), recomputing: withSafari)
        let claude = try XCTUnwrap(merged.targetServices.first { $0.id == "claude" })
        XCTAssertEqual(claude.apiStatus, "pass")
        XCTAssertEqual(claude.status, "warn")
        XCTAssertEqual(claude.advice, "policy_risk")
        XCTAssertEqual(merged.risk, original.risk)
        XCTAssertEqual(merged.targetServices.map(\.speed), original.targetServices.map(\.speed))
        XCTAssertEqual(merged.targetServices.map(\.regionPolicy), original.targetServices.map(\.regionPolicy))
        XCTAssertTrue(merged.checks.allSatisfy { ($0.penalty ?? 0) == 0 })
        XCTAssertTrue(L10n(en: true).serviceChannels(claude, in: merged).contains("Safari challenge"))
        let oauth = EndpointSample.capture(merged).filter { $0.endpointID == "google_oauth" }
        XCTAssertEqual(oauth.map(\.serviceIDs), [["gemini", "antigravity"]])

        let one = try CheckerService.decodeReport(runPython(args + ["--services", "antigravity"], input: payload))
        XCTAssertEqual(one.verdict, "PASS")
        XCTAssertEqual(one.targetServices.map(\.id), ["antigravity"])
        XCTAssertEqual(one.targetServices.first?.regionPolicy?.basis, "account")
        let anti = try XCTUnwrap(one.targetServices.first)
        XCTAssertTrue(L10n(en: true).serviceChannels(anti, in: one).contains("Daily gateway reachable"))
        XCTAssertTrue(L10n(en: false).serviceChannels(anti, in: one).contains("Daily 网关可达"))
        let replay = try CheckerService.decodeReport(
            runPython(args, input: JSONEncoder().encode(one)), recomputing: one
        )
        XCTAssertEqual(replay.apiPassSummary, "1/1")
        XCTAssertFalse(EndpointSample.capture(replay).contains { $0.endpointID == "claude_web_safari" })
    }
}
