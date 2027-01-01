import XCTest
@testable import IPPurityBar

/// 只使用 Python 测试中合成的网络响应。将真实 CLI 的 JSON 经过 Swift Safari 补测后离线重算。
final class ReadinessIntegrationTests: XCTestCase {
    func testSharedConnectionErrorsAndCommonRegionPolicyKeepTheirScope() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from test_readiness import sample
            from dataclasses import asdict
            import json
            d = asdict(history_sample(1, country="US", challenge=False))
            for c in d["checks"]:
                if c["layer"] in ("L1", "L2"):
                    c.update(status="fail", layer="L1", reason_code="CONNECT_REFUSED",
                             meta=None, timing=None, latency_ms=None)
            print(json.dumps([asdict(cli.recompute_report_from_dict(r)) for r in (d, sample("HK"))]))
            """])
        let runs = try JSONDecoder().decode([PurityReport].self, from: data)
        let zh = L10n(en: false)
        let refused = runs[0]
        XCTAssertEqual(zh.connectionSummary(refused), "接口 0/2 · 网关 0/2")
        XCTAssertEqual(zh.agentSummary(refused), "4 项主探测连接被拒")
        let notices = zh.channelNotices(refused)
        XCTAssertEqual(notices.map(\.text), ["连接被拒 · ChatGPT 网页、Claude 网页、Google 账号入口、Antigravity Daily"])
        XCTAssertTrue(notices.first?.isFailure == true)
        XCTAssertEqual(zh.serviceTableRow(refused.targetServices[0], in: refused).scopeLabel, "连接被拒")
        XCTAssertTrue(zh.timingGroups(refused).isEmpty)
        XCTAssertEqual(zh.unlistedServices(runs[1]), "未列入支持名单 · Codex、Claude、Gemini")
        XCTAssertNil(zh.unlistedServices(refused))
    }

    @MainActor
    func testNoticeScopeOmitsIndependentAndCancelledProbesAndRespectsWebKitEvidence() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(history_sample(1, country="US", challenge=False))))
            """])
        let report = try CheckerService.decodeReport(data)
        let zh = L10n(en: false)
        let denied = ClaudeWebProbeResult(status: "fail", summary: "", details: "", penalty: 0,
                                         reasonCode: "WEB_ACCESS_DENIED", httpStatus: 403, safariState: "region_denied")
        let independent = CheckerService.insertingClaudeProbe(denied, into: report, comparable: false)
        XCTAssertTrue(zh.channelNotices(independent).isEmpty)
        var multi = report
        for id in ["openai_web", "claude_web", "claude_web_safari", "google_oauth"] {
            multi.checks.removeAll { $0.checkId == id }
            multi.checks.append(CheckItem(checkId: id, name: "Web", status: "warn", summary: "", details: "",
                                          reasonCode: "WEB_CHALLENGE", layer: "L2",
                                          clientMode: id == "claude_web_safari" ? "webkit" : "curl",
                                          meta: CheckMeta(httpStatus: 403)))
        }
        let challenges = zh.channelNotices(multi)
        XCTAssertEqual(challenges.map(\.text), ["人机验证 · ChatGPT（curl）、Claude（curl / WebKit）、Google 账号入口（curl）"])
        XCTAssertFalse(challenges[0].isFailure)
        var cancelled = report
        cancelled.checks.removeAll { $0.checkId == "google_oauth" }
        cancelled.checks.append(CheckItem(checkId: "google_oauth", name: "Google", status: "unknown",
                                          summary: "", details: "", reasonCode: "PROBE_CANCELLED", layer: "L2"))
        XCTAssertTrue(zh.channelNotices(cancelled).isEmpty)

        var missing = report
        missing.checks.removeAll { $0.checkId == "claude_web" }
        XCTAssertEqual(zh.channelNotices(missing).map(\.text), ["Claude 网页 未验证"])
        let verified = ClaudeWebProbeResult(status: "pass", summary: "", details: "", penalty: 0,
                                           reasonCode: "WEB_OK", httpStatus: 200, safariState: "ok")
        let fallback = CheckerService.insertingClaudeProbe(verified, into: missing)
        XCTAssertTrue(zh.channelNotices(fallback).isEmpty)
        let comparable = CheckerService.insertingClaudeProbe(denied, into: missing)
        XCTAssertEqual(zh.channelNotices(comparable).map(\.kind), [.region])
        let webkit = try XCTUnwrap(comparable.primaryChecks.first { $0.checkId == "claude_web_safari" })
        XCTAssertTrue(CheckLocalization.localizedSummary(for: webkit, in: comparable, l10n: zh).contains("地区拒绝"))
        var limited = comparable
        limited.services = comparable.targetServices.filter { $0.id == "gemini" }
        XCTAssertTrue(zh.channelNotices(limited).isEmpty)
    }

    @MainActor
    func testProxyLabelUsesTheFinishedCheckRatherThanTheSettingsDraft() async throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample
            from dataclasses import asdict
            import json
            d = asdict(history_sample())
            d.update(proxy_used="http://127.0.0.1:7890", proxy_source="env (ALL_PROXY)")
            print(json.dumps(d))
            """])
        let report = try CheckerService.decodeReport(data)
        let defaults = UserDefaults.standard
        let name = UserDefaults.argumentDomain
        let original = defaults.volatileDomain(forName: name)
        defer { defaults.setVolatileDomain(original, forName: name) }
        for saved in ["", "http://127.0.0.1:7890"] {
            var values = original
            values["customProxy"] = saved
            defaults.setVolatileDomain(values, forName: name)
            let service = CheckerService(credentials: StoredCredentials())
            service.customProxy = saved.isEmpty ? "http://localhost:9999" : ""
            await service.runChecks(using: { config in
                XCTAssertEqual(config.proxy, saved)
                return report
            }, persist: { _ in })
            let route = L10n(en: false).proxyRoutePresentation(report, manual: service.usedManualProxy)
            XCTAssertEqual(route.label, saved.isEmpty ? "环境代理 :7890" : "手动代理 :7890")
            XCTAssertFalse(route.tooltip.contains("9999"))
            XCTAssertEqual(service.history.first?.proxyMode, "env (ALL_PROXY)")
            XCTAssertEqual(service.menuBarTitle, service.l10n.menuBarStatusText(report))
            await service.runChecks(using: { _ in throw CancellationError() }, persist: { _ in XCTFail() })
            XCTAssertFalse(service.usedManualProxy)
        }
    }

    func testSpeedGroupsKeepTTFBAndTotalFallbackSeparate() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from dataclasses import asdict
            import json
            original = history_sample(3, challenge=False, country="US")
            data = asdict(original)
            for c in data["checks"]:
                if c["id"] == "claude_api":
                    c["timing"] = None
                if c["id"] == "google_gemini_api":
                    c.update(latency_ms=995, timing={"total_ms":995})
            print(json.dumps([asdict(original), asdict(cli.recompute_report_from_dict(data))]))
            """])
        let reports = try JSONDecoder().decode([PurityReport].self, from: data)
        let zh = L10n(en: false)
        let smooth = try XCTUnwrap(zh.timingGroups(reports[0]).first)
        XCTAssertEqual(smooth.tier, .smooth)
        XCTAssertEqual(smooth.displayTier, .smooth)
        XCTAssertNil(smooth.scope)
        XCTAssertEqual(smooth.summary, "首字节 · 复用 243–276ms · 新建 746–866ms")
        let mixed = reports[1]
        let groups = zh.timingGroups(mixed)
        XCTAssertEqual(groups.map(\.tier), [.smooth, .slow])
        XCTAssertTrue(groups.allSatisfy { $0.displayTier == nil && $0.scope != nil })
        XCTAssertEqual(groups.map(\.summary), ["首字节 · 复用 257–276ms（2/4） · 新建 812–866ms（2/4）",
                                                 "总耗时 · 复用 未验证 · 新建 785–995ms（2/4）"])
        XCTAssertEqual(zh.serviceTableRow(mixed.targetServices[1], in: mixed).metricNote, "总耗时")
        XCTAssertNil(zh.serviceTableRow(mixed.targetServices[0], in: mixed).metricNote)
        XCTAssertEqual(L10n(en: true).serviceTableRow(mixed.targetServices[2], in: mixed).metricNote, "Total")
    }

    func testPartialSpeedAndServiceBypassAreQualifiedOnTheOverview() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from dataclasses import asdict
            import json
            data = asdict(history_sample(3, challenge=False, country="US", partial=False))
            for c in data["checks"]:
                if c["id"] == "openai_api":
                    c["meta"]["probe_route"] = "system_bypass"
                if c["id"] in ("claude_api", "google_gemini_api", "antigravity_api"):
                    c.update(status="fail", layer="L1", reason_code="CONNECT_REFUSED", meta={"error":"CONNECT_REFUSED"})
            print(json.dumps(asdict(cli.recompute_report_from_dict(data))))
            """])
        let report = try JSONDecoder().decode(PurityReport.self, from: data)
        let zh = L10n(en: false), en = L10n(en: true)
        let timing = try XCTUnwrap(zh.timingGroups(report).first)
        XCTAssertEqual(timing.scope, "仅 Codex")
        XCTAssertTrue(timing.summary.contains("1/4"))
        XCTAssertNil(timing.displayTier)
        XCTAssertEqual(en.timingGroups(report).first?.scope, "Codex only")
        let row = zh.serviceTableRow(report.targetServices[0], in: report)
        XCTAssertTrue(row.regionNote?.contains("绕过系统代理") == true)
        XCTAssertTrue(row.regionNote?.contains("出口待核") == true)
        XCTAssertFalse(zh.serviceTableRow(report.targetServices[1], in: report).regionNote?.contains("代理") == true)
    }

    func testLookupBypassSurvivesAppRecomputation() throws {
        let output = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from dataclasses import asdict
            import json
            data = asdict(history_sample(3, challenge=False, country="US", partial=False))
            sources = next(c["meta"]["ip_sources"] for c in data["checks"] if c["id"] == "egress_ip")
            sources[0]["probe_route"] = "system_bypass"
            print(json.dumps(asdict(cli.recompute_report_from_dict(data))))
            """])
        let report = try CheckerService.decodeReport(output)
        let zh = L10n(en: false)
        XCTAssertTrue(zh.egressStatusHint(report)?.label.contains("IP 查询绕过系统代理") == true)
        XCTAssertTrue(zh.egressStatusHint(report)?.tooltip.contains("ipwho.is") == true)
        let replay = try runPython(["-m", "ip_purity_check", "--recompute"], input: JSONEncoder().encode(report))
        let restored = try CheckerService.decodeReport(replay, recomputing: report)
        XCTAssertTrue(restored.targetServices.allSatisfy { $0.regionPolicy?.status == "unknown" })
        XCTAssertEqual(restored.usage?["account"]?.code, "route")
        XCTAssertTrue(zh.egressStatusHint(restored)?.label.contains("IP 查询绕过系统代理") == true)
    }

    func testAccountRecommendationUsesRecordsAndComparableHistorySeparately() throws {
        let data = try runPython(["-c", """
            from test_v31 import cli, history_sample
            from dataclasses import asdict
            import json
            def sample(**kwargs):
                return asdict(history_sample(3, challenge=False, country="US", partial=False, **kwargs))
            clean = sample(ipqs={"shared_connection":False})
            slow = sample(ipqs={"shared_connection":False})
            probe = next(p for p in cli.SERVICE_PROBES if p["id"] == "openai_web")
            response = cli.HttpResponse(True, 200, latency_ms=4100, client_mode="curl")
            next(c for c in slow["checks"] if c["id"] == "openai_web").update(
                asdict(cli.evaluate_service_probe(probe, response)))
            high = sample(ipqs={"fraud_score":96, "recent_abuse":True})
            hosting = sample()
            hosting["ip_type"] = "hosting"
            missing = sample()
            for row in missing["checks"]:
                if row["id"] in ("ipqs", "abuseipdb", "scamalytics"):
                    row.update(status="skip", reason_code="", meta=None)
            reports = [clean, sample(), sample(ipqs={"shared_connection":True}), high, hosting, missing, slow]
            print(json.dumps([asdict(cli.recompute_report_from_dict(r)) for r in reports]))
            """])
        let reports = try JSONDecoder().decode([PurityReport].self, from: data)
        let zh = L10n(en: false), en = L10n(en: true)
        let clean = reports[0]
        let now = Date()
        func stats(_ runs: Int, changeAt: Int? = nil, differentRoute: Bool = false,
                   interval: TimeInterval = 4800, untrusted: Int? = nil, unknownASN: Int? = nil) throws -> HistoryStatistics {
            let snapshots = (0..<runs).map { index in
                HistorySnapshot(timestamp: now.addingTimeInterval(-Double(index) * interval),
                                ipv4: index == changeAt ? "192.0.2.9" : clean.ipv4,
                                asn: index == unknownASN ? "" : clean.asn, country: "US",
                                score: nil, verdict: "PASS", scoringVersion: "3.1", proxyMode: "system/TUN",
                                proxyIdentity: index == changeAt && differentRoute ? "other" : "",
                                endpointSamples: EndpointSample.capture(clean), addressVerified: index != untrusted, locationVerified: true)
            }
            return try XCTUnwrap(HistoryStatistics(snapshots, targets: Set(clean.targetServices.map(\.id)), now: now))
        }

        let stable = try stats(HistoryStatistics.minimumSamples)
        XCTAssertEqual(zh.accountRecommendation(clean, history: nil).action, "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(clean, history: try stats(19)).action, "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(clean, history: stable).action, "暂未发现明显风险")
        let slow = reports[6]
        XCTAssertEqual(clean.verdict, "PASS")
        XCTAssertEqual(slow.verdict, "WARN")
        XCTAssertEqual(clean.primaryChecks.first { $0.checkId == "openai_web" }?.latencyMs, 2000)
        XCTAssertEqual(slow.primaryChecks.first { $0.checkId == "openai_web" }?.latencyMs, 4100)
        XCTAssertEqual(zh.accountRecommendation(slow, history: stable).action,
                       zh.accountRecommendation(clean, history: stable).action)
        XCTAssertEqual(zh.accountRecommendation(slow, history: stable).reason,
                       zh.accountRecommendation(clean, history: stable).reason)
        for interval in [10.0, 900, 1800, 86400.0 / 19 - 1] {
            let short = try stats(20, interval: interval)
            XCTAssertEqual(zh.accountRecommendation(clean, history: short).action, "建议继续观察")
            XCTAssertTrue(zh.stabilitySummary(short).contains("未满 24 小时"))
        }
        let day = try stats(20, interval: 86400.0 / 19)
        XCTAssertTrue(zh.accountRecommendation(clean, history: day).reason.contains("1天"))
        XCTAssertTrue(en.stabilitySummary(day).contains("1d"))
        XCTAssertTrue(zh.stabilitySummary(try stats(19)).contains("不足 20 次"))
        XCTAssertTrue(zh.stabilitySummary(try stats(3, changeAt: 1)).contains("IP 变化 2 次"))
        XCTAssertTrue(zh.stabilitySummary(nil).contains("暂无可比"))
        XCTAssertEqual(zh.accountRecommendation(clean, history: try stats(21, untrusted: 6)).action, "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(clean, history: try stats(21, unknownASN: 6)).action, "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(clean, history: try stats(3, changeAt: 1)).action, "建议优先复核")
        XCTAssertEqual(zh.accountRecommendation(clean, history: try stats(3, changeAt: 1, differentRoute: true)).action,
                       "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(reports[1], history: stable).action, "建议继续观察")
        XCTAssertTrue(zh.accountRecommendation(reports[2], history: stable).reason.contains("共享"))
        XCTAssertEqual(zh.accountRecommendation(reports[3], history: stable).action, "暂不建议使用")
        XCTAssertEqual(en.accountRecommendation(reports[3], history: stable).action, "Pause use")
        var restricted = reports[3]
        restricted.usage?["account"] = UsageAdvice(code: "restricted", targets: ["gemini", "antigravity"])
        let severe = zh.accountRecommendation(restricted, history: stable)
        XCTAssertEqual(severe.action, "暂不建议使用")
        XCTAssertTrue(severe.reason.contains("高危"))
        XCTAssertTrue(severe.reason.contains("Gemini"))
        var blocked = clean
        blocked.checks.removeAll { $0.checkId == "openai_web" }
        blocked.checks.append(CheckItem(checkId: "openai_web", name: "Web", status: "fail", summary: "", details: "",
                                        reasonCode: "WEB_ACCESS_DENIED", layer: "L2", meta: CheckMeta(httpStatus: 403)))
        XCTAssertEqual(zh.accountRecommendation(blocked, history: stable).action, "建议优先复核")
        XCTAssertFalse(zh.channelNotices(blocked).contains { $0.kind == .region })
        XCTAssertEqual(zh.accountRecommendation(reports[4], history: stable).action, "建议继续观察")
        XCTAssertEqual(zh.accountRecommendation(reports[5], history: stable).action, "证据不足，无法判断")
        let card = try XCTUnwrap(zh.compactRiskSummary(reports[4]))
        XCTAssertEqual(card.badge, "轻度风险")
        XCTAssertTrue(card.tooltip.contains("轻度风险"))
        XCTAssertTrue(zh.compactRiskSummary(reports[2])?.network.contains("可能共享") == true)
        XCTAssertEqual(zh.compactRiskSummary(reports[5])?.badge, "风险未定")
        XCTAssertEqual(zh.compactRiskSummary(reports[5])?.records, "暂无有效信誉记录")
        XCTAssertEqual(zh.compactRiskSummary(reports[3])?.badge, "较高风险")
        XCTAssertEqual(zh.compactRiskSummary(reports[3])?.records, "风险库有高危记录")
        let enCard = try XCTUnwrap(en.compactRiskSummary(reports[4]))
        XCTAssertEqual(enCard.badge, "Elevated")
        XCTAssertTrue(enCard.network.contains("Hosting"))
        XCTAssertEqual(enCard.records, "No abuse/fraud alert")
        XCTAssertTrue(card.summary.contains("机房特征"))
        XCTAssertTrue(card.summary.contains("共享未知"))
        XCTAssertTrue(card.summary.contains("举报与欺诈分无告警"))
        XCTAssertTrue(card.network.contains("机房特征"))
        XCTAssertTrue(card.network.contains("共享未知"))
        XCTAssertFalse(card.network.contains("告警"))
        XCTAssertEqual(card.records, "举报与欺诈分无告警")
        XCTAssertEqual(card.coverageShort, "风险库 3/3 · 缓存 2 项")
        XCTAssertFalse(card.detail.contains("参考 100"))
    }

    func testRecoveredWebEntryStillShowsFrequentRecentProbeChallenges() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from dataclasses import asdict
            import json
            def report(challenge):
                r = history_sample(3, challenge=challenge, country="US", partial=False, ipqs={"shared_connection":False})
                return asdict(cli.recompute_report_from_dict(asdict(r)))
            print(json.dumps([report(False), report(True)]))
            """])
        let reports = try JSONDecoder().decode([PurityReport].self, from: data)
        let clean = reports[0]
        let zh = L10n(en: false), en = L10n(en: true)
        let now = Date()
        func history(_ challenges: Int = 19, runs: Int = 20, age: TimeInterval = 0, otherIP: Bool = false,
                     otherPath: Bool = false, otherClient: Bool = false) throws -> HistoryStatistics {
            let snapshots: [HistorySnapshot] = (0..<runs).map { index in
                let challenged = index > 0 && index <= challenges
                var samples = EndpointSample.capture(challenged ? reports[1] : clean)
                if challenged && otherClient {
                    samples = [EndpointSample(endpointID: "claude_web", serviceIDs: ["claude"],
                                              clientMode: "browser-tls", layer: "L2", status: "warn",
                                              reasonCode: "WEB_CHALLENGE", httpStatus: 403, latencyMs: 780,
                                              timing: nil, speedMetric: nil, coldMs: nil, warmMs: nil)]
                }
                return HistorySnapshot(timestamp: now.addingTimeInterval(-4800 * Double(index) - (challenged ? age : 0)),
                                       ipv4: challenged && otherIP ? "192.0.2.17" : clean.ipv4, asn: clean.asn,
                                       country: "US", score: nil, verdict: challenged ? "WARN" : "PASS",
                                       scoringVersion: "3.1", proxyMode: "system/TUN",
                                       proxyIdentity: challenged && otherPath ? "other" : "",
                                       endpointSamples: samples, addressVerified: true, locationVerified: true)
            }
            return try XCTUnwrap(HistoryStatistics(snapshots, targets: ["claude"], now: now))
        }
        let stats = try history()
        let recommendation = zh.accountRecommendation(clean, history: stats)
        XCTAssertEqual(clean.verdict, "PASS")
        XCTAssertEqual(recommendation.action, "建议优先复核")
        XCTAssertTrue(recommendation.reason.contains("19/20"))
        XCTAssertTrue(recommendation.reason.contains("日常浏览器"))
        let notices = zh.channelNotices(clean, history: stats)
        XCTAssertEqual(notices.count, 1)
        let notice = try XCTUnwrap(notices.first)
        for detail in ["Claude", "curl", "19/20", "探测", "本次已恢复"] { XCTAssertTrue(notice.text.contains(detail)) }
        XCTAssertFalse(notice.text.contains("连续"))
        XCTAssertFalse(notice.isFailure)
        XCTAssertTrue(en.channelNotices(clean, history: stats).first?.text.contains("19/20") == true)
        let longer = try history(19, runs: 40)
        let window = try XCTUnwrap(zh.channelNotices(clean, history: longer).first)
        XCTAssertEqual(longer.anomalies.first?.responses, 40)
        XCTAssertTrue(window.text.contains("最近 20 次探测"))
        XCTAssertTrue(window.text.contains("19/20"))
        XCTAssertTrue(window.text.contains("响应"))
        XCTAssertTrue(window.text.contains("7 天"))
        XCTAssertEqual(zh.accountRecommendation(clean, history: try history(3, runs: 5)).action, "建议优先复核")
        for excluded in [try history(3, runs: 4), try history(2, runs: 5), try history(age: 7 * 86400),
                         try history(otherIP: true), try history(otherPath: true), try history(otherClient: true)] {
            XCTAssertTrue(zh.channelNotices(clean, history: excluded).isEmpty)
            XCTAssertNotEqual(zh.accountRecommendation(clean, history: excluded).action, "建议优先复核")
        }
    }

    func testHistoryCountsWrongContentAndOriginAsUnexpectedAPIResponses() throws {
        let data = try runPython(["-c", """
            from test_v31 import history_sample, cli
            from dataclasses import asdict
            import json
            reports = []
            probe = next(p for p in cli.SERVICE_PROBES if p["id"] == "openai_api")
            for options in [{}, {"unexpected_origin":True}, {"body":"<html>do-not-persist</html>"}]:
                d = asdict(history_sample(3, challenge=False, country="US"))
                resp = cli.HttpResponse(True, 200, latency_ms=800, ttfb_ms=500, client_mode="curl", **options)
                next(c for c in d["checks"] if c["id"] == "openai_api").update(
                    asdict(cli.evaluate_service_probe(probe, resp)))
                reports.append(asdict(cli.recompute_report_from_dict(d)))
            print(json.dumps(reports))
            """])
        let reports = try JSONDecoder().decode([PurityReport].self, from: data)
        let now = Date()
        let snapshots = reports.enumerated().map { index, report in
            HistorySnapshot(timestamp: now.addingTimeInterval(-600 * Double(index)),
                            ipv4: report.ipv4, asn: report.asn, country: report.country,
                            score: nil, verdict: report.verdict, scoringVersion: report.scoringVersion,
                            proxyMode: "system/TUN", proxyIdentity: "", endpointSamples: EndpointSample.capture(report),
                            addressVerified: true, locationVerified: true)
        }
        let encoded = try JSONEncoder().encode(snapshots)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("do-not-persist"))
        let decoded = try JSONDecoder().decode([HistorySnapshot].self, from: encoded)
        let api = decoded.compactMap { $0.endpointSamples?.first { $0.endpointID == "openai_api" } }
        XCTAssertEqual(api.map(\.expectedResponse), [true, false, false])
        XCTAssertEqual(api.map(\.responseIssue), [nil, "origin", "content"])
        let stats = try XCTUnwrap(HistoryStatistics(decoded, targets: ["codex"], now: now))
        let row = try XCTUnwrap(stats.rows.first { $0.endpoint == "openai_api" })
        XCTAssertEqual(row.recent.attempts, 3)
        XCTAssertEqual(row.recent.responses, 3)
        XCTAssertEqual(row.recent.expectedResponses, 1)
        XCTAssertEqual(row.responseErrors, ["PROBE_ERROR": 2])
        XCTAssertEqual(row.timing["ttfb"]?.cold.count, 1)
    }

    func testListedCountryAndActualRegionDenialRemainDistinct() throws {
        let data = try runPython(["-c", """
            from dataclasses import asdict
            from test_v31 import cli, observe
            import json
            d = asdict(observe("US"))
            probes = {p["id"]: p for p in cli.SERVICE_PROBES}
            denied = cli.HttpResponse(True, 451, latency_ms=425, client_mode="curl",
                body='{"error":{"code":"unsupported_country_region_territory"}}',
                headers={"content-type":"application/json"})
            timeout = cli.HttpResponse(False, error="timed out", error_type="WEB_TIMEOUT", client_mode="curl")
            for key, response in [("google_oauth", denied), ("openai_web", timeout), ("openai_api", denied)]:
                row = next(c for c in d["checks"] if c["id"] == key)
                row.update(asdict(cli.evaluate_service_probe(probes[key], response)))
            print(json.dumps(asdict(cli.recompute_report_from_dict(d))))
            """])
        let report = try CheckerService.decodeReport(data)
        let zh = L10n(en: false), en = L10n(en: true)
        XCTAssertEqual(zh.commonPolicy(report), "支持名单 · US 在列")
        let notices = zh.channelNotices(report)
        XCTAssertEqual(notices.count, 4)
        XCTAssertEqual(Set(notices.prefix(2).map(\.text)), ["实际访问 · Google 账号入口拒绝当前地区", "实际访问 · Codex API 拒绝当前地区"])
        XCTAssertTrue(notices.prefix(2).allSatisfy(\.isFailure))
        XCTAssertTrue(notices.contains { $0.text == "ChatGPT 网页连接超时" })
        XCTAssertTrue(notices.contains { $0.kind == .challenge })
        XCTAssertTrue(en.channelNotices(report).first?.text.contains("region denied") == true)
        XCTAssertEqual(zh.serviceTableRow(report.targetServices[0], in: report).scopeLabel, "地区拒绝")
        XCTAssertEqual(zh.connectionSummary(report), "接口 1/2 · 网关 2/2")
        let tip = zh.serviceTableRow(report.targetServices[2], in: report).tooltip
        XCTAssertTrue(tip.contains("Google 账号入口 地区拒绝"))
        XCTAssertTrue(tip.contains(try XCTUnwrap(report.targetServices[2].regionPolicy?.source)))
    }

    func testWebWarningsDoNotChangePrimaryReachability() throws {
        let input = try runPython(["-c", """
            from test_v31 import observe
            from dataclasses import asdict
            import json
            print(json.dumps(asdict(observe("US", responses_override={
                "openai_web": (200, 4001, None, None), "google_oauth": (200, 5645, None, None)
            }))))
            """])
        let report = try CheckerService.decodeReport(input)
        let zh = L10n(en: false)
        let rows = report.targetServices.map { zh.serviceTableRow($0, in: report) }
        XCTAssertEqual(rows.map(\.scopeTone), ["pass", "pass", "gateway", "gateway"])
        XCTAssertEqual(rows.map(\.scopeLabel), ["接口可达", "接口可达", "仅网关可达", "仅网关可达"])
        XCTAssertEqual(report.verdict, "WARN")
        XCTAssertTrue(rows[0].tooltip.contains("4001ms"))
        XCTAssertTrue(rows[1].tooltip.contains("质询"))
        let alerts = zh.channelNotices(report)
        XCTAssertEqual(alerts.map(\.kind), [.challenge, .slow])
        XCTAssertEqual(alerts.first?.text, "Claude 网页探测遇到人机验证（curl）")
        XCTAssertEqual(alerts.last?.text, "网页偏慢 · ChatGPT 4.0 秒 · Google 账号入口 5.6 秒")
        XCTAssertEqual(zh.connectionSummary(report), "接口 2/2 · 网关 2/2")
        XCTAssertEqual(L10n(en: true).connectionSummary(report), "API 2/2 · Gateway 2/2")
    }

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
        XCTAssertEqual(zh.serviceTableRow(failed, in: reports[2]).scopeLabel, "网关质询")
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
        XCTAssertEqual(zh.accountRecommendation(report, history: stats).action, "建议优先复核")
        XCTAssertTrue(zh.accountRecommendation(report, history: stats).reason.contains("日常浏览器"))
        XCTAssertFalse(zh.accountRecommendation(report, history: nil).reason.contains("连续"))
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
        let mergedNotes = zh.readinessNotes(merged, history: stats).joined(separator: "\n")
        XCTAssertTrue(mergedNotes.contains("curl 连续 3 次 / WebKit"))
        XCTAssertTrue(mergedNotes.contains("临时"))
        XCTAssertFalse(mergedNotes.contains("Claude Web 连续 3 次 curl 探测触发质询，Claude Web"))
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
            let notices = L10n(en: false).channelNotices(merged)
            XCTAssertEqual(notices.contains { $0.text.contains("拒绝当前地区") }, restricted)
            XCTAssertTrue(notices.contains { $0.text.contains("WebKit") })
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
        XCTAssertEqual(L10n(en: true).timingGroups(report).first?.tier, .slow)
        XCTAssertNil(L10n(en: true).timingGroups(report).first?.displayTier)
        XCTAssertEqual(L10n(en: false).timingGroups(report).first?.scope, "复用不全")
        XCTAssertTrue(L10n(en: true).timingGroups(report).first?.summary.contains("Reused 306ms (1/4)") == true)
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
        XCTAssertTrue(L10n(en: false).speedLabel(speed).contains("复用探测失败"))
        XCTAssertTrue(L10n(en: true).speedLabel(speed).contains("Reuse probe failed"))
        let index = try XCTUnwrap(first.checks.firstIndex { $0.checkId == "openai_api" })
        first.checks[index] = CheckItem(checkId: "openai_api", name: "API", status: "fail", summary: "", details: "",
                                        reasonCode: "API_ACCESS_DENIED", layer: "L2", meta: CheckMeta(httpStatus: 403))
        let blocked = try CheckerService.decodeReport(
            runPython(args, input: JSONEncoder().encode(first), expectedExit: 2), recomputing: first
        )
        XCTAssertEqual(blocked.verdict, "FAIL")
        XCTAssertEqual(blocked.targetServices.first?.apiStatus, "fail")
        XCTAssertTrue(L10n(en: false).timingGroups(blocked).isEmpty)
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
        XCTAssertTrue(L10n(en: true).serviceChannels(claude, in: merged).contains("WebKit challenge"))
        let oauth = EndpointSample.capture(merged).filter { $0.endpointID == "google_oauth" }
        XCTAssertEqual(oauth.map(\.serviceIDs), [["gemini", "antigravity"]])

        let one = try CheckerService.decodeReport(runPython(args + ["--services", "antigravity"], input: payload))
        XCTAssertEqual(one.verdict, "PASS")
        XCTAssertEqual(one.targetServices.map(\.id), ["antigravity"])
        XCTAssertEqual(L10n(en: false).connectionSummary(one), "网关 1/1")
        XCTAssertTrue(L10n(en: true).channelNotices(one).isEmpty)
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
