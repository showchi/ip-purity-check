import XCTest
@testable import IPPurityBar

final class HistoryStatisticsTests: XCTestCase {
    func testHistorySpanAndMissingLocationsUseOnlyTheCurrentIP() throws {
        let now = Date(timeIntervalSince1970: 1_798_606_450)
        let zh = L10n(en: false), en = L10n(en: true)
        func snapshot(_ age: TimeInterval, ip: String = "192.0.2.8", confirmed: Bool = false,
                      regions: [String]? = nil) -> HistorySnapshot {
            var snap = HistorySnapshot(timestamp: now.addingTimeInterval(-age), ipv4: ip, asn: "AS64508",
                                       country: "US", score: nil, verdict: "WARN", scoringVersion: "3.1",
                                       proxyMode: "system/TUN", proxyIdentity: "", endpointSamples: [],
                                       addressVerified: true, locationVerified: confirmed)
            snap.geoCandidates = regions
            return snap
        }
        let current = snapshot(0, regions: ["US", "CA"])
        let earlier = snapshot(1403, regions: ["CA", "US"])
        let runs = [current, earlier, snapshot(3652), snapshot(3666), snapshot(7200, ip: "192.0.2.17")]
        let stats = try XCTUnwrap(HistoryStatistics(runs, targets: ["claude"], now: now))
        XCTAssertEqual(stats.ipCount, 4)
        XCTAssertEqual(stats.geoStreak, 2)
        XCTAssertEqual(stats.geoMissingRuns, 2)
        XCTAssertEqual(zh.historySpan(stats), "观察跨度 1小时1分钟")
        XCTAssertEqual(en.historySpan(stats), "Span 1h 1m")
        XCTAssertTrue(zh.historyLocation(stats)?.contains("早期 2 次缺少可比定位") == true)
        XCTAssertTrue(en.historyLocation(stats)?.contains("2 earlier runs") == true)
        let known = try XCTUnwrap(HistoryStatistics([current, snapshot(14, confirmed: true)], targets: [], now: now))
        XCTAssertEqual(known.geoMissingRuns, 0)
        XCTAssertEqual(zh.historySpan(known), "观察跨度 14秒")
        XCTAssertFalse(zh.historyLocation(known)?.contains("缺少") == true)
        let first = try XCTUnwrap(HistoryStatistics([current], targets: [], now: now))
        XCTAssertNil(zh.historySpan(first))
        for (age, span) in [(0, "不足1秒"), (60, "1分钟"), (3600, "1小时"), (90060, "1天1小时1分钟")] {
            let pair = try XCTUnwrap(HistoryStatistics([current, snapshot(Double(age))], targets: [], now: now))
            XCTAssertEqual(zh.historySpan(pair), "观察跨度 " + span)
        }
    }

    func testUnexpectedHTTPIsAResponseAndMissingEvidenceBreaksStreaks() throws {
        let now = Date()
        func snapshot(_ index: Int, ip: String = "192.0.2.8", codes: [String]? = ["US", "CA"],
                      mode: String = "curl", reason: String = "WEB_CHALLENGE", meta: CheckMeta? = nil) -> HistorySnapshot {
            let sample = EndpointSample(endpointID: "claude_web", serviceIDs: ["claude"], clientMode: mode,
                                        layer: "L1", status: "warn", reasonCode: reason, httpStatus: meta?.httpStatus ?? 403,
                                        latencyMs: 700, timing: nil, speedMetric: nil, coldMs: nil, warmMs: nil,
                                        unexpectedStatus: meta?.unexpectedStatus)
            var snap = HistorySnapshot(timestamp: now.addingTimeInterval(-Double(index)), ipv4: ip, asn: "AS64508",
                                       country: "US", score: nil, verdict: "WARN", scoringVersion: "3.1",
                                       proxyMode: "system/TUN", proxyIdentity: "", endpointSamples: [sample],
                                       addressVerified: true, locationVerified: false)
            snap.geoCandidates = codes
            return snap
        }
        let changed = [snapshot(0), snapshot(1, codes: ["CA", "US"]), snapshot(2, codes: nil, mode: "browser-tls"),
                       snapshot(3), snapshot(4, ip: "192.0.2.4"), snapshot(5)]
        let recent = try XCTUnwrap(HistoryStatistics(changed, targets: ["claude"], now: now))
        XCTAssertEqual(recent.geoStreak, 2)
        XCTAssertEqual(recent.rows.first { $0.client == "curl" }?.challengeStreak, 2)
        XCTAssertEqual(recent.rows.first { $0.client == "browser-tls" }?.challengeStreak, 0)
        let historical = (1...19).map { snapshot($0) }
        for (meta, count) in [(CheckMeta(httpStatus: 404, unexpectedStatus: true), 20),
                              (CheckMeta(httpStatus: 404, partialResponse: true), 19),
                              (CheckMeta(httpStatus: 407, unexpectedStatus: true), 19)] {
            let head = snapshot(0, reason: "PROBE_ERROR", meta: meta)
            let stats = try XCTUnwrap(HistoryStatistics([head] + historical, targets: ["claude"], now: now))
            XCTAssertEqual(stats.responses, count)
            XCTAssertEqual(stats.rows.first?.challenges, 19)
            XCTAssertEqual(stats.rows.first?.challengeStreak, 0)
        }
    }

    func testOnlyComparableObservationsCountAndTimingsStaySeparate() throws {
        let now = Date()
        func sample(_ id: String, _ mode: String, _ layer: String = "L1", _ reason: String? = nil,
                    ms: Int? = nil, metric: String = "ttfb") -> EndpointSample {
            EndpointSample(endpointID: id, serviceIDs: ["claude"], clientMode: mode, layer: layer,
                           status: reason == nil ? "pass" : "warn", reasonCode: reason,
                           httpStatus: reason == "TLS_FAILURE" ? nil : 200, latencyMs: ms, timing: nil,
                           speedMetric: metric, coldMs: ms, warmMs: ms == 100 ? 25 : nil)
        }
        func snapshot(_ index: Int, ip: String = "192.0.2.8", path: String = "proxy", trusted: Bool = true,
                      version: String = "3.1") -> HistorySnapshot {
            var samples = [sample("claude_api", "curl", ms: index * 100, metric: index > 20 ? "total" : "ttfb")]
            switch index {
            case 1: samples.append(sample("claude_web", "curl", "L2", "WEB_CHALLENGE"))
            case 2: samples.append(sample("claude_web", "curl", "L1", "TLS_FAILURE"))
            case 3: samples.append(sample("claude_web", "curl", "detector"))
            case 4: samples.append(sample("claude_web", "curl", "supplemental"))
            case 5: samples.append(sample("claude_web", "curl", "L1", "PROBE_CANCELLED"))
            case 6: samples.append(sample("claude_web", "curl", "L1", "PROXY_AUTH_REQUIRED"))
            case 7: samples.append(sample("claude_web", "browser-tls"))
            default: break
            }
            return HistorySnapshot(timestamp: now.addingTimeInterval(-Double(index) * 60), ipv4: ip,
                                   asn: index == 22 ? "AS64501" : "AS64500", country: index == 22 ? "CA" : "US",
                                   score: nil, verdict: "WARN", scoringVersion: version, proxyMode: "env (ALL_PROXY)",
                                   proxyIdentity: path, endpointSamples: samples, addressVerified: trusted,
                                   locationVerified: index != 22)
        }
        var rows = (1...21).map { snapshot($0) }
        rows += [snapshot(22, ip: "192.0.2.7"), snapshot(23, path: "other"), snapshot(24, trusted: false),
                 snapshot(25, version: "3.0"), snapshot(50_000)]
        var differentBypass = snapshot(26)
        differentBypass.proxyBypassDigest = CheckerService.bypassDigest(["no_proxy": "one.invalid"])
        XCTAssertNotNil(differentBypass.proxyBypassDigest)
        XCTAssertNotEqual(differentBypass.proxyBypassDigest, CheckerService.bypassDigest(["NO_PROXY": "*"]))
        XCTAssertFalse(differentBypass.proxyBypassDigest?.contains("one.invalid") ?? true)
        rows.append(differentBypass)
        let stats = try XCTUnwrap(HistoryStatistics(rows, targets: ["claude"], now: now))
        XCTAssertEqual(stats.pathCount, 22)
        XCTAssertEqual(stats.ipCount, 21)
        XCTAssertEqual(stats.ipChanges, 1)
        XCTAssertEqual(stats.asnChanges, 1)
        XCTAssertEqual(stats.countryChanges, 0)
        XCTAssertEqual(stats.rows.count, 3)
        let web = try XCTUnwrap(stats.rows.first { $0.endpoint == "claude_web" && $0.client == "curl" })
        XCTAssertEqual(web.attempts, 2)
        XCTAssertEqual(web.failures, 1)
        XCTAssertEqual(web.responses, 1)
        XCTAssertEqual(web.challenges, 1)
        let api = try XCTUnwrap(stats.rows.first { $0.endpoint == "claude_api" })
        let ttfb = try XCTUnwrap(api.timing["ttfb"])
        XCTAssertEqual(ttfb.cold.count, 20)
        XCTAssertEqual(ttfb.cold.median, 1050)
        XCTAssertEqual(ttfb.cold.p95, 1900)
        XCTAssertEqual(ttfb.warm.count, 1)
        XCTAssertNil(ttfb.warm.p95)
        XCTAssertEqual(api.timing["total"]?.cold.count, 1)
        XCTAssertNil(HistoryStatistics([snapshot(1, path: "custom:unparsed")], targets: ["claude"], now: now))
        XCTAssertNil(HistoryStatistics([snapshot(1, trusted: false)], targets: ["claude"], now: now))
        let outOfOrder = [snapshot(1, ip: "192.0.2.8", version: "3.2"),
                          snapshot(3, ip: "192.0.2.8", version: "3.2"),
                          snapshot(2, ip: "192.0.2.7", version: "3.2")]
        let sortedStats = try XCTUnwrap(HistoryStatistics(outOfOrder, targets: ["claude"], now: now))
        XCTAssertEqual(sortedStats.ipChanges, 2)
        XCTAssertEqual(sortedStats.ipStart, outOfOrder[1].timestamp)
    }
}
