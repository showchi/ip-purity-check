import Foundation

/// 仅汇总本机的可比端点样本。切换出口后仍可看路径变化，延迟和质询只取当前 IP。
struct HistoryStatistics {
    static let minimumSamples = 20
    static let minimumStableSpan: TimeInterval = 24 * 3600
    static let recentRunLimit = 5
    static let recentInterval: TimeInterval = 7 * 86400
    static let windowSize = 20
    typealias Observation = (offset: Int, timestamp: Date, sample: EndpointSample)
    typealias Timings = [String: (cold: Distribution, warm: Distribution)]

    struct Distribution {
        let count: Int
        let median: Double?
        let p95: Int?

        init(_ values: [Int]) {
            let sorted = values.filter { $0 > 0 }.sorted()
            count = sorted.count
            median = count == 0 ? nil : (Double(sorted[(count - 1) / 2]) + Double(sorted[count / 2])) / 2
            p95 = count < HistoryStatistics.minimumSamples ? nil : sorted[(95 * count + 99) / 100 - 1]
        }
    }

    struct Mean: Identifiable {
        let client: String
        let metric: String
        let pairs: Int
        let coldMs: Int
        let warmMs: Int
        var id: String { "\(client)/\(metric)" }

        init?(_ group: [EndpointSample]) {
            guard let first = group.first, let metric = first.speedMetric else { return nil }
            let paired = group.filter { $0.hasValidTiming && $0.validReuseMs != nil }
            guard !paired.isEmpty else { return nil }
            func average(_ key: KeyPath<EndpointSample, Int?>) -> Int? {
                let total = paired.reduce(0.0) { $0 + Double($1[keyPath: key] ?? 0) }
                return Int(exactly: (total / Double(paired.count)).rounded())
            }
            guard let cold = average(\.coldMs), let warm = average(\.warmMs) else { return nil }
            client = first.clientMode
            self.metric = metric
            pairs = paired.count
            coldMs = cold
            warmMs = warm
        }
    }

    /// 以单个端点、客户端的可比请求划分窗口。质询只对收到响应的请求计算。
    struct Window {
        let first: Date?
        let last: Date?
        let attempts: Int
        let responses: Int
        let expectedResponses: Int
        let challenges: Int
        let timing: Timings
        var frequentChallenges: Bool { responses >= 5 && challenges * 2 >= responses }

        init(_ observations: ArraySlice<Observation>) {
            first = observations.last?.timestamp
            last = observations.first?.timestamp
            let samples = observations.map(\.sample)
            attempts = samples.count
            responses = samples.filter { !CheckLocalization.transportFailCodes.contains($0.reasonCode ?? "") }.count
            expectedResponses = samples.filter(\.receivedExpectedResponse).count
            challenges = samples.filter(\.challenged).count
            let valid = samples.filter(\.hasValidTiming)
            timing = Dictionary(grouping: valid, by: { $0.speedMetric ?? "" }).mapValues { group in
                (Distribution(group.compactMap(\.coldMs)), Distribution(group.compactMap(\.validReuseMs)))
            }
        }
    }

    struct Row: Identifiable {
        let endpoint: String
        let client: String
        let includesCurrent: Bool
        let recent: Window
        let previous: Window
        private let all: Window
        var attempts: Int { all.attempts }
        var responses: Int { all.responses }
        var failures: Int { attempts - responses }
        var challenges: Int { all.challenges }
        var timing: Timings { all.timing }
        let challengeStreak: Int
        let responseErrors: [String: Int]
        let secondFailures: Int
        var id: String { "\(endpoint)/\(client)" }

        init(_ observations: [Observation], since cutoff: Date) {
            let samples = observations.map(\.sample)
            endpoint = samples[0].endpointID
            client = samples[0].clientMode
            includesCurrent = observations[0].offset == 0
            let size = HistoryStatistics.windowSize
            let comparison = observations.prefix(2 * size).prefix { $0.timestamp >= cutoff }
            recent = Window(comparison.prefix(size))
            previous = Window(comparison.dropFirst(size))
            all = Window(observations[...])
            // 按整条路径的检测次序计数，不能跨漏测、不同出口或客户端拼接连续记录。
            challengeStreak = observations.enumerated().prefix {
                $0.offset == $0.element.offset && $0.element.sample.challenged
            }.count
            responseErrors = samples.reduce(into: [:]) { counts, sample in
                guard let reason = sample.reasonCode,
                      ["API_ACCESS_DENIED", "WEB_ACCESS_DENIED", "SERVICE_RATE_LIMITED",
                       "SERVICE_UNAVAILABLE", "PROBE_ERROR"].contains(reason) else { return }
                counts[reason, default: 0] += 1
            }
            secondFailures = samples.filter { $0.secondFailed == true }.count
        }
    }

    let pathCount: Int
    let ipCount: Int
    let pathStart: Date
    let ipStart: Date
    let last: Date
    let ipChanges: Int
    let recentIPChanges: Int
    let stableCount: Int
    let stableSpan: TimeInterval
    var hasStableEgress: Bool {
        stableCount >= Self.minimumSamples && stableSpan >= Self.minimumStableSpan
            && ipChanges == 0 && asnChanges == 0 && countryChanges == 0
    }
    let asnChanges: Int
    let countryChanges: Int
    let countryObservations: Int
    let asnObservations: Int
    let geoCandidates: [String]
    let geoStreak: Int
    let geoMissingRuns: Int
    let reputationCounts: [String: Int]
    let runsWithoutReputationTime: Int
    let means: [Mean]
    let rows: [Row]
    let serviceRows: [Row]
    let missingPrimaryEndpoints: [String]
    var attempts: Int { rows.reduce(0) { $0 + $1.attempts } }
    var responses: Int { rows.reduce(0) { $0 + $1.responses } }
    var anomalies: [Row] {
        rows.filter { $0.failures > 0 || $0.challenges > 0 || !$0.responseErrors.isEmpty || $0.secondFailures > 0 }
    }

    init?(_ history: [HistorySnapshot], targets: Set<String>, now: Date = Date()) {
        guard let current = history.first, current.addressVerified == true, !current.ipv4.isEmpty,
              let version = current.scoringVersion, let identity = current.proxyIdentity,
              identity != "custom:unparsed", let mode = current.proxyMode, mode != "unknown"
        else { return nil }
        let cutoff = now.addingTimeInterval(-30 * 86400)
        let filtered = history.filter {
            $0.scoringVersion == version
                && $0.proxyMode == mode && $0.proxyIdentity == identity
                && $0.proxyBypassDigest == current.proxyBypassDigest
                && $0.proxyAccountDigest == current.proxyAccountDigest
                && $0.timestamp >= cutoff && $0.timestamp <= now
        }
        let timeline = filtered.enumerated().sorted { lhs, rhs in
            lhs.element.timestamp != rhs.element.timestamp
                ? lhs.element.timestamp > rhs.element.timestamp
                : lhs.offset < rhs.offset
        }.map(\.element)
        // 出口无法归属时，没有可计入分母的观测，但也不能跨过该次检测拼接连续记录。
        let path = timeline.filter { $0.addressVerified == true && !$0.ipv4.isEmpty }
        let local = path.filter { $0.ipv4 == current.ipv4 }
        guard let start = path.last, let first = local.last, local.first?.id == current.id else { return nil }
        pathCount = path.count
        ipCount = local.count
        pathStart = start.timestamp
        ipStart = first.timestamp
        last = current.timestamp
        let stable = timeline.prefix {
            $0.addressVerified == true && $0.ipv4 == current.ipv4 && !$0.asn.isEmpty && $0.asn == current.asn
        }
        stableCount = stable.count
        stableSpan = current.timestamp.timeIntervalSince(stable.last?.timestamp ?? current.timestamp)
        func changes(_ values: [String]) -> Int {
            let known = values.filter { !$0.isEmpty }
            return zip(known, known.dropFirst()).filter { $0 != $1 }.count
        }
        ipChanges = changes(path.map(\.ipv4))
        recentIPChanges = changes(path.prefix(Self.recentRunLimit).map(\.ipv4))
        asnChanges = changes(path.map(\.asn))
        let countries = path.filter { $0.locationVerified == true && !$0.country.isEmpty }.map(\.country)
        countryChanges = changes(countries)
        countryObservations = countries.count
        asnObservations = path.filter { !$0.asn.isEmpty }.count
        let candidates = Set(current.geoCandidates ?? [])
        geoCandidates = current.geoCandidates ?? []
        geoMissingRuns = local.filter {
            ($0.locationVerified != true || $0.country.isEmpty) && ($0.geoCandidates ?? []).isEmpty
        }.count
        geoStreak = candidates.count < 2 ? 0 : timeline.prefix {
            $0.addressVerified == true && $0.ipv4 == current.ipv4 && Set($0.geoCandidates ?? []) == candidates
        }.count
        // 同一条缓存反复出现只计一次。旧快照未记录来源及原始时间，不能以检测时间代替。
        var times: [String: Set<Int>] = [:]
        var missing = 0
        for snapshot in local {
            var hasObservation = false
            for (source, timestamp) in snapshot.reputationObservedAt ?? [:] {
                guard ["abuseipdb", "scamalytics", "ipqs"].contains(source), timestamp > 0,
                      Double(timestamp) >= cutoff.timeIntervalSince1970,
                      Double(timestamp) <= snapshot.timestamp.timeIntervalSince1970 else { continue }
                hasObservation = true
                times[source, default: []].insert(timestamp)
            }
            if !hasObservation { missing += 1 }
        }
        reputationCounts = times.mapValues(\.count)
        runsWithoutReputationTime = missing
        var observations: [Observation] = []
        for (offset, snapshot) in timeline.enumerated()
            where snapshot.addressVerified == true && snapshot.ipv4 == current.ipv4 {
            for sample in snapshot.endpointSamples ?? []
                where sample.statisticallyComparable && !targets.isDisjoint(with: sample.serviceIDs) {
                observations.append((offset, snapshot.timestamp, sample))
            }
        }
        let recentCutoff = now.addingTimeInterval(-Self.recentInterval)
        let grouped = Dictionary(grouping: observations, by: { "\($0.sample.endpointID)/\($0.sample.clientMode)" })
            .values.map { Row($0, since: recentCutoff) }.sorted { $0.id < $1.id }
        rows = grouped
        let endpoints = ["codex", "claude", "gemini", "antigravity"].filter(targets.contains)
            .compactMap(CheckClassification.primaryAPIID)
        let services = endpoints.flatMap { id in grouped.filter { $0.endpoint == id && $0.recent.attempts > 0 } }
        serviceRows = services
        missingPrimaryEndpoints = endpoints.filter { id in !services.contains { $0.endpoint == id } }
        means = Dictionary(grouping: observations.map(\.sample), by: { "\($0.clientMode)/\($0.speedMetric ?? "")" })
            .values.compactMap(Mean.init).sorted { $0.id < $1.id }
    }
}

private extension EndpointSample {
    var challenged: Bool { reasonCode == "API_CHALLENGE" || reasonCode == "WEB_CHALLENGE" }
    var receivedExpectedResponse: Bool {
        guard responseIssue == nil, unexpectedStatus != true, layer == "L1",
              (status == "pass" && (reasonCode ?? "").isEmpty) || (status == "warn" && reasonCode == "SLOW_RESPONSE")
        else { return false }
        if let expectedResponse { return expectedResponse }
        // 旧快照未存服务层判断，按相同版本的主探测状态码核对。网关 404 仅代表网关响应。
        return expectedHTTP(httpStatus)
    }
    func expectedHTTP(_ code: Int?) -> Bool {
        switch endpointID {
        case "openai_api": return [200, 401].contains(code)
        case "claude_api": return [200, 401, 405].contains(code)
        case "google_gemini_api", "antigravity_api": return [200, 404].contains(code)
        default: return false
        }
    }
    var validReuseMs: Int? {
        guard let warmMs, warmMs > 0, secondFailed != true, timing?.reused != false,
              (timing?.warmExitCode ?? 0) == 0, (timing?.warmReasonCode ?? "").isEmpty else { return nil }
        if let code = timing?.warmHTTPStatus, !expectedHTTP(code) { return nil }
        return warmMs
    }
    var hasValidTiming: Bool {
        ["ttfb", "total"].contains(speedMetric ?? "") && (coldMs ?? 0) > 0
            && receivedExpectedResponse
    }
    var statisticallyComparable: Bool {
        guard ["curl", "browser-tls", "urllib", "webkit"].contains(clientMode) else { return false }
        let received = (100...599).contains(httpStatus ?? 0) && httpStatus != 407
        if layer == "detector" {
            return received && reasonCode == "PROBE_ERROR" && ["origin", "content"].contains(responseIssue)
                && ["unknown", "warn"].contains(status) && (endpointID == "antigravity_daily"
                    || serviceIDs.contains { CheckClassification.primaryAPIID(for: $0) == endpointID })
        }
        guard ["L1", "L2"].contains(layer), ["pass", "warn", "fail"].contains(status),
              !["NETWORK_OFFLINE", "PROXY_AUTH_REQUIRED", "CLIENT_UNAVAILABLE", "PROXY_UNSUPPORTED",
                "PROBE_CANCELLED"].contains(reasonCode ?? "") else { return false }
        if reasonCode == "PROBE_ERROR" && (layer != "L1" || unexpectedStatus != true) { return false }
        return CheckLocalization.transportFailCodes.contains(reasonCode ?? "") || received
            || (endpointID == "claude_web_safari" && (challenged || reasonCode == "WEB_OK"))
    }
}
