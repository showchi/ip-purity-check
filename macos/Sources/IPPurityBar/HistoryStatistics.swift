import Foundation

/// 仅汇总本机的可比端点样本。切换出口后仍可看路径变化，延迟和质询只取当前 IP。
struct HistoryStatistics {
    static let minimumSamples = 20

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
            let paired = group.filter { $0.hasValidTiming && $0.secondFailed != true && ($0.warmMs ?? 0) > 0 }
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

    struct Row: Identifiable {
        let endpoint: String
        let client: String
        let attempts: Int
        let failures: Int
        let challenges: Int
        let challengeStreak: Int
        let responseErrors: [String: Int]
        let secondFailures: Int
        let timing: [String: (cold: Distribution, warm: Distribution)]
        var responses: Int { attempts - failures }
        var id: String { "\(endpoint)/\(client)" }

        init(_ observations: [(offset: Int, sample: EndpointSample)]) {
            let samples = observations.map(\.sample)
            endpoint = samples[0].endpointID
            client = samples[0].clientMode
            attempts = samples.count
            failures = samples.filter { CheckLocalization.transportFailCodes.contains($0.reasonCode ?? "") }.count
            challenges = samples.filter(\.challenged).count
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
            let valid = samples.filter(\.hasValidTiming)
            timing = Dictionary(grouping: valid, by: { $0.speedMetric ?? "" }).mapValues { group in
                (Distribution(group.compactMap(\.coldMs)),
                 Distribution(group.compactMap { $0.secondFailed == true ? nil : $0.warmMs }))
            }
        }
    }

    let pathCount: Int
    let ipCount: Int
    let pathStart: Date
    let ipStart: Date
    let last: Date
    let ipChanges: Int
    let asnChanges: Int
    let countryChanges: Int
    let countryObservations: Int
    let asnObservations: Int
    let geoCandidates: [String]
    let geoStreak: Int
    let geoMissingRuns: Int
    let means: [Mean]
    let rows: [Row]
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
            $0.addressVerified == true && !$0.ipv4.isEmpty && $0.scoringVersion == version
                && $0.proxyMode == mode && $0.proxyIdentity == identity
                && $0.proxyBypassDigest == current.proxyBypassDigest
                && $0.proxyAccountDigest == current.proxyAccountDigest
                && $0.timestamp >= cutoff && $0.timestamp <= now
        }
        let path = filtered.enumerated().sorted { lhs, rhs in
            lhs.element.timestamp != rhs.element.timestamp
                ? lhs.element.timestamp > rhs.element.timestamp
                : lhs.offset < rhs.offset
        }.map(\.element)
        let local = path.filter { $0.ipv4 == current.ipv4 }
        guard let start = path.last, let first = local.last, local.first?.id == current.id else { return nil }
        pathCount = path.count
        ipCount = local.count
        pathStart = start.timestamp
        ipStart = first.timestamp
        last = current.timestamp
        func changes(_ values: [String]) -> Int {
            let known = values.filter { !$0.isEmpty }
            return zip(known, known.dropFirst()).filter { $0 != $1 }.count
        }
        ipChanges = changes(path.map(\.ipv4))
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
        geoStreak = candidates.count < 2 ? 0 : path.prefix {
            $0.ipv4 == current.ipv4 && Set($0.geoCandidates ?? []) == candidates
        }.count
        var observations: [(offset: Int, sample: EndpointSample)] = []
        for (offset, snapshot) in path.enumerated() where snapshot.ipv4 == current.ipv4 {
            for sample in snapshot.endpointSamples ?? []
                where sample.statisticallyComparable && !targets.isDisjoint(with: sample.serviceIDs) {
                observations.append((offset, sample))
            }
        }
        rows = Dictionary(grouping: observations, by: { "\($0.sample.endpointID)/\($0.sample.clientMode)" })
            .values.map(Row.init).sorted { $0.id < $1.id }
        means = Dictionary(grouping: observations.map(\.sample), by: { "\($0.clientMode)/\($0.speedMetric ?? "")" })
            .values.compactMap(Mean.init).sorted { $0.id < $1.id }
    }
}

private extension EndpointSample {
    var challenged: Bool { reasonCode == "API_CHALLENGE" || reasonCode == "WEB_CHALLENGE" }
    var hasValidTiming: Bool {
        ["ttfb", "total"].contains(speedMetric ?? "") && (coldMs ?? 0) > 0
            && (status == "pass" || reasonCode == "SLOW_RESPONSE")
    }
    var statisticallyComparable: Bool {
        guard ["curl", "browser-tls", "urllib", "webkit"].contains(clientMode),
              ["L1", "L2"].contains(layer), ["pass", "warn", "fail"].contains(status),
              !["NETWORK_OFFLINE", "PROXY_AUTH_REQUIRED", "CLIENT_UNAVAILABLE", "PROXY_UNSUPPORTED",
                "PROBE_CANCELLED"].contains(reasonCode ?? "") else { return false }
        if reasonCode == "PROBE_ERROR" && (layer != "L1" || unexpectedStatus != true) { return false }
        let received = (100...599).contains(httpStatus ?? 0) && httpStatus != 407
        return CheckLocalization.transportFailCodes.contains(reasonCode ?? "") || received
            || (endpointID == "claude_web_safari" && (challenged || reasonCode == "WEB_OK"))
    }
}
