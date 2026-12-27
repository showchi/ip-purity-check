import Foundation
import SwiftUI

@MainActor
final class CheckerService: ObservableObject {
    enum BannerError: Equatable {
        case cliNotFound
        case cliEmptyOutput
        case cliTimedOut
        case cliFailed(exitCode: Int, detail: String)
        case keychainReadFailed
        case keychainRestored
        case scamalyticsPairIncomplete
        case keychainSaveFailed(OSStatus)
        case raw(String)

        func localizedMessage(l10n: L10n) -> String {
            switch self {
            case .cliNotFound: return l10n.cliNotFoundError
            case .cliEmptyOutput: return l10n.cliEmptyOutputError
            case .cliTimedOut: return l10n.cliTimedOutError
            case .cliFailed(let exitCode, let detail): return l10n.cliFailedError(exitCode: exitCode, detail: detail)
            case .keychainReadFailed: return l10n.keychainReadFailedError
            case .keychainRestored: return l10n.keychainRestoredNotice
            case .scamalyticsPairIncomplete: return l10n.scamalyticsPairIncompleteError
            case .keychainSaveFailed(let status): return l10n.keychainSaveFailedError(status)
            case .raw(let text): return text
            }
        }
    }

    @Published var report: PurityReport?
    @Published var isChecking = false
    @Published private(set) var activeError: BannerError?
    @Published var lastUpdated: Date?
    @Published var history: [HistorySnapshot] = []
    @Published var copiedIP = false

    var errorMessage: String? {
        activeError?.localizedMessage(l10n: l10n)
    }

    @AppStorage("customProxy") private var savedProxy: String = ""
    @AppStorage("repoPath") private var savedRepoPath: String = CheckerService.defaultRepoPath()
    @AppStorage("refreshIntervalSeconds") var refreshIntervalSeconds: Int = RefreshInterval.fifteenMinutes.rawValue
    @AppStorage("appLanguage") var appLanguageRaw: String = AppLanguage.system.rawValue
    @AppStorage("appTheme") var appThemeRaw: String = AppTheme.system.rawValue

    var appLanguage: AppLanguage {
        get { AppLanguage(rawValue: appLanguageRaw) ?? .system }
        set { appLanguageRaw = newValue.rawValue }
    }

    var appTheme: AppTheme {
        get { AppTheme(rawValue: appThemeRaw) ?? .system }
        set { appThemeRaw = newValue.rawValue }
    }

    var l10n: L10n { L10n(en: appLanguage.isEnglish) }

    // 检测只读取已保存的配置。表单编辑和钥匙串写入失败不改变正在使用的参数。
    private var savedCredentials = StoredCredentials()
    private var recoveredCredentials: StoredCredentials?
    @Published var customProxy = ""
    @Published var repoPath = ""
    @Published var abuseIPDBKey: String = ""
    @Published var scamalyticsURL: String = "" {
        didSet {
            if oldValue != scamalyticsURL { scamalyticsKey = "" }
        }
    }
    @Published var scamalyticsKey: String = ""
    @Published var ipqsKey: String = ""

    private var draftCredentials: StoredCredentials {
        StoredCredentials(
            abuseIPDBKey: abuseIPDBKey.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsURL: scamalyticsURL.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsKey: scamalyticsKey.trimmingCharacters(in: .whitespacesAndNewlines),
            ipqsKey: ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    func discardSettingsDraft() {
        customProxy = savedProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        repoPath = savedRepoPath.trimmingCharacters(in: .whitespacesAndNewlines)
        restoreCredentials(recoveredCredentials ?? savedCredentials)
    }

    private func restoreCredentials(_ credentials: StoredCredentials) {
        abuseIPDBKey = credentials.abuseIPDBKey
        scamalyticsURL = credentials.scamalyticsURL
        scamalyticsKey = credentials.scamalyticsKey
        ipqsKey = credentials.ipqsKey
    }

    func saveCredentials(
        reload: () -> StoredCredentials? = KeychainHelper.loadCredentials,
        save: (StoredCredentials) -> OSStatus = KeychainHelper.saveCredentials
    ) -> Bool {
        if !keychainLoaded {
            guard let recovered = reload() else {
                activeError = .keychainReadFailed
                return false
            }
            keychainLoaded = true
            // 不自动混合旧的 URL 与新密钥，恢复整包后由用户核对再保存。
            if !recovered.isEmpty {
                recoveredCredentials = recovered
                restoreCredentials(recovered)
                activeError = .keychainRestored
                return false
            }
        }
        let candidate = draftCredentials
        if candidate.scamalyticsURL.isEmpty != candidate.scamalyticsKey.isEmpty {
            activeError = .scamalyticsPairIncomplete
            return false
        }
        let status = save(candidate)
        if status != errSecSuccess {
            activeError = .keychainSaveFailed(status)
            return false
        }
        let proxy = customProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        let path = repoPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if proxy != savedProxy.trimmingCharacters(in: .whitespacesAndNewlines) { savedProxy = proxy }
        if path != savedRepoPath.trimmingCharacters(in: .whitespacesAndNewlines) { savedRepoPath = path }
        savedCredentials = candidate
        recoveredCredentials = nil
        // 新配置尚未获得结果，历史仍保留，但菜单栏和复制入口不再显示旧出口。
        report = nil
        lastUpdated = nil
        copiedIP = false
        activeError = nil
        return true
    }

    private var timer: Timer?
    private let maxHistory = 100
    private let historyRetentionDays = 30
    private var keychainLoaded = true

    private static var historyFileURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        let dir = base.appendingPathComponent("IPPurityBar", isDirectory: true)
        return dir.appendingPathComponent("history.json")
    }

    init(credentials: StoredCredentials?) {
        if let credentials {
            savedCredentials = credentials
        } else {
            keychainLoaded = false
        }
        discardSettingsDraft()
    }

    convenience init() {
        self.init(credentials: KeychainHelper.loadCredentials())
        history = Self.loadHistory(retentionDays: historyRetentionDays, maxCount: maxHistory)
        rescheduleTimer()
        Task {
            await runCheck()
        }
    }

    func clearHistory() {
        history.removeAll()
        try? FileManager.default.removeItem(at: Self.historyFileURL)
    }

    private static func loadHistory(retentionDays: Int, maxCount: Int) -> [HistorySnapshot] {
        let url = historyFileURL
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let decoded = try? decoder.decode([HistorySnapshot].self, from: data) else { return [] }
        let cutoff = Date().addingTimeInterval(-TimeInterval(retentionDays * 86_400))
        return Array(decoded.filter { $0.timestamp >= cutoff }.prefix(maxCount))
    }

    private static func saveHistory(_ items: [HistorySnapshot]) {
        let url = historyFileURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted]
        guard let data = try? encoder.encode(items) else { return }
        try? data.write(to: url, options: .atomic)
    }

    static func defaultRepoPath() -> String {
        // 若 .app 位于 <repo>/macos/dist/IPPurityBar.app，自动回推仓库根目录
        let bundleURL = Bundle.main.bundleURL
        let candidate = bundleURL
            .deletingLastPathComponent() // dist
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // repo
        if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("src/ip_purity_check/__main__.py").path) {
            return candidate.path
        }
        return ""
    }

    var menuBarTitle: String {
        if isChecking && report == nil {
            return "…"
        }
        if let report, let score = report.score {
            return "\(score)"
        }
        return "—"
    }

    var menuBarSymbol: String {
        guard let report else {
            return isChecking ? "arrow.triangle.2.circlepath" : "network.slash"
        }
        switch report.verdict {
        case "PASS": return "checkmark.shield.fill"
        case "WARN": return "exclamationmark.shield.fill"
        case "FAIL": return "xmark.shield.fill"
        default: return "questionmark.diamond.fill"
        }
    }

    var statusColor: Color {
        guard let report else { return .secondary }
        switch report.verdict {
        case "PASS": return .green
        case "WARN": return .orange
        case "FAIL": return .red
        default: return .gray
        }
    }

    /// X05: 生成不含认证凭据的代理配置身份（仅保留 scheme://host:port 或空字符串），防止不同自定义代理混算漂移
    nonisolated static func proxyIdentity(for rawProxy: String) -> String {
        let trimmed = rawProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
        guard let comps = URLComponents(string: candidate), let host = comps.host, !host.isEmpty else {
            return "custom:unparsed"
        }
        let scheme = (comps.scheme ?? "http").lowercased()
        let portPart = comps.port.map { ":\($0)" } ?? ""
        return "\(scheme)://\(host.lowercased())\(portPart)"
    }

    /// 仅在相同 scoringVersion、proxyMode 与 proxyIdentity 的最近 5 条记录内检测出口漂移
    var driftMessage: String? {
        guard let current = report, !current.ipv4.isEmpty else { return nil }
        let currentVersion = current.scoringVersion ?? "1.0"
        let currentMode = current.proxySource
        let currentIdentity = Self.proxyIdentity(for: configuration.proxy)
        let recent = history
            .filter {
                ($0.scoringVersion ?? "1.0") == currentVersion
                    && $0.proxyMode == currentMode
                    && ($0.proxyIdentity ?? "") == currentIdentity
            }
            .prefix(5)
            .filter { !$0.ipv4.isEmpty }
        guard recent.count >= 2 else { return nil }
        let uniqueIPs = Set(recent.map(\.ipv4))
        let uniqueASNs = Set(recent.map(\.asn).filter { !$0.isEmpty })
        if uniqueIPs.count >= 2 {
            if l10n.en {
                if uniqueASNs.count >= 2 {
                    return "Egress drift: \(uniqueIPs.count) IPs / \(uniqueASNs.count) ASNs in last \(recent.count) checks (dynamic pool suspected)"
                }
                return "Egress IP changed: \(uniqueIPs.count) different IPs in last \(recent.count) checks"
            }
            if uniqueASNs.count >= 2 {
                return "检测到出口漂移：最近 \(recent.count) 次出现 \(uniqueIPs.count) 个 IP / \(uniqueASNs.count) 个 ASN（疑似动态出口池）"
            }
            return "检测到出口 IP 变化：最近 \(recent.count) 次出现 \(uniqueIPs.count) 个不同 IP"
        }
        return nil
    }

    func rescheduleTimer() {
        timer?.invalidate()
        timer = nil
        let interval = refreshIntervalSeconds
        guard interval > 0 else { return }
        timer = Timer.scheduledTimer(withTimeInterval: TimeInterval(interval), repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.runCheck()
            }
        }
    }

    struct CheckConfiguration {
        let proxy: String
        let repoPath: String
        let credentials: StoredCredentials
    }

    private var configuration: CheckConfiguration {
        var credentials = savedCredentials
        // 旧版本可能只保存过半组，不能与环境或 .env 中的另一半拼接。
        if credentials.scamalyticsURL.isEmpty || credentials.scamalyticsKey.isEmpty {
            credentials.scamalyticsURL = ""
            credentials.scamalyticsKey = ""
        }
        return CheckConfiguration(proxy: savedProxy.trimmingCharacters(in: .whitespacesAndNewlines),
                                  repoPath: savedRepoPath.trimmingCharacters(in: .whitespacesAndNewlines),
                                  credentials: credentials)
    }

    private var pendingCheck: CheckConfiguration?

    // 在保存事件内同步标记旧任务失效，连续保存仅保留最后一次快照。
    func requestCheckAfterSave() {
        pendingCheck = configuration
        guard !isChecking else { return }
        Task { await runCheck() }
    }

    func runCheck() async {
        await runChecks(using: performCheck, persist: Self.saveHistory)
    }

    func runChecks(
        using operation: (CheckConfiguration) async throws -> PurityReport,
        persist: ([HistorySnapshot]) -> Void
    ) async {
        guard !isChecking else { return }
        isChecking = true
        defer { isChecking = false }
        repeat {
            let input = pendingCheck ?? configuration
            pendingCheck = nil
            activeError = nil
            do {
                let merged = try await operation(input)
                guard pendingCheck == nil else { continue }
                self.report = merged
                self.lastUpdated = Date()
                if !merged.ipv4.isEmpty {
                    let snap = HistorySnapshot(
                        timestamp: Date(),
                        ipv4: merged.ipv4,
                        asn: merged.asn,
                        country: merged.country,
                        score: merged.score,
                        verdict: merged.verdict,
                        scoringVersion: merged.scoringVersion,
                        proxyMode: merged.proxySource,
                        proxyIdentity: Self.proxyIdentity(for: input.proxy)
                    )
                    history.insert(snap, at: 0)
                    let cutoff = Date().addingTimeInterval(-TimeInterval(historyRetentionDays * 86_400))
                    history = Array(history.filter { $0.timestamp >= cutoff }.prefix(maxHistory))
                    persist(history)
                }
            } catch let cliError as CLIExecutionError {
                if pendingCheck == nil { activeError = cliError.bannerError }
            } catch ProcessRunnerError.timedOut {
                if pendingCheck == nil { activeError = .cliTimedOut }
            } catch {
                if pendingCheck == nil { activeError = .raw(error.localizedDescription) }
            }
        } while pendingCheck != nil
    }

    private func performCheck(_ input: CheckConfiguration) async throws -> PurityReport {
        let proxy = input.proxy
        let configuredRepo = input.repoPath
        let abuseKey = input.credentials.abuseIPDBKey
        let scamURL = input.credentials.scamalyticsURL
        let scamKey = input.credentials.scamalyticsKey
        let iqKey = input.credentials.ipqsKey

        let shouldRunWKWebView: Bool
        if #available(macOS 14.0, *) {
            shouldRunWKWebView = true
        } else {
            // macOS 13 不支持 WKWebsiteDataStore.proxyConfigurations，自定义代理下跳过覆盖避免误判
            shouldRunWKWebView = proxy.isEmpty
        }

        async let cliDataTask = Task.detached(priority: .userInitiated) {
            try Self.executeCLI(
                repoPath: configuredRepo,
                proxy: proxy,
                abuseIPDBKey: abuseKey,
                scamalyticsURL: scamURL,
                scamalyticsKey: scamKey,
                ipqsKey: iqKey
            )
        }.value

        let data: Data
        let claudeResult: ClaudeWebProbeResult?
        if shouldRunWKWebView {
            async let claudeProbeTask = ClaudeWebProbe.run(proxy: proxy, timeout: 8.0)
            (data, claudeResult) = (try await cliDataTask, await claudeProbeTask)
        } else {
            data = try await cliDataTask
            claudeResult = nil
        }

        let decoded = try JSONDecoder().decode(PurityReport.self, from: data)
        let merged: PurityReport
        if let claudeResult {
            // C08/H02: 自定义代理优先覆盖 ALL_PROXY 传给 Python 与 WKWebView；
            // HTTPS 代理、NO_PROXY 分流或未设自定义代理但存在环境变量代理时，标记 supplemental 独立展示
            let env = ProcessInfo.processInfo.environment
            let hasEnvProxy = ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]
                .contains { !(env[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            let hasNoProxy = ["NO_PROXY", "no_proxy"]
                .contains { !(env[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            let isHttpsProxy = proxy.lowercased().hasPrefix("https://")
            let safariPathComparable = !hasNoProxy && !isHttpsProxy && (!proxy.isEmpty || !hasEnvProxy)
            let withSafari = Self.insertingClaudeProbe(claudeResult, into: decoded, comparable: safariPathComparable)
            if safariPathComparable {
                do {
                    let encoded = try JSONEncoder().encode(withSafari)
                    let recomputedData = try await Task.detached(priority: .userInitiated, operation: {
                        try Self.recomputeViaCLI(inputData: encoded, repoPath: configuredRepo)
                    }).value
                    merged = try JSONDecoder().decode(PurityReport.self, from: recomputedData)
                } catch {
                    NSLog("IPPurityBar recompute fallback: %@", error.localizedDescription)
                    merged = Self.applyingClaudeProbe(claudeResult, to: decoded, l10n: l10n)
                }
            } else {
                // 路径不可比：保留双证据，不参与评分
                merged = withSafari
            }
        } else if proxy.lowercased().hasPrefix("https://") {
            // J06: HTTPS 代理暂不支持 WKWebView TLS 配置，显式写入 skip 检查项避免静默缺失
            let skipProbe = ClaudeWebProbeResult(
                status: "skip",
                summary: "HTTPS 代理暂不支持 Safari 内核探测，已跳过",
                details: "macOS ProxyConfiguration(httpCONNECTProxy:) 未配置 TLS；仅保留 CLI 检测结果",
                penalty: 0,
                reasonCode: "PROXY_UNSUPPORTED",
                layer: "supplemental",
                safariState: "https_proxy_skipped"
            )
            merged = Self.insertingClaudeProbe(skipProbe, into: decoded, comparable: false)
        } else {
            merged = decoded
        }
        return merged
    }

    /// 构造带 claude_web_safari 补充证据的报告，交由 Python --recompute 统一评分与裁决
    private static func insertingClaudeProbe(_ probe: ClaudeWebProbeResult, into report: PurityReport, comparable: Bool = true) -> PurityReport {
        var newChecks = report.checks
        let safariIsChallenge = probe.reasonCode == "WEB_CHALLENGE" || (probe.status == "warn" && probe.summary.contains("人机验证"))
        let resolvedReason: String? = !probe.reasonCode.isEmpty
            ? probe.reasonCode
            : (safariIsChallenge ? "WEB_CHALLENGE" : nil)
        let resolvedLayer = comparable ? (probe.layer.isEmpty ? "L2" : probe.layer) : "supplemental"
        let safariMeta = CheckMeta(httpStatus: probe.httpStatus, safariState: probe.safariState)
        let safariCheck = CheckItem(
            checkId: "claude_web_safari",
            name: "服务: Claude Web (Safari 内核)",
            status: probe.status,
            summary: probe.summary,
            details: comparable ? probe.details : "[独立路径，不参与评分] \(probe.details)",
            penalty: comparable ? probe.penalty : 0,
            critical: false,
            reasonCode: resolvedReason,
            latencyMs: probe.latencyMs,
            layer: resolvedLayer,
            clientMode: "webkit",
            meta: safariMeta.isEmpty ? nil : safariMeta
        )
        if let idx = newChecks.firstIndex(where: { $0.checkId == "claude_web_safari" }) {
            newChecks[idx] = safariCheck
        } else if let curlIdx = newChecks.firstIndex(where: { $0.checkId == "claude_web" || $0.name == "服务: Claude Web" }) {
            newChecks.insert(safariCheck, at: curlIdx + 1)
        } else {
            newChecks.append(safariCheck)
        }
        return PurityReport(
            proxyUsed: report.proxyUsed,
            proxySource: report.proxySource,
            schemaVersion: report.schemaVersion,
            scoringVersion: report.scoringVersion,
            assessmentMode: report.assessmentMode,
            ipv4: report.ipv4,
            country: report.country,
            region: report.region,
            city: report.city,
            asn: report.asn,
            isp: report.isp,
            org: report.org,
            ipType: report.ipType,
            timezone: report.timezone,
            ipv6: report.ipv6,
            ipv6Country: report.ipv6Country,
            score: report.score,
            verdict: report.verdict,
            verdictLabel: report.verdictLabel,
            reasonCodes: report.reasonCodes,
            dimensions: report.dimensions,
            services: report.services,
            coverage: report.coverage,
            checks: newChecks,
            recommendations: report.recommendations,
            manualLinks: report.manualLinks,
            elapsedMs: report.elapsedMs
        )
    }

    /// D04/D07: 离线回退合并：忽略取消项；证据改变结论时清空旧分数与旧维度，避免展示失真分值
    static func applyingClaudeProbe(_ probe: ClaudeWebProbeResult, to report: PurityReport, l10n: L10n) -> PurityReport {
        let withSafari = insertingClaudeProbe(probe, into: report, comparable: true)
        let newChecks = withSafari.checks
        if probe.reasonCode == "PROBE_CANCELLED" {
            return withSafari
        }
        let safariIsChallenge = probe.reasonCode == "WEB_CHALLENGE" || (probe.status == "warn" && probe.summary.contains("人机验证"))
        var scoreInvalidated = false

        // 同步更新 Claude 服务卡片（不覆盖 API 自身的 warn/fail；不因路径未确认而静默抹除 curl 告警）
        let claudeAPICheck = report.checks.first { $0.checkId == "claude_api" }
        let curlWeb = report.checks.first { $0.checkId == "claude_web" }
        let hasWebResult = curlWeb.map {
            $0.layer != "supplemental" && $0.reasonCode != "PROBE_CANCELLED"
                && ["pass", "warn", "fail"].contains($0.status)
        } ?? false
        var newServices = report.services
        if var svcs = newServices, let sIdx = svcs.firstIndex(where: { $0.id == "claude" }) {
            let old = svcs[sIdx]
            let newSvcStatus: String
            let newSvcDetail: String
            var newLayer = old.layer
            var newReasonCodes = old.reasonCodes
            // 与 Python 服务聚合保持一致，补充原因码但不降低已有失败的严重程度。
            let reason = safariIsChallenge ? "WEB_CHALLENGE" : probe.reasonCode
            if !reason.isEmpty && !newReasonCodes.contains(reason) {
                newReasonCodes.append(reason)
            }
            let probeLayer = probe.layer.isEmpty ? "L2" : probe.layer
            // curl 无有效结果时先恢复 API 自身的状态，再合并 Safari。
            var baseStatus = old.status
            var baseDetail = old.detail
            var baseDetailCodes = old.detailCodes
            let hasEndpointEvidence = probeLayer != "detector"
                && !["NETWORK_OFFLINE", "PROXY_AUTH_REQUIRED", "CLIENT_UNAVAILABLE", "PROXY_UNSUPPORTED"].contains(probe.reasonCode)
                && ["pass", "warn", "fail"].contains(probe.status)
            if !hasWebResult, hasEndpointEvidence,
               let api = claudeAPICheck, api.status == "pass" || api.status == "warn",
               api.layer != "supplemental", api.reasonCode != "PROBE_CANCELLED",
               api.reasonCode != "PROXY_AUTH_REQUIRED" {
                baseStatus = api.status
                newLayer = api.layer ?? (api.status == "warn" ? "L2" : "L1")
                if api.status == "warn" {
                    let apiCode = CheckLocalization.warningDetailCode(
                        for: api.reasonCode, layer: api.layer, scope: "api"
                    )
                    baseDetailCodes = old.latencyMs != nil ? ["latency", apiCode] : [apiCode]
                } else {
                    baseDetailCodes = old.latencyMs != nil ? ["latency"] : ["ok"]
                }
                baseDetail = CheckLocalization.renderDetailCodes(baseDetailCodes ?? [], latencyMs: old.latencyMs, l10n: l10n)
            }
            var newDetailCodes = baseDetailCodes
            if claudeAPICheck?.status == "fail" || baseStatus == "fail" {
                newSvcStatus = "fail"
                newSvcDetail = baseDetail
            } else if probe.status == "fail" && (baseStatus == "pass" || baseStatus == "warn") {
                newSvcStatus = "fail"
                let failureCode = CheckLocalization.transportFailCodes.contains(probe.reasonCode)
                    ? "safari:network_error"
                    : "safari:blocked"
                if claudeAPICheck?.reasonCode == "PROXY_AUTH_REQUIRED" {
                    newDetailCodes = [failureCode, "api:proxy_auth"]
                } else {
                    newDetailCodes = [failureCode]
                }
                newSvcDetail = CheckLocalization.renderDetailCodes(newDetailCodes ?? [], latencyMs: old.latencyMs, l10n: l10n)
                newLayer = probeLayer
            } else if probe.status == "warn" && baseStatus == "pass" {
                newSvcStatus = "warn"
                let warnCode = CheckLocalization.warningDetailCode(
                    for: reason, layer: probeLayer, scope: "safari"
                )
                newDetailCodes = old.latencyMs != nil ? ["latency", warnCode] : [warnCode]
                newSvcDetail = CheckLocalization.renderDetailCodes(newDetailCodes ?? [], latencyMs: old.latencyMs, l10n: l10n)
                newLayer = probeLayer
            } else {
                newSvcStatus = baseStatus
                newSvcDetail = baseDetail
            }
            svcs[sIdx] = ServiceReport(
                id: old.id, title: old.title, status: newSvcStatus,
                layer: newLayer, latencyMs: old.latencyMs, reasonCodes: newReasonCodes,
                detail: newSvcDetail, detailCodes: newDetailCodes, target: old.target
            )
            newServices = svcs
        }

        var updatedRecs = report.recommendations
        var updatedVerdict = report.verdict
        var updatedVerdictLabel = report.verdictLabel
        var updatedReasons = report.reasonCodes ?? []
        let normalizedSafariReason = safariIsChallenge ? "WEB_CHALLENGE" : probe.reasonCode
        if ["warn", "fail"].contains(probe.status), !normalizedSafariReason.isEmpty,
           !updatedReasons.contains(normalizedSafariReason) {
            updatedReasons.append(normalizedSafariReason)
        }
        let challengeRec = "真实 Safari 内核访问 claude.ai 触发了人机验证，如频繁弹盾建议更换节点。"
        let failRec = "真实 Safari 内核访问 claude.ai 失败或被拦截，请检查节点地区与连通性。"
        if safariIsChallenge {
            updatedRecs.removeAll { $0 == challengeRec }
            updatedRecs.insert(challengeRec, at: 0)
            scoreInvalidated = true
        } else if probe.status == "warn" {
            let warnRec = probe.layer == "detector"
                ? "Safari 探测未完成，无法确认 claude.ai 的访问状态，请检查本地网络后重试。"
                : "真实 Safari 内核访问 claude.ai 返回异常状态，建议人工复核。"
            updatedRecs.removeAll { $0 == warnRec }
            updatedRecs.insert(warnRec, at: 0)
            scoreInvalidated = true
        } else if probe.status == "fail" {
            updatedRecs.removeAll { $0 == failRec }
            updatedRecs.insert(failRec, at: 0)
            scoreInvalidated = true
        }
        if scoreInvalidated && updatedVerdict == "PASS" {
            updatedVerdict = "WARN"
            updatedVerdictLabel = "可用，但存在风险提示或部分维度未达标"
        }
        // X06: 结论已从 PASS 降级时，清除互相矛盾的正向推荐文案
        if scoreInvalidated && updatedVerdict != "PASS" {
            updatedRecs.removeAll { $0.contains("表现良好") }
        }
        return PurityReport(
            proxyUsed: report.proxyUsed,
            proxySource: report.proxySource,
            schemaVersion: report.schemaVersion,
            scoringVersion: report.scoringVersion,
            assessmentMode: report.assessmentMode,
            ipv4: report.ipv4,
            country: report.country,
            region: report.region,
            city: report.city,
            asn: report.asn,
            isp: report.isp,
            org: report.org,
            ipType: report.ipType,
            timezone: report.timezone,
            ipv6: report.ipv6,
            ipv6Country: report.ipv6Country,
            score: scoreInvalidated ? nil : report.score,
            verdict: updatedVerdict,
            verdictLabel: updatedVerdictLabel,
            reasonCodes: updatedReasons,
            dimensions: scoreInvalidated ? nil : report.dimensions,
            services: newServices,
            coverage: report.coverage,
            checks: newChecks,
            recommendations: updatedRecs,
            manualLinks: report.manualLinks,
            elapsedMs: report.elapsedMs
        )
    }

    private nonisolated static func recomputeViaCLI(inputData: Data, repoPath: String) throws -> Data {
        let fm = FileManager.default
        let process = Process()
        var env = ProcessInfo.processInfo.environment
        let extraPaths = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        let currentPath = env["PATH"] ?? ""
        let merged = (extraPaths + currentPath.split(separator: ":").map(String.init))
        env["PATH"] = Array(NSOrderedSet(array: merged)).compactMap { $0 as? String }.joined(separator: ":")

        let trimmedRepo = repoPath
        let repoModulePath = (trimmedRepo as NSString).appendingPathComponent("src/ip_purity_check/__main__.py")
        let bundledResourcesURL = Bundle.main.resourceURL
        let bundledModulePath = bundledResourcesURL?.appendingPathComponent("ip_purity_check/__main__.py").path ?? ""

        if !trimmedRepo.isEmpty && fm.fileExists(atPath: repoModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            process.currentDirectoryURL = URL(fileURLWithPath: trimmedRepo)
            env["PYTHONPATH"] = (trimmedRepo as NSString).appendingPathComponent("src")
            process.arguments = ["-m", "ip_purity_check", "--recompute"]
        } else if let cliPath = findExecutable(named: "ip-purity-check", in: env["PATH"] ?? "") {
            process.executableURL = URL(fileURLWithPath: cliPath)
            process.arguments = ["--recompute"]
        } else if let resURL = bundledResourcesURL, fm.fileExists(atPath: bundledModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            env["PYTHONPATH"] = resURL.path
            process.arguments = ["-m", "ip_purity_check", "--recompute"]
        } else {
            throw NSError(domain: "IPPurityBar", code: 2, userInfo: [NSLocalizedDescriptionKey: "recompute CLI unavailable"])
        }

        process.environment = env
        let (outData, errData) = try ProcessRunner.run(process, input: inputData, timeout: 10)
        let errText = String(data: errData.prefix(500), encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard (process.terminationStatus == 0 || process.terminationStatus == 2 || process.terminationStatus == 3),
              !outData.isEmpty else {
            let detail = errText.isEmpty ? "recompute failed (exit \(process.terminationStatus))" : "recompute failed (exit \(process.terminationStatus)): \(errText)"
            throw NSError(domain: "IPPurityBar", code: Int(process.terminationStatus), userInfo: [NSLocalizedDescriptionKey: detail])
        }
        return outData
    }

    func copyIP(_ ip: String) {
        guard !ip.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
        copiedIP = true
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            self.copiedIP = false
        }
    }

    private nonisolated static func executeCLI(
        repoPath: String,
        proxy: String,
        abuseIPDBKey: String,
        scamalyticsURL: String,
        scamalyticsKey: String,
        ipqsKey: String
    ) throws -> Data {
        let fm = FileManager.default
        let process = Process()
        var env = ProcessInfo.processInfo.environment
        // 通过环境变量向子进程传入可选 API Key（不走命令行参数，优先于 .env）
        if !abuseIPDBKey.isEmpty {
            env["ABUSEIPDB_API_KEY"] = abuseIPDBKey
        }
        if !scamalyticsURL.isEmpty {
            env["SCAMALYTICS_API_URL"] = scamalyticsURL
        }
        if !scamalyticsKey.isEmpty {
            env["SCAMALYTICS_API_KEY"] = scamalyticsKey
        }
        if !ipqsKey.isEmpty {
            env["IPQS_API_KEY"] = ipqsKey
        }
        // 补齐常见 Homebrew / 系统路径，避免从 Finder 启动时找不到 curl 或 ip-purity-check
        let extraPaths = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        let currentPath = env["PATH"] ?? ""
        let merged = (extraPaths + currentPath.split(separator: ":").map(String.init))
        env["PATH"] = Array(NSOrderedSet(array: merged)).compactMap { $0 as? String }.joined(separator: ":")

        var args: [String] = []
        let trimmedRepo = repoPath
        let repoModulePath = (trimmedRepo as NSString).appendingPathComponent("src/ip_purity_check/__main__.py")
        let bundledResourcesURL = Bundle.main.resourceURL
        let bundledModulePath = bundledResourcesURL?.appendingPathComponent("ip_purity_check/__main__.py").path ?? ""

        if !trimmedRepo.isEmpty && fm.fileExists(atPath: repoModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            process.currentDirectoryURL = URL(fileURLWithPath: trimmedRepo)
            env["PYTHONPATH"] = (trimmedRepo as NSString).appendingPathComponent("src")
            args = ["-m", "ip_purity_check", "--json"]
        } else if let cliPath = findExecutable(named: "ip-purity-check", in: env["PATH"] ?? "") {
            process.executableURL = URL(fileURLWithPath: cliPath)
            if !trimmedRepo.isEmpty && fm.fileExists(atPath: trimmedRepo) {
                process.currentDirectoryURL = URL(fileURLWithPath: trimmedRepo)
            }
            args = ["--json"]
        } else if let resURL = bundledResourcesURL, fm.fileExists(atPath: bundledModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            env["PYTHONPATH"] = resURL.path
            // 内置模式下若未填写仓库目录，自动尝试读取 ~/.config/ip-purity-check/.env
            let homeConfig = (NSHomeDirectory() as NSString).appendingPathComponent(".config/ip-purity-check")
            if !trimmedRepo.isEmpty && fm.fileExists(atPath: trimmedRepo) {
                process.currentDirectoryURL = URL(fileURLWithPath: trimmedRepo)
            } else if fm.fileExists(atPath: (homeConfig as NSString).appendingPathComponent(".env")) {
                process.currentDirectoryURL = URL(fileURLWithPath: homeConfig)
            }
            args = ["-m", "ip_purity_check", "--json"]
        } else {
            throw CLIExecutionError.cliNotFound
        }

        // 通过 ALL_PROXY 环境变量传递代理地址，避免含账密的 URL 出现在子进程命令行 (ps) 中
        if !proxy.isEmpty {
            env["ALL_PROXY"] = proxy
        }

        process.environment = env
        process.arguments = args

        // IPv4 最多四次串行回退，随后并发查询风险库，另留子进程启动与清理时间。
        let (outData, errData) = try ProcessRunner.run(process, timeout: 60)

        // 退出码 0 (PASS/WARN)、2 (FAIL) 和 3 (UNKNOWN) 都会输出合法 JSON
        if process.terminationStatus == 0 || process.terminationStatus == 2 || process.terminationStatus == 3 {
            guard !outData.isEmpty else {
                throw CLIExecutionError.emptyOutput
            }
            return outData
        }

        let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        throw CLIExecutionError.failed(exitCode: Int(process.terminationStatus), detail: errText)
    }

    enum CLIExecutionError: Error, LocalizedError {
        case cliNotFound
        case emptyOutput
        case failed(exitCode: Int, detail: String)

        var bannerError: BannerError {
            switch self {
            case .cliNotFound: return .cliNotFound
            case .emptyOutput: return .cliEmptyOutput
            case .failed(let exitCode, let detail): return .cliFailed(exitCode: exitCode, detail: detail)
            }
        }

        func localizedMessage(l10n: L10n) -> String {
            bannerError.localizedMessage(l10n: l10n)
        }

        var errorDescription: String? {
            localizedMessage(l10n: L10n(en: AppLanguage.system.isEnglish))
        }
    }

    private nonisolated static func findPython() -> String {
        for candidate in ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"] {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return "/usr/bin/python3"
    }

    private nonisolated static func findExecutable(named name: String, in pathEnv: String) -> String? {
        for dir in pathEnv.split(separator: ":") {
            let full = (String(dir) as NSString).appendingPathComponent(name)
            if FileManager.default.isExecutableFile(atPath: full) {
                return full
            }
        }
        return nil
    }
}
