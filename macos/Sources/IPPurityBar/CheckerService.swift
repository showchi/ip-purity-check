import Foundation
import SwiftUI

@MainActor
final class CheckerService: ObservableObject {
    @Published var report: PurityReport?
    @Published var isChecking = false
    @Published var errorMessage: String?
    @Published var lastUpdated: Date?
    @Published var history: [HistorySnapshot] = []
    @Published var copiedIP = false

    @AppStorage("customProxy") var customProxy: String = ""
    @AppStorage("repoPath") var repoPath: String = CheckerService.defaultRepoPath()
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

    @Published var abuseIPDBKey: String = ""
    @Published var scamalyticsURL: String = ""
    @Published var scamalyticsKey: String = ""
    @Published var ipqsKey: String = ""

    @discardableResult
    func saveCredentials() -> Bool {
        let candidate = StoredCredentials(
            abuseIPDBKey: abuseIPDBKey.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsURL: scamalyticsURL.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsKey: scamalyticsKey.trimmingCharacters(in: .whitespacesAndNewlines),
            ipqsKey: ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        if !keychainLoaded && candidate.isEmpty {
            errorMessage = l10n.en
                ? "Keychain was not unlocked earlier; empty save cancelled to avoid deleting existing keys."
                : "此前未能读取钥匙串，已阻止空保存以免误删原有凭据。"
            return false
        }
        let status = KeychainHelper.saveCredentials(candidate)
        if status != errSecSuccess {
            errorMessage = l10n.en
                ? "Failed to save credentials to Keychain (OSStatus \(status))"
                : "保存到系统钥匙串失败 (OSStatus \(status))"
            return false
        }
        keychainLoaded = true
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

    init() {
        // 合并为单条 Keychain 记录后，启动时最多只需 1 次钥匙串读取授权
        if let creds = KeychainHelper.loadCredentials() {
            keychainLoaded = true
            abuseIPDBKey = creds.abuseIPDBKey
            scamalyticsURL = creds.scamalyticsURL
            scamalyticsKey = creds.scamalyticsKey
            ipqsKey = creds.ipqsKey
        } else {
            keychainLoaded = false
        }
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

    /// 仅在相同 scoringVersion 与 proxyMode 的最近 5 条记录内检测出口漂移，避免跨环境/跨版本混算
    var driftMessage: String? {
        guard let current = report else { return nil }
        let currentVersion = current.scoringVersion ?? "1.0"
        let currentMode = current.proxySource
        let recent = history
            .filter { ($0.scoringVersion ?? "1.0") == currentVersion && $0.proxyMode == currentMode }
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

    func runCheck() async {
        guard !isChecking else { return }
        isChecking = true
        errorMessage = nil
        defer { isChecking = false }

        let proxy = customProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        let configuredRepo = repoPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let abuseKey = abuseIPDBKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let scamURL = scamalyticsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let scamKey = scamalyticsKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let iqKey = ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)

        let shouldRunWKWebView: Bool
        if #available(macOS 14.0, *) {
            shouldRunWKWebView = true
        } else {
            // macOS 13 不支持 WKWebsiteDataStore.proxyConfigurations，自定义代理下跳过覆盖避免误判
            shouldRunWKWebView = proxy.isEmpty
        }

        do {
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
            let merged = claudeResult.map { Self.applyingClaudeProbe($0, to: decoded, l10n: l10n) } ?? decoded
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
                    proxyMode: merged.proxySource
                )
                history.insert(snap, at: 0)
                let cutoff = Date().addingTimeInterval(-TimeInterval(historyRetentionDays * 86_400))
                history = Array(history.filter { $0.timestamp >= cutoff }.prefix(maxHistory))
                Self.saveHistory(history)
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    /// 保留 curl 与 WKWebView 双证据，不再粗暴覆盖删除原有检测项
    private static func applyingClaudeProbe(_ probe: ClaudeWebProbeResult, to report: PurityReport, l10n: L10n) -> PurityReport {
        var newChecks = report.checks
        let safariIsChallenge = probe.status == "warn" && probe.summary.contains("人机验证")
        let safariCheck = CheckItem(
            checkId: "claude_web_safari",
            name: "服务: Claude Web (Safari 内核)",
            status: probe.status,
            summary: probe.summary,
            details: probe.details,
            penalty: probe.penalty,
            critical: false,
            reasonCode: safariIsChallenge ? "WEB_CHALLENGE" : nil,
            layer: "L2"
        )
        if let idx = newChecks.firstIndex(where: { $0.checkId == "claude_web_safari" }) {
            newChecks[idx] = safariCheck
        } else if let curlIdx = newChecks.firstIndex(where: { $0.checkId == "claude_web" || $0.name == "服务: Claude Web" }) {
            newChecks.insert(safariCheck, at: curlIdx + 1)
        } else {
            newChecks.append(safariCheck)
        }

        // 同步更新 Claude 服务卡片（综合 curl + Safari 双证据，不覆盖 API 自身的 warn/fail）
        let claudeAPICheck = report.checks.first { $0.checkId == "claude_api" }
        var newServices = report.services
        if var svcs = newServices, let sIdx = svcs.firstIndex(where: { $0.id == "claude" }) {
            let old = svcs[sIdx]
            let newSvcStatus: String
            let newSvcDetail: String
            var newLayer = old.layer
            var newReasonCodes = old.reasonCodes
            let latencyPrefix = old.latencyMs.map { "\($0)ms · " } ?? ""
            if claudeAPICheck?.status == "fail" || (old.status == "fail" && (old.detail == "API 受阻" || old.detail == l10n.agentAPIBlocked)) {
                newSvcStatus = "fail"
                newSvcDetail = old.detail
            } else if probe.status == "fail" {
                newSvcStatus = "fail"
                newSvcDetail = l10n.agentSafariBlocked
                newLayer = "L2"
            } else if safariIsChallenge {
                newSvcStatus = "warn"
                newSvcDetail = "\(latencyPrefix)\(l10n.agentWebVerify)"
                newLayer = "L2"
                if !newReasonCodes.contains("WEB_CHALLENGE") {
                    newReasonCodes.append("WEB_CHALLENGE")
                }
            } else if probe.status == "pass" {
                newReasonCodes.removeAll { $0 == "WEB_CHALLENGE" }
                if claudeAPICheck?.status == "warn" {
                    newSvcStatus = "warn"
                    newSvcDetail = old.latencyMs.map { "\($0)ms" } ?? l10n.agentSlow
                } else if claudeAPICheck?.status == "unknown" || claudeAPICheck == nil {
                    newSvcStatus = "unknown"
                    newSvcDetail = l10n.agentUnknown
                } else {
                    newSvcStatus = "pass"
                    newSvcDetail = old.latencyMs.map { "\($0)ms" } ?? l10n.agentOK
                }
            } else {
                newSvcStatus = old.status
                newSvcDetail = old.detail
            }
            svcs[sIdx] = ServiceReport(
                id: old.id, title: old.title, status: newSvcStatus,
                layer: newLayer, latencyMs: old.latencyMs, reasonCodes: newReasonCodes,
                detail: newSvcDetail, target: old.target
            )
            newServices = svcs
        }

        var updatedRecs = report.recommendations
        let challengeRec = "真实 Safari 内核访问 claude.ai 触发了人机验证，如频繁弹盾建议更换节点。"
        let failRec = "真实 Safari 内核访问 claude.ai 失败或被拦截，请检查节点地区与连通性。"
        if safariIsChallenge {
            updatedRecs.removeAll { $0 == challengeRec }
            updatedRecs.insert(challengeRec, at: 0)
        } else if probe.status == "pass" {
            updatedRecs = updatedRecs.filter { !$0.contains("curl 指纹") }
        } else if probe.status == "fail" {
            updatedRecs.removeAll { $0 == failRec }
            updatedRecs.insert(failRec, at: 0)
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
            services: newServices,
            coverage: report.coverage,
            checks: newChecks,
            recommendations: updatedRecs,
            manualLinks: report.manualLinks,
            elapsedMs: report.elapsedMs
        )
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
            throw NSError(
                domain: "IPPurityBar",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "未找到 ip-purity-check CLI。请在“设置”中填写仓库目录，或先通过 pip / Homebrew 安装。"]
            )
        }

        // 通过 ALL_PROXY 环境变量传递代理地址，避免含账密的 URL 出现在子进程命令行 (ps) 中
        if !proxy.isEmpty {
            env["ALL_PROXY"] = proxy
        }

        process.environment = env
        process.arguments = args

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        try process.run()
        // 并行读取 stdout/stderr，避免 stderr 缓冲区写满引发子进程死锁
        let group = DispatchGroup()
        var outData = Data()
        var errData = Data()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.wait()
        process.waitUntilExit()

        // 退出码 0 (PASS/WARN)、2 (FAIL) 和 3 (UNKNOWN) 都会输出合法 JSON
        if process.terminationStatus == 0 || process.terminationStatus == 2 || process.terminationStatus == 3 {
            guard !outData.isEmpty else {
                throw NSError(
                    domain: "IPPurityBar",
                    code: Int(process.terminationStatus),
                    userInfo: [NSLocalizedDescriptionKey: "CLI 未返回任何输出"]
                )
            }
            return outData
        }

        let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "未知错误"
        throw NSError(
            domain: "IPPurityBar",
            code: Int(process.terminationStatus),
            userInfo: [NSLocalizedDescriptionKey: "检测失败 (exit \(process.terminationStatus))：\(errText)"]
        )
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
