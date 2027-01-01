import CFNetwork
import CryptoKit
import Foundation
import SwiftUI

@MainActor
final class CheckerService: ObservableObject {
    enum BannerError: Equatable {
        case cliNotFound
        case cliEmptyOutput
        case cliTimedOut
        case incompatibleReport
        case verificationIncomplete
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
            case .incompatibleReport:
                return l10n.en ? "Unsupported or incomplete CLI report" : "CLI 报告版本不兼容或缺少必要证据"
            case .verificationIncomplete:
                return l10n.en ? "Client results incomplete. Check the CLI version and quota. Charges are possible. No automatic retry."
                               : "未取得完整客户端结果，请核对 CLI 版本与额度。可能已计费，不会自动重试。"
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
    // 手动配置通过 ALL_PROXY 交给 CLI。只记住已完成任务的来源，不复制代理地址或凭据。
    private(set) var usedManualProxy = false
    @Published var isChecking = false
    @Published private(set) var isVerifying = false
    @Published private(set) var clientInventory: ClientInventory?
    @Published private(set) var isScanningClients = false
    @Published private(set) var clientScanFallback = false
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
    @AppStorage("menuBarMonochrome") var menuBarMonochrome: Bool = false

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
        invalidateActiveReport()
        activeError = nil
        return true
    }

    private func invalidateActiveReport() {
        usedManualProxy = false
        report = nil
        lastUpdated = nil
        clientInventory = nil
        clientScanFallback = false
        if isScanningClients { pendingClientScan = true }
        copyResetTask?.cancel()
        copyResetTask = nil
        copiedIP = false
    }

    private var copyResetTask: Task<Void, Never>?
    private var timer: Timer?
    private var timerID = UUID()
    private var pendingClientScan = false
    private let maxHistory = 1000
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
        let now = Date()
        return Array(decoded.filter { $0.timestamp >= cutoff && $0.timestamp <= now }.prefix(maxCount))
    }

    private static func saveHistory(_ items: [HistorySnapshot]) {
        let url = historyFileURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(items) else { return }
        let temp = dir.appendingPathComponent(UUID().uuidString)
        guard FileManager.default.createFile(atPath: temp.path, contents: data,
                                             attributes: [.posixPermissions: 0o600]) else { return }
        defer { try? FileManager.default.removeItem(at: temp) }
        _ = rename(temp.path, url.path)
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
        if let report, report.isV3 {
            return l10n.menuBarStatusText(report)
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

    private nonisolated static let unparsedProxy = "custom:unparsed"

    struct SystemProxyBypassInfo: Equatable {
        let exceptions: [String]
        let excludeSimple: Bool
        let pacEnabled: Bool
        let hasFixedProxy: Bool
        let httpProxy: String
        let httpsProxy: String
        let socksProxy: String

        init(
            exceptions: [String],
            excludeSimple: Bool,
            pacEnabled: Bool,
            hasFixedProxy: Bool,
            httpProxy: String = "",
            httpsProxy: String = "",
            socksProxy: String = ""
        ) {
            self.exceptions = exceptions
            self.excludeSimple = excludeSimple
            self.pacEnabled = pacEnabled
            self.hasFixedProxy = hasFixedProxy
            self.httpProxy = httpProxy
            self.httpsProxy = httpsProxy
            self.socksProxy = socksProxy
        }

        /// macOS CFNetwork 对 https:// 仅走 HTTPS 或 SOCKS 系统代理，纯 HTTP 系统代理会直连。
        var supportsHTTPSProxy: Bool { !httpsProxy.isEmpty || !socksProxy.isEmpty }

        static let empty = SystemProxyBypassInfo(exceptions: [], excludeSimple: false, pacEnabled: false, hasFixedProxy: false)
    }

    private nonisolated static func formatSystemProxyURL(scheme: String, rawHost: Any?, rawPort: Any?) -> String {
        guard let hostStr = rawHost as? String else { return "" }
        var host = hostStr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !host.contains(where: { "/?#@\\*".contains($0) || $0.isWhitespace }) else { return "" }
        if host.hasPrefix("[") || host.hasSuffix("]") {
            guard host.hasPrefix("["), host.hasSuffix("]") else { return "" }
            let inner = String(host.dropFirst().dropLast())
            var addr = in6_addr()
            guard inet_pton(AF_INET6, inner, &addr) == 1 else { return "" }
        } else if host.contains(":") {
            var addr = in6_addr()
            guard inet_pton(AF_INET6, host, &addr) == 1 else { return "" }
            host = "[\(host)]"
        }
        guard let portNum = rawPort as? NSNumber, CFGetTypeID(portNum) != CFBooleanGetTypeID() else { return "" }
        let port = portNum.intValue
        guard (1...65535).contains(port) else { return "" }
        return "\(scheme)://\(host.lowercased()):\(port)"
    }

    nonisolated static func parseSystemProxySettings(_ raw: [String: Any]) -> SystemProxyBypassInfo {
        let exceptions = (raw[kCFNetworkProxiesExceptionsList as String] as? [String] ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let excludeSimple = (raw[kCFNetworkProxiesExcludeSimpleHostnames as String] as? NSNumber)?.intValue == 1
        let pacEnabled = (raw[kCFNetworkProxiesProxyAutoConfigEnable as String] as? NSNumber)?.intValue == 1
        let httpOn = (raw[kCFNetworkProxiesHTTPEnable as String] as? NSNumber)?.intValue == 1
        let httpsOn = (raw[kCFNetworkProxiesHTTPSEnable as String] as? NSNumber)?.intValue == 1
        let socksOn = (raw[kCFNetworkProxiesSOCKSEnable as String] as? NSNumber)?.intValue == 1
        let httpProxy = httpOn
            ? formatSystemProxyURL(scheme: "http", rawHost: raw[kCFNetworkProxiesHTTPProxy as String], rawPort: raw[kCFNetworkProxiesHTTPPort as String])
            : ""
        let httpsProxy = httpsOn
            ? formatSystemProxyURL(scheme: "http", rawHost: raw[kCFNetworkProxiesHTTPSProxy as String], rawPort: raw[kCFNetworkProxiesHTTPSPort as String])
            : ""
        let socksProxy = socksOn
            ? formatSystemProxyURL(scheme: "socks5h", rawHost: raw[kCFNetworkProxiesSOCKSProxy as String], rawPort: raw[kCFNetworkProxiesSOCKSPort as String])
            : ""
        // 刻意偏保守：仅要求 host 非空而不强制端口合法（与 Python has_fixed_proxy 略有差异），
        // 端口缺失时宁可将 Safari 探测标为 supplemental 也不冒险按同路径计入结论。
        let httpEnabled = httpOn && !(raw[kCFNetworkProxiesHTTPProxy as String] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let httpsEnabled = httpsOn && !(raw[kCFNetworkProxiesHTTPSProxy as String] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let socksEnabled = socksOn && !(raw[kCFNetworkProxiesSOCKSProxy as String] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return SystemProxyBypassInfo(
            exceptions: Array(Set(exceptions)).sorted(),
            excludeSimple: excludeSimple,
            pacEnabled: pacEnabled,
            hasFixedProxy: httpEnabled || httpsEnabled || socksEnabled,
            httpProxy: httpProxy,
            httpsProxy: httpsProxy,
            socksProxy: socksProxy
        )
    }

    nonisolated static func readSystemProxyBypass() -> SystemProxyBypassInfo {
        guard let raw = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return .empty
        }
        return parseSystemProxySettings(raw)
    }

    nonisolated static func bypassDigest(
        _ env: [String: String],
        systemMode: String? = nil,
        systemBypass: SystemProxyBypassInfo? = nil
    ) -> String? {
        var entries = [env["NO_PROXY"] ?? "", env["no_proxy"] ?? ""]
        let hasEnvBypass = entries.contains(where: { !$0.isEmpty })
        let hasSystemDetail = systemBypass.map {
            !$0.exceptions.isEmpty || $0.excludeSimple || $0.pacEnabled
                || !$0.httpProxy.isEmpty || !$0.httpsProxy.isEmpty || !$0.socksProxy.isEmpty
        } ?? false
        let includeSystem = (systemMode == "system (macOS)" || systemMode == "system (macOS PAC)") && hasSystemDetail
        guard hasEnvBypass || includeSystem else { return nil }
        if includeSystem, let sys = systemBypass {
            entries.append("sys:exc=\(sys.exceptions.count)")
            entries.append(contentsOf: sys.exceptions)
            entries.append(contentsOf: [
                "sys:simple=" + (sys.excludeSimple ? "1" : "0"),
                "sys:pac=" + (sys.pacEnabled ? "1" : "0"),
                "sys:http=" + sys.httpProxy,
                "sys:https=" + sys.httpsProxy,
                "sys:socks=" + sys.socksProxy,
            ])
        }
        return Data(SHA256.hash(data: Data(entries.joined(separator: "\u{0}").utf8))).base64EncodedString()
    }

    nonisolated static func isSafariPathComparable(
        report: PurityReport,
        customProxy: String,
        env: [String: String],
        systemBypass: SystemProxyBypassInfo? = nil
    ) -> Bool {
        let hasNoProxy = ["NO_PROXY", "no_proxy"]
            .contains { !(env[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if hasNoProxy || customProxy.lowercased().hasPrefix("https://") {
            return false
        }
        if !customProxy.isEmpty {
            return true
        }
        let hasEnvProxy = ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]
            .contains { !(env[$0] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if hasEnvProxy {
            return false
        }
        if report.proxySource == "system (macOS PAC)" || systemBypass?.pacEnabled == true {
            return false
        }
        if report.proxySource == "system (macOS)" {
            // 纯 HTTP 系统代理下 CFNetwork/WKWebView 对 https:// 走直连，与 CLI 回退 HTTP 代理路径不一致。
            return systemBypass?.supportsHTTPSProxy ?? true
        }
        // 旧版 CLI 返回 system/TUN 但宿主机开启了 macOS 系统代理时，WKWebView 会走系统代理而 CLI 走直连，不可比。
        if systemBypass?.hasFixedProxy == true {
            return false
        }
        return true
    }

    /// 只保留 scheme://host:port。未转义的 /?# 可能把凭据误解析成主机，必须在取 host 前拒绝。
    nonisolated static func proxyIdentity(for rawProxy: String) -> String {
        let trimmed = rawProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
        guard !candidate.contains(where: \.isWhitespace), !candidate.contains("\\"),
              let separator = candidate.range(of: "://"),
              let comps = URLComponents(string: candidate), let scheme = comps.scheme?.lowercased(),
              ["http", "https", "socks4", "socks4a", "socks5", "socks5h"].contains(scheme),
              let host = comps.host, !host.isEmpty, !host.contains(where: { "*/?#@\\".contains($0) || $0.isWhitespace }),
              (1...65535).contains(comps.port ?? 1) else { return unparsedProxy }
        if let auth = candidate.firstIndex(of: "@") {
            guard auth == candidate.lastIndex(of: "@"), auth > separator.upperBound,
                  !candidate[separator.upperBound..<auth].contains(where: { "/?#".contains($0) }),
                  comps.user != nil || comps.password != nil else { return unparsedProxy }
        }
        let portPart = comps.port.map { ":\($0)" } ?? ""
        return "\(scheme)://\(host.lowercased())\(portPart)"
    }

    /// 仅对认证代理的非空用户名做单向 SHA-256 摘要，隔离同网关不同子账号且绝不落盘明文凭据。
    nonisolated static func proxyAccountDigest(for rawProxy: String) -> String? {
        let trimmed = rawProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, proxyIdentity(for: trimmed) != unparsedProxy else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
        guard let comps = URLComponents(string: candidate),
              let user = comps.user, !user.isEmpty else { return nil }
        return Data(SHA256.hash(data: Data(user.utf8))).base64EncodedString()
    }

    nonisolated static func proxyAccountDigest(
        mode: String,
        customProxy: String,
        env: [String: String]
    ) -> String? {
        guard mode != "direct (--direct)" else { return nil }
        let trimmedCustom = customProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedCustom.isEmpty {
            return proxyAccountDigest(for: trimmedCustom)
        }
        if mode.hasPrefix("env ("), mode.hasSuffix(")") {
            let key = String(mode.dropFirst(5).dropLast())
            if let raw = env[key], !raw.isEmpty {
                return proxyAccountDigest(for: raw)
            }
        }
        return nil
    }

    nonisolated static func proxyMode(for source: String) -> String {
        let knownModes = ["env (ALL_PROXY)", "env (all_proxy)", "env (HTTPS_PROXY)",
                          "env (https_proxy)", "env (HTTP_PROXY)", "env (http_proxy)",
                          "direct (--direct)", "cli (--proxy)", "system (macOS)",
                          "system (macOS PAC)", "system/TUN"]
        if source.hasPrefix("system/TUN") { return "system/TUN" }
        return knownModes.contains(source) ? source : "unknown"
    }

    private nonisolated static func historyPath(
        _ report: PurityReport, customProxy: String
    ) -> (mode: String, identity: String) {
        guard report.isV3 else {
            return (report.proxySource, proxyIdentity(for: customProxy))
        }
        let mode = proxyMode(for: report.proxySource)
        let proxy = customProxy.isEmpty && (mode.hasPrefix("env (") || mode == "system (macOS)")
            ? report.proxyUsed : customProxy
        if mode == "unknown" || ((mode.hasPrefix("env (") || mode == "cli (--proxy)" || mode == "system (macOS)")
            && (proxy.isEmpty || proxy == "none")) {
            return (mode, unparsedProxy)
        }
        return (mode, proxyIdentity(for: proxy))
    }

    /// 仅在相同 scoringVersion、proxyMode 与 proxyIdentity 的最近 5 条记录内检测出口漂移
    var driftMessage: String? {
        guard let current = report, !current.ipv4.isEmpty, history.first?.addressVerified != false else { return nil }
        let currentVersion = current.scoringVersion ?? "1.0"
        let path = Self.historyPath(current, customProxy: configuration.proxy)
        guard path.identity != Self.unparsedProxy else { return nil }
        let bypass = history.first?.proxyBypassDigest
        let accountDigest = history.first?.proxyAccountDigest
        let recent = history
            .filter {
                ($0.scoringVersion ?? "1.0") == currentVersion
                    && $0.proxyMode == path.mode
                    && ($0.proxyIdentity ?? "") == path.identity
                    && $0.addressVerified != false
                    && $0.proxyBypassDigest == bypass
                    && $0.proxyAccountDigest == accountDigest
                    && !$0.ipv4.isEmpty
            }
            .prefix(HistoryStatistics.recentRunLimit)
        guard recent.count >= 2 else { return nil }
        let uniqueIPs = Set(recent.map(\.ipv4))
        let uniqueASNs = Set(recent.map(\.asn).filter { !$0.isEmpty })
        if uniqueIPs.count >= 2 {
            if l10n.en {
                if uniqueASNs.count >= 2 {
                    return "Observed \(uniqueIPs.count) IPs / \(uniqueASNs.count) ASNs in the last \(recent.count) checks"
                }
                return "Egress IP changed: \(uniqueIPs.count) different IPs in last \(recent.count) checks"
            }
            if uniqueASNs.count >= 2 {
                return "最近 \(recent.count) 次观测到 \(uniqueIPs.count) 个 IP / \(uniqueASNs.count) 个 ASN"
            }
            return "检测到出口 IP 变化：最近 \(recent.count) 次出现 \(uniqueIPs.count) 个不同 IP"
        }
        return nil
    }

    func rescheduleTimer() {
        timer?.invalidate()
        timer = nil
        let id = UUID()
        timerID = id
        let interval = refreshIntervalSeconds
        guard interval > 0 else { return }
        timer = Timer.scheduledTimer(withTimeInterval: TimeInterval(interval), repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.timerID == id, !self.isChecking else { return }
                await self.runCheck()
            }
        }
    }

    struct CheckConfiguration {
        let proxy: String
        let repoPath: String
        let credentials: StoredCredentials
        var verification = VerificationPlan()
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

    var canStartVerification: Bool { report?.isV3 == true && !isChecking && pendingCheck == nil }

    func scanInstalledClients(
        using scanner: ((String) async throws -> ClientInventory)? = nil
    ) async {
        if isScanningClients {
            pendingClientScan = true
            return
        }
        isScanningClients = true
        defer { isScanningClients = false }
        repeat {
            pendingClientScan = false
            clientScanFallback = false
            let repo = configuration.repoPath
            do {
                let result: ClientInventory
                if let scanner {
                    result = try await scanner(repo)
                } else {
                    result = try await Task.detached(priority: .userInitiated) {
                        try Self.detectInstalledClients(repoPath: repo)
                    }.value
                }
                if repo != configuration.repoPath {
                    pendingClientScan = true
                    continue
                }
                clientInventory = result
            } catch is CancellationError {
                if repo != configuration.repoPath {
                    pendingClientScan = true
                    continue
                }
            } catch {
                if repo != configuration.repoPath {
                    pendingClientScan = true
                    continue
                }
                clientInventory = nil
                clientScanFallback = true
            }
        } while pendingClientScan
    }

    nonisolated static func detectInstalledClients(repoPath: String) throws -> ClientInventory {
        let fm = FileManager.default
        let process = Process()
        var env = ProcessInfo.processInfo.environment
        // 只读扫描剥离风险库密钥与代理凭据，不向子进程暴露无关敏感环境。
        for key in ["ABUSEIPDB_API_KEY", "IPQS_API_KEY", "SCAMALYTICS_API_KEY", "SCAMALYTICS_API_URL", "SPUR_TOKEN",
                    "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                    "NO_PROXY", "no_proxy"] {
            env.removeValue(forKey: key)
        }
        let extraPaths = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        let currentPath = env["PATH"] ?? ""
        let merged = (extraPaths + currentPath.split(separator: ":").map(String.init))
        env["PATH"] = Array(NSOrderedSet(array: merged)).compactMap { $0 as? String }.joined(separator: ":")

        let trimmedRepo = repoPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let repoModulePath = (trimmedRepo as NSString).appendingPathComponent("src/ip_purity_check/__main__.py")
        let bundledResourcesURL = Bundle.main.resourceURL
        let bundledModulePath = bundledResourcesURL?.appendingPathComponent("ip_purity_check/__main__.py").path ?? ""

        if !trimmedRepo.isEmpty && fm.fileExists(atPath: repoModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            process.currentDirectoryURL = URL(fileURLWithPath: trimmedRepo)
            env["PYTHONPATH"] = (trimmedRepo as NSString).appendingPathComponent("src")
            process.arguments = ["-m", "ip_purity_check", "--detect-clients", "--json"]
        } else if let cliPath = findExecutable(named: "ip-purity-check", in: env["PATH"] ?? "") {
            process.executableURL = URL(fileURLWithPath: cliPath)
            process.arguments = ["--detect-clients", "--json"]
        } else if let resURL = bundledResourcesURL, fm.fileExists(atPath: bundledModulePath) {
            process.executableURL = URL(fileURLWithPath: findPython())
            env["PYTHONPATH"] = resURL.path
            process.arguments = ["-m", "ip_purity_check", "--detect-clients", "--json"]
        } else {
            throw CLIExecutionError.cliNotFound
        }

        process.environment = env
        let (outData, _) = try ProcessRunner.run(process, timeout: 10)
        guard process.terminationStatus == 0, !outData.isEmpty else {
            throw CLIExecutionError.incompatibleReport
        }
        return try JSONDecoder().decode(ClientInventory.self, from: outData)
    }

    /// Reserve the slot synchronously, before closing the confirmation page.
    func startVerification(_ selected: Set<VerificationClient>) -> Bool {
        guard !selected.isEmpty, canStartVerification else { return false }
        isChecking = true
        isVerifying = true
        Task {
            await performBatch(verifying: selected, using: performCheck, persist: Self.saveHistory)
            rescheduleTimer()
        }
        return true
    }

    func runChecks(
        verifying selected: Set<VerificationClient> = [],
        using operation: (CheckConfiguration) async throws -> PurityReport,
        persist: ([HistorySnapshot]) -> Void
    ) async {
        guard !isChecking, selected.isEmpty || pendingCheck == nil else { return }
        isChecking = true
        await performBatch(verifying: selected, using: operation, persist: persist)
    }

    private func performBatch(
        verifying selected: Set<VerificationClient>,
        using operation: (CheckConfiguration) async throws -> PurityReport,
        persist: ([HistorySnapshot]) -> Void
    ) async {
        defer {
            isVerifying = false
            isChecking = false
        }
        var once = VerificationPlan(selected)
        repeat {
            var input = pendingCheck ?? configuration
            input.verification = once
            isVerifying = !once.clients.isEmpty
            // Consume before suspension, including for failures and settings changes mid-run.
            once = VerificationPlan()
            pendingCheck = nil
            activeError = nil
            do {
                let merged = try await operation(input)
                guard pendingCheck == nil else { continue }
                guard input.verification.accepts(merged) else { throw CLIExecutionError.incompatibleReport }
                usedManualProxy = !input.proxy.isEmpty && merged.proxySource == "env (ALL_PROXY)"
                self.report = merged
                self.lastUpdated = Date()
                // 一次检测只在补测及重算完成后入库一次。V3 无出口时仍需留下端点失败。
                if merged.isV3 || !merged.ipv4.isEmpty {
                    let path = Self.historyPath(merged, customProxy: input.proxy)
                    let egress = merged.primaryChecks.first { $0.checkId == "egress_ip" && $0.layer == "egress" }
                    let cleanASN = merged.asn.range(of: #"^AS[0-9]{1,10}$"#, options: .regularExpression) != nil ? merged.asn : ""
                    let now = Date()
                    var snap = HistorySnapshot(
                        timestamp: now,
                        ipv4: merged.ipv4,
                        asn: cleanASN,
                        country: merged.country,
                        score: merged.isV3 ? nil : merged.score,
                        verdict: merged.verdict,
                        scoringVersion: merged.scoringVersion,
                        proxyMode: path.mode,
                        proxyIdentity: path.identity,
                        endpointSamples: merged.isV3 ? EndpointSample.capture(merged) : nil,
                        addressVerified: merged.supportsEgressHistory ? egress?.meta?.ipTrusted == true : nil,
                        locationVerified: merged.isV3 ? egress?.status == "pass" : nil
                    )
                    if merged.isV3 {
                        var observed: [String: Int] = [:]
                        for check in merged.primaryChecks where l10n.validReputation(check) {
                            guard let id = check.checkId, let time = check.meta?.observedAt,
                                  time > 0, time <= Int(now.timeIntervalSince1970) else { continue }
                            observed[id] = time
                        }
                        if !observed.isEmpty { snap.reputationObservedAt = observed }
                    }
                    if snap.addressVerified == true, egress?.reasonCode == "GEO_DISAGREEMENT" {
                        var codes: [String] = []
                        for source in egress?.meta?.ipSources ?? [] where source.ipv4 == merged.ipv4 {
                            let code = source.country
                            if code.utf8.count == 2, code.utf8.allSatisfy({ (65...90).contains($0) }),
                               !codes.contains(code) { codes.append(code) }
                        }
                        if codes.count > 1 { snap.geoCandidates = codes }
                    }
                    if merged.isV3 && path.mode != "direct (--direct)" {
                        let env = ProcessInfo.processInfo.environment
                        let sysBypass = (path.mode == "system (macOS)" || path.mode == "system (macOS PAC)")
                            ? Self.readSystemProxyBypass() : nil
                        snap.proxyBypassDigest = Self.bypassDigest(
                            env,
                            systemMode: path.mode,
                            systemBypass: sysBypass
                        )
                        snap.proxyAccountDigest = Self.proxyAccountDigest(
                            mode: path.mode,
                            customProxy: input.proxy,
                            env: env
                        )
                    }
                    history.insert(snap, at: 0)
                    let cutoff = now.addingTimeInterval(-TimeInterval(historyRetentionDays * 86_400))
                    history = Array(history.filter { $0.timestamp >= cutoff && $0.timestamp <= now }.prefix(maxHistory))
                    persist(history)
                }
            } catch {
                guard pendingCheck == nil else { continue }
                invalidateActiveReport()
                if isVerifying {
                    activeError = .verificationIncomplete
                    continue
                }
                switch error {
                case let cliError as CLIExecutionError: activeError = cliError.bannerError
                case ProcessRunnerError.timedOut: activeError = .cliTimedOut
                case is DecodingError: activeError = .incompatibleReport
                default: activeError = .raw(error.localizedDescription)
                }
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
                ipqsKey: iqKey,
                verification: input.verification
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

        let decoded = try Self.decodeReport(data)
        let merged: PurityReport
        if let claudeResult {
            // C08/H02: 自定义代理优先覆盖 ALL_PROXY 传给 Python 与 WKWebView；
            // HTTPS 代理、NO_PROXY、PAC 或环境变量代理与 WKWebView 路径不一致时标记 supplemental 独立展示
            let env = ProcessInfo.processInfo.environment
            let sysBypass = proxy.isEmpty ? Self.readSystemProxyBypass() : nil
            let safariPathComparable = Self.isSafariPathComparable(
                report: decoded, customProxy: proxy, env: env, systemBypass: sysBypass
            )
            let withSafari = Self.insertingClaudeProbe(claudeResult, into: decoded, comparable: safariPathComparable,
                                                       manualProxy: !proxy.isEmpty)
            if safariPathComparable {
                do {
                    let encoded = try JSONEncoder().encode(withSafari)
                    let recomputedData = try await Task.detached(priority: .userInitiated, operation: {
                        try Self.recomputeViaCLI(inputData: encoded, repoPath: configuredRepo)
                    }).value
                    merged = try Self.decodeReport(recomputedData, recomputing: withSafari)
                } catch {
                    NSLog("IPPurityBar using local Safari fallback")
                    merged = decoded.isV3 ? Self.applyingV3SafariFallback(withSafari, l10n: l10n)
                        : Self.applyingClaudeProbe(claudeResult, to: decoded, l10n: l10n)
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

    /// CLI 可能在两次执行之间被切换。重算不能把 V3 结果降级，也不能改动检测目标。
    nonisolated static func decodeReport(_ data: Data, recomputing input: PurityReport? = nil) throws -> PurityReport {
        let report = try JSONDecoder().decode(PurityReport.self, from: data)
        guard report.isV3 else {
            guard input?.isV3 != true, [1, 2].contains(report.schemaVersion ?? 1),
                  report.scoringVersion?.hasPrefix("3.") != true else { throw CLIExecutionError.incompatibleReport }
            return report
        }
        let incompatible = CLIExecutionError.incompatibleReport
        let targets = report.targetServices
        guard report.scoringVersion?.hasPrefix("3.") == true, report.score == nil,
              report.risk != nil, report.coverage != nil, !targets.isEmpty,
              let services = report.services, Set(services.map(\.id)).count == services.count else { throw incompatible }
        var checks = [String: CheckItem]()
        for check in report.checks {
            guard let id = check.checkId, !id.isEmpty, id == id.trimmingCharacters(in: .whitespacesAndNewlines),
                  checks[id] == nil else { throw incompatible }
            checks[id] = check
        }
        for target in targets {
            guard let apiID = CheckClassification.primaryAPIID(for: target.id),
                  let status = target.apiStatus, target.evidenceLevel != nil,
                  target.advice != nil, target.speed != nil, target.regionPolicy != nil else { throw incompatible }
            if report.verdict == "PASS" && status != "pass" { throw incompatible }
            // 缺证的 UNKNOWN 可以缺少主 API。其它状态必须有对应的可比观测。
            if status == "unknown" { continue }
            guard let api = checks[apiID], api.hasEndpointEvidence, api.status == status,
                  status != "pass" || api.meta?.httpStatus != nil else { throw incompatible }
        }
        if let input {
            guard input.isV3, input.ipv4 == report.ipv4,
                  report.clientChecks ?? [:] == input.clientChecks ?? [:], report.spur == input.spur,
                  Set(input.targetServices.map(\.id)) == Set(targets.map(\.id)) else { throw incompatible }
            for original in input.checks {
                guard let id = original.checkId, let updated = checks[id],
                      original.timing == updated.timing, original.latencyMs == updated.latencyMs else { throw incompatible }
                guard let meta = original.meta, !meta.isEmpty else { continue }
                // 出口/IPv6 状态会根据补测结果和地址重新派生。其余端点及风险库原始元数据应保留。
                if id == "egress_ip" || id == "ipv6_leak" {
                    guard updated.meta?.isEmpty == false, updated.meta?.ipSources == meta.ipSources
                    else { throw incompatible }
                } else if updated.meta != meta {
                    throw incompatible
                }
            }
        }
        return report
    }

    /// 构造带 claude_web_safari 补充证据的报告，交由 Python --recompute 统一评分与裁决
    static func insertingClaudeProbe(_ probe: ClaudeWebProbeResult, into report: PurityReport,
                                     comparable: Bool = true, manualProxy: Bool = false) -> PurityReport {
        var newChecks = report.checks
        let safariIsChallenge = probe.reasonCode == "WEB_CHALLENGE" || (probe.status == "warn" && probe.summary.contains("人机验证"))
        let resolvedReason: String? = !probe.reasonCode.isEmpty
            ? probe.reasonCode
            : (safariIsChallenge ? "WEB_CHALLENGE" : nil)
        let resolvedLayer = comparable ? (probe.layer.isEmpty ? "L2" : probe.layer) : "supplemental"
        let safariMeta = CheckMeta(
            httpStatus: probe.httpStatus,
            regionDenied: probe.safariState == "region_denied" && resolvedReason == "WEB_ACCESS_DENIED" ? true : nil,
            unexpectedStatus: probe.safariState == "unexpected_status" && resolvedReason == "PROBE_ERROR" ? true : nil,
            safariState: probe.safariState,
            probeRoute: probe.status != "skip" && report.checks.contains(where: { $0.meta?.probeRoute != nil })
                ? (manualProxy ? "webkit_custom" : "webkit_system") : nil
        )
        let safariCheck = CheckItem(
            checkId: "claude_web_safari",
            name: "服务: Claude Web (Safari 内核)",
            status: probe.status,
            summary: probe.summary,
            details: comparable ? probe.details : "[独立路径，不参与评分] \(probe.details)",
            penalty: comparable && !report.isV3 ? probe.penalty : 0,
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
        var result = report
        result.checks = newChecks
        return result
    }

    /// 离线重算不可用时只合并可比的 Claude Web 证据。API、风险库与测速各自保留。
    private static func applyingV3SafariFallback(_ report: PurityReport, l10n: L10n) -> PurityReport {
        guard let check = report.checks.first(where: { $0.checkId == "claude_web_safari" }),
              check.isComparable, check.status != "skip",
              var services = report.services, let index = services.firstIndex(where: { $0.id == "claude" && $0.target })
        else { return report }
        var result = report
        var reasons = result.reasonCodes ?? []
        if !reasons.contains("RECOMPUTE_UNAVAILABLE") { reasons.append("RECOMPUTE_UNAVAILABLE") }
        result.reasonCodes = reasons
        result.verdictLabel = l10n.readinessLabel(result.verdict)
        result.recommendations = []
        if check.hasEndpointEvidence, check.meta?.regionDenied == true, let previous = result.usage?["account"] {
            let restricted = previous.code == "restricted" ? previous.targets : []
            let ids = report.targetServices.map(\.id).filter { $0 == "claude" || restricted.contains($0) }
            result.usage?["account"] = UsageAdvice(code: "restricted", targets: ids)
        }
        // 回退时仅补充同一路径的浏览器异常，不能让较轻的建议覆盖原有受阻提示。
        if let previous = result.usage?["browser"], check.status != "pass" {
            let order = ["blocked", "challenge", "unexpected", "unverified", "slow", "responded"]
            let code: String
            if !check.hasEndpointEvidence { code = "unverified" }
            else if check.reasonCode == "WEB_CHALLENGE" { code = "challenge" }
            else if check.status == "fail" { code = "blocked" }
            else { code = check.reasonCode == "SLOW_RESPONSE" ? "slow" : "unexpected" }
            if let old = order.firstIndex(of: previous.code), let new = order.firstIndex(of: code), new <= old {
                var ids = new == old ? previous.targets : []
                if !ids.contains("claude_web_safari") { ids.append("claude_web_safari") }
                result.usage?["browser"] = UsageAdvice(code: code, targets: ids)
            }
        }
        // Safari 成功时也需标明未能重算。保留先前证据缺口，不在客户端自行升级建议。
        guard ["warn", "fail"].contains(check.status) else { return result }
        var service = services[index]
        let reason = check.reasonCode ?? ""
        if !reason.isEmpty && !service.reasonCodes.contains(reason) { service.reasonCodes.append(reason) }
        if !reason.isEmpty && !reasons.contains(reason) { result.reasonCodes?.append(reason) }
        var codes = service.detailCodes ?? []
        let warning: String
        if check.status == "fail" {
            warning = CheckLocalization.transportFailCodes.contains(reason) ? "safari:network_error" : "safari:blocked"
        } else {
            warning = CheckLocalization.warningDetailCode(for: reason, layer: check.layer, scope: "safari")
        }
        if !codes.contains(warning) { codes.append(warning) }
        service.detailCodes = codes
        service.detail = CheckLocalization.renderDetailCodes(codes, latencyMs: service.latencyMs, l10n: l10n)
        if service.status == "pass" {
            service.status = "warn"
            service.layer = check.layer ?? "L2"
        }
        if service.advice == "reachable" { service.advice = "caution" }
        services[index] = service
        result.services = services
        if result.verdict == "PASS" {
            result.verdict = "WARN"
            result.verdictLabel = l10n.readinessLabel(result.verdict)
        }
        return result
    }

    /// D04/D07: 离线回退合并：忽略取消项；证据改变结论时清空旧分数与旧维度，避免展示失真分值
    static func applyingClaudeProbe(_ probe: ClaudeWebProbeResult, to report: PurityReport, l10n: L10n) -> PurityReport {
        let withSafari = insertingClaudeProbe(probe, into: report, comparable: true)
        if report.isV3 { return applyingV3SafariFallback(withSafari, l10n: l10n) }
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

    nonisolated static func recomputeViaCLI(inputData: Data, repoPath: String) throws -> Data {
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
        copyResetTask?.cancel()
        copiedIP = true
        copyResetTask = Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard !Task.isCancelled else { return }
            self.copiedIP = false
        }
    }

    nonisolated static func executeCLI(
        repoPath: String,
        proxy: String,
        abuseIPDBKey: String,
        scamalyticsURL: String,
        scamalyticsKey: String,
        ipqsKey: String,
        verification: VerificationPlan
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
        process.arguments = args + verification.arguments
        let (outData, errData) = try ProcessRunner.run(process, timeout: verification.timeout)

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
        case incompatibleReport
        case failed(exitCode: Int, detail: String)

        var bannerError: BannerError {
            switch self {
            case .cliNotFound: return .cliNotFound
            case .emptyOutput: return .cliEmptyOutput
            case .incompatibleReport: return .incompatibleReport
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
