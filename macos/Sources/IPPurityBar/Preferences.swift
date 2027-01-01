import AppKit
import Foundation
import SwiftUI

enum AppLanguage: String, CaseIterable, Identifiable {
    case system
    case zh
    case en

    var id: String { rawValue }

    var isEnglish: Bool {
        switch self {
        case .en: return true
        case .zh: return false
        case .system:
            let preferred = Locale.preferredLanguages.first ?? "en"
            return !preferred.lowercased().hasPrefix("zh")
        }
    }

    func label(isEnglish uiEnglish: Bool) -> String {
        switch self {
        case .system: return uiEnglish ? "Follow System" : "跟随系统"
        case .zh: return "中文"
        case .en: return "English"
        }
    }
}

enum AppTheme: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var nsAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }

    func label(isEnglish uiEnglish: Bool) -> String {
        switch self {
        case .system: return uiEnglish ? "Follow System" : "跟随系统"
        case .light: return uiEnglish ? "Light" : "明亮"
        case .dark: return uiEnglish ? "Dark" : "暗黑"
        }
    }
}

enum AppVersion {
    static var current: String {
        displayString(infoDictionary: Bundle.main.infoDictionary)
    }

    static func displayString(infoDictionary: [String: Any]?) -> String {
        if let raw = infoDictionary?["CFBundleShortVersionString"] as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed.hasPrefix("v") ? trimmed : "v\(trimmed)"
            }
        }
        return "dev"
    }
}

struct L10n {
    let en: Bool

    var appTitle: String { en ? "IP Purity" : "IP 纯净度" }
    var subtitleDefault: String { en ? "Codex / Claude / Gemini / Antigravity" : "Codex / Claude / Gemini / Antigravity 就绪度" }
    var updatedPrefix: String { en ? "Updated" : "更新于" }
    var elapsedUnit: String { en ? "ms" : "ms" }
    var elapsedLabel: String { en ? "in" : "耗时" }
    var checkingText: String { en ? "Checking IP and AI services…" : "正在检测出口与 AI 服务…" }
    var emptyText: String { en ? "No results yet. Click refresh to check." : "暂无检测结果，点击右上角刷新。" }
    var refreshHelp: String { en ? "Refresh now" : "立即重新检测" }
    var copyIPHelp: String { en ? "Copy current egress IP" : "复制当前出口 IP" }
    var noIPv4: String { en ? "IPv4 unavailable" : "未获取 IPv4" }
    var unknownRegion: String { en ? "Unknown region" : "未知地区" }

    var expandDetails: String { en ? "Show details" : "展开检测详情" }
    var collapseDetails: String { en ? "Hide details" : "收起检测详情" }
    var itemsCount: (Int) -> String {
        { n in self.en ? "(\(n))" : "(\(n) 项)" }
    }
    var failBadge: (Int) -> String {
        { n in self.en ? "\(n) fail" : "\(n) 失败" }
    }
    var warnBadge: (Int) -> String {
        { n in self.en ? "\(n) warn" : "\(n) 警告" }
    }
    var unknownBadge: (Int) -> String {
        { n in self.en ? "\(n) unkn" : "\(n) 未知" }
    }
    var skipBadge: (Int) -> String {
        { n in self.en ? "\(n) skip" : "\(n) 跳过" }
    }
    var supplementalTitle: String { en ? "Additional checks · Not scored" : "补充检测 · 不参与评分" }
    func supplementalCount(_ count: Int) -> String { en ? "+\(count) extra" : "+\(count) 补充" }
    var allPassBadge: String { en ? "All pass" : "全通过" }

    var groupReputationTitle: String { en ? "IP Reputation" : "IP 信誉" }
    var groupServicesNetworkTitle: String { en ? "Services & Network" : "服务可达性与网络" }
    var groupServicesTitle: String { en ? "Service Reachability" : "服务可达性" }
    var groupNetworkTitle: String { en ? "Network Quality" : "网络质量" }
    var groupConsistencyTitle: String { en ? "Egress & Consistency" : "出口与一致性" }
    func groupUnscoredShort(_ count: Int) -> String {
        en ? "Unscored & skipped (\(count))" : "未计分与跳过项 (\(count) 项)"
    }
    var networkLatencyBasis: String { en ? "Core API latency & transport" : "基于核心 API 延迟与连接状态" }
    func networkAvgLatency(_ ms: Int) -> String { en ? "Avg \(ms)ms" : "均延 \(ms)ms" }
    func networkColdAvgLatency(_ ms: Int) -> String { en ? "Cold \(ms)ms" : "冷均 \(ms)ms" }
    func networkWarmAvgLatency(_ ms: Int) -> String { en ? "Warm \(ms)ms" : "热均 \(ms)ms" }
    func warmLatencyLabel(_ ms: Int) -> String { en ? "Warm \(ms)ms" : "热连 \(ms)ms" }
    var showAllDetails: String { en ? "Show all" : "显示全部" }
    func filteringDimension(_ name: String) -> String { en ? "Viewing: \(name)" : "当前查看：\(name)" }
    func dimensionCardHelp(_ name: String) -> String {
        en ? "Click to view \(name) checks" : "点击查看「\(name)」检测项"
    }
    var emptyDimensionChecks: String { en ? "No checks in this dimension" : "该维度暂无检测项" }

    func dimensionFullName(_ dim: DetailDimension) -> String {
        switch dim {
        case .reputation: return groupReputationTitle
        case .services: return groupServicesTitle
        case .network: return groupNetworkTitle
        case .consistency: return groupConsistencyTitle
        }
    }

    var recentHistoryTitle: String { en ? "Recent History (30 days)" : "最近记录（保留 30 天）" }
    var clear: String { en ? "Clear" : "清空" }
    var showHistory: (Int) -> String {
        { n in self.en ? "History (\(n))" : "记录 (\(n))" }
    }
    var settings: String { en ? "Settings" : "设置" }
    var back: String { en ? "Back" : "返回" }
    var quit: String { en ? "Quit" : "退出" }

    var languageLabel: String { en ? "Language" : "语言" }
    var appearanceLabel: String { en ? "Appearance" : "外观" }
    var refreshIntervalLabel: String { en ? "Auto Refresh" : "定时刷新" }
    var proxyTitle: String { en ? "Manual proxy (blank uses environment, macOS, then default / TUN)" : "手动代理（留空依次使用环境变量、系统代理、默认网络 / TUN）" }
    var repoTitle: String { en ? "CLI Repo Directory (optional, runs repo & .env)" : "CLI 仓库目录（可选，优先运行源码并读取 .env）" }
    var abuseTitle: String { en ? "AbuseIPDB API Key (optional, Keychain)" : "AbuseIPDB API Key（可选，存系统钥匙串）" }
    var scamURLTitle: String { en ? "Scamalytics API URL (optional, https://)" : "Scamalytics API URL（可选，仅支持 https://）" }
    var scamKeyTitle: String { en ? "Scamalytics API Key (optional, Keychain)" : "Scamalytics API Key（可选，存系统钥匙串）" }
    var ipqsTitle: String { en ? "IPQS API Key (optional, Keychain)" : "IPQS API Key（可选，存系统钥匙串）" }
    var proxyLabel: String { en ? "Manual proxy" : "手动代理" }
    var repoLabel: String { en ? "CLI repo" : "CLI 仓库" }
    var abuseLabel: String { en ? "AbuseIPDB Key" : "AbuseIPDB Key" }
    var scamURLLabel: String { en ? "Scamalytics URL" : "Scamalytics URL" }
    var scamKeyLabel: String { en ? "Scamalytics Key" : "Scamalytics Key" }
    var ipqsLabel: String { en ? "IPQS Key" : "IPQS Key" }
    var networkFooter: String {
        en ? "Leave proxy blank to use environment, macOS system proxy, then default / TUN. CLI repo is optional and reads local .env."
           : "代理留空依次使用环境变量、macOS 系统代理与默认网络 / TUN；CLI 仓库可选，优先运行源码并读取 .env。"
    }
    var credentialsFooter: String {
        en ? "All credentials are optional and stored in macOS Keychain. Scamalytics URL must use https://."
           : "风险库凭据均为可选，保存于系统钥匙串；Scamalytics URL 仅支持 https://。"
    }
    var keyPlaceholder: String { en ? "Optional (fallback to .env)" : "留空则读取 .env 或跳过" }
    var saveAndCheck: String { en ? "Save & Check" : "保存并检测" }

    var agentNotChecked: String { en ? "N/A" : "未检测" }
    var agentAPIBlocked: String { en ? "API blocked" : "API 受阻" }
    var agentOAuthFailed: String { en ? "OAuth failed" : "OAuth 失败" }
    var agentDailyBlocked: String { en ? "Daily blocked" : "Daily 受阻" }
    var agentWebBlocked: String { en ? "Web blocked" : "Web 拦截" }
    var agentWebVerify: String { en ? "Verify" : "Web 需验证" }
    var agentWebSlow: String { en ? "Web slow" : "Web 慢" }
    var agentWebChallenge: String { en ? "Challenge" : "Web 质询" }
    var agentOAuthSlow: String { en ? "OAuth slow" : "OAuth 慢" }
    var agentDailySlow: String { en ? "Daily slow" : "Daily 慢" }
    var agentSlow: String { en ? "Slow" : "偏慢" }
    var agentUnknown: String { en ? "Unknown" : "未知" }
    var agentOK: String { en ? "OK" : "正常" }
    var agentSafariNetworkError: String { en ? "Safari net err" : "Safari 网络异常" }
    var agentSafariWarning: String { en ? "Safari warn" : "Safari 异常" }
    var agentSafariBlocked: String { en ? "Safari blocked" : "Safari 受阻" }
    var dimRep: String { en ? "Rep" : "信誉" }
    var dimSvc: String { en ? "Svc" : "服务" }
    var dimNet: String { en ? "Net" : "网络" }
    var dimCon: String { en ? "Con" : "一致" }

    var cliNotFoundError: String {
        en
            ? "ip-purity-check CLI not found. Set the repo directory in Settings, or install via pip / Homebrew."
            : "未找到 ip-purity-check CLI。请在“设置”中填写仓库目录，或先通过 pip / Homebrew 安装。"
    }
    var cliEmptyOutputError: String {
        en ? "CLI returned no output" : "CLI 未返回任何输出"
    }
    var cliTimedOutError: String {
        en ? "CLI check timed out" : "CLI 检测超时"
    }
    func cliFailedError(exitCode: Int, detail: String) -> String {
        let fallback = detail.isEmpty ? (en ? "Unknown error" : "未知错误") : detail
        return en ? "Check failed (exit \(exitCode)): \(fallback)" : "检测失败 (exit \(exitCode))：\(fallback)"
    }
    var keychainReadFailedError: String {
        en
            ? "Unable to read Keychain. Unlock it and try again. No credentials were saved."
            : "无法读取钥匙串，请解锁后重试。未写入任何凭据。"
    }
    var keychainRestoredNotice: String {
        en
            ? "Restored saved credentials. Re-enter your changes and save again."
            : "已恢复钥匙串中的原有凭据，请重新填写需要修改的字段并保存。"
    }
    var scamalyticsPairIncompleteError: String {
        en
            ? "Enter both the Scamalytics URL and key, or clear both. Changing the URL clears the key."
            : "请同时填写或清空 Scamalytics 地址和密钥。修改地址后需重新填写密钥。"
    }
    func keychainSaveFailedError(_ status: OSStatus) -> String {
        en
            ? "Failed to save credentials to Keychain (OSStatus \(status))"
            : "保存到系统钥匙串失败 (OSStatus \(status))"
    }

    func verdictLabel(_ verdict: String) -> String {
        switch verdict.uppercased() {
        case "PASS": return en ? "PASS" : "通过"
        case "WARN": return en ? "WARN" : "警告"
        case "FAIL": return en ? "FAIL" : "失败"
        case "UNKNOWN": return en ? "UNKNOWN" : "未知"
        default: return verdict
        }
    }

    func speedTierLabel(_ tier: SpeedTier) -> String {
        switch tier {
        case .fast: return en ? "Fast" : "极速"
        case .smooth: return en ? "Smooth" : "流畅"
        case .slow: return en ? "Slow" : "偏慢"
        case .sluggish: return en ? "Sluggish" : "卡顿"
        }
    }

    func refreshLabel(_ opt: RefreshInterval) -> String {
        switch opt {
        case .manual: return en ? "Manual" : "仅手动"
        case .fiveMinutes: return en ? "5 min" : "5 分钟"
        case .fifteenMinutes: return en ? "15 min" : "15 分钟"
        case .thirtyMinutes: return en ? "30 min" : "30 分钟"
        }
    }

    func ipTypeLabel(_ raw: String) -> String {
        switch raw {
        case "isp/residential": return en ? "ISP / Residential" : "ISP / 住宅倾向"
        case "mobile": return en ? "Mobile" : "移动网络"
        case "hosting": return en ? "Datacenter / IDC" : "机房 / IDC"
        case "proxy/vpn": return "Proxy / VPN"
        default: return en ? "Unknown" : "未知"
        }
    }
}
