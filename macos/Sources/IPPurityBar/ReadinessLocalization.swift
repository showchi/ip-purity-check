import Foundation

/// V3 仅用结构化信号表达网络状态、证据及使用建议，支持切换语言后立即更新。
extension L10n {
    var probeScope: String {
        en ? "Account access and inference untested (L3)."
           : "账号权限和模型调用未验证（L3）"
    }

    func gatewayBadge(_ service: ServiceReport) -> String? {
        guard service.status == "pass", service.gatewayOnly, service.reached else { return nil }
        return en ? "Gateway only" : "仅网关"
    }

    private func webEntry(_ id: String) -> String? {
        switch id {
        case "openai_web": return "ChatGPT Web"
        case "claude_web", "claude_web_safari": return "Claude Web"
        case "google_oauth": return en ? "Google entry" : "Google 账号入口"
        default: return nil
        }
    }

    private func challengeAdvice(_ report: PurityReport, history: HistoryStatistics?) -> String? {
        var observations: [String] = []
        var followUp = en ? "Check in your usual browser." : "请用日常浏览器复核"
        for item in report.primaryChecks {
            guard item.hasEndpointEvidence, item.reasonCode == "WEB_CHALLENGE",
                  let id = item.checkId, let title = webEntry(id) else { continue }
            let mode = item.clientMode ?? ""
            let count = history?.rows.first { $0.endpoint == id && $0.client == mode }?.challengeStreak ?? 0
            if count > 1 {
                observations.append(en ? "\(title) (\(mode)) challenged \(count) times in a row"
                                       : "\(title) 连续 \(count) 次 \(mode) 探测触发质询")
                followUp = en ? "Check for repeated verification prompts in your usual browser."
                              : "请优先确认日常浏览器是否也反复要求验证"
            } else {
                let client = mode.isEmpty ? "" : (en ? " (\(mode))" : "（\(mode)）")
                observations.append(title + client + (en ? " challenged" : "触发质询"))
            }
        }
        guard !observations.isEmpty else { return nil }
        return (observations + [followUp]).joined(separator: en ? ". " : "，")
    }

    func usageLabel(_ scenario: String, in report: PurityReport, history: HistoryStatistics? = nil) -> String? {
        guard let advice = report.usage?[scenario] else { return nil }
        let labels = advice.targets.compactMap { id -> String? in
            guard scenario == "browser" else { return report.targetServices.first { $0.id == id }?.title }
            guard let title = webEntry(id),
                  !Set(report.targetServices.map(\.id)).isDisjoint(with: CheckClassification.serviceIds(forEndpointID: id))
            else { return nil }
            guard let mode = report.primaryChecks.first(where: { $0.checkId == id })?.clientMode, !mode.isEmpty
            else { return title }
            return title + (en ? " (\(mode))" : "（\(mode)）")
        }
        guard labels.count == advice.targets.count else { return nil }
        let names = labels.joined(separator: en ? ", " : "、")
        switch (scenario, advice.code) {
        case ("agent", "blocked"): return en ? "\(names) primary probe blocked or failed" : "\(names) 主探测受阻或连接失败"
        case ("agent", "unverified"): return en ? "Check \(names) connectivity and proxy" : "\(names) 主探测未确认，请核对网络和代理"
        case ("agent", "unexpected"): return en ? "Unexpected \(names) response" : "\(names) 主探测响应异常"
        case ("agent", "client"): return en ? "Check \(names) client sign-in and settings" : "\(names) 客户端实测未通过，请核对登录和配置"
        case ("agent", "second"): return en ? "Retest \(names) connection reuse" : "\(names) 第二次请求异常，请复测连接复用"
        case ("agent", "daily"): return en ? "Check Antigravity Daily" : "Antigravity Daily 需复核"
        case ("agent", "gateway_only"): return en ? "\(names) gateway only. Check a real request." : "\(names) 仅确认网关响应，需另测实际调用"
        case ("agent", "client_verified"): return en ? "\(names) client reply matched. HTTP probe covers only the gateway." : "\(names) 客户端本次回答匹配，网络探测仅覆盖网关"
        case ("agent", "slow"): return en ? "Slow \(names) response" : "\(names) 主探测响应偏慢"
        case ("agent", "cold_slow"): return en ? "Primary probes reached. Slow first connection to \(names)." : "主探测网络正常，\(names) 首次连接偏慢"
        case ("agent", "responded"): return en ? "Expected primary probe responses" : "主探测网络正常"
        case ("browser", "blocked"): return en ? "\(names) blocked or failed. Check in your browser." : "\(names) 受阻或连接失败，请用日常浏览器复核"
        case ("browser", "challenge"): return challengeAdvice(report, history: history)
        case ("browser", "unexpected"): return en ? "Check unexpected \(names) response" : "\(names) 响应异常，请复核"
        case ("browser", "unverified"): return en ? "Verify \(names) in your browser" : "\(names) 未确认，请用日常浏览器复核"
        case ("browser", "slow"): return en ? "Slow \(names) response" : "\(names) 响应偏慢"
        case ("browser", "responded"): return en ? "Web entries responded. Sign-in untested." : "网页入口返回预期响应，未测浏览器登录"
        case ("account", "restricted"): return en ? "Verify regional eligibility for \(names)" : "\(names) 有地区限制，请先核实服务资格"
        case ("account", "high"): return en ? "Pause use and review high-risk records" : "建议暂停使用该出口并核实高风险记录"
        case ("account", "route"): return en ? "Verify routes and regional availability" : "请先核实服务出口和地区支持情况"
        case ("account", "elevated"): return en ? "Check IP risk signals and network type" : "请先核实 IP 风险提示和网络属性"
        case ("account", "shared"): return en ? "Check possible sharing and egress stability" : "出口可能共享，请核实共享情况和出口稳定性"
        case ("account", "no_records"): return en ? "Check reputation and egress stability" : "缺少有效信誉记录，请先补查并观察出口稳定性"
        case ("account", "observe"): return en ? "Monitor egress stability and IP sharing" : "继续观察出口稳定性和共享情况"
        default: return nil
        }
    }

    private func validReputation(_ item: CheckItem) -> Bool {
        item.layer == "reputation" && ["abuseipdb", "scamalytics", "ipqs"].contains(item.checkId ?? "")
            && ["pass", "warn", "fail"].contains(item.status) && item.reasonCode != "DATA_QUALITY"
    }

    func riskFacts(_ report: PurityReport) -> String {
        report.primaryChecks.compactMap { item -> String? in
            if item.layer == "reputation", item.checkId == "ipqs", item.reasonCode == "DATA_QUALITY",
               item.meta?.apiMessage == "Insufficient credits" {
                return en ? "IPQS out of credits" : "IPQS 额度不足"
            }
            guard validReputation(item), let meta = item.meta else { return nil }
            switch item.checkId {
            case "abuseipdb":
                guard let reports = meta.reports else { return nil }
                var fact = en ? "AbuseIPDB \(reports) \(reports == 1 ? "report" : "reports") in 90 days"
                              : "AbuseIPDB 近 90 天举报 \(reports) 次"
                if let score = meta.score, score >= 15 {
                    fact += en ? " (confidence \(score))" : "（置信分 \(score)）"
                }
                return fact
            case "scamalytics":
                guard let score = meta.score else { return nil }
                var fact = "Scamalytics \(score)/100"
                if let risk = meta.risk, ["medium", "high", "very high", "very_high"].contains(risk) {
                    fact += en ? " (\(risk))" : "（\(risk)）"
                }
                return fact
            case "ipqs":
                guard let score = meta.score else { return nil }
                var fact = "IPQS \(score)/100"
                if let flags = meta.flags, !flags.isEmpty {
                    let joined = flags.joined(separator: ", ")
                    fact += en ? " (\(joined))" : "（\(joined)）"
                }
                return fact
            default: return nil
            }
        }.joined(separator: " · ")
    }

    func commonPolicy(_ report: PurityReport) -> String? {
        let targets = report.targetServices
        guard report.usage != nil, targets.count > 1, let policy = targets.first?.regionPolicy,
              let regions = policy.candidates, !regions.isEmpty, targets.allSatisfy({
                  $0.regionPolicy?.status == "supported" && $0.regionPolicy?.candidates == regions
              }) else { return nil }
        let scope = regions.joined(separator: " / ")
        let label = regions.count > 1 ? (en ? "All candidates listed" : "候选地区均在列") : (en ? "Region listed" : "地区在列")
        return "\(scope) · \(label)"
    }

    func timingSummary(_ report: PurityReport) -> String {
        let targets = report.targetServices
        let speeds = targets.compactMap(\.speed)
        func span(_ samples: [(Int?, String?)]) -> String {
            let values = samples.compactMap { ms, tier in ms.map { ($0, tier) } }.sorted { $0.0 < $1.0 }
            guard let (low, first) = values.first, let (high, last) = values.last else {
                return en ? "unverified" : "未验证"
            }
            var label = low == high ? "\(low)ms" : "\(low)–\(high)ms"
            if let best = first.flatMap(SpeedTier.init), let worst = last.flatMap(SpeedTier.init) {
                label += " " + speedTierLabel(best)
                if best != worst { label += (en ? " to " : "至") + speedTierLabel(worst) }
            }
            if values.count < targets.count {
                let count = "\(values.count)/\(targets.count)"
                label += en ? " (\(count))" : "（\(count)）"
            }
            return label
        }
        let rows = ["ttfb", "total"].compactMap { metric -> String? in
            let group = speeds.filter { $0.metric == metric && $0.coldMs != nil }
            guard !group.isEmpty else { return nil }
            let unit = metric == "ttfb" ? "TTFB" : (en ? "Total" : "总耗时")
            let cold = span(group.map { ($0.coldMs, $0.coldTier) })
            let warm = span(group.map { ($0.warmMs, $0.warmTier) })
            return en ? "\(unit)  Cold \(cold) · Warm \(warm)" : "\(unit)  冷连 \(cold) · 热连 \(warm)"
        }
        return rows.isEmpty ? (en ? "No valid timing" : "暂无有效计时") : rows.joined(separator: "\n")
    }

    func riskObservation(_ risk: IPRisk) -> String {
        let codes = Set(risk.reasonCodes)
        let signals = [
            ("PROXY_TAGGED", en ? "Proxy" : "代理特征"),
            ("HOSTING_NETWORK", en ? "Hosting" : "机房特征"),
            ("TOR_EXIT", en ? "Tor exit" : "Tor 出口"),
            ("ANONYMOUS_TUNNEL", en ? "Anonymous tunnel" : "匿名隧道"),
            ("SHARED_CONNECTION", en ? "Possibly shared" : "可能共享")
        ].compactMap { codes.contains($0.0) ? $0.1 : nil }
        var parts = signals
        switch risk.observation {
        case "no_alert" where !signals.isEmpty:
            parts.append(en ? "No abuse or fraud score alert" : "现有举报与欺诈分未触发警告")
        case "no_alert" where codes.contains("EGRESS_UNVERIFIED") || codes.contains("ASN_UNKNOWN"):
            parts.append(en ? "No flags in available records" : "已有信誉记录未见明显异常")
        case "no_alert" where risk.level == "low": parts.append(en ? "Low risk" : "低风险")
        case "no_alert": parts.append(en ? "No clear risk found in available records" : "暂未发现明显风险")
        case "warning": parts.append(en ? "Reputation warning" : "信誉库有风险提示")
        case "high": parts.append(en ? "High-risk records" : "信誉库有高风险记录")
        default: parts.append(en ? "No valid reputation records" : "暂无有效信誉记录，证据不足")
        }
        if codes.contains("EGRESS_UNVERIFIED") {
            parts.append(en ? "Egress unverified" : "出口归属待核")
        }
        return parts.joined(separator: " · ")
    }

    func networkContext(_ report: PurityReport) -> String {
        let shared: String
        switch report.risk?.sharing {
        case "likely_shared": shared = en ? "IPQS · Possibly shared" : "IPQS 标记可能共享"
        case "not_flagged": shared = en ? "IPQS · No sharing flag, exclusivity unknown" : "IPQS 未标记共享，独享未知"
        default: shared = en ? "Sharing unknown" : "共享程度未知"
        }
        let types = ["residential": en ? "Residential signal" : "住宅特征", "datacenter": en ? "Hosting" : "机房特征",
                     "isp": en ? "Fixed ISP" : "固定宽带 ISP", "mobile": en ? "Mobile" : "移动网络",
                     "corporate": en ? "Corporate" : "企业网络", "education": en ? "Education" : "教育网络"]
        var parts = [shared]
        if report.reasonCodes?.contains("IPV6_COUNTRY_MISMATCH") == true {
            parts.append(en ? "IPv6 region mismatch" : "IPv6 地区不一致")
        } else if let coverage = report.coverage {
            parts.append(coverage.ipv6Verified ? (en ? "IPv6 verified" : "IPv6 已验证")
                                               : (en ? "IPv6 unverified" : "IPv6 未验证"))
        }
        for (name, title) in [("abuseipdb", "AbuseIPDB"), ("ipqs", "IPQS"), ("spur", "Spur")] {
            if let key = report.risk?.networkTypes?[name], let label = types[key] {
                parts.append("\(title) · \(label)")
            }
        }
        if report.risk?.reasonCodes.contains("TOR_EXIT") == true {
            parts.append(en ? "AbuseIPDB Tor exit" : "AbuseIPDB 标记 Tor 出口")
        }
        if let spur = report.spur {
            if let count = spur.clientCount {
                parts.append(en ? "Spur · \(count) observed connections, user count unknown"
                                : "Spur 观测连接数 \(count)，无法推断人数")
            }
            if spur.anonymousTunnel == true {
                parts.append(en ? "Spur · Anonymous tunnel" : "Spur 标记匿名隧道")
            }
            switch spur.status {
            case "observed": break
            case "no_token": parts.append(en ? "Spur missing SPUR_TOKEN" : "Spur 缺少有效的 SPUR_TOKEN")
            case "no_ip": parts.append(en ? "Spur missing IPv4" : "Spur 缺少 IPv4")
            default: parts.append(en ? "Spur unavailable" : "Spur 查询无有效结果")
            }
        }
        return parts.joined(separator: "  ·  ")
    }

    func clientCheckLabel(_ status: String) -> String {
        switch status {
        case "verified": return en ? "Client reply verified" : "客户端回答匹配"
        case "missing": return en ? "Client not found" : "未找到客户端"
        case "timeout": return en ? "Client timed out" : "客户端超时"
        case "failed": return en ? "Client check failed" : "客户端运行失败"
        case "unexpected": return en ? "Unexpected client reply" : "客户端未收到预期回答"
        default: return en ? "Client unavailable" : "客户端无法启动"
        }
    }

    func clientScope(_ report: PurityReport) -> String {
        let results = report.targetServices.compactMap { report.clientChecks?[$0.id] }
        guard !results.isEmpty else { return probeScope }
        let count = "\(results.filter { $0.status == "verified" }.count)/\(results.count)"
        let missing = report.targetServices.count - results.count
        let scope = missing > 0 ? (en ? " · \(missing) untested" : " · 其余 \(missing) 项未测") : ""
        return en ? "Client checks passed \(count)\(scope) · Route may vary" : "客户端实测通过 \(count)\(scope) · 实际分流可能不同"
    }

    func readinessLabel(_ verdict: String) -> String {
        switch verdict {
        case "PASS": return en ? "Network passed" : "网络探测通过"
        case "WARN": return en ? "Review" : "需留意"
        case "FAIL": return en ? "API failed" : "核心 API 未通过"
        default: return en ? "Inconclusive" : "证据不足"
        }
    }

    func riskLabel(_ risk: IPRisk) -> String {
        switch risk.level {
        case "low": return en ? "Low IP risk" : "IP 风险低"
        case "elevated": return en ? "Elevated IP risk" : "IP 轻度风险"
        case "high": return en ? "High IP risk" : "IP 较高风险"
        case "critical": return en ? "Critical IP risk" : "IP 高风险"
        default: return en ? "IP risk unknown" : "IP 风险未定"
        }
    }

    func riskCoverage(_ risk: IPRisk, coverage: CoverageInfo, checks: [CheckItem] = []) -> String {
        let level: String
        switch risk.evidenceLevel {
        case "full": level = en ? "Full" : "完整"
        case "partial": level = en ? "Partial" : "部分"
        case "basic": level = en ? "No databases configured" : "未配置风险库"
        default: level = en ? "No valid results" : "无有效结果"
        }
        let count = "\(coverage.reputationSucceeded)/\(risk.providersTotal)"
        let cached = checks.filter { validReputation($0) && $0.meta?.cached == true }.count
        let evidence: String
        if risk.evidenceLevel == "partial", coverage.reputationSucceeded == risk.providersTotal {
            evidence = en ? "Partial evidence · Risk DBs \(count)" : "证据完整度 部分 · 风险库 \(count)"
        } else {
            evidence = en ? "Evidence · \(level) (\(count))" : "证据完整度 \(level)（\(count)）"
        }
        guard cached > 0 else { return evidence }
        return evidence + (en ? " · \(cached) cached" : " · 缓存 \(cached) 项")
    }

    func ipTypeSignal(_ raw: String) -> String {
        switch raw {
        case "isp/residential": return en ? "ISP signal" : "ISP 特征"
        case "mobile": return en ? "Mobile signal" : "移动网络特征"
        case "hosting": return en ? "Hosting signal" : "机房特征"
        case "proxy/vpn": return en ? "Proxy / VPN signal" : "代理 / VPN 特征"
        default: return en ? "Type unknown" : "类型未知"
        }
    }

    func ipv6Label(_ report: PurityReport) -> String {
        let item = report.primaryChecks.first { $0.checkId == "ipv6_leak" }
        if item?.reasonCode == "IPV6_COUNTRY_MISMATCH" {
            return en ? "IPv6 region mismatch" : "IPv6 地区冲突"
        }
        guard report.coverage?.ipv6Verified == true else { return en ? "IPv6 unverified" : "IPv6 未验证" }
        return report.ipv6.isEmpty ? (en ? "No IPv6 detected" : "未发现 IPv6")
            : (en ? "IPv6 region matches" : "IPv6 地区一致")
    }

    func policyLabel(_ policy: RegionPolicy?) -> String {
        let listed: String
        switch (policy?.status, (policy?.candidates?.count ?? 0) > 1) {
        case ("supported", true): listed = en ? "All candidates listed" : "候选地区均在列"
        case ("unsupported", true): listed = en ? "No candidates listed" : "候选地区均未列入"
        case ("supported", false): listed = en ? "Region listed" : "地区在列"
        case ("unsupported", false): listed = en ? "Region unlisted" : "地区未列入"
        default: listed = en ? "Check region" : "地区待核"
        }
        guard policy?.basis == "account" else { return listed }
        return listed + (en ? " · Verify account" : " · 账号待核")
    }

    func serviceChannels(_ service: ServiceReport, in report: PurityReport) -> String {
        let items = report.primaryChecks.filter { CheckClassification.serviceIds(for: $0).contains(service.id) }
        let primary = items.first(where: CheckClassification.isPrimaryAPI)
        let api = channelLabel("API", status: service.apiStatus, item: primary)
        let additional: [String] = items.compactMap { item in
            let title: String
            switch item.checkId {
            case "openai_web", "claude_web": title = "Web"
            case "claude_web_safari": title = "Safari"
            case "google_oauth": title = service.probeScope == nil ? "OAuth" : (en ? "Google entry" : "Google 账号入口")
            case "antigravity_daily": title = "Daily"
            default: return nil
            }
            return channelLabel(title, status: item.status, item: item)
        }
        var parts = [api] + additional
        if service.evidenceLevel == "partial" {
            parts.append(en ? "Partial evidence" : "部分证据")
        }
        return parts.joined(separator: " · ")
    }

    private func channelLabel(_ scope: String, status: String?, item: CheckItem?) -> String {
        let gateway = ["google_gemini_api", "antigravity_api", "antigravity_daily"].contains(item?.checkId ?? "")
        if status == "warn", item?.reasonCode == "SLOW_RESPONSE" {
            let duration = item?.latencyMs.map { en ? " (\($0)ms)" : "（\($0)ms）" } ?? ""
            if gateway { return (en ? "\(scope) gateway only, slow" : "\(scope) 仅网关可达，偏慢") + duration }
            return (en ? "\(scope) reachable, slow" : "\(scope) 可达，偏慢") + duration
        }
        if status == "pass" {
            if gateway {
                return en ? "\(scope) gateway reachable" : "\(scope) 网关可达"
            }
            return en ? "\(scope) reachable" : "\(scope) 可达"
        }
        if status == "skip" { return en ? "\(scope) skipped" : "\(scope) 跳过" }
        let code = item?.reasonCode ?? ""
        if code == "PROXY_AUTH_REQUIRED" {
            return en ? "\(scope) proxy auth required" : "\(scope) 需代理认证"
        }
        if code == "WEB_CHALLENGE" || code == "API_CHALLENGE" {
            let suffix = item?.clientMode == "curl" ? " (curl)" : ""
            return (en ? "\(scope) challenge" : "\(scope) 质询") + suffix
        }
        if code == "API_ACCESS_DENIED" || code == "WEB_ACCESS_DENIED" {
            if item?.meta?.regionDenied == true { return en ? "\(scope) region denied" : "\(scope) 地区拒绝" }
            return en ? "\(scope) blocked" : "\(scope) 受阻"
        }
        if CheckLocalization.transportFailCodes.contains(code) { return en ? "\(scope) network error" : "\(scope) 网络异常" }
        if item?.meta?.unexpectedStatus == true {
            return en ? "\(scope) unexpected status" : "\(scope) 状态码异常"
        }
        if status == "warn" {
            switch code {
            case "SERVICE_RATE_LIMITED": return en ? "\(scope) rate limited" : "\(scope) 限流"
            case "SERVICE_UNAVAILABLE": return en ? "\(scope) service error" : "\(scope) 服务异常"
            case "PROBE_ERROR" where item?.layer == "detector": return en ? "\(scope) probe error" : "\(scope) 检测异常"
            case "NETWORK_OFFLINE": return en ? "\(scope) offline" : "\(scope) 本地网络离线"
            default: return en ? "\(scope) warning" : "\(scope) 异常"
            }
        }
        if status == "fail" { return en ? "\(scope) failed" : "\(scope) 失败" }
        return en ? "\(scope) unknown" : "\(scope) 未验证"
    }

    /// 使用 Python 选择的同一对冷、热样本。原始错误耗时仅在详情中作诊断信息。
    func speedLabel(_ speed: ServiceSpeed?) -> String {
        guard let speed, let cold = speed.coldMs, ["ttfb", "total"].contains(speed.metric) else {
            if speed?.reasonCodes.contains("WARM_PROBE_FAILED") == true {
                return en ? "No valid speed sample · Warm probe failed" : "暂无有效测速样本 · 热连失败"
            }
            return en ? "No valid speed sample" : "暂无有效测速样本"
        }
        let unit = speed.metric == "ttfb" ? "TTFB" : (en ? "Total" : "总耗时")
        func tier(_ value: String?) -> String {
            guard let raw = value, let result = SpeedTier(rawValue: raw) else { return "" }
            return " " + speedTierLabel(result)
        }
        let coldLabel = (en ? "Cold \(cold)ms" : "冷 \(cold)ms") + tier(speed.coldTier)
        let warmLabel: String
        if let warm = speed.warmMs {
            warmLabel = (en ? "Warm \(warm)ms" : "热 \(warm)ms") + tier(speed.warmTier)
        } else if speed.reasonCodes.contains("WARM_PROBE_FAILED") {
            warmLabel = en ? "Warm probe failed" : "热连失败"
        } else if speed.reasonCodes.contains("WARM_NOT_REUSED") {
            warmLabel = en ? "No reuse" : "未复用"
        } else {
            warmLabel = en ? "Warm unverified" : "热连未验证"
        }
        return "\(unit)  \(coldLabel) · \(warmLabel)"
    }

    func speedScoreLabel(_ speed: ServiceSpeed?) -> String? {
        guard let speed, speed.coldTier == nil, speed.coldMs != nil, let score = speed.score, let tier = SpeedTier.from(networkScore: score)
        else { return nil }
        let scope = speed.warmMs == nil ? (en ? "Cold only" : "仅冷连") : speedTierLabel(tier)
        return en ? "Speed \(score)/100 · \(scope)" : "速度 \(score)/100 · \(scope)"
    }

    func warmFailure(_ reason: String) -> String {
        switch reason {
        case "API_ACCESS_DENIED": return en ? "Warm access denied" : "热连访问受阻"
        case "API_CHALLENGE": return en ? "Warm challenge" : "热连触发质询"
        case "SERVICE_RATE_LIMITED": return en ? "Warm rate limit" : "热连限流"
        case "SERVICE_UNAVAILABLE": return en ? "Warm service error" : "热连服务异常"
        case "PROXY_AUTH_REQUIRED": return en ? "Warm proxy auth required" : "热连需代理认证"
        case "API_TIMEOUT", "CONNECT_TIMEOUT": return en ? "Warm timeout" : "热连超时"
        default: return en ? "Warm probe failed" : "热连探测失败"
        }
    }

    func readinessNotes(_ report: PurityReport, history: HistoryStatistics? = nil) -> [String] {
        let reasons = Set(report.reasonCodes ?? [])
        var notes: [String] = []
        if reasons.contains("RECOMPUTE_UNAVAILABLE") {
            notes.append(en ? "Recalculation failed. Safari observations were merged locally."
                            : "重算失败，已在本地合并 Safari 探测结果。")
        }
        let restricted = report.targetServices.filter { $0.regionPolicy?.status == "unsupported" }.map(\.title)
        if !restricted.isEmpty {
            let names = restricted.joined(separator: en ? ", " : "、")
            let regions = report.targetServices.first?.regionPolicy?.candidates?.joined(separator: " / ") ?? report.country
            notes.append(en ? "\(names) exclude \(regions). Avoid using a primary account if routed through this region."
                            : "\(names) 的支持名单未列入 \(regions)。如实际访问也使用该出口，不建议用于这些服务的主力账号。")
        }
        if report.targetServices.contains(where: { $0.regionPolicy?.basis == "account" }) {
            notes.append(en ? "Check the Google account region and plan for Antigravity."
                            : "Antigravity 还需核实 Google 账号关联地区及方案资格。")
        }
        if report.targetServices.contains(where: { $0.apiStatus == "fail" }) {
            notes.append(en ? "Check API connectivity, region denials and challenges separately."
                            : "先排查核心 API，区分网络故障、地区拒绝和访问质询。")
        }
        if reasons.contains("CLIENT_CHECK_UNVERIFIED") {
            notes.append(en ? "Check local client version, sign-in, quota and proxy settings. Client failures cannot be attributed to the IP alone."
                            : "请检查本机客户端版本、登录、额度及实际代理配置。客户端实测失败无法单独归因于 IP。")
        }
        if reasons.contains("WEB_CHALLENGE") {
            let advice = challengeAdvice(report, history: history)
                ?? (en ? "Check in your usual browser." : "请用日常浏览器复核")
            notes.append(advice + (en ? " Probes cannot predict account verification frequency."
                                        : "。探测结果无法判断账号的验证频率。"))
        }
        if reasons.contains("PROXY_AUTH_REQUIRED") {
            notes.append(en ? "Check your proxy credentials." : "请检查代理认证信息。")
        }
        if reasons.contains("GEO_DISAGREEMENT") {
            notes.append(en ? "Sources disagree on the same IPv4 location. This alone cannot establish a change of IP."
                            : "查询源对同一 IPv4 的定位不同，无法据此判断出口漂移。")
        }
        let hasEgressMismatch = reasons.contains("IP_SOURCE_MISMATCH") || reasons.contains("IPV6_COUNTRY_MISMATCH")
        if hasEgressMismatch {
            notes.append(en ? "Egress observations disagree. Check IPv4, IPv6 and service routing."
                            : "出口观测不一致，请检查 IPv4、IPv6 和目标服务的实际分流。")
        }
        if report.proxySource == "system (macOS)" {
            if reasons.contains("CONNECT_REFUSED") {
                notes.append(en ? "The macOS system proxy refused connections. Check whether your proxy app is running, or disable the system proxy and retry."
                                : "当前经 macOS 系统代理探测但代理端口拒绝连接，请检查代理软件是否正在运行，或关闭系统代理后重试。")
            }
            notes.append(en ? "Probed via macOS system proxy. Without proxy env vars or TUN, some terminal CLIs may still bypass it."
                            : "本次经 macOS 系统代理探测。终端未设置代理环境变量，若未开启 TUN，部分本机 CLI 或 SDK 可能仍走默认网络。")
        } else if report.proxySource == "system (macOS PAC)" {
            notes.append(en ? "macOS PAC auto-proxy is enabled, but CLI probes cannot execute PAC scripts and used the default route. Set a proxy URL explicitly."
                            : "检测到 macOS 已启用 PAC 自动代理，命令行探测无法执行 PAC 脚本，本次走默认网络。请显式配置代理端口。")
        } else if !hasEgressMismatch && !reasons.contains("GEO_DISAGREEMENT")
                    && (reasons.contains("EGRESS_UNVERIFIED") || report.proxySource.hasPrefix("system/TUN")) {
            notes.append(en ? "Check whether IP lookup and service traffic use the same route, including TUN."
                            : "请核对 IP 查询和服务是否共用出口，TUN 也可能按域名分流。")
        }
        if report.assessmentMode == "partial" {
            notes.append(en ? "Some risk lookups failed. Check quota, connectivity and settings."
                            : "风险库查询不完整，请检查额度、网络或配置。")
        }
        if report.risk?.level == "critical" || report.risk?.level == "high" {
            notes.append(en ? "Review IP risk before using your primary account." : "IP 存在高风险信号，使用主力账号前请复核。")
        }
        if reasons.contains("WARM_PROBE_FAILED") {
            notes.append(en ? "The second request failed and was excluded from warm timing. Retest later."
                            : "第二次请求异常，热连数据已排除，建议复测。")
        }
        if reasons.contains("SERVICE_RATE_LIMITED") || reasons.contains("SERVICE_UNAVAILABLE") {
            notes.append(en ? "Retry when the rate limit or service outage clears." : "服务限流或暂时异常，请稍后重试。")
        }
        return notes
    }

    struct NetworkTypePresentation: Equatable {
        let label: String
        let tooltip: String
        let isConflict: Bool
    }

    /// 合并 IP 查询源与风险库的网络属性，冲突时显式标出分歧并在悬停中展示各来源，避免同屏自相矛盾。
    func networkTypePresentation(_ report: PurityReport) -> NetworkTypePresentation {
        func canonical(_ raw: String) -> String? {
            switch raw {
            case "isp/residential", "residential", "isp": return "isp"
            case "mobile": return "mobile"
            case "hosting", "datacenter": return "datacenter"
            case "proxy/vpn": return "proxy"
            case "corporate": return "corporate"
            case "education": return "education"
            default: return nil
            }
        }
        let dbLabels: [String: String] = [
            "residential": en ? "Residential signal" : "住宅特征",
            "datacenter": en ? "Hosting" : "机房特征",
            "isp": en ? "Fixed ISP" : "固定宽带 ISP",
            "mobile": en ? "Mobile" : "移动网络",
            "corporate": en ? "Corporate" : "企业网络",
            "education": en ? "Education" : "教育网络",
        ]

        var categories: Set<String> = []
        var breakdown: [String] = []
        if let cat = canonical(report.ipType) {
            categories.insert(cat)
            let ipLabel = ipTypeSignal(report.ipType)
            breakdown.append(en ? "IP lookup: \(ipLabel)" : "IP 查询：\(ipLabel)")
        }
        for (key, title) in [("abuseipdb", "AbuseIPDB"), ("ipqs", "IPQS"), ("spur", "Spur")] {
            if let raw = report.risk?.networkTypes?[key], let cat = canonical(raw), let text = dbLabels[raw] {
                categories.insert(cat)
                breakdown.append(en ? "\(title): \(text)" : "\(title)：\(text)")
            }
        }
        if categories.count > 1 {
            // 三大风险库枚举均无 proxy 类型，机房代理一律标为 datacenter；视为兼容并保留「代理 / VPN 特征」。
            let isCompatibleProxyHosting = report.ipType == "proxy/vpn" && categories == ["proxy", "datacenter"]
            if !isCompatibleProxyHosting {
                return NetworkTypePresentation(
                    label: en ? "Mixed type" : "属性分歧",
                    tooltip: breakdown.joined(separator: " · "),
                    isConflict: true
                )
            }
        }
        let label: String
        if !report.ipType.isEmpty, canonical(report.ipType) != nil {
            label = ipTypeSignal(report.ipType)
        } else if let dbLabel = ["abuseipdb", "ipqs", "spur"]
            .compactMap({ report.risk?.networkTypes?[$0].flatMap { dbLabels[$0] } }).first {
            label = dbLabel
        } else {
            label = ipTypeSignal(report.ipType)
        }
        let tooltip = breakdown.isEmpty ? label : breakdown.joined(separator: " · ")
        return NetworkTypePresentation(label: label, tooltip: tooltip, isConflict: false)
    }

    struct ProxyRoutePresentation: Equatable {
        let label: String
        let tooltip: String
        let isWarning: Bool
    }

    /// 紧凑展示本次检测实际经过的代理路径（不含凭据），便于首屏一眼确认分流来源。
    func proxyRoutePresentation(_ report: PurityReport) -> ProxyRoutePresentation {
        let rawTrimmed = report.proxyUsed.trimmingCharacters(in: .whitespacesAndNewlines)
        let safeIdentity: String
        if rawTrimmed.isEmpty || rawTrimmed == "none" || rawTrimmed == "***" {
            safeIdentity = ""
        } else {
            let id = CheckerService.proxyIdentity(for: rawTrimmed)
            safeIdentity = id == "custom:unparsed" ? "" : id
        }

        func compactEndpoint(_ safeURL: String) -> String {
            guard !safeURL.isEmpty, let comps = URLComponents(string: safeURL),
                  let host = comps.host, !host.isEmpty else { return "" }
            let lower = host.lowercased()
            if ["127.0.0.1", "localhost", "::1", "[::1]"].contains(lower), let port = comps.port {
                return ":\(port)"
            }
            let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
            return comps.port.map { "\(formattedHost):\($0)" } ?? formattedHost
        }

        let endpoint = compactEndpoint(safeIdentity)
        let suffix = endpoint.isEmpty ? "" : " \(endpoint)"
        let source = report.proxySource
        let refused = report.reasonCodes?.contains("CONNECT_REFUSED") == true
        let tooltip: String
        if !safeIdentity.isEmpty {
            tooltip = "\(source) · \(safeIdentity)"
        } else if !rawTrimmed.isEmpty && rawTrimmed != "none" {
            tooltip = "\(source) · ***"
        } else {
            tooltip = source
        }

        if source == "system (macOS)" {
            return ProxyRoutePresentation(
                label: (en ? "macOS proxy" : "系统代理") + suffix,
                tooltip: tooltip,
                isWarning: refused
            )
        }
        if source == "system (macOS PAC)" {
            return ProxyRoutePresentation(
                label: en ? "PAC bypassed" : "PAC 未执行",
                tooltip: tooltip,
                isWarning: true
            )
        }
        if source == "direct (--direct)" {
            return ProxyRoutePresentation(
                label: en ? "Direct" : "直连",
                tooltip: tooltip,
                isWarning: false
            )
        }
        if source == "cli (--proxy)" {
            return ProxyRoutePresentation(
                label: (en ? "Custom" : "自定义") + suffix,
                tooltip: tooltip,
                isWarning: refused
            )
        }
        if source.hasPrefix("env (") {
            return ProxyRoutePresentation(
                label: (en ? "Env proxy" : "环境代理") + suffix,
                tooltip: tooltip,
                isWarning: refused
            )
        }
        if source.hasPrefix("system/TUN") {
            return ProxyRoutePresentation(
                label: en ? "Default / TUN" : "默认网络",
                tooltip: tooltip,
                isWarning: false
            )
        }
        return ProxyRoutePresentation(label: source, tooltip: tooltip, isWarning: refused)
    }

    struct EgressHintPresentation: Equatable {
        let label: String
        let tooltip: String
    }

    /// 解释出口或地区为何标记为「待核实 / 分歧 / 冲突」，避免首屏只显示待核却无原因。
    func egressStatusHint(_ report: PurityReport) -> EgressHintPresentation? {
        let reasons = Set(report.reasonCodes ?? [])
        let egress = report.primaryChecks.first { $0.checkId == "egress_ip" && $0.layer == "egress" }
        let state = egress?.meta?.egressState ?? ""

        if reasons.contains("IP_SOURCE_MISMATCH") || state == "address_conflict" || state == "conflict" {
            return EgressHintPresentation(
                label: en ? "IP sources disagree on egress IPv4" : "多源返回不同 IPv4，出口冲突",
                tooltip: en ? "IP lookup sources returned conflicting IPv4 addresses. Check split routing."
                            : "多个 IP 查询源返回了不同的 IPv4 地址，请检查分流设置。"
            )
        }
        if reasons.contains("GEO_DISAGREEMENT") || state == "geo_disagreement" {
            return EgressHintPresentation(
                label: en ? "Sources disagree on country" : "多源地区标注不一致，仅作参考",
                tooltip: en ? "Lookup sources report different countries for the same IPv4."
                            : "不同查询源对同一 IPv4 的地区标注存在分歧，请结合实际服务路径核实。"
            )
        }
        if egress?.meta?.sourceConflict == true {
            return EgressHintPresentation(
                label: en ? "IP sources disagree on egress IPv4" : "多源返回不同 IPv4，出口冲突",
                tooltip: en ? "IP lookup sources reported conflicting egress data. Check split routing."
                            : "IP 查询源返回了冲突的出口数据，请检查分流设置。"
            )
        }

        // 仅依据 IPv4 出口检查本身判断是否未核实，避免被 IPV6_COUNTRY_MISMATCH 的风控 EGRESS_UNVERIFIED 或离线空 IP 误伤。
        let ipv4Unverified = !report.ipv4.isEmpty && (
            egress?.reasonCode == "EGRESS_UNVERIFIED"
                || egress?.reasonCode == "COUNTRY_UNKNOWN"
                || egress?.meta?.countryTrusted == false
        )
        if ipv4Unverified {
            let sources = egress?.meta?.ipSources ?? []
            if !sources.isEmpty && sources.allSatisfy({ $0.country.isEmpty }) {
                let names = sources.map(\.source).joined(separator: " / ")
                return EgressHintPresentation(
                    label: en ? "No country returned (\(names)) · region unverified" : "未返回地区信息（\(names)），地区待核",
                    tooltip: en ? "Only IP-only sources (\(names)) responded without country data; region eligibility stays unverified."
                                : "仅无地理字段的 IP 源（\(names)）返回成功，缺少地区信息，故地区支持标记为待核实。"
                )
            }
            if !sources.isEmpty && sources.allSatisfy({ $0.source == "ip-api.com" }) {
                return EgressHintPresentation(
                    label: en ? "HTTP-only lookup (ip-api.com) · region unverified" : "仅明文 HTTP 源定位，地区待核",
                    tooltip: en ? "Only plain HTTP lookup (ip-api.com) succeeded; HTTPS verification did not confirm the country."
                                : "仅明文 HTTP 源（ip-api.com）返回了地区，HTTPS 源未成功，故地区支持标记为待核实。"
                )
            }
            if sources.count == 1 {
                let name = sources[0].source
                return EgressHintPresentation(
                    label: en ? "Only \(name) responded · HTTPS region unverified" : "仅 \(name) 返回，缺少 HTTPS 地区确认",
                    tooltip: en ? "Only \(name) responded without a verified HTTPS country match; region eligibility stays unverified."
                                : "仅 \(name) 返回有效结果且未能通过受信任 HTTPS 源确认地区，故地区支持标记为待核实。"
                )
            }
            return EgressHintPresentation(
                label: en ? "Egress country not HTTPS-verified" : "出口地区未通过 HTTPS 确认，地区待核",
                tooltip: en ? "Egress country could not be verified via trusted HTTPS sources."
                            : "未能通过受信任 HTTPS 源确认出口地区，故地区支持标记为待核实。"
            )
        }

        if report.proxySource == "system (macOS PAC)" {
            return EgressHintPresentation(
                label: en ? "PAC script not executed · verify egress" : "PAC 未执行，当前出口可能与浏览器不同",
                tooltip: en ? "CLI probes cannot run PAC scripts and used the default network."
                            : "命令行探测无法执行 PAC 脚本，本次走默认网络，请显式配置代理端口。"
            )
        }
        return nil
    }

    struct CompactRiskPresentation: Equatable {
        let badge: String
        let summary: String
        let detail: String
        let coverageShort: String
        let tooltip: String
    }

    /// 紧凑风险卡片：把触发原因与风险库结论串成一句话，去掉重复的「未知」噪音（完整上下文留在 tooltip）。
    func compactRiskSummary(_ report: PurityReport) -> CompactRiskPresentation? {
        guard let risk = report.risk, let coverage = report.coverage else { return nil }
        let badge: String
        switch risk.level {
        case "low": badge = en ? "Low risk" : "低风险"
        case "elevated": badge = en ? "Elevated" : "轻度风险"
        case "high": badge = en ? "High risk" : "较高风险"
        case "critical": badge = en ? "Critical" : "高风险"
        default: badge = en ? "Unrated" : "风险未定"
        }

        let codes = Set(risk.reasonCodes)
        var triggerParts: [String] = []
        if codes.contains("TOR_EXIT") { triggerParts.append(en ? "Tor exit" : "Tor 出口") }
        if codes.contains("ANONYMOUS_TUNNEL") { triggerParts.append(en ? "Anonymous tunnel" : "匿名隧道") }
        if codes.contains("PROXY_TAGGED") { triggerParts.append(en ? "Proxy tagged" : "代理标记") }
        if codes.contains("HOSTING_NETWORK") {
            let dbSources = [("abuseipdb", "AbuseIPDB"), ("ipqs", "IPQS"), ("spur", "Spur")]
                .compactMap { risk.networkTypes?[$0.0] == "datacenter" ? $0.1 : nil }
            let suffix = dbSources.isEmpty ? "" : (en ? " (\(dbSources.joined(separator: "/")))" : "（\(dbSources.joined(separator: "/"))）")
            triggerParts.append((en ? "Hosting" : "机房特征") + suffix)
        }
        if codes.contains("SHARED_CONNECTION") { triggerParts.append(en ? "Possibly shared" : "可能共享") }

        let summary: String
        switch risk.observation {
        case "no_alert" where !triggerParts.isEmpty && risk.level == "elevated":
            let causes = triggerParts.joined(separator: en ? ", " : "、")
            summary = en ? "\(causes) raises risk slightly · No abuse/fraud alert"
                         : "\(causes)导致轻度风险，举报与欺诈分无告警"
        case "no_alert" where !triggerParts.isEmpty:
            summary = (triggerParts + [en ? "No abuse/fraud alert" : "举报与欺诈分无告警"]).joined(separator: " · ")
        case "no_alert":
            summary = en ? "No risk flags found" : "已有风险库未见异常"
        case "warning":
            summary = (triggerParts + [en ? "Risk warning reported" : "风险库检出告警"]).joined(separator: " · ")
        case "high":
            summary = (triggerParts + [en ? "High-risk records found" : "风险库检出高危记录"]).joined(separator: " · ")
        default:
            summary = (triggerParts + [en ? "No valid risk records" : "暂无有效风险库记录"]).joined(separator: " · ")
        }

        var detailParts: [String] = []
        let facts = riskFacts(report)
        if !facts.isEmpty { detailParts.append(facts) }
        if risk.sharing == "likely_shared" {
            detailParts.append(en ? "IPQS possibly shared" : "IPQS 标记可能共享")
        }
        if let spur = report.spur {
            if let count = spur.clientCount {
                detailParts.append(en ? "Spur \(count) conns" : "Spur 观测连接 \(count)")
            }
            if spur.anonymousTunnel == true {
                detailParts.append(en ? "Spur tunnel" : "Spur 匿名隧道")
            }
        }
        if let score = risk.score {
            detailParts.append(en ? "Ref \(score)/100" : "参考 \(score)/100")
        }

        let cached = report.primaryChecks.filter { validReputation($0) && $0.meta?.cached == true }.count
        let dbCount = "\(coverage.reputationSucceeded)/\(risk.providersTotal)"
        var coverageShort = en ? "\(dbCount) DBs" : "\(dbCount) 风险库"
        if cached > 0 {
            coverageShort += en ? " · cached" : " · 缓存"
        }

        let tooltipLines = [
            riskCoverage(risk, coverage: coverage, checks: report.primaryChecks),
            networkContext(report),
            en ? "Verification frequency, account restrictions and model speed are unknown."
               : "验证频率和封控风险未知，未测模型生成速度。"
        ].filter { !$0.isEmpty }

        return CompactRiskPresentation(
            badge: badge,
            summary: summary,
            detail: detailParts.joined(separator: " · "),
            coverageShort: coverageShort,
            tooltip: tooltipLines.joined(separator: "\n")
        )
    }

    /// 合并同一网页入口的多个探测通道（如 curl + webkit），消除重复标题且不跨客户端混淆连续质询次数。
    func compactBrowserAdvice(_ report: PurityReport, history: HistoryStatistics? = nil) -> String? {
        guard report.usage?["browser"]?.code == "challenge" else {
            return usageLabel("browser", in: report, history: history)
        }
        struct ChannelStreak {
            let channel: String
            var streak: Int
        }
        struct EntryGroup {
            let title: String
            var channels: [ChannelStreak]
        }
        var order: [String] = []
        var groups: [String: EntryGroup] = [:]
        for item in report.primaryChecks {
            guard item.hasEndpointEvidence, item.reasonCode == "WEB_CHALLENGE",
                  let id = item.checkId, let title = webEntry(id) else { continue }
            let rawMode = item.clientMode ?? ""
            let displayChannel: String
            if id == "claude_web_safari" || rawMode == "webkit" {
                displayChannel = "Safari"
            } else if !rawMode.isEmpty {
                displayChannel = rawMode
            } else {
                displayChannel = ""
            }
            let streak = history?.rows.first { $0.endpoint == id && $0.client == rawMode }?.challengeStreak ?? 0
            if var existing = groups[title] {
                if let idx = existing.channels.firstIndex(where: { $0.channel == displayChannel }) {
                    existing.channels[idx].streak = max(existing.channels[idx].streak, streak)
                } else {
                    existing.channels.append(ChannelStreak(channel: displayChannel, streak: streak))
                }
                groups[title] = existing
            } else {
                order.append(title)
                groups[title] = EntryGroup(
                    title: title,
                    channels: [ChannelStreak(channel: displayChannel, streak: streak)]
                )
            }
        }
        guard !order.isEmpty else {
            return usageLabel("browser", in: report, history: history)
        }
        var hasStreak = false
        let clauses: [String] = order.compactMap { key in
            guard let g = groups[key] else { return nil }
            let streaks = g.channels.map(\.streak)
            let namedChannels = g.channels.map(\.channel).filter { !$0.isEmpty }
            if let first = streaks.first, first > 1, streaks.allSatisfy({ $0 == first }) {
                hasStreak = true
                let ch = namedChannels.isEmpty ? "" : (en ? " (\(namedChannels.joined(separator: " / ")))" : "（\(namedChannels.joined(separator: " / "))）")
                return en ? "\(g.title) challenged \(first)× in a row\(ch)"
                          : "\(g.title) 连续 \(first) 次触发质询\(ch)"
            }
            if streaks.contains(where: { $0 > 1 }) {
                hasStreak = true
                let annotated = g.channels.compactMap { entry -> String? in
                    if entry.streak > 1 {
                        if entry.channel.isEmpty {
                            return en ? "\(entry.streak)× in a row" : "连续 \(entry.streak) 次"
                        }
                        return en ? "\(entry.channel) \(entry.streak)× in a row" : "\(entry.channel) 连续 \(entry.streak) 次"
                    }
                    return entry.channel.isEmpty ? nil : entry.channel
                }
                let detail = annotated.isEmpty ? "" : (en ? " (\(annotated.joined(separator: " / ")))" : "（\(annotated.joined(separator: " / "))）")
                return en ? "\(g.title) challenged\(detail)" : "\(g.title) 触发质询\(detail)"
            }
            let ch = namedChannels.isEmpty ? "" : (en ? " (\(namedChannels.joined(separator: " / ")))" : "（\(namedChannels.joined(separator: " / "))）")
            return en ? "\(g.title) challenged\(ch)" : "\(g.title) 触发质询\(ch)"
        }
        let followUp = hasStreak
            ? (en ? "Check for repeated prompts in your usual browser." : "请优先确认日常浏览器是否也反复要求验证")
            : (en ? "Verify in your usual browser." : "请用日常浏览器复核")
        return (clauses + [followUp]).joined(separator: en ? ". " : "，")
    }

    struct ServiceTableRowPresentation: Equatable {
        let scopeLabel: String
        let scopeTone: String // "pass" | "gateway" | "warn" | "fail" | "unknown"
        let regionNote: String?
        let regionNoteIsAlert: Bool
        let newConnText: String
        let newConnTone: String // "normal" | "fast" | "warn" | "fail"
        let reusedConnText: String
        let reusedConnTone: String // "normal" | "fast" | "warn" | "fail"
        let tooltip: String
    }

    /// 面向菜单栏 4 列对比表的精简行模型：连接范围、新建连接、复用连接一眼横向对比。
    func serviceTableRow(_ service: ServiceReport, in report: PurityReport) -> ServiceTableRowPresentation {
        let items = report.primaryChecks.filter { CheckClassification.serviceIds(for: $0).contains(service.id) }
        let primary = items.first(where: CheckClassification.isPrimaryAPI)
        let extras = items.filter { !CheckClassification.isPrimaryAPI($0) }

        let primaryReason = primary?.reasonCode ?? ""
        let apiSlow = service.apiStatus == "warn" && primaryReason == "SLOW_RESPONSE"
        let scopeLabel: String
        let scopeTone: String

        if service.apiStatus == "fail" {
            if primary?.meta?.regionDenied == true {
                scopeLabel = en ? "Region denied" : "地区拒绝"
            } else if primaryReason == "API_CHALLENGE" {
                scopeLabel = en ? "API challenge" : "接口质询"
            } else if CheckLocalization.transportFailCodes.contains(primaryReason) {
                scopeLabel = en ? "Network error" : "网络异常"
            } else {
                scopeLabel = en ? "API blocked" : "接口受阻"
            }
            scopeTone = "fail"
        } else if primaryReason == "PROXY_AUTH_REQUIRED" {
            scopeLabel = en ? "Proxy auth" : "需代理认证"
            scopeTone = "warn"
        } else if primaryReason == "NETWORK_OFFLINE" {
            scopeLabel = en ? "Offline" : "本地离线"
            scopeTone = "warn"
        } else if service.apiStatus == "warn" && !service.reached {
            if primaryReason == "SERVICE_RATE_LIMITED" {
                scopeLabel = en ? "API rate limited" : "接口限流"
            } else if primaryReason == "SERVICE_UNAVAILABLE" {
                scopeLabel = en ? "API service error" : "接口服务异常"
            } else if primary?.meta?.unexpectedStatus == true {
                scopeLabel = en ? "Unexpected status" : "状态码异常"
            } else {
                scopeLabel = en ? "API warning" : "接口异常"
            }
            scopeTone = "warn"
        } else if service.apiStatus == "unknown" || !service.reached {
            scopeLabel = en ? "Unverified" : "未确认"
            scopeTone = "unknown"
        } else if service.gatewayOnly {
            let extraFails = extras.filter { $0.status == "fail" }
            let extraWarns = extras.filter { $0.status == "warn" }
            if !extraFails.isEmpty {
                let failChallenge = extraFails.contains { $0.reasonCode == "WEB_CHALLENGE" || $0.reasonCode == "API_CHALLENGE" }
                scopeLabel = failChallenge
                    ? (en ? "Gateway · challenge" : "仅网关 · 入口质询")
                    : (en ? "Gateway · entry blocked" : "仅网关 · 入口受阻")
                scopeTone = "fail"
            } else if !extraWarns.isEmpty {
                let nonSlowWarns = extraWarns.filter { $0.reasonCode != "SLOW_RESPONSE" }
                if extraWarns.contains(where: { $0.reasonCode == "WEB_CHALLENGE" || $0.reasonCode == "API_CHALLENGE" }) {
                    scopeLabel = en ? "Gateway · challenge" : "仅网关 · 入口质询"
                } else if extraWarns.contains(where: { $0.reasonCode == "SERVICE_RATE_LIMITED" }) {
                    scopeLabel = en ? "Gateway · rate limited" : "仅网关 · 入口限流"
                } else if !nonSlowWarns.isEmpty {
                    scopeLabel = en ? "Gateway · entry warn" : "仅网关 · 入口异常"
                } else {
                    scopeLabel = en ? "Gateway · entry slow" : "仅网关 · 入口偏慢"
                }
                scopeTone = "warn"
            } else if apiSlow {
                scopeLabel = en ? "Gateway · slow" : "仅网关 · 偏慢"
                scopeTone = "warn"
            } else {
                scopeLabel = en ? "Gateway only" : "仅网关可达"
                scopeTone = "gateway"
            }
        } else {
            let webFails = extras.filter { $0.status == "fail" }
            let webWarns = extras.filter { $0.status == "warn" }
            let hasChallenge = extras.contains { $0.reasonCode == "WEB_CHALLENGE" || $0.reasonCode == "API_CHALLENGE" }
            let webNonSlowWarns = webWarns.filter { $0.reasonCode != "SLOW_RESPONSE" }
            let hasWebSlow = webWarns.contains { $0.reasonCode == "SLOW_RESPONSE" }
            if !webFails.isEmpty {
                let failChallenge = webFails.contains { $0.reasonCode == "WEB_CHALLENGE" || $0.reasonCode == "API_CHALLENGE" }
                scopeLabel = failChallenge
                    ? (en ? "API ok · Web challenge" : "接口可达 · 网页质询")
                    : (en ? "API ok · Web blocked" : "接口可达 · 网页受阻")
                scopeTone = "fail"
            } else if hasChallenge {
                scopeLabel = en ? "API ok · Web challenge" : "接口可达 · 网页质询"
                scopeTone = "warn"
            } else if !webNonSlowWarns.isEmpty {
                let rateLimited = webNonSlowWarns.contains { $0.reasonCode == "SERVICE_RATE_LIMITED" }
                scopeLabel = rateLimited
                    ? (en ? "API ok · Web limited" : "接口可达 · 网页限流")
                    : (en ? "API ok · Web warn" : "接口可达 · 网页异常")
                scopeTone = "warn"
            } else if apiSlow {
                scopeLabel = en ? "API slow" : "接口可达 · 偏慢"
                scopeTone = "warn"
            } else if hasWebSlow {
                scopeLabel = en ? "API ok · Web slow" : "接口可达 · 网页偏慢"
                scopeTone = "warn"
            } else if extras.contains(where: { $0.status == "pass" }) {
                scopeLabel = en ? "API & Web ok" : "接口 · 网页可达"
                scopeTone = "pass"
            } else {
                scopeLabel = en ? "API reachable" : "接口可达"
                scopeTone = "pass"
            }
        }

        let regionNote: String?
        let regionNoteIsAlert: Bool
        if service.regionPolicy?.status == "unsupported" {
            regionNote = en ? "Region unlisted" : "地区未列入支持名单"
            regionNoteIsAlert = true
        } else if service.regionPolicy?.basis == "account" {
            regionNote = en ? "Verify account region" : "账号关联地区待核"
            regionNoteIsAlert = false
        } else if egressStatusHint(report) == nil && service.regionPolicy?.status == "unknown" {
            regionNote = en ? "Check region policy" : "地区支持待核"
            regionNoteIsAlert = false
        } else {
            regionNote = nil
            regionNoteIsAlert = false
        }

        func tierTone(_ raw: String?) -> String {
            switch raw {
            case "fast": return "fast"
            case "smooth": return "normal"
            case "slow": return "warn"
            case "sluggish": return "fail"
            default: return "normal"
            }
        }

        let newConnText: String
        let newConnTone: String
        let reusedConnText: String
        let reusedConnTone: String

        if let speed = service.speed, let cold = speed.coldMs, ["ttfb", "total"].contains(speed.metric) {
            newConnText = "\(cold)ms"
            newConnTone = tierTone(speed.coldTier)
            if let warm = speed.warmMs {
                reusedConnText = "\(warm)ms"
                reusedConnTone = tierTone(speed.warmTier)
            } else if speed.reasonCodes.contains("WARM_PROBE_FAILED") {
                reusedConnText = en ? "Failed" : "失败"
                reusedConnTone = "warn"
            } else if speed.reasonCodes.contains("WARM_NOT_REUSED") {
                reusedConnText = en ? "No reuse" : "未复用"
                reusedConnTone = "normal"
            } else {
                reusedConnText = "—"
                reusedConnTone = "normal"
            }
        } else {
            newConnText = "—"
            newConnTone = "normal"
            if service.speed?.reasonCodes.contains("WARM_PROBE_FAILED") == true {
                reusedConnText = en ? "Failed" : "失败"
                reusedConnTone = "warn"
            } else {
                reusedConnText = "—"
                reusedConnTone = "normal"
            }
        }

        var tipParts = [serviceChannels(service, in: report), speedLabel(service.speed)]
        if let policy = service.regionPolicy {
            tipParts.append(policyLabel(policy) + (policy.checkedAt.isEmpty ? "" : " · \(policy.checkedAt)"))
        }
        return ServiceTableRowPresentation(
            scopeLabel: scopeLabel,
            scopeTone: scopeTone,
            regionNote: regionNote,
            regionNoteIsAlert: regionNoteIsAlert,
            newConnText: newConnText,
            newConnTone: newConnTone,
            reusedConnText: reusedConnText,
            reusedConnTone: reusedConnTone,
            tooltip: tipParts.joined(separator: "\n")
        )
    }
}
