import Foundation

/// V3 仅用结构化信号表达网络状态、证据及使用建议，支持切换语言后立即更新。
extension L10n {
    var probeScope: String {
        en ? "Account access and inference untested (L3)."
           : "账号权限和模型调用未验证（L3）"
    }

    func accessSummary(_ report: PurityReport) -> String {
        let targets = report.targetServices
        let api = targets.filter { $0.reached && !$0.gatewayOnly }.count
        let gateways = targets.filter { $0.reached && $0.gatewayOnly }.count
        var parts = [en ? "API reachable \(api)" : "接口可达 \(api)",
                     en ? "Gateway only \(gateways)" : "仅网关可达 \(gateways)"]
        let missing = targets.count - api - gateways
        if missing > 0 { parts.append(en ? "Other results \(missing)" : "异常或未确认 \(missing)") }
        return parts.joined(separator: " · ")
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

    func adviceLabel(_ advice: String?) -> String {
        switch advice {
        case "blocked": return en ? "API failed" : "API 未通过"
        case "policy_risk": return en ? "Primary account risk" : "主力账号有地区风险"
        case "caution": return en ? "Use with caution" : "谨慎使用"
        case "reachable": return en ? "Network reachable" : "网络可达"
        default: return en ? "Needs verification" : "待核实"
        }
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
}
