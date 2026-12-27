import XCTest
@testable import IPPurityBar

final class CheckLocalizationTests: XCTestCase {
    private func makeReport(
        ipv4: String = "13.112.221.236",
        country: String = "JP",
        city: String = "Tokyo",
        ipType: String = "hosting",
        ipv6: String = "",
        ipv6Country: String = "",
        verdict: String = "WARN",
        services: [ServiceReport]? = nil,
        checks: [CheckItem] = []
    ) -> PurityReport {
        PurityReport(
            proxyUsed: "none",
            proxySource: "system/TUN",
            schemaVersion: 2,
            scoringVersion: "2.1",
            assessmentMode: "enriched",
            ipv4: ipv4,
            country: country,
            region: "",
            city: city,
            asn: "AS16509",
            isp: "Amazon.com, Inc.",
            org: "Amazon.com, Inc.",
            ipType: ipType,
            timezone: "Asia/Tokyo",
            ipv6: ipv6,
            ipv6Country: ipv6Country,
            score: 88,
            verdict: verdict,
            verdictLabel: "",
            reasonCodes: [],
            dimensions: nil,
            services: services,
            coverage: nil,
            checks: checks,
            recommendations: [],
            manualLinks: [],
            elapsedMs: 1200
        )
    }

    func testVerdictLabelMatchesLanguage() {
        let zh = L10n(en: false)
        let en = L10n(en: true)

        XCTAssertEqual(zh.verdictLabel("PASS"), "通过")
        XCTAssertEqual(zh.verdictLabel("WARN"), "警告")
        XCTAssertEqual(zh.verdictLabel("FAIL"), "失败")
        XCTAssertEqual(zh.verdictLabel("UNKNOWN"), "未知")

        XCTAssertEqual(en.verdictLabel("PASS"), "PASS")
        XCTAssertEqual(en.verdictLabel("WARN"), "WARN")
        XCTAssertEqual(en.verdictLabel("FAIL"), "FAIL")
        XCTAssertEqual(en.verdictLabel("UNKNOWN"), "UNKNOWN")
    }

    func testCheckNamesLocalizedForAllKnownIdsAndLegacyNames() {
        let en = L10n(en: true)
        let zh = L10n(en: false)

        let expected: [(String, String, String)] = [
            ("egress_ip", "出口 IP 与地区", "Egress IP & Region"),
            ("ip_type", "IP 类型", "IP Type"),
            ("ipv6_leak", "IPv6 泄漏检测", "IPv6 Leak Check"),
            ("abuseipdb", "AbuseIPDB 滥用库", "AbuseIPDB"),
            ("scamalytics", "Scamalytics 欺诈分", "Scamalytics"),
            ("ipqs", "IPQualityScore 欺诈分", "IPQualityScore"),
            ("openai_web", "服务: ChatGPT Web", "ChatGPT Web"),
            ("openai_api", "服务: OpenAI / Codex API", "OpenAI / Codex API"),
            ("claude_web", "服务: Claude Web", "Claude Web"),
            ("claude_web_safari", "服务: Claude Web (Safari 内核)", "Claude Web (Safari)"),
            ("claude_api", "服务: Anthropic / Claude API", "Anthropic / Claude API"),
            ("google_gemini_api", "服务: Google / Gemini API", "Google / Gemini API"),
            ("google_oauth", "服务: Google OAuth", "Google OAuth"),
            ("antigravity_api", "服务: Antigravity API", "Antigravity API"),
            ("antigravity_daily", "服务: Antigravity Daily", "Antigravity Daily"),
        ]

        for (cid, zhName, enName) in expected {
            let item = CheckItem(checkId: cid, name: zhName, status: "pass", summary: "", details: "")
            XCTAssertEqual(CheckLocalization.localizedName(for: item, l10n: en), enName)
            XCTAssertEqual(CheckLocalization.localizedName(for: item, l10n: zh), zhName)

            let legacyItem = CheckItem(checkId: nil, name: zhName, status: "pass", summary: "", details: "")
            XCTAssertEqual(CheckLocalization.localizedName(for: legacyItem, l10n: en), enName)
        }
    }

    func testStructuredCheckSummariesInEnglishPreserveRawModel() {
        let en = L10n(en: true)
        let zh = L10n(en: false)
        let report = makeReport(ipv6: "2001:db8::1", ipv6Country: "US")

        let egress = CheckItem(
            checkId: "egress_ip", name: "出口 IP 与地区", status: "warn",
            summary: "13.112.221.236 (JP Tokyo) — 主流支持地区（多源存在冲突）", details: "",
            reasonCode: "IP_SOURCE_MISMATCH", layer: "egress",
            meta: CheckMeta(egressState: "preferred_conflict")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: egress, in: report, l10n: en),
            "13.112.221.236 (JP Tokyo) — Major supported region (source conflict)"
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: egress, in: report, l10n: zh),
            egress.summary
        )

        let ipType = CheckItem(
            checkId: "ip_type", name: "IP 类型", status: "warn",
            summary: "机房 / 云厂商 IP (IDC)（代理属性，非滥用实锤）", details: "",
            penalty: 8, reasonCode: "HOSTING_NETWORK", layer: "reputation"
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: ipType, in: report, l10n: en),
            "Datacenter / Cloud IP (IDC) (proxy trait, not abuse)"
        )

        let ipv6Mismatch = CheckItem(
            checkId: "ipv6_leak", name: "IPv6 泄漏检测", status: "warn",
            summary: "IPv6 与 IPv4 地区不一致 (IPv4: JP, IPv6: US)", details: "",
            penalty: 15, reasonCode: "IPV6_COUNTRY_MISMATCH", layer: "egress",
            meta: CheckMeta(ipv6State: "mismatch")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: ipv6Mismatch, in: report, l10n: en),
            "IPv6 region differs from IPv4 (IPv4: JP, IPv6: US)"
        )

        let abuse = CheckItem(
            checkId: "abuseipdb", name: "AbuseIPDB 滥用库", status: "pass",
            summary: "干净 (置信分 0, 举报 1 次)", details: "", layer: "reputation",
            meta: CheckMeta(score: 0, reports: 1)
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: abuse, in: report, l10n: en),
            "Clean (confidence 0, 1 report)"
        )

        let scam = CheckItem(
            checkId: "scamalytics", name: "Scamalytics 欺诈分", status: "pass",
            summary: "低风险 (分值 5/100, 风险: low)", details: "", layer: "reputation",
            meta: CheckMeta(score: 5, risk: "low")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: scam, in: report, l10n: en),
            "Low risk (score 5/100, risk: low)"
        )

        let ipqsQuota = CheckItem(
            checkId: "ipqs", name: "IPQualityScore 欺诈分", status: "warn",
            summary: "You have insufficient credits.", details: "",
            reasonCode: "DATA_QUALITY", layer: "reputation",
            meta: CheckMeta(apiMessage: "You have insufficient credits.")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: ipqsQuota, in: report, l10n: en),
            "You have insufficient credits."
        )

        let ipqsScored = CheckItem(
            checkId: "ipqs", name: "IPQualityScore 欺诈分", status: "warn",
            summary: "中度风险/代理特征 (分值 72/100, 标记: proxy, vpn)", details: "",
            penalty: 6, layer: "reputation",
            meta: CheckMeta(score: 72, flags: ["proxy", "vpn"])
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: ipqsScored, in: report, l10n: en),
            "Moderate risk / proxy signals (score 72/100, flags: proxy, vpn)"
        )
    }

    func testServiceProbeAndSafariSummariesInEnglish() {
        let en = L10n(en: true)
        let report = makeReport()

        let codex = CheckItem(
            checkId: "openai_api", name: "服务: OpenAI / Codex API", status: "pass",
            summary: "可达 (HTTP 401，未带 Key 属正常, 589ms)", details: "",
            latencyMs: 589, layer: "L1", clientMode: "curl",
            meta: CheckMeta(httpStatus: 401)
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: codex, in: report, l10n: en),
            "Reachable (HTTP 401, unauthenticated expected, 589ms)"
        )

        let agy = CheckItem(
            checkId: "antigravity_api", name: "服务: Antigravity API", status: "pass",
            summary: "可达 (HTTP 404，仅网关可达，未验证地区/账号资格, 464ms)", details: "",
            latencyMs: 464, layer: "L1", clientMode: "curl",
            meta: CheckMeta(httpStatus: 404)
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: agy, in: report, l10n: en),
            "Reachable (HTTP 404, gateway reachable only, 464ms)"
        )

        let cfWarn = CheckItem(
            checkId: "claude_web", name: "服务: Claude Web", status: "warn",
            summary: "触发 Cloudflare 质询 (HTTP 403, 633ms) [curl 指纹]", details: "",
            penalty: 2, reasonCode: "WEB_CHALLENGE", latencyMs: 633, layer: "L2", clientMode: "curl",
            meta: CheckMeta(httpStatus: 403)
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: cfWarn, in: report, l10n: en),
            "Cloudflare challenge (HTTP 403, 633ms) [curl TLS]"
        )

        let denied = CheckItem(
            checkId: "claude_api", name: "服务: Anthropic / Claude API", status: "fail",
            summary: "HTTP 403 被拦截 (250ms)", details: "",
            penalty: 12, reasonCode: "API_ACCESS_DENIED", latencyMs: 250, layer: "L2",
            meta: CheckMeta(httpStatus: 403, regionDenied: true)
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: denied, in: report, l10n: en),
            "HTTP 403 region blocked (250ms)"
        )

        let safariChallenge = CheckItem(
            checkId: "claude_web_safari", name: "服务: Claude Web (Safari 内核)", status: "warn",
            summary: "触发人机验证 (520ms) [Safari 内核]", details: "HTTP 403",
            penalty: 8, reasonCode: "WEB_CHALLENGE", latencyMs: 520, layer: "L2", clientMode: "webkit",
            meta: CheckMeta(httpStatus: 403, safariState: "challenge")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: safariChallenge, in: report, l10n: en),
            "Verification challenge triggered (520ms) [Safari]"
        )

        let safariSkipped = CheckItem(
            checkId: "claude_web_safari", name: "服务: Claude Web (Safari 内核)", status: "skip",
            summary: "HTTPS 代理暂不支持 Safari 内核探测，已跳过", details: "",
            reasonCode: "PROXY_UNSUPPORTED", layer: "supplemental", clientMode: "webkit",
            meta: CheckMeta(safariState: "https_proxy_skipped")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: safariSkipped, in: report, l10n: en),
            "Safari probe skipped: HTTPS custom proxy unsupported"
        )
    }

    func testServiceDetailCodesBidirectionalAndLegacyFallback() {
        let en = L10n(en: true)
        let zh = L10n(en: false)

        let agy = ServiceReport(
            id: "antigravity", title: "Antigravity", status: "pass", layer: "L1",
            latencyMs: 464, reasonCodes: [], detail: "464ms · 网关可达",
            detailCodes: ["latency", "gateway_ok"], target: true
        )
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: agy, l10n: en), "464ms · Gateway")
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: agy, l10n: zh), "464ms · 网关可达")

        let dualWarn = ServiceReport(
            id: "codex", title: "Codex", status: "warn", layer: "L2",
            latencyMs: 320, reasonCodes: ["SERVICE_RATE_LIMITED", "WEB_CHALLENGE"],
            detail: "API 限流 · Web 需验证",
            detailCodes: ["api:rate_limited", "web:challenge"], target: true
        )
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: dualWarn, l10n: en), "API limit · Web verify")
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: dualWarn, l10n: zh), "API 限流 · Web 需验证")

        // Older external CLI without detail_codes falls back cleanly
        let legacyService = ServiceReport(
            id: "claude", title: "Claude", status: "warn", layer: "L2",
            latencyMs: 463, reasonCodes: ["WEB_CHALLENGE"],
            detail: "463ms · Web 需验证", detailCodes: nil, target: true
        )
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: legacyService, l10n: en), "463ms · Web verify")
        XCTAssertEqual(CheckLocalization.localizedServiceDetail(for: legacyService, l10n: zh), "463ms · Web 需验证")
    }

    func testCLIExecutionErrorLocalization() {
        let en = L10n(en: true)
        let zh = L10n(en: false)

        XCTAssertTrue(CheckerService.CLIExecutionError.cliNotFound.localizedMessage(l10n: en).contains("CLI not found"))
        XCTAssertTrue(CheckerService.CLIExecutionError.cliNotFound.localizedMessage(l10n: zh).contains("未找到"))
        XCTAssertEqual(CheckerService.CLIExecutionError.emptyOutput.localizedMessage(l10n: en), "CLI returned no output")
        XCTAssertEqual(CheckerService.CLIExecutionError.emptyOutput.localizedMessage(l10n: zh), "CLI 未返回任何输出")
        XCTAssertEqual(
            CheckerService.CLIExecutionError.failed(exitCode: 1, detail: "boom").localizedMessage(l10n: en),
            "Check failed (exit 1): boom"
        )
    }

    func testDecodeJSONWithAndWithoutMetaAndDetailCodes() throws {
        let jsonWithMeta = """
        {
          "proxy_used": "none",
          "proxy_source": "system/TUN",
          "schema_version": 2,
          "scoring_version": "2.1",
          "ipv4": "192.0.2.1",
          "country": "US",
          "region": "CA",
          "city": "San Jose",
          "asn": "AS16509",
          "isp": "Amazon",
          "org": "Amazon",
          "ip_type": "hosting",
          "timezone": "America/Los_Angeles",
          "ipv6": "",
          "ipv6_country": "",
          "score": 95,
          "verdict": "WARN",
          "verdict_label": "",
          "services": [
            {
              "id": "antigravity",
              "title": "Antigravity",
              "status": "pass",
              "layer": "L1",
              "latency_ms": 400,
              "reason_codes": [],
              "detail": "400ms · 网关可达",
              "detail_codes": ["latency", "gateway_ok"],
              "target": true
            }
          ],
          "checks": [
            {
              "id": "abuseipdb",
              "name": "AbuseIPDB 滥用库",
              "status": "pass",
              "summary": "干净 (置信分 0, 举报 0 次)",
              "details": "",
              "penalty": 0,
              "critical": false,
              "reason_code": "",
              "layer": "reputation",
              "meta": { "score": 0, "reports": 0 }
            }
          ],
          "recommendations": [],
          "manual_links": [],
          "elapsed_ms": 1200
        }
        """
        let decoded = try JSONDecoder().decode(PurityReport.self, from: Data(jsonWithMeta.utf8))
        XCTAssertEqual(decoded.checks.first?.meta, CheckMeta(score: 0, reports: 0))
        XCTAssertEqual(decoded.services?.first?.detailCodes, ["latency", "gateway_ok"])
        let card = try XCTUnwrap(decoded.agentStatuses(l10n: L10n(en: true)).first)
        XCTAssertEqual(card.detail, "400ms · Gateway")
        // Verify original raw model fields remain completely untouched
        XCTAssertEqual(decoded.checks.first?.summary, "干净 (置信分 0, 举报 0 次)")
        XCTAssertEqual(decoded.services?.first?.detail, "400ms · 网关可达")
    }

    func testChineseUrllibErrorAndProbeErrorMetaLocalizedInEnglish() {
        let en = L10n(en: true)
        let report = makeReport()

        let socksCap = CheckItem(
            checkId: "openai_api", name: "服务: OpenAI / Codex API", status: "unknown",
            summary: "探测能力受限，无法验证 (标准库不支持 SOCKS 代理，请确保系统已安装 curl)", details: "",
            reasonCode: "PROXY_UNSUPPORTED", latencyMs: 0, layer: "L1", clientMode: "urllib",
            meta: CheckMeta(error: "标准库不支持 SOCKS 代理，请确保系统已安装 curl")
        )
        let capText = CheckLocalization.localizedSummary(for: socksCap, in: report, l10n: en)
        XCTAssertEqual(capText, "Probe capability limited (stdlib urllib does not support SOCKS proxy; install curl)")

        let probeErr = CheckItem(
            checkId: "claude_api", name: "服务: Anthropic / Claude API", status: "fail",
            summary: "连接失败 (HTTPS 请求发生协议降级)", details: "",
            penalty: 10, reasonCode: "PROBE_ERROR", latencyMs: 120, layer: "L1", clientMode: "urllib",
            meta: CheckMeta(error: "HTTPS 请求发生协议降级")
        )
        XCTAssertEqual(
            CheckLocalization.localizedSummary(for: probeErr, in: report, l10n: en),
            "Connection failed (HTTPS protocol downgrade)"
        )
    }

    @MainActor
    func testErrorBannersReactImmediatelyToLanguageChanges() async {
        let service = CheckerService(credentials: StoredCredentials())
        service.appLanguage = .zh
        await service.runChecks(using: { _ in
            throw ProcessRunnerError.timedOut(isRecompute: false)
        }, persist: { _ in })
        XCTAssertEqual(service.errorMessage, "CLI 检测超时")
        service.appLanguage = .en
        XCTAssertEqual(service.errorMessage, "CLI check timed out")

        service.scamalyticsURL = "https://api.scamalytics.com/test"
        service.scamalyticsKey = ""
        XCTAssertFalse(service.saveCredentials(save: { _ in 0 }))
        XCTAssertTrue(service.errorMessage?.contains("Scamalytics URL and key") == true)
        service.appLanguage = .zh
        XCTAssertTrue(service.errorMessage?.contains("同时填写或清空") == true)
    }

    @MainActor
    func testApplyingClaudeProbeAlignsFallbackDetailCodesAndAvoidsMixedLanguage() throws {
        let en = L10n(en: true)
        let zh = L10n(en: false)

        let baseService = ServiceReport(
            id: "claude", title: "Claude", status: "warn", layer: "L1",
            latencyMs: nil, reasonCodes: ["PROXY_AUTH_REQUIRED"], detail: "代理需要认证",
            detailCodes: ["proxy_auth"], target: true
        )
        let baseReport = makeReport(
            services: [baseService],
            checks: [
                CheckItem(checkId: "claude_api", name: "API", status: "warn", summary: "", details: "", reasonCode: "PROXY_AUTH_REQUIRED"),
                CheckItem(checkId: "claude_web", name: "Web", status: "unknown", summary: "", details: ""),
            ]
        )

        let blocked = ClaudeWebProbeResult(status: "fail", summary: "", details: "", penalty: 12, reasonCode: "WEB_ACCESS_DENIED", layer: "L2")
        let merged = CheckerService.applyingClaudeProbe(blocked, to: baseReport, l10n: en)
        let cardEn = try XCTUnwrap(merged.agentStatuses(l10n: en).first)
        let cardZh = try XCTUnwrap(merged.agentStatuses(l10n: zh).first)
        XCTAssertEqual(cardEn.detail, "Safari blocked · API proxy auth")
        XCTAssertEqual(cardZh.detail, "Safari 受阻 · API 代理需要认证")

        let passService = ServiceReport(
            id: "claude", title: "Claude", status: "pass", layer: "L1",
            latencyMs: 250, reasonCodes: [], detail: "250ms", detailCodes: ["latency"], target: true
        )
        let passReport = makeReport(
            services: [passService],
            checks: [
                CheckItem(checkId: "claude_api", name: "API", status: "pass", summary: "", details: "", latencyMs: 250),
                CheckItem(checkId: "claude_web", name: "Web", status: "pass", summary: "", details: "", latencyMs: 300),
            ]
        )
        let rateLimited = ClaudeWebProbeResult(status: "warn", summary: "", details: "", penalty: 4, reasonCode: "SERVICE_RATE_LIMITED", layer: "L2")
        let mergedWarn = CheckerService.applyingClaudeProbe(rateLimited, to: passReport, l10n: en)
        XCTAssertEqual(mergedWarn.services?.first?.detailCodes, ["latency", "safari:rate_limited"])
        XCTAssertEqual(mergedWarn.agentStatuses(l10n: en).first?.detail, "250ms · Safari limit")
        XCTAssertEqual(mergedWarn.agentStatuses(l10n: zh).first?.detail, "250ms · Safari 限流")

        // Transport failure reason code determines safari:network_error even with default layer="L2"
        let timeoutWithDefaultLayer = ClaudeWebProbeResult(
            status: "fail", summary: "", details: "", penalty: 6, reasonCode: "WEB_TIMEOUT"
        )
        let mergedTimeout = CheckerService.applyingClaudeProbe(timeoutWithDefaultLayer, to: passReport, l10n: en)
        XCTAssertEqual(mergedTimeout.services?.first?.detailCodes, ["safari:network_error"])
        XCTAssertEqual(mergedTimeout.agentStatuses(l10n: en).first?.detail, "Safari net err")
        XCTAssertEqual(mergedTimeout.agentStatuses(l10n: zh).first?.detail, "Safari 网络异常")
    }
}
