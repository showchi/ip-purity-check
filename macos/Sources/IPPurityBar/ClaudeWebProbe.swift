import Foundation
import Network
import WebKit

struct ClaudeWebProbeResult {
    let status: String   // "pass" | "warn" | "fail"
    let summary: String
    let details: String
    let penalty: Int
    let reasonCode: String
    let layer: String
    let httpStatus: Int?
    let latencyMs: Int?
    let safariState: String?

    init(
        status: String,
        summary: String,
        details: String,
        penalty: Int,
        reasonCode: String = "",
        layer: String = "L2",
        httpStatus: Int? = nil,
        latencyMs: Int? = nil,
        safariState: String? = nil
    ) {
        self.status = status
        self.summary = summary
        self.details = details
        self.penalty = penalty
        self.reasonCode = reasonCode
        self.layer = layer
        self.httpStatus = httpStatus
        self.latencyMs = latencyMs
        self.safariState = safariState
    }
}

/// 使用 macOS 原生 WKWebView (Safari 内核) 对 claude.ai 做只读可达性与质询检测。
/// - 仅使用 nonPersistent 临时数据存储，不保存 Cookie 或缓存。
/// - 只读判断页面是否停留在人机验证/拦截页，绝不交互或绕过任何验证。
/// - 检测结束后立即销毁 WKWebView 实例。
@MainActor
final class ClaudeWebProbe: NSObject, WKNavigationDelegate {
    private var webView: WKWebView?
    private var continuation: CheckedContinuation<ClaudeWebProbeResult, Never>?
    private var timeoutTask: Task<Void, Never>?
    private var startTime: Date = Date()
    private var activeNavigation: WKNavigation?
    private var page = PageState()
    private var navigationBudget: TimeInterval = 8

    struct PageState {
        var response: HTTPURLResponse?
        var loaded = false

        func timeout(ms: Int) -> ClaudeWebProbeResult {
            if loaded || response != nil {
                return ClaudeWebProbe.classifyPage(response, title: "", text: "", ms: ms)
            }
            return ClaudeWebProbeResult(status: "fail", summary: "连接超时 (\(ms)ms) [Safari 内核]",
                                        details: "WKWebView 在指定时间内未收到主文档响应",
                                        penalty: 6, reasonCode: "WEB_TIMEOUT", layer: "L1",
                                        latencyMs: ms, safariState: "timeout")
        }
    }

    static func run(proxy: String, timeout: TimeInterval = 8.0) async -> ClaudeWebProbeResult? {
        let trimmedProxy = proxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedProxy.isEmpty {
            if #available(macOS 14.0, *) {
                guard makeProxyConfig(from: trimmedProxy) != nil else {
                    // 自定义代理格式无法转换为 ProxyConfiguration（如缺少端口）时跳过覆盖，避免静默直连误判
                    return nil
                }
            } else {
                return nil
            }
        }
        let probe = ClaudeWebProbe()
        return await probe.execute(proxy: trimmedProxy, timeout: timeout)
    }

    private func execute(proxy: String, timeout: TimeInterval) async -> ClaudeWebProbeResult {
        await withTaskCancellationHandler {
            await withCheckedContinuation { cont in
                self.continuation = cont
                self.startTime = Date()

                let config = WKWebViewConfiguration()
                let dataStore = WKWebsiteDataStore.nonPersistent()

                if #available(macOS 14.0, *), let proxyConfig = Self.makeProxyConfig(from: proxy) {
                    dataStore.proxyConfigurations = [proxyConfig]
                }
                config.websiteDataStore = dataStore

                let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: 1024, height: 768), configuration: config)
                wv.navigationDelegate = self
                self.webView = wv

                guard let url = URL(string: "https://claude.ai/") else {
                    finish(ClaudeWebProbeResult(
                        status: "fail",
                        summary: "URL 无效 [Safari 内核]",
                        details: "",
                        penalty: 0,
                        reasonCode: "PROBE_ERROR",
                        layer: "detector",
                        safariState: "invalid_url"
                    ))
                    return
                }

                let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
                navigationBudget = max(2.0, timeout)
                activeNavigation = wv.load(req)
                scheduleTimeout(after: navigationBudget)
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, self.continuation != nil else { return }
                let ms = Int(Date().timeIntervalSince(self.startTime) * 1000)
                self.finish(ClaudeWebProbeResult(
                    status: "warn",
                    summary: "探测已取消 (\(ms)ms) [Safari 内核]",
                    details: "主检测提前结束，已取消 WKWebView 探测",
                    penalty: 0,
                    reasonCode: "PROBE_CANCELLED",
                    layer: "detector",
                    latencyMs: ms,
                    safariState: "cancelled"
                ))
            }
        }
    }

    private var elapsedMS: Int { Int(Date().timeIntervalSince(startTime) * 1000) }

    private func scheduleTimeout(after delay: TimeInterval) {
        timeoutTask?.cancel()
        timeoutTask = Task { @MainActor [weak self] in
            do { try await Task.sleep(nanoseconds: UInt64(max(0, delay) * 1_000_000_000)) }
            catch { return }
            guard !Task.isCancelled, let self, self.continuation != nil else { return }
            self.finish(self.page.timeout(ms: self.elapsedMS))
        }
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        activeNavigation = navigation
        page = PageState()
        // 跳转共享原始导航预算，旧页面的检查结果不能覆盖新导航。
        scheduleTimeout(after: navigationBudget - Date().timeIntervalSince(startTime))
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        if navigationResponse.isForMainFrame {
            page.response = navigationResponse.response as? HTTPURLResponse
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard navigation === activeNavigation, continuation != nil else { return }
        page.loaded = true
        // X08: 在固定 1s 渲染等待前记录主文档导航耗时
        let navMS = elapsedMS
        scheduleTimeout(after: 3)
        Task { @MainActor [weak self] in
            // 给首屏脚本留出渲染时间，计入检测预算，不计入导航延迟与连接超时。
            do { try await Task.sleep(nanoseconds: 1_000_000_000) }
            catch { return }
            guard let self, self.continuation != nil, self.activeNavigation === navigation,
                  let wv = self.webView else { return }
            self.inspectPage(wv, navigation: navigation, navMS: navMS)
        }
    }

    /// D06/H08: 根据 NSError 域与错误码精细分类网络故障，避免离线/未知错误误报为 CONNECT_REFUSED
    private static func classifyWebKitError(_ error: Error) -> (reasonCode: String, layer: String, penalty: Int) {
        let nsErr = error as NSError
        if nsErr.domain == NSURLErrorDomain {
            switch nsErr.code {
            case NSURLErrorTimedOut:
                return ("WEB_TIMEOUT", "L1", 6)
            case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
                return ("DNS_FAILURE", "L1", 6)
            case NSURLErrorSecureConnectionFailed,
                 NSURLErrorServerCertificateHasBadDate,
                 NSURLErrorServerCertificateUntrusted,
                 NSURLErrorServerCertificateHasUnknownRoot,
                 NSURLErrorServerCertificateNotYetValid,
                 NSURLErrorClientCertificateRejected,
                 NSURLErrorClientCertificateRequired:
                return ("TLS_FAILURE", "L1", 6)
            case NSURLErrorCannotConnectToHost:
                return ("CONNECT_REFUSED", "L1", 6)
            case NSURLErrorNetworkConnectionLost:
                return ("CONNECTION_RESET", "L1", 6)
            case NSURLErrorNotConnectedToInternet, NSURLErrorDataNotAllowed:
                return ("NETWORK_OFFLINE", "detector", 0)
            default:
                return ("PROBE_ERROR", "detector", 0)
            }
        }
        return ("PROBE_ERROR", "detector", 0)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        let nsErr = error as NSError
        guard navigation === activeNavigation, nsErr.code != NSURLErrorCancelled else { return }
        if page.response != nil {
            finish(page.timeout(ms: elapsedMS))
            return
        }
        let ms = Int(Date().timeIntervalSince(startTime) * 1000)
        let classified = Self.classifyWebKitError(error)
        finish(ClaudeWebProbeResult(
            status: classified.penalty == 0 ? "warn" : "fail",
            summary: "加载失败 (\(ms)ms) [Safari 内核]",
            details: error.localizedDescription,
            penalty: classified.penalty,
            reasonCode: classified.reasonCode,
            layer: classified.layer,
            latencyMs: ms,
            safariState: "load_failed"
        ))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let nsErr = error as NSError
        guard navigation === activeNavigation, nsErr.code != NSURLErrorCancelled else { return }
        if page.response != nil {
            finish(page.timeout(ms: elapsedMS))
            return
        }
        let ms = Int(Date().timeIntervalSince(startTime) * 1000)
        let classified = Self.classifyWebKitError(error)
        finish(ClaudeWebProbeResult(
            status: classified.penalty == 0 ? "warn" : "fail",
            summary: "连接失败 (\(ms)ms) [Safari 内核]",
            details: error.localizedDescription,
            penalty: classified.penalty,
            reasonCode: classified.reasonCode,
            layer: classified.layer,
            latencyMs: ms,
            safariState: "connect_failed"
        ))
    }

    private func inspectPage(_ wv: WKWebView, navigation: WKNavigation?, navMS: Int? = nil) {
        let js = """
        (() => {
            const title = (document.title || "").toLowerCase();
            const text = (document.body ? document.body.innerText : "").slice(0, 8192);
            return { title, text };
        })()
        """
        wv.evaluateJavaScript(js) { [weak self] result, error in
            Task { @MainActor [weak self] in
                guard let self, self.continuation != nil, self.activeNavigation === navigation else { return }
                let dict = error == nil ? result as? [String: String] : nil
                self.finish(Self.classifyPage(self.page.response, title: dict?["title"] ?? "",
                                              text: dict?["text"] ?? "", ms: navMS ?? self.elapsedMS))
            }
        }
    }

    private nonisolated static let regionDenialCodes: Set<String> = [
        "unsupported_country",
        "country_not_supported",
        "unsupported_country_region_territory",
    ]
    private nonisolated static let regionDenialPhrases: [String] = [
        "country is not supported",
        "not available in your country",
        "unsupported_country",
        "country_not_supported",
    ]

    private nonisolated static func jsonHasRegionDenial(_ object: Any) -> Bool {
        var stack: [(Any, Int)] = [(object, 0)]
        var visited = 0
        while let (current, depth) = stack.popLast() {
            if depth > 16 || visited >= 1024 { continue }
            visited += 1
            if let dict = current as? [String: Any] {
                for (k, v) in dict {
                    let kl = k.lowercased()
                    if kl == "translations" || kl == "example" || kl == "examples" { continue }
                    if ["code", "error_code", "type"].contains(kl), let s = v as? String {
                        if regionDenialCodes.contains(s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) {
                            return true
                        }
                    } else if ["message", "detail", "reason"].contains(kl), let s = v as? String {
                        let sl = s.lowercased()
                        if regionDenialPhrases.contains(where: { sl.contains($0) }) {
                            return true
                        }
                    } else if kl == "error" {
                        if let s = v as? String {
                            let sl = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if regionDenialCodes.contains(sl) || regionDenialPhrases.contains(where: { sl.contains($0) }) {
                                return true
                            }
                        } else if v is [String: Any] || v is [Any] {
                            stack.append((v, depth + 1))
                        }
                    } else if v is [String: Any] || v is [Any] {
                        stack.append((v, depth + 1))
                    }
                }
            } else if let arr = current as? [Any] {
                for item in arr where item is [String: Any] || item is [Any] {
                    stack.append((item, depth + 1))
                }
            }
        }
        return false
    }

    nonisolated static func classifyPage(_ response: HTTPURLResponse?, title: String,
                                         text: String, ms: Int) -> ClaudeWebProbeResult {
        let code = response?.statusCode
        let trimmedText = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let content = (title + " " + text).lowercased()
        let contentType = (response?.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
        let looksLikeJSON = contentType.contains("json") || trimmedText.hasPrefix("{") || trimmedText.hasPrefix("[")

        func result(_ status: String, _ reason: String, _ penalty: Int,
                    _ message: String, _ safariState: String, _ layer: String = "L2") -> ClaudeWebProbeResult {
            ClaudeWebProbeResult(status: status, summary: "\(message) (\(ms)ms) [Safari 内核]",
                                 details: code.map { "HTTP \($0)" } ?? "未收到主文档 HTTP 响应",
                                 penalty: penalty, reasonCode: reason, layer: layer,
                                 httpStatus: code, latencyMs: ms, safariState: safariState)
        }
        if code == 407 {
            return result("warn", "PROXY_AUTH_REQUIRED", 6, "代理需要认证", "proxy_auth", "L1")
        }
        guard let code, let host = response?.url?.host?.lowercased(),
              host == "claude.ai" || host.hasSuffix(".claude.ai") else {
            return result("warn", "PROBE_ERROR", 0, "无法确认主文档来自 Claude", "unverified_host", "detector")
        }
        // 明确响应头优先：即使 JSON 截断，cf-mitigated: challenge 仍应判定为 WEB_CHALLENGE
        let challengeHeader = (response?.value(forHTTPHeaderField: "cf-mitigated")?.lowercased().contains("challenge")) == true
        if challengeHeader {
            return result("warn", "WEB_CHALLENGE", 8, "触发人机验证", "challenge")
        }
        // X02: 主文档为 JSON 时先做结构化地区拒绝识别，排除示例/翻译表，截断或非法 JSON 不返回 WEB_OK
        var jsonParsed = false
        if looksLikeJSON && !trimmedText.isEmpty {
            if let data = trimmedText.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) {
                jsonParsed = true
                if Self.jsonHasRegionDenial(obj) {
                    return result("fail", "WEB_ACCESS_DENIED", 12, "服务明确拒绝该地区", "region_denied")
                }
            } else if code != 403 && code != 451 {
                return result("warn", "PROBE_ERROR", 0, "JSON 响应不完整或无法解析", "json_invalid", "detector")
            }
        }
        let challengePage = !looksLikeJSON && [200, 403, 503].contains(code) && (
            title.lowercased().hasPrefix("just a moment") ||
            ["attention required! | cloudflare", "enable javascript and cookies to continue",
             "cf-browser-verification", "challenge-platform"].contains(where: { content.contains($0) }) ||
            (code == 200 && ["verify you are human", "checking your browser", "performing security verification"]
                .contains(where: { content.contains($0) }))
        )
        if challengePage {
            return result("warn", "WEB_CHALLENGE", 8, "触发人机验证", "challenge")
        }
        if code == 429 { return result("warn", "SERVICE_RATE_LIMITED", 4, "服务限流", "rate_limited") }
        if (500...599).contains(code) {
            return result("warn", "SERVICE_UNAVAILABLE", 4, "服务暂不可用", "service_unavailable")
        }
        if code == 403 || code == 451 ||
            (!jsonParsed && ["app unavailable", "not available in your country", "access denied", "error 1020"]
                .contains(where: { content.contains($0) })) {
            return result("fail", "WEB_ACCESS_DENIED", 12, "访问被拒", "access_denied")
        }
        guard !trimmedText.isEmpty else {
            return result("warn", "PROBE_ERROR", 0, "未能确认目标页面状态", "empty_page", "detector")
        }
        guard code == 200 else {
            return result("warn", "PROBE_ERROR", 4, "主文档状态异常", "unexpected_status", "L1")
        }
        // X08: 正常访问但导航耗时达到 V2.0 Web 慢响应阈值 (3000ms) -> SLOW_RESPONSE
        if ms >= 3000 {
            return result("warn", "SLOW_RESPONSE", 3, "响应偏慢", "slow", "L1")
        }
        return result("pass", "WEB_OK", 0, "可达，无验证阻断", "ok")
    }

    private func finish(_ result: ClaudeWebProbeResult) {
        timeoutTask?.cancel()
        timeoutTask = nil
        activeNavigation = nil
        webView?.stopLoading()
        webView?.navigationDelegate = nil
        webView = nil
        if let cont = continuation {
            continuation = nil
            cont.resume(returning: result)
        }
    }

    @available(macOS 14.0, *)
    static func parseProxyEndpoint(from raw: String) -> (scheme: String, host: NWEndpoint.Host, port: NWEndpoint.Port, user: String?, password: String?)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains(where: \.isWhitespace), !trimmed.contains("\\"),
              let separator = trimmed.range(of: "://"),
              let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              let rawHost = comps.host, !rawHost.isEmpty,
              !rawHost.contains(where: { "*/?#@\\".contains($0) || $0.isWhitespace }),
              let portInt = comps.port, (1...65535).contains(portInt),
              let portU16 = UInt16(exactly: portInt),
              let port = NWEndpoint.Port(rawValue: portU16)
        else {
            return nil
        }
        if let auth = trimmed.firstIndex(of: "@") {
            guard auth == trimmed.lastIndex(of: "@"), auth > separator.upperBound,
                  !trimmed[separator.upperBound..<auth].contains(where: { "/?#".contains($0) }),
                  comps.user != nil || comps.password != nil
            else {
                return nil
            }
        }
        let host: NWEndpoint.Host
        if rawHost.hasPrefix("[") || rawHost.hasSuffix("]") {
            guard rawHost.hasPrefix("["), rawHost.hasSuffix("]") else { return nil }
            let unbracketed = String(rawHost.dropFirst().dropLast())
            guard let ipv6 = IPv6Address(unbracketed) else { return nil }
            host = .ipv6(ipv6)
        } else {
            host = NWEndpoint.Host(rawHost)
        }
        return (scheme, host, port, comps.user, comps.password)
    }

    @available(macOS 14.0, *)
    static func makeProxyConfig(from raw: String) -> ProxyConfiguration? {
        guard let parsed = parseProxyEndpoint(from: raw) else {
            return nil
        }
        let endpoint = NWEndpoint.hostPort(host: parsed.host, port: parsed.port)
        var proxyConfig: ProxyConfiguration
        let username = parsed.user ?? ""
        let password = parsed.password ?? ""
        switch parsed.scheme {
        case "socks5", "socks5h":
            // RFC 1929 要求 SOCKS5 用户名长度为 1..255 字节；空用户名+密码不可静默丢弃凭据发起无认证连接
            if username.isEmpty && !password.isEmpty {
                return nil
            }
            proxyConfig = ProxyConfiguration(socksv5Proxy: endpoint)
        case "http":
            proxyConfig = ProxyConfiguration(httpCONNECTProxy: endpoint)
        case "https":
            // H02: ProxyConfiguration(httpCONNECTProxy:) 未传 TLS 配置时使用明文 HTTP；暂不伪装支持 HTTPS 代理
            return nil
        default:
            // 不认识的协议（如 socks4）返回 nil，跳过 WKWebView 覆盖避免误判
            return nil
        }
        if !username.isEmpty || !password.isEmpty {
            proxyConfig.applyCredential(username: username, password: password)
        }
        return proxyConfig
    }
}
