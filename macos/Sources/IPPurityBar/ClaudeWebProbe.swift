import Foundation
import Network
import WebKit

struct ClaudeWebProbeResult {
    let status: String   // "pass" | "warn" | "fail"
    let summary: String
    let details: String
    let penalty: Int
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
                        penalty: 6
                    ))
                    return
                }

                let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
                wv.load(req)

                timeoutTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: UInt64(max(2.0, timeout) * 1_000_000_000))
                    guard let self, self.continuation != nil else { return }
                    let ms = Int(Date().timeIntervalSince(self.startTime) * 1000)
                    self.finish(ClaudeWebProbeResult(
                        status: "fail",
                        summary: "连接超时 (\(ms)ms) [Safari 内核]",
                        details: "WKWebView 在指定时间内未完成加载",
                        penalty: 6
                    ))
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, self.continuation != nil else { return }
                let ms = Int(Date().timeIntervalSince(self.startTime) * 1000)
                self.finish(ClaudeWebProbeResult(
                    status: "warn",
                    summary: "探测已取消 (\(ms)ms) [Safari 内核]",
                    details: "主检测提前结束，已取消 WKWebView 探测",
                    penalty: 0
                ))
            }
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        Task { @MainActor [weak self] in
            // 留少量时间让首屏脚本完成初始渲染/跳转判断（不进行任何点击或绕过）
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            guard let self, self.continuation != nil, let wv = self.webView else { return }
            self.inspectPage(wv)
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        let nsErr = error as NSError
        if nsErr.code == NSURLErrorCancelled { return }
        let ms = Int(Date().timeIntervalSince(startTime) * 1000)
        finish(ClaudeWebProbeResult(
            status: "fail",
            summary: "加载失败 (\(ms)ms) [Safari 内核]",
            details: error.localizedDescription,
            penalty: 6
        ))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let nsErr = error as NSError
        if nsErr.code == NSURLErrorCancelled { return }
        let ms = Int(Date().timeIntervalSince(startTime) * 1000)
        finish(ClaudeWebProbeResult(
            status: "fail",
            summary: "连接失败 (\(ms)ms) [Safari 内核]",
            details: error.localizedDescription,
            penalty: 6
        ))
    }

    private func inspectPage(_ wv: WKWebView) {
        let js = """
        (() => {
            const title = (document.title || "").toLowerCase();
            const text = (document.body ? document.body.innerText : "").slice(0, 2000).toLowerCase();
            return { title, text, href: location.href || "" };
        })()
        """
        wv.evaluateJavaScript(js) { [weak self] result, jsError in
            Task { @MainActor [weak self] in
                guard let self, self.continuation != nil else { return }
                let ms = Int(Date().timeIntervalSince(self.startTime) * 1000)
                guard jsError == nil, let dict = result as? [String: Any] else {
                    self.finish(ClaudeWebProbeResult(
                        status: "warn",
                        summary: "页面检测异常 (\(ms)ms) [Safari 内核]",
                        details: jsError?.localizedDescription ?? "未能读取页面状态，避免误判为通过",
                        penalty: 0
                    ))
                    return
                }
                let title = (dict["title"] as? String) ?? ""
                let text = (dict["text"] as? String) ?? ""

                let isChallenge =
                    title.contains("just a moment") ||
                    title.contains("attention required") ||
                    text.contains("verify you are human") ||
                    text.contains("checking your browser") ||
                    text.contains("enable javascript and cookies to continue") ||
                    text.contains("performing security verification")

                let isBlocked =
                    text.contains("app unavailable") ||
                    text.contains("not available in your country") ||
                    text.contains("access denied") ||
                    text.contains("error 1020")

                if isBlocked {
                    self.finish(ClaudeWebProbeResult(
                        status: "fail",
                        summary: "被地区或策略拦截 (\(ms)ms) [Safari 内核]",
                        details: "真实 Safari 内核检测到不可用/拒绝访问页面",
                        penalty: 12
                    ))
                } else if isChallenge {
                    self.finish(ClaudeWebProbeResult(
                        status: "warn",
                        summary: "触发人机验证 (\(ms)ms) [Safari 内核]",
                        details: "真实 Safari 内核停留在 Cloudflare 验证页，请考虑更换更干净节点",
                        penalty: 8
                    ))
                } else {
                    self.finish(ClaudeWebProbeResult(
                        status: "pass",
                        summary: "可达，无验证阻断 (\(ms)ms) [Safari 内核]",
                        details: "使用 macOS 内置 WKWebView 临时会话只读验证通过",
                        penalty: 0
                    ))
                }
            }
        }
    }

    private func finish(_ result: ClaudeWebProbeResult) {
        timeoutTask?.cancel()
        timeoutTask = nil
        webView?.stopLoading()
        webView?.navigationDelegate = nil
        webView = nil
        if let cont = continuation {
            continuation = nil
            cont.resume(returning: result)
        }
    }

    @available(macOS 14.0, *)
    private static func makeProxyConfig(from raw: String) -> ProxyConfiguration? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              let host = url.host,
              let portInt = url.port,
              let portU16 = UInt16(exactly: portInt),
              let port = NWEndpoint.Port(rawValue: portU16)
        else {
            return nil
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: port)
        let scheme = (url.scheme ?? "").lowercased()
        var proxyConfig: ProxyConfiguration
        switch scheme {
        case "socks5", "socks5h":
            proxyConfig = ProxyConfiguration(socksv5Proxy: endpoint)
        case "http", "https":
            proxyConfig = ProxyConfiguration(httpCONNECTProxy: endpoint)
        default:
            // 不认识的协议（如 socks4）返回 nil，跳过 WKWebView 覆盖避免误判
            return nil
        }
        if let username = url.user, !username.isEmpty {
            proxyConfig.applyCredential(username: username, password: url.password ?? "")
        }
        return proxyConfig
    }
}
