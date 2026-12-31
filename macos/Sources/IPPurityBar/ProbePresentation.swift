import Foundation

extension CheckItem {
    var proxyFailureConfirmed: Bool {
        hasEndpointEvidence && reasonCode == "CONNECT_REFUSED" && meta?.proxyConnectionFailed == true
            && ["system_proxy", "configured_proxy"].contains(meta?.probeRoute ?? "")
    }

    var mayBypassProxy: Bool {
        isComparable && status != "skip" && ["system_bypass", "no_proxy"].contains(meta?.probeRoute ?? "")
    }
}

extension L10n {
    func responseIssue(_ item: CheckItem?) -> String? {
        switch item?.meta?.responseIssue {
        case "origin": return en ? "Unexpected response origin" : "响应异常，最终来源不符"
        case "content": return en ? "Unexpected response content" : "响应异常，内容不符"
        default: return nil
        }
    }

    /// 展示传输层选择，不假设其他应用、TUN 或规则代理的实际出口。
    func probeRoute(_ item: CheckItem) -> String? {
        if item.proxyFailureConfirmed { return en ? "Proxy connection failed" : "代理端口连接失败" }
        switch item.meta?.probeRoute {
        case "system_proxy": return en ? "macOS proxy" : "系统代理"
        case "system_bypass": return en ? "Bypassed macOS proxy" : "绕过系统代理"
        case "configured_proxy": return en ? "Configured proxy" : "指定代理"
        case "no_proxy": return en ? "Possible NO_PROXY bypass" : "NO_PROXY 可能绕过"
        case "direct": return en ? "Explicit proxy disabled" : "未使用显式代理"
        case "default": return en ? "Default route · TUN unverified" : "默认网络 · TUN 未确认"
        case "pac_skipped": return en ? "PAC bypassed" : "PAC 未执行"
        case "webkit_system": return en ? "WebKit system settings" : "WebKit 系统设置"
        case "webkit_custom": return en ? "WebKit custom proxy" : "WebKit 指定代理"
        default: return nil
        }
    }
}
