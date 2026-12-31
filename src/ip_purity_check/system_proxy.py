"""macOS 系统代理只读识别、协议选择与绕过规则匹配（零第三方依赖）。"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from fnmatch import fnmatch
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

SYSTEM_MACOS_SOURCE = "system (macOS)"
SYSTEM_MACOS_PAC_SOURCE = "system (macOS PAC)"
PROBE_ROUTES = ("system_proxy", "system_bypass", "configured_proxy", "no_proxy",
                "default", "direct", "pac_skipped", "webkit_system", "webkit_custom")


def probe_route(url: str, proxy: str, direct: bool, source: str) -> str:
    """记录本次选用的请求设置。代理软件内部的分流和实际出口不可从这里推断。"""
    if direct:
        return "system_bypass" if source == SYSTEM_MACOS_SOURCE else "direct"
    if source == SYSTEM_MACOS_PAC_SOURCE:
        return "pac_skipped"
    if not proxy:
        return "default"
    host = (urlsplit(url).hostname or "").lower()
    for item in os.environ.get("no_proxy", os.environ.get("NO_PROXY", "")).split(","):
        rule = item.strip().lower().lstrip(".")
        if rule and (rule in ("*", host) or host.endswith("." + rule)):
            # 各传输库的 NO_PROXY 匹配规则不同，只作可能绕过提示。
            return "no_proxy"
    return "system_proxy" if source == SYSTEM_MACOS_SOURCE else "configured_proxy"


def failed_at_proxy(proxy: str, error: str) -> bool:
    """仅接受 curl 明确报告连接失败的主机及端口，不泛化 curl 7。"""
    match = re.match(
        r"^curl: \(7\) Failed to connect to (?:(\[[^\]]+\]|[^\s:]+):|(\S+) port )(\d+)\b",
        error,
        re.I,
    )
    if not match or not proxy:
        return False
    try:
        dest = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        host = (match[1] or match[2]).strip("[]").lower()
        target = dest.hostname or ""
        try:
            same_host = ipaddress.ip_address(host) == ipaddress.ip_address(target)
        except ValueError:
            same_host = target == host
        return same_host and dest.port is not None and str(dest.port) == match[3]
    except ValueError:
        return False


@dataclass(frozen=True)
class SystemProxyConfig:
    https_proxy: str = ""
    http_proxy: str = ""
    socks_proxy: str = ""
    exceptions: Tuple[str, ...] = ()
    exclude_simple: bool = False
    pac_enabled: bool = False
    pac_url: str = ""

    @property
    def has_fixed_proxy(self) -> bool:
        return bool(self.https_proxy or self.http_proxy or self.socks_proxy)


def _format_proxy_url(scheme: str, raw_host: Any, raw_port: Any) -> str:
    if not isinstance(raw_host, str):
        return ""
    host = raw_host.strip()
    if not host or any(
        ord(ch) < 32 or ord(ch) > 126 or ch.isspace() or ch in '/?#@\\*"%'
        for ch in host
    ):
        return ""
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            return ""
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return ""
    elif ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return ""
        host = f"[{host}]"
    if isinstance(raw_port, bool):
        return ""
    try:
        port = int(str(raw_port).strip())
    except (TypeError, ValueError):
        return ""
    if not 1 <= port <= 65535:
        return ""
    return f"{scheme}://{host.lower()}:{port}"


def _parse_scutil_proxy(output: str) -> SystemProxyConfig:
    fields: dict[str, str] = {}
    exceptions: List[str] = []
    depth = 0
    in_exceptions = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "}":
            if in_exceptions and depth == 2:
                in_exceptions = False
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            if re.match(r"^<dictionary>\s*\{$", line):
                depth = 1
            continue
        if in_exceptions and depth == 2:
            item_match = re.match(r"^\d+\s*:\s*(.+)$", line)
            if item_match:
                val = item_match.group(1).strip()
                if val:
                    exceptions.append(val)
            continue
        if depth == 1 and re.match(r"^ExceptionsList\s*:\s*<array>\s*\{$", line):
            in_exceptions = True
            depth += 1
            continue
        if re.search(r"<(?:dictionary|array)>\s*\{$", line):
            depth += 1
            continue
        if depth == 1:
            kv_match = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", line)
            if kv_match:
                fields[kv_match.group(1)] = kv_match.group(2).strip()

    http_proxy = (
        _format_proxy_url("http", fields.get("HTTPProxy", ""), fields.get("HTTPPort", ""))
        if fields.get("HTTPEnable") == "1"
        else ""
    )
    # macOS HTTPSProxy 是用于 HTTPS 流量的 HTTP CONNECT 代理，协议为 http:// 而非 https://。
    https_proxy = (
        _format_proxy_url("http", fields.get("HTTPSProxy", ""), fields.get("HTTPSPort", ""))
        if fields.get("HTTPSEnable") == "1"
        else ""
    )
    socks_proxy = (
        _format_proxy_url("socks5h", fields.get("SOCKSProxy", ""), fields.get("SOCKSPort", ""))
        if fields.get("SOCKSEnable") == "1"
        else ""
    )
    pac_enabled = fields.get("ProxyAutoConfigEnable") == "1"
    pac_url = fields.get("ProxyAutoConfigURLString", "") if pac_enabled else ""
    return SystemProxyConfig(
        https_proxy=https_proxy,
        http_proxy=http_proxy,
        socks_proxy=socks_proxy,
        exceptions=tuple(dict.fromkeys(exceptions)),
        exclude_simple=fields.get("ExcludeSimpleHostnames") == "1",
        pac_enabled=pac_enabled,
        pac_url=pac_url,
    )


def _normalize_scproxy_url(scheme: str, raw_url: Any) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return ""
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return ""
    return _format_proxy_url(scheme, host, port)


def _read_via_scproxy() -> SystemProxyConfig:
    try:
        import _scproxy  # type: ignore
    except ImportError:
        return SystemProxyConfig()
    try:
        proxies = _scproxy._get_proxies() or {}
        settings = _scproxy._get_proxy_settings() or {}
    except Exception:
        return SystemProxyConfig()
    http_proxy = _normalize_scproxy_url("http", proxies.get("http"))
    https_proxy = _normalize_scproxy_url("http", proxies.get("https"))
    # CPython _scproxy 将 SOCKS 代理统一拼成 http://，此处显式纠正为 socks5h://。
    socks_proxy = _normalize_scproxy_url("socks5h", proxies.get("socks"))
    raw_exc = settings.get("exceptions") or ()
    exceptions = tuple(dict.fromkeys(
        item.strip() for item in raw_exc if isinstance(item, str) and item.strip()
    ))
    return SystemProxyConfig(
        https_proxy=https_proxy,
        http_proxy=http_proxy,
        socks_proxy=socks_proxy,
        exceptions=exceptions,
        exclude_simple=bool(settings.get("exclude_simple")),
    )


def read_macos_system_proxy() -> SystemProxyConfig:
    """读取当前 macOS 系统代理设置；非 macOS 或不可读取时返回空配置。"""
    if sys.platform != "darwin":
        return SystemProxyConfig()
    try:
        proc = subprocess.run(
            ["/usr/sbin/scutil", "--proxy"],
            capture_output=True,
            text=True,
            timeout=2.0,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0 and "<dictionary>" in (proc.stdout or ""):
            return _parse_scutil_proxy(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return _read_via_scproxy()


def select_system_proxy(cfg: SystemProxyConfig) -> Tuple[str, str]:
    """按与 HTTPS 探测一致的协议优先级选择代表代理与机器可读来源标识。"""
    if cfg.https_proxy:
        return cfg.https_proxy, SYSTEM_MACOS_SOURCE
    if cfg.socks_proxy:
        return cfg.socks_proxy, SYSTEM_MACOS_SOURCE
    if cfg.http_proxy:
        return cfg.http_proxy, SYSTEM_MACOS_SOURCE
    if cfg.pac_enabled:
        return "", SYSTEM_MACOS_PAC_SOURCE
    return "", "system/TUN (未检测到代理环境变量)"


def _match_ip_exception(host_ip: ipaddress._BaseAddress, rule: str) -> bool:
    candidate = rule.strip()
    if not candidate:
        return False
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1].strip()
        if not candidate:
            return False
    # 兼容 macOS 缩写 IPv4 网段，如 169.254/16 或 10.1
    if isinstance(host_ip, ipaddress.IPv4Address):
        short = re.fullmatch(r"(\d+(?:\.\d+){0,3})(?:/(\d{1,2}))?", candidate)
        if short:
            octets = [int(part) for part in short.group(1).split(".")]
            if any(part > 255 for part in octets):
                return False
            prefix_len = int(short.group(2)) if short.group(2) is not None else 8 * len(octets)
            if not 0 <= prefix_len <= 32:
                return False
            padded = ".".join(str(x) for x in (octets + [0, 0, 0, 0])[:4])
            try:
                net = ipaddress.IPv4Network(f"{padded}/{prefix_len}", strict=False)
                return host_ip in net
            except ValueError:
                return False
    try:
        net = ipaddress.ip_network(candidate, strict=False)
        return type(host_ip) is type(net.network_address) and host_ip in net
    except ValueError:
        return False


def should_bypass_system_proxy(url: str, cfg: Optional[SystemProxyConfig]) -> bool:
    """判断目标 URL 是否命中 macOS 系统代理绕过规则。"""
    if cfg is None or (not cfg.exceptions and not cfg.exclude_simple):
        return False
    try:
        raw_host = (urlsplit(url).hostname or "").strip().lower()
    except ValueError:
        return False
    if not raw_host:
        return False

    host_ip: Optional[ipaddress._BaseAddress] = None
    try:
        host_ip = ipaddress.ip_address(raw_host)
    except ValueError:
        pass

    host = raw_host if host_ip is not None else raw_host.rstrip(".")
    if not host:
        return False

    is_simple = host_ip is None and "." not in host
    if is_simple and (cfg.exclude_simple or any(item.lower() == "<local>" for item in cfg.exceptions)):
        return True

    for raw_rule in cfg.exceptions:
        rule = raw_rule.strip().lower()
        if not rule or rule == "<local>":
            continue
        if host_ip is not None and _match_ip_exception(host_ip, rule):
            return True
        if host_ip is None:
            domain_rule = rule.rstrip(".")
            if not domain_rule or "[" in domain_rule or "]" in domain_rule:
                continue
            # macOS CFNetwork 中前导点规则（如 .local）仅匹配子域，不匹配裸根标签。
            if domain_rule.startswith(".") and "*" not in domain_rule and "?" not in domain_rule:
                if host.endswith(domain_rule) and len(host) > len(domain_rule):
                    return True
                continue
            if fnmatch(host, domain_rule):
                return True
    return False


def resolve_url_proxy(
    url: str,
    default_proxy: str,
    direct: bool,
    cfg: Optional[SystemProxyConfig],
) -> Tuple[str, bool]:
    """根据目标 URL 协议与 macOS 绕过规则，返回该请求实际使用的 (proxy, direct)。"""
    if direct or cfg is None or not cfg.has_fixed_proxy:
        return default_proxy, direct
    if should_bypass_system_proxy(url, cfg):
        return "", True
    scheme = urlsplit(url).scheme.lower()
    if scheme == "https":
        chosen = cfg.https_proxy or cfg.socks_proxy or cfg.http_proxy
    elif scheme == "http":
        # 若系统仅开启 HTTPS 代理而未开启 HTTP/SOCKS 代理，明文 HTTP 请求遵循系统语义走直连。
        chosen = cfg.http_proxy or cfg.socks_proxy
    else:
        chosen = default_proxy
    return (chosen, False) if chosen else ("", True)


def bypass_fingerprint_parts(cfg: Optional[SystemProxyConfig]) -> List[Any]:
    """生成用于历史路径哈希的结构化摘要片段（仅入单向哈希，不落明文）。"""
    if cfg is None:
        return []
    return [
        sorted(set(cfg.exceptions)),
        cfg.exclude_simple,
        cfg.pac_enabled,
        cfg.http_proxy,
        cfg.https_proxy,
        cfg.socks_proxy,
    ]


def system_proxy_no_proxy_entries(cfg: Optional[SystemProxyConfig]) -> List[str]:
    """将 macOS 系统代理绕过列表转为子进程通用的 NO_PROXY 条目（剔除不可映射项）。"""
    if cfg is None or not cfg.exceptions:
        return []
    entries: List[str] = []
    seen = set()
    for raw_item in cfg.exceptions:
        item = raw_item.strip()
        if not item or item.lower() == "<local>":
            continue
        if any(ord(ch) < 32 or ord(ch) > 126 or ch.isspace() or ch == "," for ch in item):
            continue
        if item.startswith("*.") and len(item) > 2:
            item = item[1:]
        elif item.startswith("[") and item.endswith("]") and len(item) > 2:
            inner = item[1:-1]
            try:
                ipaddress.IPv6Address(inner)
                item = inner
            except ValueError:
                continue
        else:
            short = re.fullmatch(r"(\d+(?:\.\d+){0,3})/(\d{1,2})", item)
            if short:
                octets = [int(part) for part in short.group(1).split(".")]
                prefix = int(short.group(2))
                if all(part <= 255 for part in octets) and 0 <= prefix <= 32 and len(octets) < 4:
                    padded = ".".join(str(x) for x in (octets + [0, 0, 0, 0])[:4])
                    item = f"{padded}/{prefix}"
        key = item.lower()
        if key not in seen:
            seen.add(key)
            entries.append(item)
    return entries
