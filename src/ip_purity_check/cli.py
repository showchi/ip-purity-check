#!/usr/bin/env python3
"""
IP Purity & AI Agent Readiness Checker (零依赖 CLI)

面向 Codex / OpenAI、Claude / Anthropic、Antigravity / Google 等 AI Agent 服务，
快速检测代理出口 IP 纯净度、IPv6 泄漏、地区合规性及目标服务可达性/风控状态，
并给出可直接执行的结论与补检链接。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import __version__

# ---------------------------------------------------------------------------
# 常量与配置
# ---------------------------------------------------------------------------

RESTRICTED_COUNTRIES = {
    "CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU", "VE",
}

PREFERRED_COUNTRIES = {
    "US", "JP", "SG", "GB", "DE", "NL", "CA", "AU", "KR", "TW", "FR",
}

HOSTING_KEYWORDS = (
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "vultr", "linode", "akamai connected cloud", "hetzner",
    "ovh", "oracle", "alibaba", "aliyun", "tencent", "choopa", "contabo",
    "leaseweb", "scaleway", "hostinger", "quadranet", "zenlayer", "cloudflare",
    "g-core", "gcore",
    "datacenter", "data center", "hosting", "vps", "server", "cloud",
)

SERVICE_PROBES: List[Dict[str, str]] = [
    {
        "id": "openai_web",
        "name": "ChatGPT Web",
        "url": "https://chatgpt.com/",
        "kind": "web",
    },
    {
        "id": "openai_api",
        "name": "OpenAI / Codex API",
        "url": "https://api.openai.com/v1/models",
        "kind": "api",
    },
    {
        "id": "claude_web",
        "name": "Claude Web",
        "url": "https://claude.ai/",
        "kind": "web",
    },
    {
        "id": "claude_api",
        "name": "Anthropic / Claude API",
        "url": "https://api.anthropic.com/v1/messages",
        "kind": "api",
    },
    {
        "id": "google_gemini_api",
        "name": "Google / Gemini API",
        "url": "https://generativelanguage.googleapis.com/",
        "kind": "api",
    },
    {
        "id": "antigravity_api",
        "name": "Antigravity API",
        "url": "https://cloudcode-pa.googleapis.com/",
        "kind": "api",
    },
    {
        "id": "antigravity_daily",
        "name": "Antigravity Daily",
        "url": "https://daily-cloudcode-pa.googleapis.com/",
        "kind": "api",
    },
    {
        "id": "google_oauth",
        "name": "Google OAuth",
        "url": "https://accounts.google.com/",
        "kind": "web",
    },
]

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------

@dataclass
class HttpResponse:
    ok: bool
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    latency_ms: int = 0
    error: str = ""


@dataclass
class CheckResult:
    name: str
    status: str  # "pass" | "warn" | "fail" | "skip"
    summary: str
    details: str = ""
    penalty: int = 0
    critical: bool = False
    id: str = ""


@dataclass
class Report:
    proxy_used: str
    proxy_source: str
    ipv4: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    asn: str = ""
    isp: str = ""
    org: str = ""
    ip_type: str = "unknown"  # "isp/residential" | "hosting" | "proxy/vpn" | "mobile" | "unknown"
    timezone: str = ""
    ipv6: str = ""
    ipv6_country: str = ""
    score: int = 100
    verdict: str = "PASS"  # "PASS" | "WARN" | "FAIL"
    verdict_label: str = ""
    checks: List[CheckResult] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    manual_links: List[Dict[str, str]] = field(default_factory=list)
    elapsed_ms: int = 0


# ---------------------------------------------------------------------------
# 代理检测与 HTTP 客户端（优先 curl，回退 urllib）
# ---------------------------------------------------------------------------

def detect_proxy(explicit_proxy: Optional[str], direct: bool) -> Tuple[str, str]:
    """返回 (proxy_url, source_description)"""
    if direct:
        return "", "direct (--direct)"
    if explicit_proxy:
        return explicit_proxy.strip(), "cli (--proxy)"
    for env_key in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val, f"env ({env_key})"
    return "", "system/TUN (未检测到代理环境变量)"


def _parse_headers(raw_header_block: str) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for line in raw_header_block.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return headers


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _escape_curl_config_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def _http_via_curl(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> HttpResponse:
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return HttpResponse(ok=False, error="curl not found")

    cmd: List[str] = [
        curl_bin,
        "-sS",
        "-L",
        "--max-time", f"{max(0.1, float(timeout)):.2f}",
        "-A", USER_AGENT,
        "-w", "\n__CURL_META__:%{http_code}:%{time_total}",
    ]
    if include_headers:
        cmd.append("-i")
    if ip_version == 4:
        cmd.append("-4")
    elif ip_version == 6:
        cmd.append("-6")
    if direct:
        cmd.extend(["--noproxy", "*"])

    # 统一使用 -K - 从 stdin 传递 URL、代理与请求头，避免任何密钥或账密出现在 ps / /proc 中
    config_lines = [
        f'header = "{_escape_curl_config_value(k)}: {_escape_curl_config_value(v)}"'
        for k, v in (headers or {}).items()
    ]
    if not direct and proxy:
        config_lines.append(f'proxy = "{_escape_curl_config_value(proxy)}"')
    config_lines.append(f'url = "{_escape_curl_config_value(url)}"')
    stdin_config = "\n".join(config_lines) + "\n"
    cmd.extend(["-K", "-"])

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_config,
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return HttpResponse(ok=False, latency_ms=int((time.monotonic() - start) * 1000), error="timeout")
    except OSError as exc:
        return HttpResponse(ok=False, latency_ms=int((time.monotonic() - start) * 1000), error=str(exc))

    elapsed_ms = int((time.monotonic() - start) * 1000)
    output = proc.stdout or ""
    marker = "\n__CURL_META__:"
    status = 0
    if marker in output:
        payload, meta = output.rsplit(marker, 1)
        parts = meta.strip().split(":")
        if parts and parts[0].isdigit():
            status = int(parts[0])
        if len(parts) >= 2:
            try:
                elapsed_ms = int(float(parts[1]) * 1000)
            except ValueError:
                pass
    else:
        payload = output

    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"curl exit {proc.returncode}"
        return HttpResponse(ok=False, status=status, latency_ms=elapsed_ms, error=err)

    resp_headers: Dict[str, str] = {}
    body = payload
    if include_headers:
        blocks = re.split(r"\r?\n\r?\n(?=HTTP/)", payload)
        if blocks:
            last_block = blocks[-1]
            if "\r\n\r\n" in last_block:
                h_raw, body = last_block.split("\r\n\r\n", 1)
                resp_headers = _parse_headers(h_raw)
            elif "\n\n" in last_block:
                h_raw, body = last_block.split("\n\n", 1)
                resp_headers = _parse_headers(h_raw)

    return HttpResponse(ok=True, status=status, headers=resp_headers, body=body, latency_ms=elapsed_ms)


def _http_via_urllib(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    headers: Optional[Dict[str, str]] = None,
) -> HttpResponse:
    handlers: List[Any] = []
    if direct:
        handlers.append(urllib.request.ProxyHandler({}))
    elif proxy:
        if proxy.lower().startswith("socks"):
            return HttpResponse(ok=False, error="标准库不支持 SOCKS 代理，请确保系统已安装 curl")
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    opener = urllib.request.build_opener(*handlers)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(
                ok=True,
                status=resp.status,
                headers=headers,
                body=body,
                latency_ms=int((time.monotonic() - start) * 1000),
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return HttpResponse(
            ok=True,
            status=exc.code,
            headers=headers,
            body=body,
            latency_ms=int((time.monotonic() - start) * 1000),
        )
    except Exception as exc:
        return HttpResponse(
            ok=False,
            status=0,
            latency_ms=int((time.monotonic() - start) * 1000),
            error=str(exc),
        )


def has_browser_tls_client() -> bool:
    """检查是否可选安装了 curl_cffi（零强制依赖，仅增强 Web 探测准确性）。"""
    try:
        import curl_cffi  # type: ignore  # noqa: F401
        return True
    except ImportError:
        return False


def _http_via_curl_cffi(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> HttpResponse:
    try:
        from curl_cffi import requests as cf_requests  # type: ignore
    except ImportError as exc:
        return HttpResponse(ok=False, error=f"curl_cffi unavailable: {exc}")

    proxies = None
    if direct:
        proxies = {"http": "", "https": ""}
    elif proxy:
        proxies = {"http": proxy, "https": proxy}

    curl_options: Dict[Any, Any] = {}
    if ip_version in (4, 6):
        try:
            from curl_cffi import CurlOpt  # type: ignore
            # CURL_IPRESOLVE_V4 = 1, CURL_IPRESOLVE_V6 = 2
            curl_options[CurlOpt.IPRESOLVE] = 1 if ip_version == 4 else 2
        except Exception:
            pass

    kwargs: Dict[str, Any] = {
        "impersonate": "chrome",
        "proxies": proxies,
        "timeout": timeout,
        "allow_redirects": True,
    }
    if headers:
        kwargs["headers"] = headers
    if curl_options:
        kwargs["curl_options"] = curl_options

    start = time.monotonic()
    try:
        resp = cf_requests.get(url, **kwargs)
        resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()} if include_headers else {}
        return HttpResponse(
            ok=True,
            status=int(resp.status_code),
            headers=resp_headers,
            body=resp.text or "",
            latency_ms=int((time.monotonic() - start) * 1000),
        )
    except Exception as exc:
        return HttpResponse(
            ok=False,
            status=0,
            latency_ms=int((time.monotonic() - start) * 1000),
            error=str(exc),
        )


def http_get(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float = 8.0,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
    prefer_browser_tls: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> HttpResponse:
    if prefer_browser_tls and ip_version != 6 and has_browser_tls_client():
        return _http_via_curl_cffi(
            url, proxy, direct, timeout,
            ip_version=ip_version, include_headers=include_headers, headers=headers,
        )
    if shutil.which("curl"):
        return _http_via_curl(
            url, proxy, direct, timeout,
            ip_version=ip_version, include_headers=include_headers, headers=headers,
        )
    if ip_version == 6:
        return HttpResponse(ok=False, error="无 curl，跳过 IPv6 专项探测")
    return _http_via_urllib(url, proxy, direct, timeout, headers=headers)


def _safe_json(text: str) -> Dict[str, Any]:
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# 判定逻辑（纯函数，便于单元测试）
# ---------------------------------------------------------------------------

def classify_ip_type(
    org: str,
    isp: str,
    hosting: Optional[bool] = None,
    proxy_flag: Optional[bool] = None,
    mobile: Optional[bool] = None,
) -> str:
    combined = f"{org} {isp}".lower()
    if proxy_flag is True:
        return "proxy/vpn"
    if hosting is True:
        return "hosting"
    if mobile is True:
        return "mobile"
    if any(kw in combined for kw in HOSTING_KEYWORDS):
        return "hosting"
    if org or isp:
        return "isp/residential"
    return "unknown"


def detect_cloudflare_challenge(resp: HttpResponse) -> bool:
    cf_mitigated = resp.headers.get("cf-mitigated", "").lower()
    if "challenge" in cf_mitigated:
        return True
    body_low = (resp.body or "")[:6000].lower()
    if resp.status in (403, 503) and (
        "just a moment" in body_low
        or "cf-browser-verification" in body_low
        or "challenge-platform" in body_low
        or "enable javascript and cookies to continue" in body_low
        or "attention required! | cloudflare" in body_low
    ):
        return True
    return False


def evaluate_service_probe(
    probe: Dict[str, str],
    resp: HttpResponse,
    client_mode: str = "curl",
) -> CheckResult:
    name = probe["name"]
    kind = probe["kind"]
    probe_id = probe["id"]
    if not resp.ok:
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"连接失败 ({resp.error or 'timeout'})",
            penalty=10 if kind == "api" else 6,
            critical=(probe_id in ("openai_api", "claude_api")),
            id=probe_id,
        )

    if detect_cloudflare_challenge(resp):
        if kind == "web" and client_mode != "browser-tls":
            # curl 等非浏览器客户端的 TLS/HTTP2 指纹极易触发 Cloudflare 质询，
            # 并不等同于 IP 被封禁或主力 API 不可用；降级为低权重 WARN 并诚实提示。
            return CheckResult(
                name=f"服务: {name}",
                status="warn",
                summary=f"触发 Cloudflare 质询 (HTTP {resp.status}, {resp.latency_ms}ms) [curl 指纹]",
                details=(
                    "非浏览器 TLS 指纹容易误报，已降权处理；网络已达 Cloudflare 边缘。"
                    "请在浏览器实际打开确认，或可选安装 `pip install curl_cffi` 启用浏览器 TLS 指纹探测"
                ),
                penalty=2,
                id=probe_id,
            )
        details = (
            "模拟浏览器 TLS 指纹后仍触发质询，说明该出口 IP 在目标平台信誉偏低，容易反复弹盾"
            if client_mode == "browser-tls"
            else "目标站点在 API 探测中直接触发了 Cloudflare 质询，可能影响自动化调用"
        )
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"触发 Cloudflare 人机验证 (HTTP {resp.status}, {resp.latency_ms}ms)",
            details=details,
            penalty=10,
            id=probe_id,
        )

    if resp.status in (403, 451):
        body_low = (resp.body or "")[:3000].lower()
        hint = "可能存在地区限制或 WAF 拦截"
        if "unsupported_country" in body_low or ("country" in body_low and "not supported" in body_low):
            hint = "明确返回不支持的地区"
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"HTTP {resp.status} 被拦截 ({resp.latency_ms}ms)",
            details=hint,
            penalty=12,
            critical=(probe_id in ("openai_api", "claude_api")),
            id=probe_id,
        )

    if kind == "api":
        # 未带 Key 访问官方 API，返回 400/401/404/405 均说明网络层可达且没被地区/WAF 拦
        if resp.status in (200, 400, 401, 404, 405):
            status_level = "pass" if resp.latency_ms < 2500 else "warn"
            penalty = 0 if status_level == "pass" else 3
            reason_map = {
                400: "参数缺失属正常",
                401: "未带 Key 属正常",
                404: (
                    "仅网关可达，未验证地区/账号资格"
                    if probe_id in ("antigravity_api", "antigravity_daily")
                    else "根路径无内容属正常"
                ),
                405: "GET 探测属正常",
            }
            reason = reason_map.get(resp.status)
            status_text = f"HTTP {resp.status}，{reason}" if reason else f"HTTP {resp.status}"
            return CheckResult(
                name=f"服务: {name}",
                status=status_level,
                summary=f"可达 ({status_text}, {resp.latency_ms}ms)",
                penalty=penalty,
                id=probe_id,
            )
    else:
        if resp.status in (200, 301, 302, 303, 307, 308):
            status_level = "pass" if resp.latency_ms < 3000 else "warn"
            penalty = 0 if status_level == "pass" else 3
            return CheckResult(
                name=f"服务: {name}",
                status=status_level,
                summary=f"可达 (HTTP {resp.status}, {resp.latency_ms}ms)",
                penalty=penalty,
                id=probe_id,
            )

    return CheckResult(
        name=f"服务: {name}",
        status="warn",
        summary=f"异常状态码 HTTP {resp.status} ({resp.latency_ms}ms)",
        penalty=4,
        id=probe_id,
    )


def evaluate_ipv6_leak(ipv4_country: str, ipv6: str, ipv6_country: str) -> CheckResult:
    if not ipv6:
        return CheckResult(
            name="IPv6 泄漏检测",
            status="pass",
            summary="未检测到 IPv6 出口（无 IPv6 泄漏风险）",
        )
    if not ipv6_country or not ipv4_country:
        return CheckResult(
            name="IPv6 泄漏检测",
            status="warn",
            summary="检测到 IPv6 出口，但地区信息缺失，无法确认一致性",
            details=f"IPv6: {ipv6} (IPv4 国家: {ipv4_country or '未知'}, IPv6 国家: {ipv6_country or '未知'})",
            penalty=0,
        )
    if ipv4_country.upper() != ipv6_country.upper():
        return CheckResult(
            name="IPv6 泄漏检测",
            status="fail",
            summary=f"发现 IPv6 地区不一致泄漏 (IPv4: {ipv4_country}, IPv6: {ipv6_country})",
            details=f"IPv6: {ipv6} — 建议在代理客户端接管或关闭 IPv6",
            penalty=25,
            critical=True,
        )
    return CheckResult(
        name="IPv6 泄漏检测",
        status="pass",
        summary=f"IPv6 与 IPv4 地区一致 ({ipv6_country})",
        details=f"IPv6: {ipv6}",
    )


def compute_score_and_verdict(checks: List[CheckResult]) -> Tuple[int, str, str]:
    penalty_sum = sum(c.penalty for c in checks)
    score = max(0, min(100, 100 - penalty_sum))
    has_critical = any(c.critical and c.status == "fail" for c in checks)

    if has_critical or score < 55:
        return score, "FAIL", "不推荐用于主力账号（存在高危风险或服务受限）"
    if score < 80:
        return score, "WARN", "可用，但建议留意风控/考虑更干净节点"
    return score, "PASS", "推荐用于 Codex / Claude / Antigravity 等 Agent 服务"


def build_manual_links(ip: str) -> List[Dict[str, str]]:
    if not ip:
        return []
    safe_ip = urllib.parse.quote(ip.strip(), safe=":")
    return [
        {"name": "ping0.cc (IP类型/共享度)", "url": f"https://ping0.cc/ip/{safe_ip}"},
        {"name": "Scamalytics (欺诈分)", "url": f"https://scamalytics.com/ip/{safe_ip}"},
        {"name": "AbuseIPDB (滥用举报)", "url": f"https://www.abuseipdb.com/check/{safe_ip}"},
        {"name": "BrowserLeaks (DNS/WebRTC)", "url": "https://browserleaks.com/ip"},
    ]


def _redact_proxy_url(proxy: str) -> str:
    """脱敏代理 URL 中的用户名/密码，避免在文本或 JSON 报告中明文输出凭据。"""
    if not proxy or "@" not in proxy:
        return proxy
    try:
        parsed = urllib.parse.urlsplit(proxy)
        if not parsed.username and not parsed.password:
            return proxy
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        return urllib.parse.urlunsplit((parsed.scheme, f"***@{host}{port}", parsed.path, parsed.query, parsed.fragment))
    except ValueError:
        return "***"


def build_recommendations(report: Report) -> List[str]:
    recs: List[str] = []
    if not report.ipv4:
        recs.append("未能获取 IPv4 出口信息，请先检查本地网络、代理端口或 TUN 模式是否正常连通。")
    if report.country and report.country.upper() in RESTRICTED_COUNTRIES:
        recs.append("当前出口位于 AI 服务常见受限地区，请切换到 US / JP / SG / UK 等支持地区节点。")
    if report.ip_type in ("hosting", "proxy/vpn"):
        recs.append("当前 IP 偏向机房或代理段；如需长期稳定使用主力账号，优先选用静态 ISP / 低共享住宅 IP。")
    if any(c.name == "IPv6 泄漏检测" and c.status == "fail" for c in report.checks):
        recs.append("检测到 IPv6 泄漏，建议在代理软件开启 IPv6 接管或在系统网络设置中禁用 IPv6。")
    cf_fails = [c for c in report.checks if "Cloudflare" in c.summary and c.status == "fail"]
    if cf_fails:
        if any("模拟浏览器 TLS 指纹" in c.details for c in cf_fails):
            recs.append("模拟浏览器 TLS 指纹后仍触发 Cloudflare 质询，说明该 IP 信誉偏低，建议更换同地区其他出口。")
        else:
            recs.append("探测直接触发了 Cloudflare 质询，可能影响自动化调用或网页访问，建议更换同地区其他出口。")
    elif any("Cloudflare" in c.summary and c.status == "warn" for c in report.checks):
        recs.append("Web 端在 curl 指纹下触发了 Cloudflare 质询（可能误报，已降权）；如需更高精度可 `pip install curl_cffi` 或直接用浏览器打开验证。")
    if report.proxy_source.startswith("system/TUN"):
        recs.append("当前未检测到终端代理环境变量；若你没开 TUN 模式，CLI/Agent 进程可能并未走代理。")
    if not recs and report.verdict == "PASS":
        recs.append("当前出口表现良好，建议长期固定使用同一国家/节点，避免频繁切换地区。")
    elif not recs:
        recs.append("存在未达标检查项，请查看上方 [WARN]/[FAIL] 详情并考虑切换更稳定的节点。")
    recs.append("终端工具无法直接测浏览器 WebRTC，若用于新号注册/登录，建议顺手打开下方 BrowserLeaks 补检。")
    return recs


# ---------------------------------------------------------------------------
# 各模块采集
# ---------------------------------------------------------------------------

def _format_source_error(source: str, resp: HttpResponse) -> str:
    if not resp.ok:
        return f"{source}: {resp.error or 'timeout'}"
    if resp.status == 429:
        return f"{source}: HTTP 429 (限流)"
    return f"{source}: HTTP {resp.status}"


def _clean_str(value: Any) -> str:
    """安全提取字符串，避免将 JSON null / 布尔 / 对象转换成 'None' 等脏值。"""
    if not isinstance(value, str):
        return ""
    return value.strip()


def _parse_valid_ip(raw: Any, version: Optional[int] = None) -> str:
    """使用标准库 ipaddress 校验 IP 地址及地址族。"""
    text = _clean_str(raw)
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if version is not None and addr.version != version:
        return ""
    return str(addr)


def _merge_ipv4_observation(
    info: Dict[str, Any],
    source: str,
    obs: Dict[str, Any],
    errors: List[str],
) -> None:
    """仅在同一有效 IP 身份下合并属性，严禁跨 IP 拼接国家/ASN/运营商。"""
    obs_ip = _parse_valid_ip(obs.get("ip"), version=4)
    if not obs_ip:
        errors.append(f"{source}: invalid or empty IPv4")
        return

    current_ip = info["ip"]
    if not current_ip:
        info["ip"] = obs_ip
    elif obs_ip != current_ip:
        errors.append(f"{source}: IP 冲突 ({current_ip} vs {obs_ip})，已跳过跨 IP 合并")
        return

    obs_country = _clean_str(obs.get("country")).upper()
    if obs_country:
        if not info["country"]:
            info["country"] = obs_country
        elif info["country"] != obs_country:
            errors.append(f"{source}: 国家冲突 ({info['country']} vs {obs_country})")

    for field_name in ("region", "city", "isp", "org", "asn", "timezone"):
        val = _clean_str(obs.get(field_name))
        if val and not info[field_name]:
            info[field_name] = val

    for bool_field in ("hosting", "proxy", "mobile"):
        val = obs.get(bool_field)
        if isinstance(val, bool) and info[bool_field] is None:
            info[bool_field] = val


def fetch_ipv4_info(proxy: str, direct: bool, timeout: float) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "ip": "", "country": "", "region": "", "city": "",
        "org": "", "isp": "", "asn": "", "timezone": "",
        "hosting": None, "proxy": None, "mobile": None,
        "errors": [],
    }
    errors: List[str] = info["errors"]

    # 1. 主源：ipinfo.io (HTTPS)
    resp = http_get("https://ipinfo.io/json", proxy, direct, timeout=timeout, ip_version=4)
    if resp.ok and resp.status == 200:
        data = _safe_json(resp.body)
        org = _clean_str(data.get("org"))
        asn = org.split(" ", 1)[0] if org.startswith("AS") else ""
        _merge_ipv4_observation(info, "ipinfo.io", {
            "ip": data.get("ip"),
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "org": org,
            "asn": asn,
            "timezone": data.get("timezone"),
        }, errors)
    else:
        errors.append(_format_source_error("ipinfo.io", resp))

    # 2. HTTPS 兜底源：ipwho.is（主源失败或缺少国家/IP 时启用）
    if not info["ip"] or not info["country"]:
        rw = http_get("https://ipwho.is/", proxy, direct, timeout=timeout, ip_version=4)
        if rw.ok and rw.status == 200:
            dw = _safe_json(rw.body)
            if dw.get("success") is not False and dw.get("ip") is not None:
                conn = dw.get("connection") if isinstance(dw.get("connection"), dict) else {}
                tz = dw.get("timezone") if isinstance(dw.get("timezone"), dict) else {}
                asn_raw = conn.get("asn")
                asn_str = ""
                if isinstance(asn_raw, int) and not isinstance(asn_raw, bool) and asn_raw > 0:
                    asn_str = f"AS{asn_raw}"
                elif isinstance(asn_raw, str) and asn_raw.strip():
                    s = asn_raw.strip()
                    asn_str = s if s.startswith("AS") else f"AS{s}"
                _merge_ipv4_observation(info, "ipwho.is", {
                    "ip": dw.get("ip"),
                    "country": dw.get("country_code"),
                    "region": dw.get("region"),
                    "city": dw.get("city"),
                    "isp": conn.get("isp"),
                    "org": conn.get("org"),
                    "asn": asn_str,
                    "timezone": tz.get("id"),
                }, errors)
            else:
                errors.append(f"ipwho.is: {_clean_str(dw.get('message')) or 'invalid response'}")
        else:
            errors.append(_format_source_error("ipwho.is", rw))

    # 3. 补充 ip-api.com 的 hosting/proxy/mobile 分类（仅在同一 IP 下合并）
    ip_api_target = (
        f"http://ip-api.com/json/{urllib.parse.quote(info['ip'])}"
        if info["ip"]
        else "http://ip-api.com/json/"
    )
    ip_api_url = (
        f"{ip_api_target}"
        "?fields=status,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,timezone,query"
    )
    r2 = http_get(ip_api_url, proxy, direct, timeout=timeout, ip_version=4)
    if r2.ok and r2.status == 200:
        d2 = _safe_json(r2.body)
        if d2.get("status") == "success":
            as_field = _clean_str(d2.get("as"))
            asn_val = as_field.split(" ", 1)[0] if as_field.startswith("AS") else ""
            _merge_ipv4_observation(info, "ip-api.com", {
                "ip": d2.get("query"),
                "country": d2.get("countryCode"),
                "region": d2.get("regionName"),
                "city": d2.get("city"),
                "isp": d2.get("isp"),
                "org": d2.get("org"),
                "asn": asn_val,
                "timezone": d2.get("timezone"),
                "hosting": d2.get("hosting"),
                "proxy": d2.get("proxy"),
                "mobile": d2.get("mobile"),
            }, errors)
        else:
            errors.append(f"ip-api.com: {_clean_str(d2.get('message')) or 'lookup failed'}")
    else:
        errors.append(_format_source_error("ip-api.com", r2))

    # 4. 纯 IP 终极兜底：api.ipify.org (HTTPS)
    if not info["ip"]:
        r3 = http_get("https://api.ipify.org?format=json", proxy, direct, timeout=timeout, ip_version=4)
        if r3.ok and r3.status == 200:
            d3 = _safe_json(r3.body)
            _merge_ipv4_observation(info, "api.ipify.org", {"ip": d3.get("ip")}, errors)
        else:
            errors.append(_format_source_error("api.ipify.org", r3))

    return info


def fetch_ipv6_info(proxy: str, direct: bool, timeout: float) -> Tuple[str, str]:
    resp = http_get("https://ipinfo.io/json", proxy, direct, timeout=min(timeout, 4.0), ip_version=6)
    if not resp.ok or resp.status != 200:
        return "", ""
    data = _safe_json(resp.body)
    ip = _parse_valid_ip(data.get("ip"), version=6)
    if not ip:
        return "", ""
    country = _clean_str(data.get("country")).upper()
    return ip, country


def check_abuseipdb(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key or not ip:
        return CheckResult(
            name="AbuseIPDB 滥用库",
            status="skip",
            summary="未配置 ABUSEIPDB_API_KEY（已提供网页补检链接）",
        )
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    resp = http_get(
        url,
        proxy,
        direct,
        timeout=timeout,
        headers={"Key": api_key, "Accept": "application/json"},
    )
    if not resp.ok:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})")
    if resp.status == 429:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary="API 触发限流 (HTTP 429)")
    if resp.status in (401, 403):
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"API 鉴权失败 (HTTP {resp.status})，请检查 Key")
    if resp.status != 200:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"API 查询失败 (HTTP {resp.status})")
    data = _safe_json(resp.body).get("data")
    if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary="API 返回格式异常")
    score = _safe_int(data.get("abuseConfidenceScore"), 0)
    reports = _safe_int(data.get("totalReports"), 0)
    if score >= 50:
        return CheckResult(name="AbuseIPDB 滥用库", status="fail", summary=f"高风险 (置信分 {score}, 举报 {reports} 次)", penalty=20)
    if score >= 15 or reports >= 5:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"轻中度历史举报 (置信分 {score}, 举报 {reports} 次)", penalty=8)
    return CheckResult(name="AbuseIPDB 滥用库", status="pass", summary=f"干净 (置信分 {score}, 举报 {reports} 次)")


def check_ipqs(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("IPQS_API_KEY", "").strip()
    if not api_key or not ip:
        return CheckResult(
            name="IPQualityScore 欺诈分",
            status="skip",
            summary="未配置 IPQS_API_KEY（已提供 Scamalytics 补检链接）",
        )
    url = (
        "https://ipqualityscore.com/api/json/ip/"
        f"{urllib.parse.quote(api_key, safe='')}/{urllib.parse.quote(ip, safe=':')}?strictness=1"
    )
    resp = http_get(url, proxy, direct, timeout=timeout)
    if not resp.ok:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})")
    if resp.status == 429:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary="API 触发限流 (HTTP 429)")
    if resp.status != 200:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"API 查询失败 (HTTP {resp.status})")
    data = _safe_json(resp.body)
    if not data.get("success", False):
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=str(data.get("message", "API 返回失败")))
    fraud = _safe_int(data.get("fraud_score"), 0)
    flags = [k for k in ("proxy", "vpn", "tor", "recent_abuse") if data.get(k)]
    flag_str = ", ".join(flags) if flags else "无"
    if data.get("recent_abuse") or fraud >= 75:
        return CheckResult(name="IPQualityScore 欺诈分", status="fail", summary=f"高风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=20)
    if fraud >= 40 or flags:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"中度风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=8)
    return CheckResult(name="IPQualityScore 欺诈分", status="pass", summary=f"低风险 (分值 {fraud}/100, 标记: {flag_str})")


def check_scamalytics(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
    api_url = os.environ.get("SCAMALYTICS_API_URL", "").strip()
    if not api_key or not api_url or not ip:
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="skip",
            summary="未配置 SCAMALYTICS_API_URL / SCAMALYTICS_API_KEY（已提供网页补检链接）",
        )
    if not api_url.lower().startswith("https://"):
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 必须使用 https://（拒绝明文传输密钥）",
        )
    if "?" in api_url or "key=" in api_url.lower():
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 请勿包含查询参数（如 ?key=...&ip=...），工具会自动拼接",
        )
    url = (
        f"{api_url}?key={urllib.parse.quote(api_key, safe='')}"
        f"&ip={urllib.parse.quote(ip, safe=':')}"
    )
    resp = http_get(url, proxy, direct, timeout=timeout)
    if not resp.ok:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})")
    if resp.status == 429:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary="API 触发限流 (HTTP 429)")
    if resp.status in (401, 403):
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"API 鉴权失败 (HTTP {resp.status})，请检查 Key/URL")
    if resp.status != 200:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"API 查询失败 (HTTP {resp.status})")
    raw = _safe_json(resp.body)
    sc = raw.get("scamalytics") if isinstance(raw.get("scamalytics"), dict) else raw
    status_val = str(sc.get("status", "")).lower()
    if status_val == "error":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=str(sc.get("error", "API 返回错误")))
    raw_score = sc.get("scamalytics_score") if "scamalytics_score" in sc else sc.get("score")
    if raw_score is None or isinstance(raw_score, bool):
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary="API 返回格式异常")
    try:
        score = int(str(raw_score).strip())
    except (TypeError, ValueError):
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary="API 返回分值非数字")
    if score < 0 or score > 100:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"API 返回分值超出范围 ({score})")
    risk = str(sc.get("scamalytics_risk") or sc.get("risk") or "").lower().strip()
    risk_suffix = f", 风险: {risk}" if risk else ""
    if score >= 75 or risk in ("very high", "very_high"):
        return CheckResult(name="Scamalytics 欺诈分", status="fail", summary=f"高风险 (分值 {score}/100{risk_suffix})", penalty=20)
    if score >= 40 or risk == "high":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"偏高风险 (分值 {score}/100{risk_suffix})", penalty=10)
    if score >= 20 or risk == "medium":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"中度风险 (分值 {score}/100{risk_suffix})", penalty=5)
    return CheckResult(name="Scamalytics 欺诈分", status="pass", summary=f"低风险 (分值 {score}/100{risk_suffix})")


def run_all_checks(proxy: str, proxy_source: str, direct: bool, timeout: float) -> Report:
    t0 = time.monotonic()
    report = Report(proxy_used=_redact_proxy_url(proxy) if proxy else "none", proxy_source=proxy_source)
    use_browser_tls = has_browser_tls_client()
    web_client_mode = "browser-tls" if use_browser_tls else "curl"

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        f_v4 = pool.submit(fetch_ipv4_info, proxy, direct, timeout)
        f_v6 = pool.submit(fetch_ipv6_info, proxy, direct, timeout)
        f_probes = {
            p["id"]: pool.submit(
                http_get,
                p["url"],
                proxy,
                direct,
                timeout,
                4,
                True,
                (p["kind"] == "web" and use_browser_tls),
            )
            for p in SERVICE_PROBES
        }

        v4 = f_v4.result()
        ipv6, ipv6_country = f_v6.result()
        probe_resps = {pid: fut.result() for pid, fut in f_probes.items()}

    report.ipv4 = v4["ip"]
    report.country = v4["country"]
    report.region = v4["region"]
    report.city = v4["city"]
    report.asn = v4["asn"]
    report.isp = v4["isp"]
    report.org = v4["org"]
    report.timezone = v4["timezone"]
    report.ipv6 = ipv6
    report.ipv6_country = ipv6_country
    report.ip_type = classify_ip_type(
        org=report.org,
        isp=report.isp,
        hosting=v4["hosting"],
        proxy_flag=v4["proxy"],
        mobile=v4["mobile"],
    )

    checks: List[CheckResult] = []
    source_errors = v4.get("errors") or []
    source_error_detail = " | ".join(source_errors)
    any_service_reachable = any(
        r.ok and r.status in (200, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 451)
        for r in probe_resps.values()
    )

    if not report.ipv4:
        if any_service_reachable:
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="warn",
                summary="IP 查询接口均失败或被限流（但目标 AI 服务可达，代理本身可能正常）",
                details=source_error_detail,
                penalty=15,
                critical=False,
            ))
        else:
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="fail",
                summary="无法获取 IPv4 出口信息（代理或网络疑似未连通）",
                details=source_error_detail,
                penalty=40,
                critical=True,
            ))
    elif report.country in RESTRICTED_COUNTRIES:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="fail",
            summary=f"{report.ipv4} ({report.country} {report.city}) — 位于 AI 服务常见受限地区",
            penalty=40,
            critical=True,
        ))
    elif report.country in PREFERRED_COUNTRIES:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="pass",
            summary=f"{report.ipv4} ({report.country} {report.city}) — 主流支持地区",
        ))
    else:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="warn",
            summary=f"{report.ipv4} ({report.country or '未知'} {report.city}) — 非主流地区，建议留意平台支持列表",
            penalty=6,
        ))

    type_map = {
        "isp/residential": ("pass", "ISP / 住宅宽带倾向（较理想）", 0),
        "mobile": ("pass", "移动蜂窝网络倾向（较理想）", 0),
        "hosting": ("warn", "机房 / 云厂商 IP (IDC)，易触发风控/弹盾", 15),
        "proxy/vpn": ("fail", "已被公共库标记为 Proxy / VPN", 20),
        "unknown": ("warn", "未能明确识别 IP 类型", 5),
    }
    st, desc, pen = type_map[report.ip_type]
    isp_detail = " | ".join(x for x in (report.asn, report.isp or report.org) if x)
    checks.append(CheckResult(name="IP 类型", status=st, summary=desc, details=isp_detail, penalty=pen))

    checks.append(evaluate_ipv6_leak(report.country, report.ipv6, report.ipv6_country))

    if report.ipv4:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_abuse = pool.submit(check_abuseipdb, report.ipv4, proxy, direct, timeout)
            f_scam = pool.submit(check_scamalytics, report.ipv4, proxy, direct, timeout)
            f_ipqs = pool.submit(check_ipqs, report.ipv4, proxy, direct, timeout)
            checks.append(f_abuse.result())
            checks.append(f_scam.result())
            checks.append(f_ipqs.result())

    for probe in SERVICE_PROBES:
        mode = web_client_mode if probe["kind"] == "web" else "curl"
        checks.append(evaluate_service_probe(probe, probe_resps[probe["id"]], client_mode=mode))

    report.checks = checks
    report.score, report.verdict, report.verdict_label = compute_score_and_verdict(checks)
    report.manual_links = build_manual_links(report.ipv4)
    report.recommendations = build_recommendations(report)
    report.elapsed_ms = int((time.monotonic() - t0) * 1000)
    return report


# ---------------------------------------------------------------------------
# 输出渲染
# ---------------------------------------------------------------------------

def _color(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_report(report: Report, use_color: bool = True) -> str:
    lines: List[str] = []
    lines.append(_color("=== IP 纯净度与 AI Agent 就绪度体检 ===", "1;36", use_color))
    lines.append(f"代理配置: {report.proxy_used}  [{report.proxy_source}]")
    if report.ipv4:
        loc = " ".join(x for x in (report.country, report.region, report.city) if x)
        org_info = report.isp or report.org or "未知"
        lines.append(f"当前出口: {report.ipv4}  ({loc})  |  {report.asn or '-'} {org_info}")
        if report.timezone:
            lines.append(f"出口时区: {report.timezone}")
    lines.append("")

    badge_map = {
        "pass": _color("[PASS]", "32", use_color),
        "warn": _color("[WARN]", "33", use_color),
        "fail": _color("[FAIL]", "31", use_color),
        "skip": _color("[SKIP]", "90", use_color),
    }
    for c in report.checks:
        pen_str = f" (-{c.penalty})" if c.penalty else ""
        lines.append(f"{badge_map[c.status]} {c.name}: {c.summary}{pen_str}")
        if c.details:
            lines.append(f"       {c.details}")

    lines.append("")
    v_color = {"PASS": "1;32", "WARN": "1;33", "FAIL": "1;31"}[report.verdict]
    lines.append(
        f"综合评分: {_color(f'{report.score}/100', v_color, use_color)}  "
        f"结论: {_color(report.verdict, v_color, use_color)} — {report.verdict_label}  "
        f"(耗时 {report.elapsed_ms / 1000:.2f}s)"
    )

    lines.append("")
    lines.append(_color("建议:", "1", use_color))
    for r in report.recommendations:
        lines.append(f"  - {r}")

    if report.manual_links:
        lines.append("")
        lines.append(_color("网页补检链接 (含当前出口 IP):", "1", use_color))
        for item in report.manual_links:
            lines.append(f"  - {item['name']}: {item['url']}")

    return "\n".join(lines)


ALLOWED_ENV_KEYS = frozenset({
    "ABUSEIPDB_API_KEY",
    "IPQS_API_KEY",
    "SCAMALYTICS_API_KEY",
    "SCAMALYTICS_API_URL",
})


def _unquote_env_value(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def load_local_env() -> None:
    """零依赖加载本地 .env（仅允许白名单 Key，防止被不可信目录注入环境变量）。"""
    env_path = os.path.join(os.getcwd(), ".env")
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k not in ALLOWED_ENV_KEYS or k in os.environ:
                    continue
                os.environ[k] = _unquote_env_value(v.strip())
    except OSError:
        pass


def main(argv: Optional[List[str]] = None) -> int:
    load_local_env()
    parser = argparse.ArgumentParser(
        prog="ip-purity-check",
        description="快速检测代理 IP 纯净度与 AI Agent (Codex/Claude/Antigravity) 就绪度",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--proxy", help="显式指定代理，如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:1080")
    parser.add_argument("--direct", action="store_true", help="忽略代理环境变量，强制直连测试")
    parser.add_argument("--timeout", type=float, default=8.0, help="单项请求超时时间(秒)，默认 8")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    parser.add_argument("--no-color", action="store_true", help="禁用终端颜色")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout 必须为大于 0 的有限数值")

    proxy, source = detect_proxy(args.proxy, args.direct)
    report = run_all_checks(proxy=proxy, proxy_source=source, direct=args.direct, timeout=args.timeout)

    if args.json:
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_report(report, use_color=use_color))

    return 0 if report.verdict in ("PASS", "WARN") else 2


if __name__ == "__main__":
    raise SystemExit(main())
