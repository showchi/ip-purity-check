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
import json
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


def _http_via_curl(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
) -> HttpResponse:
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return HttpResponse(ok=False, error="curl not found")

    cmd: List[str] = [
        curl_bin,
        "-sS",
        "-L",
        "--max-time", str(max(1, int(timeout))),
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
    elif proxy:
        cmd.extend(["-x", proxy])
    cmd.append(url)

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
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

    if proc.returncode != 0 and status == 0:
        err = (proc.stderr or "").strip() or f"curl exit {proc.returncode}"
        return HttpResponse(ok=False, status=0, latency_ms=elapsed_ms, error=err)

    headers: Dict[str, str] = {}
    body = payload
    if include_headers:
        blocks = re.split(r"\r?\n\r?\n(?=HTTP/)", payload)
        if blocks:
            last_block = blocks[-1]
            if "\r\n\r\n" in last_block:
                h_raw, body = last_block.split("\r\n\r\n", 1)
                headers = _parse_headers(h_raw)
            elif "\n\n" in last_block:
                h_raw, body = last_block.split("\n\n", 1)
                headers = _parse_headers(h_raw)

    return HttpResponse(ok=True, status=status, headers=headers, body=body, latency_ms=elapsed_ms)


def _http_via_urllib(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
) -> HttpResponse:
    handlers: List[Any] = []
    if direct:
        handlers.append(urllib.request.ProxyHandler({}))
    elif proxy:
        if proxy.lower().startswith("socks"):
            return HttpResponse(ok=False, error="标准库不支持 SOCKS 代理，请确保系统已安装 curl")
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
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
    except Exception:
        return False


def _http_via_curl_cffi(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    include_headers: bool = False,
) -> HttpResponse:
    try:
        from curl_cffi import requests as cf_requests  # type: ignore
    except Exception as exc:
        return HttpResponse(ok=False, error=f"curl_cffi unavailable: {exc}")

    proxies = None
    if direct:
        proxies = {"http": "", "https": ""}
    elif proxy:
        proxies = {"http": proxy, "https": proxy}

    start = time.monotonic()
    try:
        resp = cf_requests.get(
            url,
            impersonate="chrome",
            proxies=proxies,
            timeout=timeout,
            allow_redirects=True,
        )
        headers = {str(k).lower(): str(v) for k, v in resp.headers.items()} if include_headers else {}
        return HttpResponse(
            ok=True,
            status=int(resp.status_code),
            headers=headers,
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
) -> HttpResponse:
    if prefer_browser_tls and ip_version != 6 and has_browser_tls_client():
        return _http_via_curl_cffi(url, proxy, direct, timeout, include_headers=include_headers)
    if shutil.which("curl"):
        return _http_via_curl(url, proxy, direct, timeout, ip_version=ip_version, include_headers=include_headers)
    if ip_version == 6:
        return HttpResponse(ok=False, error="无 curl，跳过 IPv6 专项探测")
    return _http_via_urllib(url, proxy, direct, timeout)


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
    if not resp.ok:
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"连接失败 ({resp.error or 'timeout'})",
            penalty=10 if kind == "api" else 6,
            critical=(probe["id"] in ("openai_api", "claude_api")),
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
            )
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"触发 Cloudflare 人机验证 (HTTP {resp.status}, {resp.latency_ms}ms)",
            details="模拟浏览器 TLS 指纹后仍触发质询，说明该出口 IP 在目标平台信誉偏低，容易反复弹盾",
            penalty=10,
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
            critical=(probe["id"] in ("openai_api", "claude_api")),
        )

    if kind == "api":
        # 未带 Key 访问官方 API，返回 400/401/404/405 均说明网络层可达且没被地区/WAF 拦
        if resp.status in (200, 400, 401, 404, 405):
            status_level = "pass" if resp.latency_ms < 2500 else "warn"
            penalty = 0 if status_level == "pass" else 3
            return CheckResult(
                name=f"服务: {name}",
                status=status_level,
                summary=f"可达 (HTTP {resp.status}, {resp.latency_ms}ms)",
                penalty=penalty,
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
            )

    return CheckResult(
        name=f"服务: {name}",
        status="warn",
        summary=f"异常状态码 HTTP {resp.status} ({resp.latency_ms}ms)",
        penalty=4,
    )


def evaluate_ipv6_leak(ipv4_country: str, ipv6: str, ipv6_country: str) -> CheckResult:
    if not ipv6:
        return CheckResult(
            name="IPv6 泄漏检测",
            status="pass",
            summary="未检测到 IPv6 出口（无 IPv6 泄漏风险）",
        )
    if ipv4_country and ipv6_country and ipv4_country.upper() != ipv6_country.upper():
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
        summary=f"IPv6 与 IPv4 地区一致 ({ipv6_country or '未知'})",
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
    return [
        {"name": "ping0.cc (IP类型/共享度)", "url": f"https://ping0.cc/ip/{ip}"},
        {"name": "Scamalytics (欺诈分)", "url": f"https://scamalytics.com/ip/{ip}"},
        {"name": "AbuseIPDB (滥用举报)", "url": f"https://www.abuseipdb.com/check/{ip}"},
        {"name": "BrowserLeaks (DNS/WebRTC)", "url": "https://browserleaks.com/ip"},
    ]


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
    if any("Cloudflare" in c.summary and c.status == "fail" for c in report.checks):
        recs.append("模拟浏览器 TLS 指纹后仍触发 Cloudflare 质询，说明该 IP 信誉偏低，建议更换同地区其他出口。")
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

def fetch_ipv4_info(proxy: str, direct: bool, timeout: float) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "ip": "", "country": "", "region": "", "city": "",
        "org": "", "isp": "", "asn": "", "timezone": "",
        "hosting": None, "proxy": None, "mobile": None,
    }
    resp = http_get("https://ipinfo.io/json", proxy, direct, timeout=timeout, ip_version=4)
    if resp.ok and resp.status == 200:
        data = _safe_json(resp.body)
        info["ip"] = str(data.get("ip", ""))
        info["country"] = str(data.get("country", "")).upper()
        info["region"] = str(data.get("region", ""))
        info["city"] = str(data.get("city", ""))
        info["org"] = str(data.get("org", ""))
        info["timezone"] = str(data.get("timezone", ""))
        if info["org"].startswith("AS"):
            info["asn"] = info["org"].split(" ", 1)[0]

    # 补充 ip-api.com 的 hosting/proxy/mobile 分类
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
            info["ip"] = info["ip"] or str(d2.get("query", ""))
            info["country"] = info["country"] or str(d2.get("countryCode", "")).upper()
            info["region"] = info["region"] or str(d2.get("regionName", ""))
            info["city"] = info["city"] or str(d2.get("city", ""))
            info["isp"] = str(d2.get("isp", ""))
            info["org"] = info["org"] or str(d2.get("org", ""))
            info["asn"] = info["asn"] or (str(d2.get("as", "")).split(" ", 1)[0] if d2.get("as") else "")
            info["timezone"] = info["timezone"] or str(d2.get("timezone", ""))
            info["hosting"] = d2.get("hosting") if isinstance(d2.get("hosting"), bool) else None
            info["proxy"] = d2.get("proxy") if isinstance(d2.get("proxy"), bool) else None
            info["mobile"] = d2.get("mobile") if isinstance(d2.get("mobile"), bool) else None

    return info


def fetch_ipv6_info(proxy: str, direct: bool, timeout: float) -> Tuple[str, str]:
    resp = http_get("https://ipinfo.io/json", proxy, direct, timeout=min(timeout, 4.0), ip_version=6)
    if not resp.ok or resp.status != 200:
        return "", ""
    data = _safe_json(resp.body)
    ip = str(data.get("ip", ""))
    country = str(data.get("country", "")).upper()
    if ":" not in ip:
        return "", ""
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
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return CheckResult(name="AbuseIPDB 滥用库", status="skip", summary="无 curl，跳过 API 查询")
    cmd = [
        curl_bin, "-sS", "--max-time", str(max(1, int(timeout))),
        "-H", f"Key: {api_key}", "-H", "Accept: application/json",
    ]
    if direct:
        cmd.extend(["--noproxy", "*"])
    elif proxy:
        cmd.extend(["-x", proxy])
    cmd.append(url)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 2, encoding="utf-8", errors="replace"
        )
        data = _safe_json(proc.stdout).get("data", {})
        if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
            return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary="API 返回异常，请检查 Key")
        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        if score >= 50:
            return CheckResult(name="AbuseIPDB 滥用库", status="fail", summary=f"高风险 (置信分 {score}, 举报 {reports} 次)", penalty=20)
        if score >= 15 or reports >= 5:
            return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"轻中度历史举报 (置信分 {score}, 举报 {reports} 次)", penalty=8)
        return CheckResult(name="AbuseIPDB 滥用库", status="pass", summary=f"干净 (置信分 {score}, 举报 {reports} 次)")
    except Exception as exc:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"查询失败: {exc}")


def check_ipqs(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("IPQS_API_KEY", "").strip()
    if not api_key or not ip:
        return CheckResult(
            name="IPQualityScore 欺诈分",
            status="skip",
            summary="未配置 IPQS_API_KEY（已提供 Scamalytics 补检链接）",
        )
    url = f"https://ipqualityscore.com/api/json/ip/{urllib.parse.quote(api_key)}/{urllib.parse.quote(ip)}?strictness=1"
    resp = http_get(url, proxy, direct, timeout=timeout)
    if not resp.ok or resp.status != 200:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"API 查询失败 (HTTP {resp.status})")
    data = _safe_json(resp.body)
    if not data.get("success", False):
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=str(data.get("message", "API 返回失败")))
    fraud = int(data.get("fraud_score", 0))
    flags = [k for k in ("proxy", "vpn", "tor", "recent_abuse") if data.get(k)]
    flag_str = ", ".join(flags) if flags else "无"
    if data.get("recent_abuse") or fraud >= 75:
        return CheckResult(name="IPQualityScore 欺诈分", status="fail", summary=f"高风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=20)
    if fraud >= 40 or flags:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"中度风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=8)
    return CheckResult(name="IPQualityScore 欺诈分", status="pass", summary=f"低风险 (分值 {fraud}/100, 标记: {flag_str})")


def run_all_checks(proxy: str, proxy_source: str, direct: bool, timeout: float) -> Report:
    t0 = time.monotonic()
    report = Report(proxy_used=proxy or "none", proxy_source=proxy_source)
    use_browser_tls = has_browser_tls_client()
    web_client_mode = "browser-tls" if use_browser_tls else "curl"

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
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

    if not report.ipv4:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="fail",
            summary="无法获取 IPv4 出口信息（请检查网络/代理连接）",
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
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_abuse = pool.submit(check_abuseipdb, report.ipv4, proxy, direct, timeout)
            f_ipqs = pool.submit(check_ipqs, report.ipv4, proxy, direct, timeout)
            checks.append(f_abuse.result())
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


def main(argv: Optional[List[str]] = None) -> int:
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
