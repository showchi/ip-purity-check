#!/usr/bin/env python3
"""
IP Purity & AI Agent Readiness Checker (零依赖 CLI, Scoring Engine v2.0)

面向 Codex / OpenAI、Claude / Anthropic、Gemini、Antigravity 等 AI Agent 服务，
执行数据校验 -> 四维评分 -> 独立服务判定 -> 统一裁决（PASS/WARN/FAIL/UNKNOWN）。
"""

from __future__ import annotations

import argparse
import concurrent.futures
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
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .evidence import (
    classify_ip_type,
    clean_str as _clean_str,
    merge_ipv4_observation as _merge_ipv4_observation,
    parse_valid_ip as _parse_valid_ip,
    safe_int as _safe_int,
)
from .models import (
    ALL_TARGET_SERVICES,
    SCHEMA_VERSION,
    SCORING_VERSION,
    CheckResult,
    CoverageInfo,
    DimensionScore,
    HttpResponse,
    Report,
)
from .policy import assess_services, decide_overall_verdict
from .scoring import (
    compute_weighted_overall_score,
    score_consistency,
    score_network,
    score_reputation,
    score_services,
)

# ---------------------------------------------------------------------------
# 常量与配置
# ---------------------------------------------------------------------------

RESTRICTED_COUNTRIES = {
    "CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU", "VE",
}

PREFERRED_COUNTRIES = {
    "US", "JP", "SG", "GB", "DE", "NL", "CA", "AU", "KR", "TW", "FR",
}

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

ALLOWED_ENV_KEYS = frozenset({
    "ABUSEIPDB_API_KEY",
    "IPQS_API_KEY",
    "SCAMALYTICS_API_KEY",
    "SCAMALYTICS_API_URL",
})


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
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(
                ok=True,
                status=resp.status,
                headers=resp_headers,
                body=body,
                latency_ms=int((time.monotonic() - start) * 1000),
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return HttpResponse(
            ok=True,
            status=exc.code,
            headers=resp_headers,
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
# 单项判定（L1 / L2 / IPv6）
# ---------------------------------------------------------------------------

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
            reason_code="API_TIMEOUT" if kind == "api" else "WEB_TIMEOUT",
            latency_ms=resp.latency_ms,
            layer="L1",
        )

    if detect_cloudflare_challenge(resp):
        if kind == "web" and client_mode != "browser-tls":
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
                reason_code="WEB_CHALLENGE",
                latency_ms=resp.latency_ms,
                layer="L2",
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
            reason_code="API_CHALLENGE" if kind == "api" else "WEB_CHALLENGE",
            latency_ms=resp.latency_ms,
            layer="L2",
        )

    if resp.status == 429:
        return CheckResult(
            name=f"服务: {name}",
            status="warn",
            summary=f"HTTP 429 触发限流 ({resp.latency_ms}ms)",
            details="限流不代表 IP 被污染，建议稍后重试",
            penalty=4,
            id=probe_id,
            reason_code="SERVICE_RATE_LIMITED",
            latency_ms=resp.latency_ms,
            layer="L2",
        )

    if 500 <= resp.status <= 599:
        return CheckResult(
            name=f"服务: {name}",
            status="warn",
            summary=f"HTTP {resp.status} 目标服务异常 ({resp.latency_ms}ms)",
            details="属于目标服务侧错误，不直接降低 IP 信誉",
            penalty=4,
            id=probe_id,
            reason_code="SERVICE_UNAVAILABLE",
            latency_ms=resp.latency_ms,
            layer="L2",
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
            reason_code="API_ACCESS_DENIED" if kind == "api" else "WEB_ACCESS_DENIED",
            latency_ms=resp.latency_ms,
            layer="L2",
        )

    if kind == "api":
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
                reason_code="SLOW_RESPONSE" if status_level == "warn" else "",
                latency_ms=resp.latency_ms,
                layer="L1",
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
                reason_code="SLOW_RESPONSE" if status_level == "warn" else "",
                latency_ms=resp.latency_ms,
                layer="L1",
            )

    return CheckResult(
        name=f"服务: {name}",
        status="warn",
        summary=f"异常状态码 HTTP {resp.status} ({resp.latency_ms}ms)",
        penalty=4,
        id=probe_id,
        reason_code="PROBE_ERROR",
        latency_ms=resp.latency_ms,
        layer="L1",
    )


def evaluate_ipv6_leak(ipv4_country: str, ipv6: str, ipv6_country: str) -> CheckResult:
    if not ipv6:
        return CheckResult(
            name="IPv6 泄漏检测",
            status="pass",
            summary="未检测到 IPv6 出口（无 IPv6 泄漏风险）",
            id="ipv6_leak",
            layer="egress",
        )
    if not ipv6_country or not ipv4_country:
        return CheckResult(
            name="IPv6 泄漏检测",
            status="unknown",
            summary="检测到 IPv6 出口，但地区信息缺失，无法确认一致性",
            details=f"IPv6: {ipv6} (IPv4 国家: {ipv4_country or '未知'}, IPv6 国家: {ipv6_country or '未知'})",
            penalty=0,
            id="ipv6_leak",
            reason_code="IPV6_UNVERIFIED",
            layer="egress",
        )
    if ipv4_country.upper() != ipv6_country.upper():
        return CheckResult(
            name="IPv6 泄漏检测",
            status="warn",
            summary=f"IPv6 与 IPv4 地区不一致 (IPv4: {ipv4_country}, IPv6: {ipv6_country})",
            details=f"IPv6: {ipv6} — 可能存在分流差异或 IPv6 泄漏，建议在代理客户端接管或关闭 IPv6",
            penalty=15,
            id="ipv6_leak",
            reason_code="IPV6_COUNTRY_MISMATCH",
            layer="egress",
        )
    return CheckResult(
        name="IPv6 泄漏检测",
        status="pass",
        summary=f"IPv6 与 IPv4 地区一致 ({ipv6_country})",
        details=f"IPv6: {ipv6}",
        id="ipv6_leak",
        layer="egress",
    )


def compute_score_and_verdict(checks: List[CheckResult]) -> Tuple[int, str, str]:
    """保留给既有调用/测试的兼容 helper（v2 主流程走 scoring.py + policy.py）。"""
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
    codes = set(report.reason_codes)
    if "IPV4_UNAVAILABLE" in codes:
        recs.append("未能获取有效 IPv4 出口信息，请检查网络/代理连接或稍后重试。")
    if "IP_SOURCE_MISMATCH" in codes:
        recs.append("多个 IP 查询源返回了不同 IP 或国家，疑似动态出口池/分流不一致，已避免跨 IP 合并。")
    if "COUNTRY_RESTRICTED" in codes:
        recs.append("当前出口位于 AI 服务常见受限地区，请切换到 US / JP / SG / UK 等支持地区节点。")
    if "HOSTING_NETWORK" in codes or "PROXY_TAGGED" in codes:
        recs.append("当前 IP 属机房或被标为代理/VPN；代理属性本身不等于污染，但主力账号优先选用低滥用、固定出口。")
    if "IPV6_COUNTRY_MISMATCH" in codes:
        recs.append("IPv6 与 IPv4 出口地区不一致，建议在代理软件接管或禁用 IPv6。")
    if "REPUTATION_PARTIAL" in codes:
        recs.append("部分已配置的风险库查询失败，当前信誉证据不完整。")
    if "WEB_CHALLENGE" in codes:
        recs.append("Web 端在 curl 指纹下触发了 Cloudflare 质询（可能误报，已降权）；可在浏览器实际打开确认。")
    if "API_CHALLENGE" in codes:
        recs.append("API 端点直接触发了 Cloudflare 质询，可能影响自动化调用，建议更换出口。")
    if report.proxy_source.startswith("system/TUN"):
        recs.append("当前未检测到终端代理环境变量；若你没开 TUN 模式，CLI/Agent 进程可能并未走代理。")
    if not recs and report.verdict == "PASS":
        recs.append("当前出口在网络层与已验证风控信号上表现良好；未验证账号权限与实际模型调用。")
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


def fetch_ipv4_info(proxy: str, direct: bool, timeout: float) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "ip": "", "country": "", "region": "", "city": "",
        "org": "", "isp": "", "asn": "", "timezone": "",
        "hosting": None, "proxy": None, "mobile": None,
        "country_trusted": False,
        "errors": [],
        "conflicts": [],
    }
    errors: List[str] = info["errors"]
    conflicts: List[str] = info["conflicts"]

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
        }, errors, conflicts)
    else:
        errors.append(_format_source_error("ipinfo.io", resp))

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
                }, errors, conflicts)
            else:
                errors.append(f"ipwho.is: {_clean_str(dw.get('message')) or 'invalid response'}")
        else:
            errors.append(_format_source_error("ipwho.is", rw))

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
            }, errors, conflicts, source_scheme="http")
        else:
            errors.append(f"ip-api.com: {_clean_str(d2.get('message')) or 'lookup failed'}")
    else:
        errors.append(_format_source_error("ip-api.com", r2))

    if not info["ip"]:
        r3 = http_get("https://api.ipify.org?format=json", proxy, direct, timeout=timeout, ip_version=4)
        if r3.ok and r3.status == 200:
            d3 = _safe_json(r3.body)
            _merge_ipv4_observation(info, "api.ipify.org", {"ip": d3.get("ip")}, errors, conflicts)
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


def _parse_score_0_100(raw_value: Any) -> Tuple[Optional[int], str]:
    """统一校验 0–100 风险分值，区分缺失/非数字/非整数/越界。"""
    if raw_value is None or isinstance(raw_value, bool):
        return None, "API 返回格式异常"
    try:
        num = float(str(raw_value).strip())
    except (TypeError, ValueError):
        return None, "API 返回分值非数字"
    if not math.isfinite(num) or not num.is_integer():
        return None, f"API 返回分值非整数 ({raw_value})"
    score = int(num)
    if score < 0 or score > 100:
        return None, f"API 返回分值超出范围 ({score})"
    return score, ""


def check_abuseipdb(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key or not ip:
        return CheckResult(
            name="AbuseIPDB 滥用库",
            status="skip",
            summary="未配置 ABUSEIPDB_API_KEY（已提供网页补检链接）",
            id="abuseipdb",
            layer="reputation",
        )
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    resp = http_get(
        url, proxy, direct, timeout=timeout,
        headers={"Key": api_key, "Accept": "application/json"},
    )
    if not resp.ok:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status == 429:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary="API 触发限流 (HTTP 429)", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status in (401, 403):
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"API 鉴权失败 (HTTP {resp.status})，请检查 Key", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status != 200:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"API 查询失败 (HTTP {resp.status})", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    data = _safe_json(resp.body).get("data")
    if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
        return CheckResult(name="AbuseIPDB 滥用库", status="unknown", summary="API 返回格式异常", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    score, err = _parse_score_0_100(data.get("abuseConfidenceScore"))
    if score is None:
        return CheckResult(name="AbuseIPDB 滥用库", status="unknown", summary=err, id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation")
    reports = _safe_int(data.get("totalReports"), 0)
    if score >= 50:
        return CheckResult(name="AbuseIPDB 滥用库", status="fail", summary=f"高风险 (置信分 {score}, 举报 {reports} 次)", penalty=25, id="abuseipdb", reason_code="REPUTATION_HIGH_RISK", layer="reputation")
    if score >= 15 or reports >= 5:
        return CheckResult(name="AbuseIPDB 滥用库", status="warn", summary=f"轻中度历史举报 (置信分 {score}, 举报 {reports} 次)", penalty=10, id="abuseipdb", layer="reputation")
    return CheckResult(name="AbuseIPDB 滥用库", status="pass", summary=f"干净 (置信分 {score}, 举报 {reports} 次)", id="abuseipdb", layer="reputation")


def check_ipqs(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("IPQS_API_KEY", "").strip()
    if not api_key or not ip:
        return CheckResult(
            name="IPQualityScore 欺诈分",
            status="skip",
            summary="未配置 IPQS_API_KEY（已提供 Scamalytics 补检链接）",
            id="ipqs",
            layer="reputation",
        )
    url = (
        "https://ipqualityscore.com/api/json/ip/"
        f"{urllib.parse.quote(api_key, safe='')}/{urllib.parse.quote(ip, safe=':')}?strictness=1"
    )
    resp = http_get(url, proxy, direct, timeout=timeout)
    if not resp.ok:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})", id="ipqs", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status == 429:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary="API 触发限流 (HTTP 429)", id="ipqs", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status != 200:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"API 查询失败 (HTTP {resp.status})", id="ipqs", reason_code="DATA_QUALITY", layer="reputation")
    data = _safe_json(resp.body)
    if not data.get("success", False):
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=str(data.get("message", "API 返回失败")), id="ipqs", reason_code="DATA_QUALITY", layer="reputation")
    fraud, err = _parse_score_0_100(data.get("fraud_score"))
    if fraud is None:
        return CheckResult(name="IPQualityScore 欺诈分", status="unknown", summary=err, id="ipqs", reason_code="DATA_QUALITY", layer="reputation")
    flags = [k for k in ("proxy", "vpn", "tor", "recent_abuse") if data.get(k)]
    flag_str = ", ".join(flags) if flags else "无"
    if data.get("recent_abuse") or fraud >= 90:
        return CheckResult(name="IPQualityScore 欺诈分", status="fail", summary=f"高风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=25, id="ipqs", reason_code="REPUTATION_HIGH_RISK", layer="reputation")
    if fraud >= 85:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"偏高风险 (分值 {fraud}/100, 标记: {flag_str})", penalty=12, id="ipqs", layer="reputation")
    if fraud >= 70 or flags:
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=f"中度风险/代理特征 (分值 {fraud}/100, 标记: {flag_str})", penalty=6, id="ipqs", layer="reputation")
    return CheckResult(name="IPQualityScore 欺诈分", status="pass", summary=f"低风险 (分值 {fraud}/100, 标记: {flag_str})", id="ipqs", layer="reputation")


def check_scamalytics(ip: str, proxy: str, direct: bool, timeout: float) -> CheckResult:
    api_key = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
    api_url = os.environ.get("SCAMALYTICS_API_URL", "").strip()
    if not api_key or not api_url or not ip:
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="skip",
            summary="未配置 SCAMALYTICS_API_URL / SCAMALYTICS_API_KEY（已提供网页补检链接）",
            id="scamalytics",
            layer="reputation",
        )
    if not api_url.lower().startswith("https://"):
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 必须使用 https://（拒绝明文传输密钥）",
            id="scamalytics",
            reason_code="DATA_QUALITY",
            layer="reputation",
        )
    if "?" in api_url or "key=" in api_url.lower():
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 请勿包含查询参数（如 ?key=...&ip=...），工具会自动拼接",
            id="scamalytics",
            reason_code="DATA_QUALITY",
            layer="reputation",
        )
    url = (
        f"{api_url}?key={urllib.parse.quote(api_key, safe='')}"
        f"&ip={urllib.parse.quote(ip, safe=':')}"
    )
    resp = http_get(url, proxy, direct, timeout=timeout)
    if not resp.ok:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"网络请求失败 ({resp.error or 'timeout'})", id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status == 429:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary="API 触发限流 (HTTP 429)", id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status in (401, 403):
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"API 鉴权失败 (HTTP {resp.status})，请检查 Key/URL", id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    if resp.status != 200:
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"API 查询失败 (HTTP {resp.status})", id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    raw = _safe_json(resp.body)
    sc = raw.get("scamalytics") if isinstance(raw.get("scamalytics"), dict) else raw
    status_val = str(sc.get("status", "")).lower()
    if status_val == "error":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=str(sc.get("error", "API 返回错误")), id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    raw_score = sc.get("scamalytics_score") if "scamalytics_score" in sc else sc.get("score")
    score, err = _parse_score_0_100(raw_score)
    if score is None:
        return CheckResult(name="Scamalytics 欺诈分", status="unknown", summary=err, id="scamalytics", reason_code="DATA_QUALITY", layer="reputation")
    risk = str(sc.get("scamalytics_risk") or sc.get("risk") or "").lower().strip()
    risk_suffix = f", 风险: {risk}" if risk else ""
    if score >= 75 or risk in ("very high", "very_high"):
        return CheckResult(name="Scamalytics 欺诈分", status="fail", summary=f"高风险 (分值 {score}/100{risk_suffix})", penalty=25, id="scamalytics", reason_code="REPUTATION_HIGH_RISK", layer="reputation")
    if score >= 40 or risk == "high":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"偏高风险 (分值 {score}/100{risk_suffix})", penalty=12, id="scamalytics", layer="reputation")
    if score >= 20 or risk == "medium":
        return CheckResult(name="Scamalytics 欺诈分", status="warn", summary=f"中度风险 (分值 {score}/100{risk_suffix})", penalty=5, id="scamalytics", layer="reputation")
    return CheckResult(name="Scamalytics 欺诈分", status="pass", summary=f"低风险 (分值 {score}/100{risk_suffix})", id="scamalytics", layer="reputation")


def _parse_target_services(raw: Optional[str]) -> Tuple[str, ...]:
    if not raw:
        return ALL_TARGET_SERVICES
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"--services 不能为空，可选: {', '.join(ALL_TARGET_SERVICES)}")
    invalid = [p for p in parts if p not in ALL_TARGET_SERVICES]
    if invalid:
        raise ValueError(
            f"--services 包含不支持的服务: {', '.join(invalid)}（可选: {', '.join(ALL_TARGET_SERVICES)}）"
        )
    return tuple(dict.fromkeys(parts))


def run_all_checks(
    proxy: str,
    proxy_source: str,
    direct: bool,
    timeout: float,
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
) -> Report:
    t0 = time.monotonic()
    report = Report(
        proxy_used=_redact_proxy_url(proxy) if proxy else "none",
        proxy_source=proxy_source,
        schema_version=SCHEMA_VERSION,
        scoring_version=SCORING_VERSION,
    )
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
    conflicts: List[str] = list(v4.get("conflicts") or [])
    source_error_detail = " | ".join(source_errors)
    any_service_reachable = any(
        r.ok and r.status in (200, 301, 302, 303, 307, 308, 400, 401, 404, 405)
        for r in probe_resps.values()
    )

    if not report.ipv4:
        if any_service_reachable:
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="warn",
                summary="IP 查询接口均失败或被限流（但目标 AI 服务可达，代理本身可能正常）",
                details=source_error_detail,
                penalty=0,
                critical=False,
                id="egress_ip",
                reason_code="IPV4_UNAVAILABLE",
                layer="egress",
            ))
        else:
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="fail",
                summary="无法获取 IPv4 出口信息（代理或网络疑似未连通）",
                details=source_error_detail,
                penalty=40,
                critical=True,
                id="egress_ip",
                reason_code="IPV4_UNAVAILABLE",
                layer="egress",
            ))
    elif report.country in RESTRICTED_COUNTRIES:
        if v4.get("country_trusted", True):
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="fail",
                summary=f"{report.ipv4} ({report.country} {report.city}) — 位于 AI 服务常见受限地区",
                details=source_error_detail if conflicts else "",
                penalty=40,
                critical=True,
                id="egress_ip",
                reason_code="COUNTRY_RESTRICTED",
                layer="egress",
            ))
        else:
            checks.append(CheckResult(
                name="出口 IP 与地区",
                status="warn",
                summary=f"{report.ipv4} ({report.country} {report.city}) — 仅明文 HTTP 源报告受限地区（未单独判 FAIL）",
                details=source_error_detail or "明文 HTTP 查询源可信度较低，建议结合 HTTPS 源或浏览器复核",
                penalty=15,
                critical=False,
                id="egress_ip",
                reason_code="COUNTRY_UNVERIFIED_HTTP",
                layer="egress",
            ))
    elif report.country in PREFERRED_COUNTRIES:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="warn" if conflicts else "pass",
            summary=(
                f"{report.ipv4} ({report.country} {report.city}) — 主流支持地区（多源存在冲突）"
                if conflicts
                else f"{report.ipv4} ({report.country} {report.city}) — 主流支持地区"
            ),
            details=source_error_detail if conflicts else "",
            id="egress_ip",
            reason_code="IP_SOURCE_MISMATCH" if conflicts else "",
            layer="egress",
        ))
    else:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="warn",
            summary=f"{report.ipv4} ({report.country or '未知'} {report.city}) — 非主流地区，建议留意平台支持列表",
            details=source_error_detail if conflicts else "",
            penalty=6,
            id="egress_ip",
            reason_code="COUNTRY_UNKNOWN" if not report.country else "COUNTRY_UNLISTED",
            layer="egress",
        ))

    type_map = {
        "isp/residential": ("pass", "ISP / 住宅宽带倾向（较理想）", 0, ""),
        "mobile": ("pass", "移动蜂窝网络倾向（较理想）", 0, ""),
        "hosting": ("warn", "机房 / 云厂商 IP (IDC)（代理属性，非滥用实锤）", 8, "HOSTING_NETWORK"),
        "proxy/vpn": ("warn", "公共库标记为 Proxy / VPN（代理属性，结合滥用库判断）", 12, "PROXY_TAGGED"),
        "unknown": ("unknown", "未能明确识别 IP 类型", 0, "ASN_UNKNOWN"),
    }
    st, desc, pen, rcode = type_map[report.ip_type]
    isp_detail = " | ".join(x for x in (report.asn, report.isp or report.org) if x)
    checks.append(CheckResult(name="IP 类型", status=st, summary=desc, details=isp_detail, penalty=pen, id="ip_type", reason_code=rcode, layer="reputation"))

    ipv6_check = evaluate_ipv6_leak(report.country, report.ipv6, report.ipv6_country)
    checks.append(ipv6_check)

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

    checks_by_id = {c.id: c for c in checks if c.id}

    # v2.0 四维评分与统一策略裁决
    dim_rep, assessment_mode, rep_cov = score_reputation(report.ip_type, checks_by_id)
    dim_svc = score_services(checks_by_id, target_services)
    dim_net = score_network(checks_by_id, target_services)
    dim_con, ipv6_verified = score_consistency(report.ipv4, report.country, conflicts, ipv6_check)

    dimensions: Dict[str, DimensionScore] = {
        "reputation": dim_rep,
        "services": dim_svc,
        "network": dim_net,
        "consistency": dim_con,
    }
    overall_score = compute_weighted_overall_score(dimensions)
    verdict, verdict_label, reason_codes, core_cov = decide_overall_verdict(
        overall_score=overall_score,
        dimensions=dimensions,
        checks=checks,
        assessment_mode=assessment_mode,
        ipv4=report.ipv4,
        country=report.country,
        target_services=target_services,
        conflicts=conflicts,
    )
    services = assess_services(checks_by_id, target_services)

    report.checks = checks
    report.assessment_mode = assessment_mode
    report.dimensions = dimensions
    report.services = services
    report.coverage = CoverageInfo(
        core_passed=core_cov.core_passed,
        core_total=core_cov.core_total,
        ipv6_verified=ipv6_verified,
        reputation_configured=rep_cov.reputation_configured,
        reputation_succeeded=rep_cov.reputation_succeeded,
    )
    report.score = overall_score
    report.verdict = verdict
    report.verdict_label = verdict_label
    report.reason_codes = reason_codes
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
    lines.append(_color(f"=== IP 纯净度与 AI Agent 就绪度体检 (v{report.scoring_version}) ===", "1;36", use_color))
    lines.append(f"代理配置: {report.proxy_used}  [{report.proxy_source}]  |  模式: {report.assessment_mode}")
    if report.ipv4:
        loc = " ".join(x for x in (report.country, report.region, report.city) if x)
        org_info = report.isp or report.org or "未知"
        lines.append(f"当前出口: {report.ipv4}  ({loc})  |  {report.asn or '-'} {org_info}")
        if report.timezone:
            lines.append(f"出口时区: {report.timezone}")
    lines.append("")

    if report.dimensions:
        dim_names = {"reputation": "IP信誉", "services": "服务可达", "network": "网络质量", "consistency": "出口一致"}
        dim_parts = []
        for k in ("reputation", "services", "network", "consistency"):
            d = report.dimensions.get(k)
            if d:
                sc = f"{d.score}" if d.score is not None else "—"
                dim_parts.append(f"{dim_names[k]} {sc} ({d.status})")
        lines.append("四维评分: " + "  |  ".join(dim_parts))
        cov = report.coverage
        lines.append(
            f"检测覆盖: 核心 {cov.core_passed}/{cov.core_total}  |  "
            f"IPv6 {'已验证' if cov.ipv6_verified else '未验证'}  |  "
            f"风险库 {cov.reputation_succeeded}/{cov.reputation_configured}"
        )
        lines.append("")

    badge_map = {
        "pass": _color("[PASS]", "32", use_color),
        "warn": _color("[WARN]", "33", use_color),
        "fail": _color("[FAIL]", "31", use_color),
        "unknown": _color("[UNKN]", "90", use_color),
        "skip": _color("[SKIP]", "90", use_color),
    }
    for c in report.checks:
        pen_str = f" (-{c.penalty})" if c.penalty else ""
        lines.append(f"{badge_map.get(c.status, badge_map['unknown'])} {c.name}: {c.summary}{pen_str}")
        if c.details:
            lines.append(f"       {c.details}")

    lines.append("")
    v_color = {"PASS": "1;32", "WARN": "1;33", "FAIL": "1;31", "UNKNOWN": "1;90"}.get(report.verdict, "1")
    score_str = f"{report.score}/100" if report.score is not None else "N/A"
    lines.append(
        f"综合评分: {_color(score_str, v_color, use_color)}  "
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
        description="快速检测代理 IP 纯净度与 AI Agent (Codex/Claude/Gemini/Antigravity) 就绪度",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--proxy", help="显式指定代理，如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:1080")
    parser.add_argument("--direct", action="store_true", help="忽略代理环境变量，强制直连测试")
    parser.add_argument("--services", help="指定目标服务，逗号分隔: codex,claude,gemini,antigravity")
    parser.add_argument("--timeout", type=float, default=8.0, help="单项请求超时时间(秒)，默认 8")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式结果 (schema_version=2)")
    parser.add_argument("--no-color", action="store_true", help="禁用终端颜色")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout 必须为大于 0 的有限数值")

    try:
        target_services = _parse_target_services(args.services)
    except ValueError as exc:
        parser.error(str(exc))
    proxy, source = detect_proxy(args.proxy, args.direct)
    report = run_all_checks(
        proxy=proxy,
        proxy_source=source,
        direct=args.direct,
        timeout=args.timeout,
        target_services=target_services,
    )

    if args.json:
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_report(report, use_color=use_color))

    if report.verdict in ("PASS", "WARN"):
        return 0
    if report.verdict == "UNKNOWN":
        return 3
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
