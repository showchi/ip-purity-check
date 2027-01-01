#!/usr/bin/env python3
"""
IP Purity & AI Agent Readiness Checker (零依赖 CLI)

面向 Codex / OpenAI、Claude / Anthropic、Gemini、Antigravity 等 AI Agent 服务，
独立评价服务可达性、IP 信誉证据和响应速度，兼容历史报告重算。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, replace
from html.parser import HTMLParser
from http.client import IncompleteRead
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .client_checks import detect_installed_clients, parse_client_checks, verify_clients
from .evidence import (
    IP_SOURCES,
    classify_ip_type,
    clean_str as _clean_str,
    merge_ipv4_observation as _merge_ipv4_observation,
    normalize_country_code as _normalize_country_code,
    parse_valid_ip as _parse_valid_ip,
    safe_int as _safe_int,
    validated_sources,
)
from .models import (
    ALL_SERVICE_ENDPOINT_IDS,
    ALL_TARGET_SERVICES,
    CAPABILITY_ERROR_CODES,
    EXPECTED_API_STATUSES,
    EXPECTED_WEB_STATUSES,
    REPUTATION_CHECK_IDS,
    SCHEMA_VERSION,
    SCORING_VERSION,
    SERVICE_ENDPOINTS_MAP,
    SUPPORTED_RECOMPUTE_SCHEMA_VERSIONS,
    TARGET_PRIMARY_API_IDS,
    TRANSPORT_FAIL_CODES,
    VALID_CHECK_STATUSES,
    WARM_FAILURE_CODES,
    CheckResult,
    CoverageInfo,
    DimensionScore,
    HttpResponse,
    ReadinessReport,
    Report,
    has_endpoint_evidence,
    is_scorable_check,
    service_auxiliary_endpoints,
    target_endpoint_ids as resolve_target_endpoint_ids,
)
from .network_context import parse_spur, read_spur
from .policy import assess_services, decide_overall_verdict
from .readiness import (
    assess_report, egress_observation, ip_type_observation, normalize_checks,
    recommendations as readiness_recommendations,
)
from .risk_cache import (
    SCAMALYTICS_RISK_LEVELS, cached_risk_check, network_fields, risk_result, valid_network_fields,
)
from .system_proxy import (
    PROBE_ROUTES,
    SYSTEM_MACOS_PAC_SOURCE,
    SYSTEM_MACOS_SOURCE,
    SystemProxyConfig,
    failed_at_proxy,
    probe_route,
    read_macos_system_proxy,
    resolve_url_proxy,
    select_system_proxy,
)
from .terminal import format_readiness, proxy_source_label
from .scoring import (
    compute_weighted_overall_score,
    network_speed_tier,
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

_API_URLS = frozenset(p["url"] for p in SERVICE_PROBES if p["kind"] == "api")
_EFFECTIVE_MARK = "\n__CURL_EFFECTIVE__:"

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

def detect_proxy_config(
    explicit_proxy: Optional[str], direct: bool,
) -> Tuple[str, str, Optional[SystemProxyConfig]]:
    """返回 (proxy_url, source_description, system_proxy_config)。

    优先级: --direct > --proxy > 环境变量 > macOS 系统代理 > 默认网络/TUN。
    """
    if direct:
        return "", "direct (--direct)", None
    if explicit_proxy:
        return explicit_proxy.strip(), "cli (--proxy)", None
    for env_key in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val, f"env ({env_key})", None
    sys_cfg = read_macos_system_proxy()
    if sys_cfg.has_fixed_proxy or sys_cfg.pac_enabled:
        proxy, source = select_system_proxy(sys_cfg)
        return proxy, source, sys_cfg
    return "", "system/TUN (未检测到代理环境变量)", None


def detect_proxy(explicit_proxy: Optional[str], direct: bool) -> Tuple[str, str]:
    """返回 (proxy_url, source_description)"""
    proxy, source, _ = detect_proxy_config(explicit_proxy, direct)
    return proxy, source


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


def classify_transport_error(
    error: str,
    status: int = 0,
    curl_rc: Optional[int] = None,
) -> str:
    """按优先级归一化底层传输错误：HTTP 状态码 -> 结构化返回码 -> 精确错误文本。"""
    if status == 407:
        return "PROXY_AUTH_REQUIRED"
    low = (error or "").lower()
    tunnel = re.search(r"\btunnel connection failed:\s*(\d+)\b", low)
    # urllib 的 CONNECT 异常可能没有标准原因短语，明确的状态码优先于文本。
    if tunnel and tunnel.group(1) == "407":
        return "PROXY_AUTH_REQUIRED"
    if not tunnel and (
        re.search(r"connect tunnel failed,\s*response\s*407\b", low)
        or re.search(r"proxy.*response\s*407\b", low)
        or "proxy authentication" in low or "proxy auth required" in low
    ):
        return "PROXY_AUTH_REQUIRED"
    if curl_rc == 28:
        return "CONNECT_TIMEOUT"
    if curl_rc in (5, 6):
        return "DNS_FAILURE"
    if curl_rc in (35, 51, 58, 60, 77, 83, 90):
        return "TLS_FAILURE"
    if curl_rc == 7:
        return "CONNECT_REFUSED"
    if curl_rc in (52, 55, 56) or "reset by peer" in low or "connection reset" in low or "empty reply" in low:
        return "CONNECTION_RESET"
    if "标准库不支持 socks" in low or "unsupported proxy" in low or ("socks" in low and "不支持" in low):
        return "PROXY_UNSUPPORTED"
    if "无 curl" in low or "curl unavailable" in low or "curl_cffi unavailable" in low:
        return "CLIENT_UNAVAILABLE"
    if "timed out" in low or "timeout" in low:
        return "CONNECT_TIMEOUT"
    if "could not resolve" in low or "name or service not known" in low or "nodename nor servname" in low:
        return "DNS_FAILURE"
    if "ssl" in low or "tls" in low or "certificate" in low or "handshake" in low:
        return "TLS_FAILURE"
    if "connection refused" in low or "could not connect" in low or "failed to connect" in low:
        return "CONNECT_REFUSED"
    return "PROBE_ERROR"


def _parse_curl_seconds_ms(raw: str) -> Optional[int]:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    return int(round(val * 1000))


def _split_curl_response(payload: str) -> Tuple[Dict[str, str], str]:
    """只看最终跳转的响应头和正文。兼容 curl 输出与 subprocess 的换行规范化。"""
    last = re.split(r"\r?\n\r?\n(?=HTTP/)", payload)[-1]
    parts = re.split(r"\r?\n\r?\n", last, maxsplit=1)
    return (_parse_headers(parts[0]), parts[1]) if len(parts) == 2 else ({}, payload)


def _unexpected_api_origin(url: str, effective: str) -> bool:
    if url not in _API_URLS:
        return False
    try:
        target = urllib.parse.urlsplit(effective)
        return (target.scheme != "https" or target.username is not None
                or target.port not in (None, 443)
                or (target.hostname or "").rstrip(".") != urllib.parse.urlsplit(url).hostname)
    except ValueError:
        return True


def _strip_effective_url(url: str, payload: str) -> Tuple[str, bool]:
    if url not in _API_URLS:
        return payload, False
    content, marker, final = payload.rpartition(_EFFECTIVE_MARK)
    if not marker:
        # 兼容旧版传输记录，没有最终地址时不能信任跨域跳转。
        return payload, bool(re.search(r"(?im)^HTTP/\S+\s+3\d\d\b", payload))
    return content, _unexpected_api_origin(url, final)


def _http_via_curl(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
    headers: Optional[Dict[str, str]] = None,
    warm_probe: bool = False,
) -> HttpResponse:
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return HttpResponse(ok=False, error="curl not found")

    cold_timeout = max(0.1, float(timeout))
    warm_timeout = min(cold_timeout, 4.0)
    is_https = url.lower().startswith("https://")
    cold_meta_fmt = (
        "\n__CURL_META__:%{http_code}:%{time_total}:%{time_connect}:"
        "%{time_appconnect}:%{time_starttransfer}:%{num_connects}:%{exitcode}"
    )
    if url in _API_URLS:
        cold_meta_fmt = _EFFECTIVE_MARK + "%{url_effective}" + cold_meta_fmt
    if warm_probe:
        # 两个响应可包含任意文本，使用本次请求专属分界，避免把第二个响应当成冷连正文。
        boundary = f"\n__CURL_WARM_RESPONSE_{secrets.token_hex(16)}__\n"
        cold_meta_fmt += boundary

    cmd: List[str] = [
        curl_bin,
        "-q",
        "-sS",
        "--max-time", f"{cold_timeout:.2f}",
        "-A", USER_AGENT,
        "-w", cold_meta_fmt,
    ]
    # 第三方凭据头不能跨重定向发送。
    if not headers:
        cmd.append("-L")
    if warm_probe:
        cmd.append("--fail-early")
    if is_https:
        cmd.extend(["--proto-redir", "=https"])
    if include_headers:
        cmd.append("-i")
    if ip_version == 4:
        cmd.append("-4")
    elif ip_version == 6:
        cmd.append("-6")
    if direct:
        cmd.extend(["--noproxy", "*"])

    # 统一使用 -K - 从 stdin 传递 URL、代理与请求头，避免任何密钥或账密出现在 ps / /proc 中
    header_lines = [
        f'header = "{_escape_curl_config_value(k)}: {_escape_curl_config_value(v)}"'
        for k, v in (headers or {}).items()
    ]
    config_lines = list(header_lines)
    if not direct and proxy:
        config_lines.append(f'proxy = "{_escape_curl_config_value(proxy)}"')
    config_lines.append(f'url = "{_escape_curl_config_value(url)}"')

    if warm_probe:
        # 同一进程发起第二次请求，检查连接是否复用，并用同一规则识别质询和地区拒绝。
        config_lines.extend([
            "next",
            "silent",
            "show-error",
            f'max-time = "{warm_timeout:.2f}"',
            f'user-agent = "{_escape_curl_config_value(USER_AGENT)}"',
        ])
        if not headers:
            config_lines.append("location")
        if is_https:
            config_lines.append('proto-redir = "=https"')
        if ip_version == 4:
            config_lines.append("ipv4")
        elif ip_version == 6:
            config_lines.append("ipv6")
        if direct:
            config_lines.append('noproxy = "*"')
        elif proxy:
            config_lines.append(f'proxy = "{_escape_curl_config_value(proxy)}"')
        config_lines.extend(header_lines)
        config_lines.append("include")
        effective = r"\n__CURL_EFFECTIVE__:%{url_effective}" if url in _API_URLS else ""
        config_lines.append(
            'write-out = "' + effective + '\\n__CURL_WARM_META__:%{http_code}:%{time_total}:'
            '%{time_starttransfer}:%{num_connects}:%{exitcode}"'
        )
        config_lines.append(f'url = "{_escape_curl_config_value(url)}"')

    stdin_config = "\n".join(config_lines) + "\n"
    cmd.extend(["-K", "-"])

    proc_timeout = cold_timeout + (warm_timeout if warm_probe else 0.0) + 2.0
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_config,
            capture_output=True,
            text=True,
            timeout=proc_timeout,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return HttpResponse(ok=False, latency_ms=int((time.monotonic() - start) * 1000), error="timeout", error_type="CONNECT_TIMEOUT", client_mode="curl")
    except OSError as exc:
        err = str(exc)
        return HttpResponse(ok=False, latency_ms=int((time.monotonic() - start) * 1000), error=err, error_type=classify_transport_error(err), client_mode="curl")

    elapsed_ms = int(round((time.monotonic() - start) * 1000))
    output = proc.stdout or ""
    warm_latency_ms: Optional[int] = None
    warm_ttfb_ms: Optional[int] = None
    connection_reused: Optional[bool] = None
    warm_http_status: Optional[int] = None
    warm_exit_code: Optional[int] = None
    has_warm_meta = False
    warm_marker = "\n__CURL_WARM_META__:"
    if warm_probe and warm_marker in output:
        head_out, warm_meta = output.rsplit(warm_marker, 1)
        wparts = warm_meta.strip().split(":")
        # 格式: http_code:time_total:time_starttransfer:num_connects:exitcode
        if len(wparts) >= 4 and wparts[0].isdigit():
            has_warm_meta = True
            output = head_out
            warm_http_status = int(wparts[0])
            warm_exit_code = int(wparts[4]) if len(wparts) >= 5 and wparts[4].isdigit() else proc.returncode
            if warm_exit_code == 0 and warm_http_status > 0:
                warm_latency_ms = _parse_curl_seconds_ms(wparts[1])
                warm_ttfb_ms = _parse_curl_seconds_ms(wparts[2])
                if warm_ttfb_ms is not None and warm_latency_ms is not None:
                    warm_ttfb_ms = min(warm_ttfb_ms, warm_latency_ms)
                if wparts[3].isdigit():
                    connection_reused = (int(wparts[3]) == 0)

    warm_response = None
    if warm_probe and boundary in output:
        output, warm_payload = output.split(boundary, 1)
        if warm_exit_code == 0 and warm_http_status:
            warm_payload, warm_mismatch = _strip_effective_url(url, warm_payload)
            warm_headers, warm_body = _split_curl_response(warm_payload)
            warm_response = HttpResponse(True, warm_http_status, headers=warm_headers, body=warm_body,
                                         latency_ms=warm_latency_ms or 0, client_mode="curl",
                                         unexpected_origin=warm_mismatch)

    marker = "\n__CURL_META__:"
    status = 0
    connect_ms: Optional[int] = None
    tls_ms: Optional[int] = None
    ttfb_ms: Optional[int] = None
    cold_exitcode: Optional[int] = None
    if marker in output:
        payload, meta = output.rsplit(marker, 1)
        parts = meta.strip().split(":")
        if parts and parts[0].isdigit():
            status = int(parts[0])
        if len(parts) >= 2:
            try:
                elapsed_ms = max(0, int(round(float(parts[1]) * 1000)))
            except ValueError:
                pass
        if len(parts) >= 5:
            try:
                t_conn = float(parts[2])
                t_app = float(parts[3])
                t_ttfb = float(parts[4])
                if t_conn > 0:
                    connect_ms = int(round(t_conn * 1000))
                if t_app > 0 and t_app >= t_conn:
                    tls_ms = max(0, int(round((t_app - t_conn) * 1000)))
                if t_ttfb > 0:
                    ttfb_ms = min(int(round(t_ttfb * 1000)), elapsed_ms)
            except ValueError:
                pass
        if len(parts) >= 7 and parts[6].isdigit():
            cold_exitcode = int(parts[6])
        elif has_warm_meta and status > 0:
            # --fail-early 生效且已执行到第二次请求，说明旧版 curl 下第一次冷请求已成功完成
            cold_exitcode = 0
    else:
        payload = output

    # I02: 先解析可获得的最终响应头与正文，再结合冷请求 exitcode 判断，避免中途异常或热请求超时丢失已取得的冷探测证据
    payload, unexpected_origin = _strip_effective_url(url, payload)
    resp_headers, body = _split_curl_response(payload) if include_headers else ({}, payload)

    effective_rc = cold_exitcode if cold_exitcode is not None else proc.returncode
    if effective_rc != 0:
        err = (proc.stderr or "").strip() or f"curl exit {effective_rc}"
        return HttpResponse(
            ok=False,
            status=status,
            headers=resp_headers,
            body=body,
            latency_ms=elapsed_ms,
            error=err,
            error_type=classify_transport_error(err, status=status, curl_rc=effective_rc),
            unexpected_origin=unexpected_origin,
            client_mode="curl",
            connect_ms=connect_ms,
            tls_ms=tls_ms,
            ttfb_ms=ttfb_ms,
        )

    return HttpResponse(
        ok=True,
        status=status,
        headers=resp_headers,
        body=body,
        latency_ms=elapsed_ms,
        client_mode="curl",
        connect_ms=connect_ms,
        tls_ms=tls_ms,
        ttfb_ms=ttfb_ms,
        warm_latency_ms=warm_latency_ms,
        warm_ttfb_ms=warm_ttfb_ms,
        connection_reused=connection_reused,
        warm_http_status=warm_http_status,
        warm_exit_code=warm_exit_code,
        warm_response=warm_response,
        unexpected_origin=unexpected_origin,
    )


class _HTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止可信查询源在跳转链中降级。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.has_header("Key") or req.has_header("Token"):
            return None
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_via_urllib(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float,
    headers: Optional[Dict[str, str]] = None,
) -> HttpResponse:
    handlers: List[Any] = []
    require_https = url.lower().startswith("https://")
    if require_https:
        handlers.append(_HTTPSRedirectHandler())
    if direct:
        handlers.append(urllib.request.ProxyHandler({}))
    elif proxy:
        if proxy.lower().startswith("socks"):
            return HttpResponse(
                ok=False,
                error="标准库不支持 SOCKS 代理，请确保系统已安装 curl",
                error_type="PROXY_UNSUPPORTED",
                client_mode="urllib",
            )
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    opener = urllib.request.build_opener(*handlers)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    start = time.monotonic()
    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as http_error:
            # HTTPError 也是可读的响应，和 2xx 共用中断处理。
            resp = http_error
        with resp:
            # HTTPHandler 在跟随跳转后设置 url；底层 HTTPResponse 本身可能只有状态和响应头。
            final_url = getattr(resp, "url", url)
            if require_https and urllib.parse.urlsplit(final_url).scheme.lower() != "https":
                return HttpResponse(ok=False, error="HTTPS 请求发生协议降级", error_type="PROBE_ERROR",
                                    client_mode="urllib")
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
            if isinstance(resp, urllib.error.HTTPError) and 300 <= status < 400:
                return HttpResponse(ok=False, status=status, headers=resp_headers,
                                    latency_ms=int((time.monotonic() - start) * 1000),
                                    error="重定向未完成", error_type="PROBE_ERROR", client_mode="urllib")
            error = ""
            try:
                raw = resp.read()
            except Exception as exc:
                raw = exc.partial if isinstance(exc, IncompleteRead) else b""
                error = "响应正文读取中断"
            return HttpResponse(
                ok=not error,
                status=status,
                headers=resp_headers,
                body=raw.decode("utf-8", errors="replace"),
                unexpected_origin=_unexpected_api_origin(url, final_url),
                error=error,
                error_type="PROBE_ERROR" if error else "",
                latency_ms=int((time.monotonic() - start) * 1000),
                client_mode="urllib",
            )
    except Exception as exc:
        err = str(exc)
        return HttpResponse(
            ok=False,
            status=0,
            latency_ms=int((time.monotonic() - start) * 1000),
            error=err,
            error_type=classify_transport_error(err),
            client_mode="urllib",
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
        return HttpResponse(ok=False, error=f"curl_cffi unavailable: {exc}", error_type="CLIENT_UNAVAILABLE", client_mode="browser-tls")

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
            unexpected_origin=_unexpected_api_origin(url, str(getattr(resp, "url", url))),
            latency_ms=int((time.monotonic() - start) * 1000),
            client_mode="browser-tls",
        )
    except Exception as exc:
        err = str(exc)
        return HttpResponse(
            ok=False,
            status=0,
            latency_ms=int((time.monotonic() - start) * 1000),
            error=err,
            error_type=classify_transport_error(err),
            client_mode="browser-tls",
        )


def _safe_transport_code(response: HttpResponse) -> str:
    """原始错误可能包含带凭据的代理地址、请求 URL 或 API Key。"""
    code = response.error_type or classify_transport_error(response.error, status=response.status)
    if code in TRANSPORT_FAIL_CODES or code in CAPABILITY_ERROR_CODES or code == "PROXY_AUTH_REQUIRED":
        return code
    return "PROBE_ERROR"


def http_get(
    url: str,
    proxy: str,
    direct: bool,
    timeout: float = 8.0,
    ip_version: Optional[int] = None,
    include_headers: bool = False,
    prefer_browser_tls: bool = False,
    headers: Optional[Dict[str, str]] = None,
    warm_probe: bool = False,
) -> HttpResponse:
    if prefer_browser_tls and ip_version != 6 and has_browser_tls_client():
        response = _http_via_curl_cffi(
            url, proxy, direct, timeout,
            ip_version=ip_version, include_headers=include_headers, headers=headers,
        )
    elif shutil.which("curl"):
        response = _http_via_curl(
            url, proxy, direct, timeout,
            ip_version=ip_version, include_headers=include_headers, headers=headers,
            warm_probe=warm_probe,
        )
    elif ip_version == 6:
        return HttpResponse(ok=False, error="无 curl，跳过 IPv6 专项探测", error_type="CLIENT_UNAVAILABLE")
    else:
        response = _http_via_urllib(url, proxy, direct, timeout, headers=headers)
    if response.error and proxy and ("@" in proxy or _redact_proxy_url(proxy) == "***"):
        code = _safe_transport_code(response)
        return replace(response, error=code, error_type=code)
    return response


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
    ctype = (resp.headers.get("content-type") or "").lower()
    body = (resp.body or "").strip()
    if "json" in ctype or (body and body[0] in "{["):
        # X01: JSON API 错误/维护提示不得因弱关键词误判为 Cloudflare HTML 质询
        return False
    body_low = body[:6000].lower()
    if resp.status in (403, 503) and (
        "just a moment" in body_low
        or "cf-browser-verification" in body_low
        or "challenge-platform" in body_low
        or "enable javascript and cookies to continue" in body_low
        or "attention required! | cloudflare" in body_low
    ):
        return True
    return False


_REGION_BLOCK_CODES = frozenset((
    "unsupported_country",
    "country_not_supported",
    "unsupported_country_region_territory",
))


def _is_region_denial_text(text: str) -> bool:
    text = text.lower()
    if re.search(r"\b(?:country\s+is\s+not\s+supported|not\s+available\s+in\s+your\s+country)\b", text):
        return True
    # 只接受独立错误码、明确的错误字段或肯定标记，避免从其他标识符和否定值推断拒绝。
    for line in text.splitlines():
        match = re.fullmatch(
            r'(?:http\s+[45]\d\d\s*:\s*)?'
            r'(?:(?:error(?:[ _-]?code)?|code|type)\s*[:=]\s*)?'
            r'["\']?(\w+)["\']?(?:\s*[:=]\s*(?:true|1|yes))?'
            r'(?:\s+\((?:country|region|access) (?:blocked|denied|restricted)\))?[.!]?',
            line.strip(),
        )
        if match and match[1] in _REGION_BLOCK_CODES:
            return True
    return False


def _json_has_unsupported_country(obj: Any, max_depth: int = 16, max_nodes: int = 1024,
                                  *, codes_only: bool = False) -> Optional[bool]:
    """True 表示地区拒绝，False 表示未命中，None 表示未能完整检查。"""
    # 根对象和错误详情可以提供拒绝证据。其他容器仍计入解析预算，
    # 但示例、翻译等子树不能通过同名的 error/code 字段重新获得判定权。
    error_fields = ("error", "errors")
    detail_fields = ("cause", "causes", "innererror", "inner_error", "extensions")
    envelopes = ("response", "data", "result", "payload", "body")

    def child_context(context, field):
        if context is None:
            return None
        if field in error_fields or (context != "envelope" and field in ("detail", "details")):
            return "error"
        if context == "error" and field in detail_fields:
            return "error"
        # 包装对象中仅接受显式错误，不将普通业务数据的 code/message 当作拒绝。
        return "envelope" if field in envelopes else None

    def children(value, context):
        if isinstance(value, list):
            for item in value:
                if isinstance(item, (dict, list)) or (context == "error" and isinstance(item, str)):
                    yield item, context
        elif isinstance(value, dict):
            # 优先进入 error，其余容器按固定顺序检查，避免 JSON 键序影响预算分配。
            for key in sorted(value, key=lambda k: (k.lower() not in error_fields, k)):
                item = value[key]
                if isinstance(item, (dict, list)):
                    yield item, child_context(context, key.lower())

    stack = [iter([(obj, "root")])]
    visited = 0
    truncated = False
    while stack:
        node = next(stack[-1], None)
        if node is None:
            stack.pop()
            continue
        if visited >= max_nodes:
            return None
        visited += 1
        current, context = node
        if isinstance(current, str):
            if context == "error" and not codes_only and _is_region_denial_text(current):
                return True
            continue
        if context is not None and isinstance(current, dict):
            for key, value in current.items():
                if not isinstance(value, str):
                    continue
                field = key.lower()
                if context == "envelope" and field not in error_fields:
                    continue
                if field in ("code", "error_code", "type", "error") and value.strip().lower() in _REGION_BLOCK_CODES:
                    return True
                if not codes_only and field in ("message", "detail", "reason", "error"):
                    if _is_region_denial_text(value):
                        return True
        pending = children(current, context)
        if len(stack) <= max_depth:
            stack.append(pending)
        elif next(pending, None) is not None:
            truncated = True
    return None if truncated else False


def _web_error_fields(value: Any) -> Dict[str, Any]:
    """只深入 Web 根对象的错误字段，忽略翻译表、脚本配置等无关容器。"""
    if not isinstance(value, dict):
        return {}
    return {
        key: item for key, item in value.items()
        if isinstance(item, str) or key.lower() in ("error", "errors")
    }


def _web_country_block(parsed: Any, *, codes_only: bool = False) -> Optional[bool]:
    if isinstance(parsed, list):
        parsed = [_web_error_fields(item) for item in parsed]
    else:
        parsed = _web_error_fields(parsed)
    return _json_has_unsupported_country(parsed, codes_only=codes_only)


def _recover_json_prefix(body: str) -> Any:
    """在有限前缀内读取完整键值，先前已收到的证据不因末尾字段截断而丢失。"""
    prefix = body[:65536].strip()
    if not prefix.startswith(("{", "[")):
        return None
    decoder = json.JSONDecoder()
    remaining = 1024

    def skip_space(pos: int) -> int:
        while pos < len(prefix) and prefix[pos] in " \t\r\n":
            pos += 1
        return pos

    def skip_deep_container(pos: int) -> int:
        # 解码器达到递归上限时只跳过已闭合容器，保留后续同级错误字段。
        closing = []
        while pos < len(prefix):
            char = prefix[pos]
            if char == '"':
                try:
                    _, pos = decoder.raw_decode(prefix, pos)
                except ValueError:
                    break
                continue
            if char in "{[":
                closing.append("}" if char == "{" else "]")
            elif char in "}]":
                if not closing or char != closing.pop():
                    break
                if not closing:
                    return pos + 1
            pos += 1
        return len(prefix)

    def read_container(pos: int, depth: int) -> Any:
        nonlocal remaining
        is_object = prefix[pos] == "{"
        result = {} if is_object else []
        pos = skip_space(pos + 1)
        while pos < len(prefix) and remaining > 0:
            remaining -= 1
            if is_object:
                if prefix[pos] != '"':
                    break
                try:
                    key, pos = decoder.raw_decode(prefix, pos)
                except ValueError:
                    break
                pos = skip_space(pos)
                if not prefix.startswith(":", pos):
                    break
                pos = skip_space(pos + 1)
            if pos >= len(prefix):
                break
            try:
                value, pos = decoder.raw_decode(prefix, pos)
            except RecursionError:
                # 保留当前对象中深层元数据前后的完整错误字段。
                value = read_container(pos, depth + 1) if depth < 16 else None
                pos = skip_deep_container(pos)
            except ValueError:
                # 只有最后一个未闭合的容器需要继续读取，绝不补全截断的字符串。
                if depth >= 16 or prefix[pos] not in "{[":
                    break
                value = read_container(pos, depth + 1)
                pos = len(prefix)
            if is_object:
                result[key] = value
            else:
                result.append(value)
            pos = skip_space(pos)
            if not prefix.startswith(",", pos):
                break
            pos = skip_space(pos + 1)
        return result

    return read_container(0, 0)


def _partial_web_country_block(body: str) -> bool:
    return _web_country_block(_recover_json_prefix(body)) is True


class _RegionHTMLText(HTMLParser):
    """仅收集静态正文，不执行脚本或加载页面资源。"""

    _BLOCKS = {"p", "div", "li", "section", "h1", "h2", "h3", "h4", "h5", "h6", "tr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self.hidden: List[str] = []

    def handle_starttag(self, tag, attrs):
        if not self.hidden and (tag == "br" or tag in self._BLOCKS):
            self.parts.append("\n")
        if tag in ("area", "base", "br", "col", "embed", "hr", "img", "input",
                   "link", "meta", "param", "source", "track", "wbr"):
            return
        attributes = dict(attrs)
        # HTML 允许省略 </head>，仅屏蔽具体的非正文元素。
        if (tag in ("script", "style", "template", "title", "noscript")
                or "hidden" in attributes
                or re.search(r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\b",
                             attributes.get("style") or "", re.IGNORECASE)
                or (self.hidden and tag == self.hidden[-1])):
            self.hidden.append(tag)

    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()
        if not self.hidden and tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _text_has_unsupported_country(resp: HttpResponse, body: str) -> bool:
    text = body[:65536]
    media_type = resp.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type in ("text/html", "application/xhtml+xml") or re.search(r"<[a-zA-Z!]", text):
        parser = _RegionHTMLText()
        try:
            parser.feed(text)
        except (AssertionError, ValueError):
            # 畸形标签不能作为地区拒绝证据，也不回退到源码全文搜索。
            return False
        text = "".join(parser.parts)

    return _is_region_denial_text(text)


def _has_unsupported_country(resp: HttpResponse, *, structured_only: bool = False) -> Optional[bool]:
    """完整错误字段确认拒绝，未能完整检查的 JSON 返回 None。"""
    # 限流或服务故障时，只有完整 JSON 中明确的结构化错误码可优先于状态码。
    codes_only = resp.status == 429 or 500 <= resp.status <= 599
    body = (resp.body or "").strip().removeprefix("\ufeff").lstrip()
    if not body:
        return False
    if not body.startswith(("{", "[")):
        return False if structured_only or codes_only else _text_has_unsupported_country(resp, body)

    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError) as exc:
        if codes_only:
            return False
        if structured_only:
            return True if _partial_web_country_block(body) else None
        if isinstance(exc, RecursionError) and "{" not in body:
            return False
        # 截断 JSON 不能按全文搜索，字段名、未闭合字符串都不是拒绝证据。
        recovered = _recover_json_prefix(body)
        return True if _json_has_unsupported_country(recovered) else None

    if isinstance(parsed, list) and "{" not in body:
        return False
    if structured_only:
        return _web_country_block(parsed, codes_only=codes_only)
    return _json_has_unsupported_country(parsed, codes_only=codes_only)


def _normalize_auxiliary_detector(check: CheckResult) -> CheckResult:
    """旧版 Daily 解析失败记录为 unknown。仅修正参与评估的副本，保留原始证据。"""
    if (check.status == "unknown" and check.layer == "detector"
            and check.effective_reason_code == "PROBE_ERROR"
            and any(check.id == eid for svc_id in ALL_TARGET_SERVICES for eid, _ in service_auxiliary_endpoints(svc_id))):
        return replace(check, status="warn", penalty=4)
    return check


def _build_probe_timing(resp: HttpResponse) -> Optional[Dict[str, Any]]:
    """从 HttpResponse 构造结构化分阶段计时；无分阶段观测时返回 None。"""
    if (
        resp.connect_ms is None
        and resp.tls_ms is None
        and resp.ttfb_ms is None
        and resp.warm_latency_ms is None
        and resp.warm_ttfb_ms is None
        and resp.warm_http_status is None
        and resp.warm_exit_code is None
    ):
        return None
    timing: Dict[str, Any] = {}
    if resp.connect_ms is not None and resp.connect_ms >= 0:
        timing["connect_ms"] = resp.connect_ms
    if resp.tls_ms is not None and resp.tls_ms >= 0:
        timing["tls_ms"] = resp.tls_ms
    if resp.ttfb_ms is not None and resp.ttfb_ms >= 0:
        timing["ttfb_ms"] = resp.ttfb_ms
    if resp.latency_ms >= 0:
        timing["total_ms"] = resp.latency_ms
    if resp.warm_ttfb_ms is not None and resp.warm_ttfb_ms >= 0:
        timing["warm_ttfb_ms"] = resp.warm_ttfb_ms
    if resp.warm_latency_ms is not None and resp.warm_latency_ms >= 0:
        timing["warm_ms"] = resp.warm_latency_ms
    if resp.connection_reused is not None:
        timing["reused"] = resp.connection_reused
    for key, value in (("warm_http_status", resp.warm_http_status), ("warm_exit_code", resp.warm_exit_code)):
        if value is not None:
            if _valid_observation_number(key, value):
                timing[key] = value
            else:
                timing["warm_reason_code"] = "PROBE_ERROR"
    return timing or None


def _format_timing_line(timing: Optional[Dict[str, Any]]) -> str:
    if not timing:
        return ""
    parts: List[str] = []
    if timing.get("connect_ms") is not None:
        parts.append(f"TCP {timing['connect_ms']}ms")
    if timing.get("tls_ms") is not None:
        parts.append(f"TLS {timing['tls_ms']}ms")
    if timing.get("ttfb_ms") is not None:
        parts.append(f"TTFB {timing['ttfb_ms']}ms")
    if timing.get("reused") is True:
        warm_val = timing.get("warm_ttfb_ms")
        if warm_val is None:
            warm_val = timing.get("warm_ms")
        if warm_val is not None:
            parts.append(f"热连 {warm_val}ms")
    return " · ".join(parts)


def evaluate_service_probe(
    probe: Dict[str, str],
    resp: HttpResponse,
    client_mode: str = "curl",
    *,
    schema_version: int = SCHEMA_VERSION,
) -> CheckResult:
    result = _evaluate_service_probe_core(probe, resp, client_mode, schema_version)
    timing = _build_probe_timing(resp)
    if timing is not None:
        if schema_version == 3 and resp.warm_response is not None:
            warm = _evaluate_service_probe_core(probe, resp.warm_response, client_mode, schema_version)
            if warm.reason_code in WARM_FAILURE_CODES:
                timing["warm_reason_code"] = warm.reason_code
        result.timing = timing
    return result


def _unexpected_api_content(resp: HttpResponse) -> bool:
    """保护业务接口及 HTTP 200 探测。网关根路径预期的 404 可以是 HTML。"""
    if resp.status == 404:
        return False
    media = resp.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media in ("text/html", "application/xhtml+xml"):
        return True
    start = (resp.body or "").lstrip().removeprefix("\ufeff").lstrip()
    # 401/405 可能只有一行带格式的错误说明，仍接受预期状态；完整页面或登录表单除外。
    if re.match(r"(?is)^(?:<!--.*?-->\s*)*<\s*(?:!doctype\s+html|html|head|body|form|title|script)\b", start[:4096]):
        return True
    if resp.status != 200:
        return False
    # JSON 容器已由地区错误检查解析，残缺 JSON 另记为不可判定。
    if start:
        return not start.startswith(("{", "["))
    return bool(media) and media != "application/json" and not media.endswith("+json")


def _evaluate_service_probe_core(
    probe: Dict[str, str],
    resp: HttpResponse,
    client_mode: str,
    schema_version: int,
) -> CheckResult:
    name = probe["name"]
    kind = probe["kind"]
    probe_id = probe["id"]
    effective_mode = resp.client_mode or client_mode

    def unexpected_api(issue: str) -> CheckResult:
        message = "最终响应来源不符" if issue == "origin" else "返回网页或非预期内容"
        return _normalize_auxiliary_detector(CheckResult(
            name=f"服务: {name}", id=probe_id, status="unknown", layer="detector",
            summary=f"响应异常，{message}，待确认", reason_code="PROBE_ERROR",
            latency_ms=resp.latency_ms, client_mode=effective_mode,
            meta={"http_status": resp.status, "response_issue": issue},
        ))

    if (resp.ok or resp.status) and not 100 <= resp.status <= 599:
        return _normalize_auxiliary_detector(CheckResult(
            name=f"服务: {name}", id=probe_id, status="unknown", layer="detector",
            summary="无有效 HTTP 状态，无法验证", reason_code="PROBE_ERROR",
            client_mode=effective_mode, meta={"invalid_response": True},
        ))
    if schema_version == 3 and kind == "api" and resp.status and resp.unexpected_origin:
        return unexpected_api("origin")
    if resp.status == 407:
        return CheckResult(
            name=f"服务: {name}",
            status="warn",
            summary=f"HTTP 407 代理需要认证 ({resp.latency_ms}ms)",
            details="请检查代理用户名/密码配置",
            penalty=6,
            id=probe_id,
            reason_code="PROXY_AUTH_REQUIRED",
            latency_ms=resp.latency_ms,
            layer="L1",
            client_mode=effective_mode,
            meta={"http_status": 407},
        )

    country_block = _has_unsupported_country(resp, structured_only=kind == "web") if resp.status > 0 else False
    if not resp.ok:
        err_type = resp.error_type or classify_transport_error(resp.error, status=resp.status)
        # 优先保留 HTTP 证据。解析超限交给下方按端点类型处理。
        use_http_evidence = resp.status > 0 and (
            resp.status in (403, 451, 429)
            or (500 <= resp.status <= 599)
            or detect_cloudflare_challenge(resp)
            or country_block is not False
        )
        if not use_http_evidence:
            if resp.status > 0 and err_type in ("CONNECT_TIMEOUT", "PROBE_ERROR", "CONNECTION_RESET"):
                return CheckResult(
                    name=f"服务: {name}",
                    status="warn",
                    summary=f"已收到 HTTP {resp.status} 但响应未完成 ({resp.error or 'timeout'})",
                    details="服务器已返回 HTTP 状态码，传输中断不代表出口未连通",
                    penalty=4,
                    critical=False,
                    id=probe_id,
                    reason_code="PROBE_ERROR",
                    latency_ms=resp.latency_ms,
                    layer="L1",
                    client_mode=effective_mode,
                    meta={"http_status": resp.status, "partial_response": True, "error": resp.error or "timeout"},
                )
            if err_type == "PROXY_AUTH_REQUIRED":
                return CheckResult(
                    name=f"服务: {name}",
                    status="warn",
                    summary=f"代理需要认证 ({resp.error or 'HTTP 407'})",
                    details="请检查代理用户名/密码配置",
                    penalty=6,
                    critical=False,
                    id=probe_id,
                    reason_code="PROXY_AUTH_REQUIRED",
                    latency_ms=resp.latency_ms,
                    layer="L1",
                    client_mode=effective_mode,
                    meta={"error": resp.error or "HTTP 407"},
                )
            if err_type in CAPABILITY_ERROR_CODES or (schema_version == 3 and err_type == "PROBE_ERROR"):
                return CheckResult(
                    name=f"服务: {name}",
                    status="unknown",
                    summary=f"探测能力受限，无法验证 ({resp.error or err_type})",
                    penalty=0,
                    critical=False,
                    id=probe_id,
                    reason_code=err_type,
                    latency_ms=resp.latency_ms,
                    layer="detector" if err_type == "PROBE_ERROR" else "L1",
                    client_mode=effective_mode,
                    meta={"error": resp.error or err_type},
                )
            reason_code = (
                ("API_TIMEOUT" if kind == "api" else "WEB_TIMEOUT")
                if err_type == "CONNECT_TIMEOUT"
                else err_type
            )
            return CheckResult(
                name=f"服务: {name}",
                status="fail",
                summary=f"连接失败 ({resp.error or 'timeout'})",
                penalty=10 if kind == "api" else 6,
                critical=(probe_id in TARGET_PRIMARY_API_IDS),
                id=probe_id,
                reason_code=reason_code,
                latency_ms=resp.latency_ms,
                layer="L1",
                client_mode=effective_mode,
                meta={"error": resp.error or "timeout"},
            )

    explicit_cf_challenge = "challenge" in resp.headers.get("cf-mitigated", "").lower()
    if explicit_cf_challenge or (not country_block and detect_cloudflare_challenge(resp)):
        if kind == "web" and effective_mode != "browser-tls":
            return CheckResult(
                name=f"服务: {name}",
                status="warn",
                summary=f"触发 Cloudflare 质询 (HTTP {resp.status}, {resp.latency_ms}ms) [{effective_mode} 指纹]",
                details="请求已到达 Cloudflare 边缘。命令行客户端与日常浏览器不同，请在浏览器复核。",
                penalty=2,
                id=probe_id,
                reason_code="WEB_CHALLENGE",
                latency_ms=resp.latency_ms,
                layer="L2",
                client_mode=effective_mode,
                meta={"http_status": resp.status},
            )
        details = (
            "本次浏览器 TLS 模拟请求遇到质询，无法推断日常验证频率或账号状态"
            if effective_mode == "browser-tls"
            else "目标站点在 API 探测中直接触发了 Cloudflare 质询，可能影响自动化调用"
        )
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"触发 Cloudflare 人机验证 (HTTP {resp.status}, {resp.latency_ms}ms)",
            details=details,
            penalty=10,
            critical=(probe_id in TARGET_PRIMARY_API_IDS),
            id=probe_id,
            reason_code="API_CHALLENGE" if kind == "api" else "WEB_CHALLENGE",
            latency_ms=resp.latency_ms,
            layer="L2",
            client_mode=effective_mode,
            meta={"http_status": resp.status},
        )

    if resp.status == 429 and not country_block:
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
            client_mode=effective_mode,
            meta={"http_status": 429},
        )

    if 500 <= resp.status <= 599 and not country_block:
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
            client_mode=effective_mode,
            meta={"http_status": resp.status},
        )

    if resp.status in (403, 451) or country_block:
        hint = "明确返回不支持的地区" if country_block else "可能存在地区限制或 WAF 拦截"
        deny_meta: Dict[str, Any] = {"http_status": resp.status}
        if country_block:
            deny_meta["region_denied"] = True
        return CheckResult(
            name=f"服务: {name}",
            status="fail",
            summary=f"HTTP {resp.status} 被拦截 ({resp.latency_ms}ms)",
            details=hint,
            penalty=12,
            critical=(probe_id in TARGET_PRIMARY_API_IDS),
            id=probe_id,
            reason_code="API_ACCESS_DENIED" if kind == "api" else "WEB_ACCESS_DENIED",
            latency_ms=resp.latency_ms,
            layer="L2",
            client_mode=effective_mode,
            meta=deny_meta,
        )

    if country_block is None:
        # Daily 也是 API，但仅主 API 是必要证据。
        return _normalize_auxiliary_detector(CheckResult(
            name=f"服务: {name}", status="unknown",
            summary=f"HTTP {resp.status} 响应不完整或超出解析限制，无法确认地区支持情况",
            details="响应传输中断" if not resp.ok else "",
            penalty=0,
            id=probe_id, reason_code="PROBE_ERROR", layer="detector",
            latency_ms=resp.latency_ms, client_mode=effective_mode,
            meta={"http_status": resp.status, "incomplete_response": True,
                  **({"response_issue": "content"} if schema_version == 3 and kind == "api"
                     and resp.ok and resp.status == 200 else {})},
        ))

    if kind == "api":
        expected = EXPECTED_API_STATUSES.get(probe_id, ()) if schema_version == 3 else (200, 400, 401, 404, 405)
        if resp.status in expected:
            if schema_version == 3 and _unexpected_api_content(resp):
                return unexpected_api("content")
            status_level = "pass" if resp.latency_ms < 2500 else "warn"
            penalty = 0 if status_level == "pass" else 3
            reason_map = {
                400: "参数缺失属正常",
                401: "未带 Key 属正常",
                404: (
                    "仅网关可达，未验证地区/账号资格"
                    if schema_version == 3 or probe_id in ("antigravity_api", "antigravity_daily")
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
                client_mode=effective_mode,
                meta={"http_status": resp.status},
            )
    else:
        if resp.status in EXPECTED_WEB_STATUSES:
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
                client_mode=effective_mode,
                meta={"http_status": resp.status},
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
        client_mode=effective_mode,
        meta={"http_status": resp.status, "unexpected_status": True},
    )


def evaluate_ipv6_leak(
    ipv4_country: str,
    ipv6: str,
    ipv6_country: str,
    ipv6_status: str = "no_ipv6_confirmed",
    error: str = "",
) -> CheckResult:
    if not ipv6:
        if ipv6_status == "unverified":
            return CheckResult(
                name="IPv6 泄漏检测",
                status="unknown",
                summary="IPv6 探测失败或不可用，无法确认是否存在 IPv6 泄漏",
                details=error or "探测超时、限流、接口异常或返回非 IPv6 地址",
                penalty=0,
                id="ipv6_leak",
                reason_code="IPV6_UNVERIFIED",
                layer="egress",
                meta={"ipv6_state": "unverified_probe"},
            )
        return CheckResult(
            name="IPv6 泄漏检测",
            status="pass",
            summary="本次未检测到 IPv6 出口",
            id="ipv6_leak",
            layer="egress",
            meta={"ipv6_state": "no_ipv6"},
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
            meta={"ipv6_state": "unverified_no_country"},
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
            meta={"ipv6_state": "mismatch"},
        )
    return CheckResult(
        name="IPv6 泄漏检测",
        status="pass",
        summary=f"IPv6 与 IPv4 地区一致 ({ipv6_country})",
        details=f"IPv6: {ipv6}",
        id="ipv6_leak",
        layer="egress",
        meta={"ipv6_state": "match"},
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
    """I04/J04/K04: 脱敏代理 URL 中的凭据；存在歧义分隔符时整体隐藏，不回显 path/query/fragment。"""
    if not proxy or proxy == "***":
        return proxy
    if proxy.count("@") > 1 or any(ch.isspace() for ch in proxy):
        return "***"
    has_scheme = "://" in proxy
    candidate = proxy if has_scheme else f"http://{proxy}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        auth = "@" in proxy
        if auth and not parsed.username and not parsed.password:
            return "***"
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return "***"
        host = parsed.hostname or ""
        if not host:
            return "***"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        prefix = f"{parsed.scheme}://" if has_scheme else ""
        return prefix + ("***@" if auth else "") + host + port
    except ValueError:
        return "***"


def build_recommendations(report: Report) -> List[str]:
    if isinstance(report, ReadinessReport):
        return readiness_recommendations(report)
    recs: List[str] = []
    codes = set(report.reason_codes)
    reputation = report.dimensions.get("reputation")
    reputation_codes = reputation.reason_codes if reputation else []
    if "PROXY_AUTH_REQUIRED" in codes:
        recs.append("代理需要认证，请检查代理用户名和密码后重新检测。")
    if "IPV4_UNAVAILABLE" in codes:
        recs.append("未能获取有效 IPv4 出口信息，请检查网络/代理连接或稍后重试。")
    if "IP_SOURCE_MISMATCH" in codes:
        recs.append("多个 IP 查询源返回了不同 IP 或国家，疑似动态出口池/分流不一致，已避免跨 IP 合并。")
    if "COUNTRY_RESTRICTED" in codes:
        recs.append("当前出口位于 AI 服务常见受限地区，请切换到 US / JP / SG / UK 等支持地区节点。")
    if "HOSTING_NETWORK" in reputation_codes or "PROXY_TAGGED" in reputation_codes:
        recs.append("当前 IP 属机房或被标为代理/VPN；代理属性本身不等于污染，但主力账号优先选用低滥用、固定出口。")
    if "IPV6_COUNTRY_MISMATCH" in codes:
        recs.append("IPv6 与 IPv4 出口地区不一致，建议在代理软件接管或禁用 IPv6。")
    if "REPUTATION_UNAVAILABLE" in reputation_codes and not report.ipv4:
        recs.append("风险库已配置，但缺少 IPv4，未执行查询。请在获取出口地址后重试。")
    elif "REPUTATION_UNAVAILABLE" in reputation_codes:
        recs.append("已配置的风险库全部查询失败，当前无法给出确定性信誉评分；请检查 API Key、配额或网络连通性。")
    if "REPUTATION_PARTIAL" in reputation_codes:
        recs.append("部分已配置的风险库查询失败，当前信誉证据不完整。")
    if "COUNTRY_UNVERIFIED_HTTP" in codes:
        recs.append("受限地区信息仅来自明文 HTTP 查询源，建议通过 HTTPS 源或浏览器人工复核。")
    target_ids = {s.id for s in report.services if s.target} if report.services else set(ALL_TARGET_SERVICES)
    active_endpoints = resolve_target_endpoint_ids(target_ids)
    web_challenges = [
        c for c in report.checks
        if c.effective_reason_code == "WEB_CHALLENGE"
        and c.status in ("warn", "fail")
        and c.id in active_endpoints
    ]
    if any(c.client_mode == "browser-tls" or (c.status == "fail" and c.client_mode != "webkit") for c in web_challenges):
        recs.append("模拟浏览器 TLS 指纹访问 Web 端仍触发 Cloudflare 质询，说明该出口 IP 信誉偏低，建议更换节点。")
    if any(c.client_mode == "webkit" for c in web_challenges):
        recs.append("真实 Safari 内核访问 Web 端触发了人机验证，如频繁弹盾建议更换节点。")
    if any(c.status == "warn" and c.client_mode in ("curl", "urllib", "") for c in web_challenges):
        if any(c.status == "warn" and c.client_mode == "urllib" for c in web_challenges):
            recs.append("Web 端在 urllib 指纹下触发了 Cloudflare 质询（可能误报，已降权）；可在浏览器实际打开确认。")
        else:
            recs.append("Web 端在 curl 指纹下触发了 Cloudflare 质询（可能误报，已降权）；可在浏览器实际打开确认。")
    if "API_CHALLENGE" in codes:
        recs.append("API 端点直接触发了 Cloudflare 质询，可能影响自动化调用，建议更换出口。")
    if report.proxy_source == SYSTEM_MACOS_SOURCE:
        if "CONNECT_REFUSED" in codes:
            recs.append("请核实拒绝连接的位置，检查目标服务、系统代理及绕过规则。")
        recs.append("本次经 macOS 系统代理探测。终端未设置代理环境变量，若未开启 TUN，部分本机 CLI 或 SDK 可能仍走默认网络。")
    elif report.proxy_source == SYSTEM_MACOS_PAC_SOURCE:
        recs.append("检测到 macOS 已启用 PAC 自动代理，命令行探测无法执行 PAC 脚本，本次走默认网络。请使用 --proxy 显式指定代理端口。")
    elif report.proxy_source.startswith("system/TUN"):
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


def fetch_ipv4_info(
    proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> Dict[str, Any]:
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

    def _get(url: str, req_timeout: float) -> HttpResponse:
        req_proxy, req_direct = resolve_url_proxy(url, proxy, direct, system_proxy)
        return http_get(url, req_proxy, req_direct, timeout=req_timeout, ip_version=4)

    ipinfo_url = "https://ipinfo.io/json"
    ip_api_url = (
        "http://ip-api.com/json/"
        "?fields=status,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,timezone,query"
    )
    # 当 macOS 系统代理策略把明文 ip-api.com 路由到与主 HTTPS 源不同的路径（如仅开 HTTPS 代理时 HTTP 走直连），
    # 不得将不同路径的 IP 混入同一出口身份比对。
    ipinfo_route = resolve_url_proxy(ipinfo_url, proxy, direct, system_proxy)
    ipapi_route = resolve_url_proxy(ip_api_url, proxy, direct, system_proxy)
    query_ipapi = (system_proxy is None) or (ipapi_route == ipinfo_route)

    # 并发查询主 HTTPS 源 (ipinfo.io) 与同路由属性补充源 (ip-api.com)，避免串行放大延迟
    r2: Optional[HttpResponse] = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_ipinfo = pool.submit(_get, ipinfo_url, timeout)
        f_ipapi = pool.submit(_get, ip_api_url, timeout) if query_ipapi else None
        resp = f_ipinfo.result()
        if f_ipapi is not None:
            r2 = f_ipapi.result()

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

    # 仅当主 HTTPS 源缺少 IP 或国家时并发触发备用 HTTPS 源；若前两源均底层失败则缩短兜底超时
    need_ipwho = not info["ip"] or not info["country"]
    both_transport_failed = (not resp.ok and resp.status == 0) and (r2 is not None and not r2.ok and r2.status == 0)
    fallback_timeout = min(timeout, 4.0) if both_transport_failed else timeout
    rw: Optional[HttpResponse] = None
    r3: Optional[HttpResponse] = None
    if need_ipwho:
        need_ipify_eager = not info["ip"] and (r2 is None or not r2.ok or r2.status != 200)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_ipwho = pool.submit(_get, "https://ipwho.is/", fallback_timeout)
            f_ipify = (
                pool.submit(_get, "https://api.ipify.org?format=json", fallback_timeout)
                if need_ipify_eager
                else None
            )
            rw = f_ipwho.result()
            if f_ipify is not None:
                r3 = f_ipify.result()

    if rw is not None:
        if rw.ok and rw.status == 200:
            dw = _safe_json(rw.body)
            if dw.get("success", True) is True and dw.get("ip") is not None:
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

    if r2 is not None:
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
        if r3 is None:
            r3 = _get("https://api.ipify.org?format=json", fallback_timeout)
        if r3.ok and r3.status == 200:
            d3 = _safe_json(r3.body)
            _merge_ipv4_observation(info, "api.ipify.org", {"ip": d3.get("ip")}, errors, conflicts)
        else:
            errors.append(_format_source_error("api.ipify.org", r3))

    return info


def fetch_ipv6_observation(
    proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> Dict[str, str]:
    """结构化探测 IPv6 出口，区分 observed / no_ipv6_confirmed / unverified。"""
    v6_timeout = min(timeout, 4.0)
    last_error = "timeout"
    # 优先用 v6.ipinfo.io（同时含 country），遇 406/429/5xx 等 HTTP 拒绝时回退独立源 api6.ipify.org
    for url in ("https://v6.ipinfo.io/json", "https://api6.ipify.org?format=json"):
        req_proxy, req_direct = resolve_url_proxy(url, proxy, direct, system_proxy)
        resp = http_get(url, req_proxy, req_direct, timeout=v6_timeout, ip_version=6)
        if not resp.ok:
            return {"status": "unverified", "ip": "", "country": "", "error": resp.error or resp.error_type or "timeout"}
        if resp.status != 200:
            last_error = f"HTTP {resp.status}"
            continue
        data = _safe_json(resp.body)
        raw_ip = data.get("ip")
        ip = _parse_valid_ip(raw_ip, version=6)
        if not ip:
            return {"status": "unverified", "ip": "", "country": "", "error": "invalid or non-IPv6 response"}
        country = _normalize_country_code(data.get("country"))
        return {"status": "observed", "ip": ip, "country": country, "error": ""}
    return {"status": "unverified", "ip": "", "country": "", "error": last_error}


def fetch_ipv6_info(proxy: str, direct: bool, timeout: float) -> Tuple[str, str]:
    obs = fetch_ipv6_observation(proxy, direct, timeout)
    if obs["status"] != "observed":
        return "", ""
    return obs["ip"], obs["country"]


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


_RISK_NAMES = {
    "abuseipdb": "AbuseIPDB 滥用库",
    "scamalytics": "Scamalytics 欺诈分",
    "ipqs": "IPQualityScore 欺诈分",
}


def _risk_unavailable(
    provider: str,
    summary: str = "缺少 IPv4，未执行查询",
    meta: Optional[Dict[str, Any]] = None,
) -> CheckResult:
    resolved_meta = meta if meta is not None else (
        {"missing_ipv4": True} if summary == "缺少 IPv4，未执行查询" else {"invalid_response": True}
    )
    return CheckResult(name=_RISK_NAMES[provider], status="unknown", summary=summary,
                       id=provider, reason_code="DATA_QUALITY", layer="reputation", meta=resolved_meta)


def _risk_http_failure(provider: str, response: HttpResponse) -> CheckResult:
    status = response.status
    if not response.ok:
        code = _safe_transport_code(response)
        summary = f"网络请求失败 ({code})"
        meta: Dict[str, Any] = {"error": code}
    elif not status or not _valid_observation_number("http_status", status):
        return _risk_unavailable(provider, "风险库未返回有效 HTTP 状态")
    else:
        meta = {"http_status": status}
        if status == 429:
            summary = "API 触发限流 (HTTP 429)"
        elif status in (401, 403):
            hint = "Key/URL" if provider == "scamalytics" else "Key"
            summary = f"API 鉴权失败 (HTTP {status})，请检查 {hint}"
        else:
            summary = f"API 查询失败 (HTTP {status})"
    return CheckResult(name=_RISK_NAMES[provider], status="warn", summary=summary,
                       id=provider, reason_code="DATA_QUALITY", layer="reputation", meta=meta)


def check_abuseipdb(
    ip: str, proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> CheckResult:
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return CheckResult(
            name="AbuseIPDB 滥用库",
            status="skip",
            summary="未配置 ABUSEIPDB_API_KEY（已提供网页补检链接）",
            id="abuseipdb",
            layer="reputation",
            meta={"unconfigured": True},
        )
    if not ip:
        return _risk_unavailable("abuseipdb")
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    req_proxy, req_direct = resolve_url_proxy(url, proxy, direct, system_proxy)
    resp = http_get(
        url, req_proxy, req_direct, timeout=timeout,
        headers={"Key": api_key, "Accept": "application/json"},
    )
    if not resp.ok or resp.status != 200:
        return _risk_http_failure("abuseipdb", resp)
    data = _safe_json(resp.body).get("data")
    if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
        return CheckResult(name="AbuseIPDB 滥用库", status="unknown", summary="API 返回格式异常", id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation", meta={"invalid_response": True})
    if "ipAddress" in data and _parse_valid_ip(data["ipAddress"], version=4) != ip:
        return _risk_unavailable("abuseipdb", "风险库返回的 IP 与查询出口不符")
    score, err = _parse_score_0_100(data.get("abuseConfidenceScore"))
    if score is None:
        return CheckResult(name="AbuseIPDB 滥用库", status="unknown", summary=err, id="abuseipdb", reason_code="DATA_QUALITY", layer="reputation", meta={"invalid_response": True})
    reports = data.get("totalReports")
    if not _valid_observation_number("reports", reports):
        return _risk_unavailable("abuseipdb", "API 返回的举报次数无效")
    score_meta = {"score": score, "reports": reports, **network_fields("abuseipdb", data)}
    return risk_result("abuseipdb", score_meta)


def check_ipqs(
    ip: str, proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> CheckResult:
    api_key = os.environ.get("IPQS_API_KEY", "").strip()
    if not api_key:
        return CheckResult(
            name="IPQualityScore 欺诈分",
            status="skip",
            summary="未配置 IPQS_API_KEY（已提供 Scamalytics 补检链接）",
            id="ipqs",
            layer="reputation",
            meta={"unconfigured": True},
        )
    if not ip:
        return _risk_unavailable("ipqs")
    url = (
        "https://ipqualityscore.com/api/json/ip/"
        f"{urllib.parse.quote(api_key, safe='')}/{urllib.parse.quote(ip, safe=':')}?strictness=1"
    )
    req_proxy, req_direct = resolve_url_proxy(url, proxy, direct, system_proxy)
    resp = http_get(url, req_proxy, req_direct, timeout=timeout)
    if not resp.ok or resp.status != 200:
        return _risk_http_failure("ipqs", resp)
    data = _safe_json(resp.body)
    if not isinstance(data.get("success"), bool):
        return _risk_unavailable("ipqs", "API 返回的成功标志无效")
    if not data["success"]:
        message = _clean_str(data.get("message")).lower()
        no_credits = "insufficient credits" in message or "out of credits" in message
        summary = "查询额度不足 (Insufficient credits)" if no_credits else "API 返回失败，请检查凭据或额度"
        msg_meta = {"api_message": "Insufficient credits"} if no_credits else {"api_error": True}
        return CheckResult(name="IPQualityScore 欺诈分", status="warn", summary=summary,
                           id="ipqs", reason_code="DATA_QUALITY", layer="reputation", meta=msg_meta)
    fraud, err = _parse_score_0_100(data.get("fraud_score"))
    if fraud is None:
        return CheckResult(name="IPQualityScore 欺诈分", status="unknown", summary=err, id="ipqs", reason_code="DATA_QUALITY", layer="reputation", meta={"invalid_response": True})
    flag_names = ("proxy", "vpn", "tor", "recent_abuse")
    if any(k in data and not isinstance(data[k], bool) for k in flag_names):
        return _risk_unavailable("ipqs", "API 返回的风险标志无效")
    flags = [k for k in flag_names if data.get(k)]
    score_meta: Dict[str, Any] = {"score": fraud, "flags": flags, **network_fields("ipqs", data)}
    return risk_result("ipqs", score_meta)


def check_scamalytics(
    ip: str, proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> CheckResult:
    api_key = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
    api_url = os.environ.get("SCAMALYTICS_API_URL", "").strip()
    if not api_key or not api_url:
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="skip",
            summary="未配置 SCAMALYTICS_API_URL / SCAMALYTICS_API_KEY（已提供网页补检链接）",
            id="scamalytics",
            layer="reputation",
            meta={"unconfigured": True},
        )
    if not ip:
        return _risk_unavailable("scamalytics")
    if not api_url.lower().startswith("https://"):
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 必须使用 https://（拒绝明文传输密钥）",
            id="scamalytics",
            reason_code="DATA_QUALITY",
            layer="reputation",
            meta={"invalid_url": "non_https"},
        )
    if "?" in api_url or "key=" in api_url.lower():
        return CheckResult(
            name="Scamalytics 欺诈分",
            status="warn",
            summary="SCAMALYTICS_API_URL 请勿包含查询参数（如 ?key=...&ip=...），工具会自动拼接",
            id="scamalytics",
            reason_code="DATA_QUALITY",
            layer="reputation",
            meta={"invalid_url": "has_query"},
        )
    url = (
        f"{api_url}?key={urllib.parse.quote(api_key, safe='')}"
        f"&ip={urllib.parse.quote(ip, safe=':')}"
    )
    req_proxy, req_direct = resolve_url_proxy(url, proxy, direct, system_proxy)
    resp = http_get(url, req_proxy, req_direct, timeout=timeout)
    if not resp.ok or resp.status != 200:
        return _risk_http_failure("scamalytics", resp)
    raw = _safe_json(resp.body)
    sc = raw.get("scamalytics", raw)
    if not isinstance(sc, dict):
        return _risk_unavailable("scamalytics", "API 返回格式异常")
    records = (raw,) if sc is raw else (raw, sc)
    for record in records:
        status = _clean_str(record.get("status")).lower()
        if "status" in record and not status:
            return _risk_unavailable("scamalytics", "API 返回的状态无效")
        if status in ("error", "failed", "failure"):
            return CheckResult(name="Scamalytics 欺诈分", status="warn", summary="API 返回错误",
                               id="scamalytics", reason_code="DATA_QUALITY", layer="reputation",
                               meta={"api_error": True})
        for key in ("risk", "scamalytics_risk"):
            if key in record and record[key] is not None and not _clean_str(record[key]):
                return _risk_unavailable("scamalytics", "API 返回的风险等级无效")
    raw_score = sc.get("scamalytics_score") if "scamalytics_score" in sc else sc.get("score")
    score, err = _parse_score_0_100(raw_score)
    if score is None:
        return CheckResult(name="Scamalytics 欺诈分", status="unknown", summary=err, id="scamalytics", reason_code="DATA_QUALITY", layer="reputation", meta={"invalid_response": True})
    raw_risk = sc.get("scamalytics_risk") if sc.get("scamalytics_risk") is not None else sc.get("risk")
    risk = _clean_str(raw_risk).lower()
    if risk and risk not in SCAMALYTICS_RISK_LEVELS:
        return _risk_unavailable("scamalytics", "API 返回的风险等级无效")
    score_meta: Dict[str, Any] = {"score": score}
    if risk:
        score_meta["risk"] = risk
    return risk_result("scamalytics", score_meta)


def _parse_target_services(raw: Optional[str]) -> Tuple[str, ...]:
    if raw is None:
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


_DEFAULT_FETCH_IPV6_INFO = fetch_ipv6_info


def _resolve_ipv6_observation(
    proxy: str, direct: bool, timeout: float, *, system_proxy: Optional[SystemProxyConfig] = None,
) -> Dict[str, str]:
    # 若测试 mock 了 fetch_ipv6_info，优先遵循 mock 结果，避免破坏既有测试替身
    if fetch_ipv6_info is not _DEFAULT_FETCH_IPV6_INFO:
        ip, country = fetch_ipv6_info(proxy, direct, timeout)
        if ip:
            return {"status": "observed", "ip": ip, "country": country, "error": ""}
        return {"status": "unverified", "ip": "", "country": "", "error": "IPv6 未获取"}
    if system_proxy is not None:
        return fetch_ipv6_observation(proxy, direct, timeout, system_proxy=system_proxy)
    return fetch_ipv6_observation(proxy, direct, timeout)


def run_all_checks(
    proxy: str,
    proxy_source: str,
    direct: bool,
    timeout: float,
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
    *,
    schema_version: int = SCHEMA_VERSION,
    use_cache: bool = True,
    system_proxy: Optional[SystemProxyConfig] = None,
) -> Report:
    t0 = time.monotonic()
    if schema_version not in (2, 3):
        raise ValueError("实时检测仅支持 schema 2 或 3")
    report_type = ReadinessReport if schema_version == 3 else Report
    report = report_type(
        proxy_used=_redact_proxy_url(proxy) if proxy else "none",
        proxy_source=proxy_source,
    )
    use_browser_tls = has_browser_tls_client()
    web_client_mode = "browser-tls" if use_browser_tls else "curl"

    # 两波并发隔离：先以最多 4 路干净并发探测核心 API（启用单连接热复用测速），
    # 避免被免费 IP 查询源和重型 Web 主页的并发冷握手抢占代理连接池而人为抬高延迟。
    primary_probes = [p for p in SERVICE_PROBES if p["id"] in TARGET_PRIMARY_API_IDS]
    secondary_probes = [p for p in SERVICE_PROBES if p["id"] not in TARGET_PRIMARY_API_IDS]
    probe_resps: Dict[str, HttpResponse] = {}
    routes = {p["id"]: resolve_url_proxy(p["url"], proxy, direct, system_proxy) for p in SERVICE_PROBES}

    if primary_probes:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(primary_probes)) as pool:
            f_primary = {}
            for p in primary_probes:
                req_proxy, req_direct = routes[p["id"]]
                f_primary[p["id"]] = pool.submit(
                    http_get,
                    p["url"],
                    req_proxy,
                    req_direct,
                    timeout,
                    ip_version=4,
                    include_headers=True,
                    prefer_browser_tls=False,
                    warm_probe=True,
                )
            for pid, fut in f_primary.items():
                probe_resps[pid] = fut.result()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, len(secondary_probes) + 2)) as pool:
        f_v4 = (
            pool.submit(fetch_ipv4_info, proxy, direct, timeout, system_proxy=system_proxy)
            if system_proxy is not None
            else pool.submit(fetch_ipv4_info, proxy, direct, timeout)
        )
        f_v6 = (
            pool.submit(_resolve_ipv6_observation, proxy, direct, timeout, system_proxy=system_proxy)
            if system_proxy is not None
            else pool.submit(_resolve_ipv6_observation, proxy, direct, timeout)
        )
        f_secondary = {}
        for p in secondary_probes:
            req_proxy, req_direct = routes[p["id"]]
            f_secondary[p["id"]] = pool.submit(
                http_get,
                p["url"],
                req_proxy,
                req_direct,
                timeout,
                4,
                True,
                (p["kind"] == "web" and use_browser_tls),
            )

        v4 = f_v4.result()
        v6_obs = f_v6.result()
        ipv6, ipv6_country = v6_obs["ip"], v6_obs["country"]
        for pid, fut in f_secondary.items():
            probe_resps[pid] = fut.result()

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

    def _safe_eval_probe(p: Dict[str, str]) -> CheckResult:
        mode = web_client_mode if p["kind"] == "web" else "curl"
        try:
            return evaluate_service_probe(p, probe_resps[p["id"]], client_mode=mode, schema_version=schema_version)
        except Exception as exc:
            # K01: 隔离单个端点的解析异常，禁止非目标端点阻止整体报告输出
            return _normalize_auxiliary_detector(CheckResult(
                name=f"服务: {p['name']}",
                status="unknown",
                summary="响应解析异常，无法验证",
                details=str(exc)[:200],
                penalty=0,
                critical=False,
                id=p["id"],
                reason_code="PROBE_ERROR",
                layer="detector",
                client_mode=mode,
                meta={"invalid_response": True},
            ))

    target_service_checks = [_safe_eval_probe(p) for p in SERVICE_PROBES]
    if isinstance(report, ReadinessReport):
        for p, check in zip(SERVICE_PROBES, target_service_checks):
            endpoint_proxy, endpoint_direct = routes[p["id"]]
            route = probe_route(p["url"], endpoint_proxy, endpoint_direct, proxy_source)
            check.meta = dict(check.meta or {}, probe_route=route)
            if (route in ("system_proxy", "configured_proxy") and check.reason_code == "CONNECT_REFUSED"
                    and failed_at_proxy(endpoint_proxy, probe_resps[p["id"]].error)):
                check.meta["proxy_connection_failed"] = True
        sources = []
        for observation in v4.get("ip_sources", []):
            host = observation["source"]
            url = f"{IP_SOURCES[host]}://{host}/"
            path = resolve_url_proxy(url, proxy, direct, system_proxy)
            sources.append(dict(observation, probe_route=probe_route(url, *path, proxy_source)))
        checks.append(egress_observation(report, v4.get("country_trusted") is True,
                                         bool(conflicts), source_error_detail, sources))
    elif not report.ipv4:
        checks.append(_derive_missing_ipv4_egress_check(target_service_checks, target_services, details=source_error_detail))
    elif not report.country:
        checks.append(CheckResult(
            name="出口 IP 与地区",
            status="unknown",
            summary=f"{report.ipv4} — 地区信息缺失，无法确认合规性",
            details=source_error_detail,
            penalty=0,
            critical=False,
            id="egress_ip",
            reason_code="COUNTRY_UNKNOWN",
            layer="egress",
            meta={"egress_state": "country_unknown"},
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
                meta={"egress_state": "restricted"},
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
                meta={"egress_state": "restricted_http_only"},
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
            meta={"egress_state": "preferred_conflict" if conflicts else "preferred"},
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
            meta={"egress_state": "unlisted"},
        ))

    isp_detail = " | ".join(x for x in (report.asn, report.isp or report.org) if x)
    checks.append(ip_type_observation(report.ip_type, isp_detail))

    egress_check = checks[0]
    ipv6_check = evaluate_ipv6_leak(
        report.country,
        report.ipv6,
        report.ipv6_country,
        ipv6_status=v6_obs["status"],
        error=v6_obs["error"],
    )
    checks.append(ipv6_check)

    # 各库先判断是否配置，再决定能否查询。单库异常不影响其他证据。
    providers = {"abuseipdb": check_abuseipdb, "scamalytics": check_scamalytics, "ipqs": check_ipqs}

    def read_provider(provider: str) -> CheckResult:
        def _query() -> CheckResult:
            if system_proxy is not None:
                return providers[provider](report.ipv4, proxy, direct, timeout, system_proxy=system_proxy)
            return providers[provider](report.ipv4, proxy, direct, timeout)
        return cached_risk_check(provider, report.ipv4, _query, enabled=use_cache)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(providers)) as pool:
        futures = {provider: pool.submit(read_provider, provider) for provider in providers}
        for provider, future in futures.items():
            try:
                result = future.result()
            except Exception:
                result = _risk_unavailable(provider, "风险库查询或解析异常")
            if report.ipv4 or result.status != "skip":
                checks.append(result)

    checks.extend(target_service_checks)

    if isinstance(report, ReadinessReport):
        _finalize_readiness(report, checks, target_services)
        report.elapsed_ms = int((time.monotonic() - t0) * 1000)
        return report

    checks_by_id = {c.id: c for c in checks if c.id}

    # v2.0 四维评分与统一策略裁决
    dim_rep, assessment_mode, rep_cov = score_reputation(report.ip_type, checks_by_id)
    dim_svc = score_services(checks_by_id, target_services)
    dim_net = score_network(checks_by_id, target_services)
    dim_con, ipv6_verified = score_consistency(
        report.ipv4,
        report.country,
        conflicts,
        ipv6_check,
        egress_check=egress_check,
    )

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
    report.score = None if verdict == "UNKNOWN" else overall_score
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


def format_report(report: Report, use_color: bool = True, *, verbose: bool = False) -> str:
    if isinstance(report, ReadinessReport):
        return format_readiness(report, use_color, verbose=verbose)
    lines: List[str] = []
    lines.append(_color(f"=== IP 纯净度与 AI Agent 就绪度体检 (v{report.scoring_version}) ===", "1;36", use_color))
    lines.append(f"代理配置: {report.proxy_used}  [{proxy_source_label(report.proxy_source)}]  |  模式: {report.assessment_mode}")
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
        speed_labels = {"fast": "极速", "smooth": "流畅", "slow": "偏慢", "sluggish": "卡顿"}
        for k in ("reputation", "services", "network", "consistency"):
            d = report.dimensions.get(k)
            if d:
                sc = f"{d.score}" if d.score is not None else "—"
                if k == "network":
                    tier = network_speed_tier(d.score)
                    extra = f" · {speed_labels[tier]}" if tier in speed_labels else ""
                    dim_parts.append(f"{dim_names[k]} {sc} ({d.status}{extra})")
                else:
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
        timing_line = _format_timing_line(c.timing)
        if timing_line:
            lines.append(f"       耗时拆解: {timing_line}")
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
    # 任一字段来自进程环境时，禁止从工作目录补齐另一半。
    scam_pair = ("SCAMALYTICS_API_URL", "SCAMALYTICS_API_KEY")
    inherited_pair = any(name in os.environ for name in scam_pair)
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k not in ALLOWED_ENV_KEYS or k in os.environ or (inherited_pair and k in scam_pair):
                    continue
                os.environ[k] = _unquote_env_value(v.strip())
    except (OSError, UnicodeDecodeError):
        return


def _derive_missing_ipv4_egress_check(
    checks: List[CheckResult],
    target_services: Tuple[str, ...],
    details: str = "",
) -> CheckResult:
    """C01/D03/D04: 实时检测与离线重算共用的缺失 IPv4 出口状态判定逻辑。"""
    target_endpoint_ids = resolve_target_endpoint_ids(target_services)
    # E02/D04: 在所有推导前统一排除 PROBE_CANCELLED 与 supplemental
    target_checks = [
        c for c in checks
        if c.id in target_endpoint_ids and is_scorable_check(c)
    ]
    # D03: 没有任何有效目标探测记录时，不得推导为已确认的网络失败
    if not target_checks:
        return CheckResult(
            name="出口 IP 与地区",
            status="unknown",
            summary="缺少有效检测证据，无法确认 IPv4 出口与网络状态",
            details=details,
            penalty=0,
            critical=False,
            id="egress_ip",
            reason_code="IPV4_UNAVAILABLE",
            layer="egress",
            meta={"egress_state": "missing_ipv4_no_evidence"},
        )
    all_target_cap_limited = all(
        c.status == "unknown" and c.effective_reason_code in CAPABILITY_ERROR_CODES
        for c in target_checks
    )
    any_target_reachable = any(
        c.status in ("pass", "warn")
        and has_endpoint_evidence(c)
        and c.effective_reason_code != "PROBE_ERROR"
        for c in target_checks
    )
    if all_target_cap_limited:
        return CheckResult(
            name="出口 IP 与地区",
            status="unknown",
            summary="探测能力受限，无法验证 IPv4 出口与目标服务",
            details=details,
            penalty=0,
            critical=False,
            id="egress_ip",
            reason_code="IPV4_UNAVAILABLE",
            layer="egress",
            meta={"egress_state": "missing_ipv4_cap_limited"},
        )
    if any_target_reachable:
        return CheckResult(
            name="出口 IP 与地区",
            status="warn",
            summary="IP 查询接口均失败或被限流（但目标 AI 服务可达，代理本身可能正常）",
            details=details,
            penalty=0,
            critical=False,
            id="egress_ip",
            reason_code="IPV4_UNAVAILABLE",
            layer="egress",
            meta={"egress_state": "missing_ipv4_services_ok"},
        )
    # F01: 只有全部非能力/非认证目标探测均为明确传输故障时，才推导整体出口断网；
    # 若存在任何 HTTP 响应 (403/451/挑战/重定向超限等)，不得误判为出口断网
    any_http_response = any(
        c.effective_reason_code in (
            "API_ACCESS_DENIED",
            "WEB_ACCESS_DENIED",
            "API_CHALLENGE",
            "WEB_CHALLENGE",
            "PROBE_ERROR",
        )
        or (c.layer == "L2" and c.status in ("warn", "fail"))
        for c in target_checks
    )
    # 辅助端点故障不能代替缺失、受限或需要代理认证的核心 API 证据。
    required_apis = target_endpoint_ids & TARGET_PRIMARY_API_IDS
    failed_apis = {
        c.id for c in target_checks
        if c.status == "fail" and has_endpoint_evidence(c)
        and c.effective_reason_code in TRANSPORT_FAIL_CODES
    }
    if any_http_response or not required_apis or not required_apis.issubset(failed_apis):
        return CheckResult(
            name="出口 IP 与地区",
            status="unknown",
            summary="缺少足以确认出口断网的传输失败证据，无法确认出口状态",
            details=details,
            penalty=0,
            critical=False,
            id="egress_ip",
            reason_code="IPV4_UNAVAILABLE",
            layer="egress",
            meta={"egress_state": "missing_ipv4_unconfirmed"},
        )
    return CheckResult(
        name="出口 IP 与地区",
        status="fail",
        summary="无法获取 IPv4 出口信息（代理或网络疑似未连通）",
        details=details,
        penalty=40,
        critical=True,
        id="egress_ip",
        reason_code="IPV4_UNAVAILABLE",
        layer="egress",
        meta={"egress_state": "missing_ipv4_offline"},
    )


def _recompute_derived_egress_state(
    checks: List[CheckResult],
    ipv4: str,
    country: str,
    target_services: Tuple[str, ...],
    conflicts: Optional[List[str]] = None,
) -> None:
    """B04/C01/C03/D01/D05: 统一重新推导 egress_ip 与各端点的 critical 状态。"""
    egress_idx = next((i for i, c in enumerate(checks) if c.id == "egress_ip"), None)
    if egress_idx is None and ipv4 and country not in RESTRICTED_COUNTRIES:
        # 与已有的未知记录共用规范化路径，保证重复重算的摘要和详情一致。
        checks.insert(0, CheckResult(
            name="出口 IP 与地区", id="egress_ip", status="unknown",
            summary="", details="缺少出口地区判定证据", reason_code="COUNTRY_UNKNOWN", layer="egress",
            meta={"egress_state": "invalid_egress_evidence"},
        ))
        egress_idx = 0
    if egress_idx is None:
        if not ipv4:
            checks.insert(0, _derive_missing_ipv4_egress_check(checks, target_services))
        else:
            checks.insert(0, CheckResult(
                name="出口 IP 与地区",
                status="warn",
                summary=f"{ipv4} ({country}) — 缺少来源可信度证据（受限地区）",
                details="重算输入缺少 egress_ip 判定，已保守降级为 WARN",
                penalty=15,
                critical=False,
                id="egress_ip",
                reason_code="COUNTRY_UNVERIFIED_HTTP",
                layer="egress",
                meta={"egress_state": "restricted_recompute_unverified"},
            ))
    else:
        c = checks[egress_idx]
        if not ipv4:
            # J03: 缺失 IPv4 时不得保留陈旧的 COUNTRY_RESTRICTED，统一重新推导出口状态
            checks[egress_idx] = _derive_missing_ipv4_egress_check(checks, target_services, details=c.details)
        elif not country:
            checks[egress_idx] = CheckResult(
                name="出口 IP 与地区",
                status="unknown",
                summary=f"{ipv4} — 地区信息缺失，无法确认合规性",
                details=c.details,
                penalty=0,
                critical=False,
                id="egress_ip",
                reason_code="COUNTRY_UNKNOWN",
                layer="egress",
                meta={"egress_state": "country_unknown"},
            )
        elif country in RESTRICTED_COUNTRIES:
            # E01/F02/G02: 受限地区仅允许有效的 COUNTRY_RESTRICTED (fail/critical) 或标准 COUNTRY_UNVERIFIED_HTTP (warn/-15, 非 supplemental)
            if is_scorable_check(c) and c.status == "fail" and c.reason_code == "COUNTRY_RESTRICTED":
                c.critical = True
                c.meta = {"egress_state": "restricted"}
            elif is_scorable_check(c) and c.status == "warn" and c.reason_code == "COUNTRY_UNVERIFIED_HTTP":
                c.penalty = 15
                c.critical = False
                c.layer = "egress"
                existing_state = (c.meta or {}).get("egress_state")
                c.meta = {
                    "egress_state": (
                        "restricted_recompute_unverified"
                        if existing_state == "restricted_recompute_unverified"
                        else "restricted_http_only"
                    )
                }
            else:
                checks[egress_idx] = CheckResult(
                    name="出口 IP 与地区",
                    status="warn",
                    summary=f"{ipv4} ({country}) — 出口记录不足以解除受限地区限制",
                    details=c.details or "受限地区缺乏有效的可信来源证据，已保守降级为 WARN",
                    penalty=15,
                    critical=False,
                    id="egress_ip",
                    reason_code="COUNTRY_UNVERIFIED_HTTP",
                    layer="egress",
                    meta={"egress_state": "restricted_recompute_unverified"},
                )
        elif (
            not is_scorable_check(c)
            or c.status in ("skip", "unknown", "fail")
            or c.reason_code in ("IPV4_UNAVAILABLE", "COUNTRY_RESTRICTED", "COUNTRY_UNKNOWN", "COUNTRY_UNVERIFIED_HTTP")
        ):
            # J03: 非受限地区遇到 skip/unknown/fail/不可比/矛盾记录，统一保持 unknown，禁止补足核心覆盖
            checks[egress_idx] = CheckResult(
                name="出口 IP 与地区",
                status="unknown",
                summary=f"{ipv4} ({country}) — 出口地区判定证据缺失、无效或与顶层字段冲突",
                details=c.details or "检测到无效或相互矛盾的出口证据，无法给出确定性结论",
                penalty=0,
                critical=False,
                id="egress_ip",
                reason_code="COUNTRY_UNKNOWN",
                layer="egress",
                meta={"egress_state": "invalid_egress_evidence"},
            )
        elif country not in PREFERRED_COUNTRIES:
            if c.status == "warn" and c.reason_code == "COUNTRY_UNLISTED":
                c.penalty = 6
                c.critical = False
                c.layer = "egress"
                c.meta = {"egress_state": "unlisted"}
            else:
                checks[egress_idx] = CheckResult(
                    name="出口 IP 与地区",
                    status="warn",
                    summary=f"{ipv4} ({country}) — 非主流地区，建议留意平台支持列表",
                    details=c.details,
                    penalty=6,
                    critical=False,
                    id="egress_ip",
                    reason_code="COUNTRY_UNLISTED",
                    layer="egress",
                    meta={"egress_state": "unlisted"},
                )
        elif c.reason_code == "COUNTRY_UNLISTED":
            checks[egress_idx] = CheckResult(
                name="出口 IP 与地区",
                status="unknown",
                summary=f"{ipv4} ({country}) — 出口地区判定证据缺失、无效或与顶层字段冲突",
                details=c.details or "检测到无效或相互矛盾的出口证据，无法给出确定性结论",
                penalty=0,
                critical=False,
                id="egress_ip",
                reason_code="COUNTRY_UNKNOWN",
                layer="egress",
                meta={"egress_state": "invalid_egress_evidence"},
            )
        else:
            c.critical = False
            has_conflict = (c.reason_code == "IP_SOURCE_MISMATCH") or ("IP_SOURCE_MISMATCH" in (conflicts or ()))
            c.meta = {"egress_state": "preferred_conflict" if has_conflict else "preferred"}

    # D05: 与 evaluate_service_probe 保持同一口径（非目标服务的 critical 由 policy 过滤，不改变原始字段语义）
    for c in checks:
        if c.id in ALL_SERVICE_ENDPOINT_IDS:
            c.critical = c.id in TARGET_PRIMARY_API_IDS and c.status == "fail"


def _valid_observation_number(key: str, value: Any) -> bool:
    """确保数值能被跨端安全解码，缓存时间戳能在终端按 UTC 显示。"""
    if type(value) is not int or not 0 <= value < 2**63:
        return False
    if key in ("http_status", "warm_http_status"):
        return value == 0 or 100 <= value <= 599
    if key == "observed_at":
        return value <= 253402300799
    if key == "warm_exit_code":
        return value <= 255
    return True


def _v3_targets(services: List[Any]) -> Tuple[str, ...]:
    """离线报告丢失选择信息时不能默默扩大目标范围。"""
    seen = set()
    targets = []
    for item in services:
        if not isinstance(item, dict) or item.get("id") not in ALL_TARGET_SERVICES:
            raise ValueError("services 包含未知服务")
        if item["id"] in seen or type(item.get("target")) is not bool:
            raise ValueError("services 必须包含唯一 id 和布尔类型的 target")
        seen.add(item["id"])
        if item["target"]:
            targets.append(item["id"])
    if not targets:
        raise ValueError("缺少目标服务，请提供 services[].target 或使用 --services 显式指定")
    return tuple(targets)


def parse_recompute_input(data: Dict[str, Any]) -> Tuple[Report, List[CheckResult], List[str]]:
    """B05: 严格校验 --recompute 输入协议与字段合法性。"""
    if not isinstance(data, dict):
        raise ValueError("输入必须为 JSON 对象")

    if "schema_version" in data and data["schema_version"] is not None:
        sv = data["schema_version"]
        if isinstance(sv, bool) or not isinstance(sv, int) or sv not in SUPPORTED_RECOMPUTE_SCHEMA_VERSIONS:
            raise ValueError(f"不支持的 schema_version: {sv!r}")
    v3 = data.get("schema_version") == 3
    scoring = data.get("scoring_version")
    v3_versions = ("3.0", SCORING_VERSION)
    if (v3 and scoring not in (None, *v3_versions)) or (not v3 and scoring in v3_versions):
        raise ValueError("schema_version 和 scoring_version 不匹配")
    if v3 and not _valid_observation_number("elapsed_ms", data.get("elapsed_ms", 0)):
        raise ValueError("elapsed_ms 非法")

    raw_ipv4 = data.get("ipv4")
    ipv4 = ""
    if raw_ipv4 not in (None, ""):
        ipv4 = _parse_valid_ip(raw_ipv4, version=4)
        if not ipv4:
            raise ValueError(f"非法 IPv4 地址: {raw_ipv4!r}")

    raw_ipv6 = data.get("ipv6")
    ipv6 = ""
    if raw_ipv6 not in (None, ""):
        ipv6 = _parse_valid_ip(raw_ipv6, version=6)
        if not ipv6:
            raise ValueError(f"非法 IPv6 地址: {raw_ipv6!r}")

    raw_country = data.get("country")
    country = ""
    if raw_country not in (None, ""):
        if not isinstance(raw_country, str) or not re.fullmatch(r"[A-Za-z]{2}", raw_country.strip()):
            raise ValueError(f"非法国家代码: {raw_country!r}")
        country = raw_country.strip().upper()

    raw_checks = data.get("checks", [])
    if not isinstance(raw_checks, list):
        raise ValueError("checks 必须为数组")

    raw_services = data.get("services")
    if raw_services is not None and not isinstance(raw_services, list):
        raise ValueError("services 必须为数组")

    checks: List[CheckResult] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_checks):
        if not isinstance(item, dict):
            raise ValueError(f"checks[{idx}] 必须为对象")
        status = _clean_str(item.get("status")) or "unknown"
        if status not in VALID_CHECK_STATUSES:
            raise ValueError(f"checks[{idx}].status 非法: {status!r}")
        cid = _clean_str(item.get("id"))
        if v3 and not cid:
            raise ValueError(f"checks[{idx}] 缺少有效 id")
        layer = _clean_str(item.get("layer"))
        if v3 and layer != "supplemental" and _clean_str(item.get("reason_code")) != "PROBE_CANCELLED":
            if cid in ("egress_ip", "ipv6_leak") and layer != "egress":
                raise ValueError(f"checks[{idx}] 出口证据层级不匹配")
            if cid in ALL_SERVICE_ENDPOINT_IDS and layer not in ("L1", "L2", "detector"):
                raise ValueError(f"checks[{idx}] 端点证据层级不匹配")
            if cid in (*REPUTATION_CHECK_IDS, "ip_type") and status != "skip" and layer != "reputation":
                raise ValueError(f"checks[{idx}] 信誉证据层级不匹配")
        if cid:
            if cid in seen_ids:
                raise ValueError(f"checks 存在重复 id: {cid!r}")
            seen_ids.add(cid)
        raw_lat = item.get("latency_ms")
        if raw_lat is not None and not _valid_observation_number("latency_ms", raw_lat):
            raise ValueError(f"checks[{idx}].latency_ms 非法: {raw_lat!r}")
        raw_pen = item.get("penalty", 0)
        if raw_pen is None:
            penalty = 0
        elif isinstance(raw_pen, bool) or not isinstance(raw_pen, int) or raw_pen < 0 or raw_pen > 100:
            raise ValueError(f"checks[{idx}].penalty 非法: {raw_pen!r}")
        else:
            penalty = raw_pen

        raw_timing = item.get("timing")
        cleaned_timing: Optional[Dict[str, Any]] = None
        if raw_timing is not None:
            if not isinstance(raw_timing, dict):
                raise ValueError(f"checks[{idx}].timing 必须为对象")
            cleaned_timing = {}
            for tkey in ("connect_ms", "tls_ms", "ttfb_ms", "total_ms", "warm_ttfb_ms", "warm_ms",
                         "warm_http_status", "warm_exit_code"):
                tval = raw_timing.get(tkey)
                if tval is not None:
                    if not _valid_observation_number(tkey, tval):
                        raise ValueError(f"checks[{idx}].timing.{tkey} 非法: {tval!r}")
                    cleaned_timing[tkey] = tval
            warm_reason = raw_timing.get("warm_reason_code")
            if warm_reason is not None:
                if not isinstance(warm_reason, str) or warm_reason not in WARM_FAILURE_CODES:
                    raise ValueError(f"checks[{idx}].timing.warm_reason_code 非法")
                cleaned_timing["warm_reason_code"] = warm_reason
            if "reused" in raw_timing and raw_timing["reused"] is not None:
                if not isinstance(raw_timing["reused"], bool):
                    raise ValueError(f"checks[{idx}].timing.reused 非法: {raw_timing['reused']!r}")
                cleaned_timing["reused"] = raw_timing["reused"]
            if not cleaned_timing:
                cleaned_timing = None

        raw_meta = item.get("meta")
        cleaned_meta: Optional[Dict[str, Any]] = None
        if raw_meta is not None:
            if not isinstance(raw_meta, dict):
                raise ValueError(f"checks[{idx}].meta 必须为对象")
            cleaned_meta = {}
            if v3 and cid == "egress_ip" and "ip_sources" in raw_meta:
                cleaned_meta["ip_sources"] = validated_sources(raw_meta["ip_sources"])
            if v3 and "response_issue" in raw_meta:
                if cid not in EXPECTED_API_STATUSES or raw_meta["response_issue"] not in ("origin", "content"):
                    raise ValueError(f"checks[{idx}].meta.response_issue 非法")
                cleaned_meta["response_issue"] = raw_meta["response_issue"]
            if v3 and "probe_route" in raw_meta:
                route = raw_meta["probe_route"]
                if cid not in ALL_SERVICE_ENDPOINT_IDS or route not in PROBE_ROUTES:
                    raise ValueError(f"checks[{idx}].meta.probe_route 非法")
                cleaned_meta["probe_route"] = route
            if v3 and "proxy_connection_failed" in raw_meta:
                if (raw_meta["proxy_connection_failed"] is not True
                        or cleaned_meta.get("probe_route") not in ("system_proxy", "configured_proxy")
                        or raw_meta.get("http_status") or "response_issue" in raw_meta
                        or item.get("status") != "fail" or item.get("layer") != "L1"
                        or item.get("reason_code") != "CONNECT_REFUSED"):
                    raise ValueError(f"checks[{idx}].meta.proxy_connection_failed 非法")
                cleaned_meta["proxy_connection_failed"] = True
            for mkey in ("http_status", "score", "reports", "observed_at"):
                mval = raw_meta.get(mkey)
                if mval is not None:
                    if not _valid_observation_number(mkey, mval):
                        raise ValueError(f"checks[{idx}].meta.{mkey} 非法: {mval!r}")
                    cleaned_meta[mkey] = mval
            for mkey in (
                "unconfigured", "missing_ipv4", "invalid_response", "api_error",
                "region_denied", "incomplete_response", "partial_response", "unexpected_status",
                "country_trusted", "source_conflict", "cached", "is_tor", "shared_connection",
            ):
                mval = raw_meta.get(mkey)
                if mval is not None:
                    if not isinstance(mval, bool):
                        raise ValueError(f"checks[{idx}].meta.{mkey} 非法: {mval!r}")
                    cleaned_meta[mkey] = mval
            for mkey in ("error", "risk", "api_message", "invalid_url", "egress_state", "ipv6_state", "safari_state",
                         "network_type"):
                mval = raw_meta.get(mkey)
                if mval is not None:
                    if not isinstance(mval, str):
                        raise ValueError(f"checks[{idx}].meta.{mkey} 非法: {mval!r}")
                    cleaned_str = mval.strip()
                    if cleaned_str:
                        cleaned_meta[mkey] = cleaned_str
            if v3 and not valid_network_fields(cid, cleaned_meta):
                raise ValueError(f"checks[{idx}].meta 网络字段与来源不匹配")
            if "flags" in raw_meta and raw_meta["flags"] is not None:
                raw_flags = raw_meta["flags"]
                if not isinstance(raw_flags, list) or any(not isinstance(f, str) for f in raw_flags):
                    raise ValueError(f"checks[{idx}].meta.flags 非法: {raw_flags!r}")
                cleaned_meta["flags"] = [f.strip() for f in raw_flags if f.strip()]
            if cleaned_meta.get("cached") and "observed_at" not in cleaned_meta:
                raise ValueError(f"checks[{idx}] 缓存记录缺少 observed_at")
            if not cleaned_meta:
                cleaned_meta = None

        checks.append(CheckResult(
            name=_clean_str(item.get("name")),
            status=status,
            summary=_clean_str(item.get("summary")),
            details=_clean_str(item.get("details")),
            penalty=penalty,
            critical=False,  # 由 _recompute_derived_egress_state 重新推导
            id=cid,
            reason_code=_clean_str(item.get("reason_code")),
            latency_ms=raw_lat,
            layer=layer,
            client_mode=_clean_str(item.get("client_mode")),
            timing=cleaned_timing,
            meta=cleaned_meta,
        ))

    conflicts: List[str] = []
    egress_check = next((c for c in checks if c.id == "egress_ip"), None)
    # 补充或已取消的出口项不能通过顶层派生原因码重新参与计分。
    # 有效出口项的主原因可为 COUNTRY_UNLISTED 等，此时冲突只记录在顶层。
    if egress_check is None or is_scorable_check(egress_check):
        codes = data.get("reason_codes")
        if (egress_check and egress_check.reason_code == "IP_SOURCE_MISMATCH") or (
            isinstance(codes, list) and "IP_SOURCE_MISMATCH" in codes
        ):
            conflicts.append("IP_SOURCE_MISMATCH")

    raw_proxy_used = _clean_str(data.get("proxy_used"))
    safe_proxy_used = (
        _redact_proxy_url(raw_proxy_used)
        if raw_proxy_used and raw_proxy_used.lower() != "none"
        else "none"
    )
    report_type = ReadinessReport if v3 else Report
    report = report_type(
        proxy_used=safe_proxy_used,
        proxy_source=_clean_str(data.get("proxy_source")) or "system/TUN",
        ipv4=ipv4,
        country=country,
        region=_clean_str(data.get("region")),
        city=_clean_str(data.get("city")),
        asn=_clean_str(data.get("asn")),
        isp=_clean_str(data.get("isp")),
        org=_clean_str(data.get("org")),
        ip_type=_clean_str(data.get("ip_type")) or "unknown",
        timezone=_clean_str(data.get("timezone")),
        ipv6=ipv6,
        ipv6_country=_normalize_country_code(data.get("ipv6_country")),
        elapsed_ms=_safe_int(data.get("elapsed_ms"), 0),
    )
    if v3:
        report.client_checks = parse_client_checks(data.get("client_checks", {}))
        if data.get("spur") is not None:
            report.spur = parse_spur(data["spur"], ipv4)
    return report, checks, conflicts


def _finalize_readiness(
    report: ReadinessReport, checks: List[CheckResult], targets: Tuple[str, ...],
) -> ReadinessReport:
    """先统一端点观测，再用校验后的目标端点判断缺失出口，保证实时与重算一致。"""
    report.checks = normalize_checks(report, checks)
    for i, old in enumerate(report.checks):
        if old.id != "egress_ip" or not is_scorable_check(old):
            continue
        meta = old.meta or {}
        if not report.ipv4:
            missing = _derive_missing_ipv4_egress_check(report.checks, targets, old.details)
            report.checks[i] = replace(missing, penalty=0)
        elif old.status not in ("skip", "unknown") or not report.country or meta.get("ip_sources"):
            report.checks[i] = egress_observation(
                report, meta.get("country_trusted") is True,
                meta.get("source_conflict") is True or old.reason_code in ("IP_SOURCE_MISMATCH", "GEO_DISAGREEMENT"),
                old.details, meta.get("ip_sources"),
            )
        break
    report.manual_links = build_manual_links(report.ipv4)
    return assess_report(report, targets)


def recompute_report_from_dict(
    data: Dict[str, Any],
    target_services: Optional[Tuple[str, ...]] = None,
) -> Report:
    """校验输入，按来源协议离线重建证据、目标服务状态和结论。"""
    report, checks, conflicts = parse_recompute_input(data)
    if target_services is None and isinstance(report, ReadinessReport):
        target_services = _v3_targets(data.get("services") or [])
    elif target_services is None:
        raw_services = data.get("services") or []
        inferred = [
            s["id"]
            for s in raw_services
            if isinstance(s, dict) and s.get("target") is True and s.get("id") in ALL_TARGET_SERVICES
        ]
        target_services = tuple(inferred) if inferred else ALL_TARGET_SERVICES

    if not isinstance(report, ReadinessReport):
        _recompute_derived_egress_state(checks, report.ipv4, report.country, target_services, conflicts=conflicts)
    # F03: 可比的 IPv6 观测按地址重新推导。顶层字段不能解除取消或独立路径标记。
    # 若 ipv6 为空但残留冲突/失败的 ipv6_leak，归一化为 unknown / IPV6_UNVERIFIED
    v6_idx = next((i for i, c in enumerate(checks) if c.id == "ipv6_leak"), None)
    if report.ipv6 and (v6_idx is None or is_scorable_check(checks[v6_idx])):
        recomputed_v6 = evaluate_ipv6_leak(
            report.country,
            report.ipv6,
            report.ipv6_country,
            ipv6_status="observed",
        )
        if v6_idx is not None:
            checks[v6_idx] = recomputed_v6
        else:
            checks.append(recomputed_v6)
    elif v6_idx is not None and is_scorable_check(checks[v6_idx]):
        stale_pass = (isinstance(report, ReadinessReport) and checks[v6_idx].status == "pass"
                      and (checks[v6_idx].meta or {}).get("ipv6_state") != "no_ipv6")
        if stale_pass or checks[v6_idx].status == "fail" or checks[v6_idx].reason_code == "IPV6_COUNTRY_MISMATCH":
            checks[v6_idx] = CheckResult(
                name="IPv6 泄漏检测",
                status="unknown",
                summary="未提供 IPv6 地址，原有地区观测无法验证",
                details=checks[v6_idx].details,
                penalty=0,
                critical=False,
                id="ipv6_leak",
                reason_code="IPV6_UNVERIFIED",
                layer="egress",
                meta={"ipv6_state": "unverified_missing_ipv6"},
            )
        elif checks[v6_idx].status == "pass":
            checks[v6_idx].meta = {"ipv6_state": "no_ipv6"}
        elif checks[v6_idx].status in ("unknown", "warn"):
            existing_state = (checks[v6_idx].meta or {}).get("ipv6_state")
            if not (
                checks[v6_idx].status == "unknown"
                and checks[v6_idx].reason_code == "IPV6_UNVERIFIED"
                and existing_state == "unverified_missing_ipv6"
            ):
                checks[v6_idx].meta = {"ipv6_state": "unverified_probe"}
        elif checks[v6_idx].meta and "ipv6_state" in checks[v6_idx].meta:
            cleaned = {k: v for k, v in checks[v6_idx].meta.items() if k != "ipv6_state"}
            checks[v6_idx].meta = cleaned or None
    if isinstance(report, ReadinessReport):
        return _finalize_readiness(report, checks, target_services)
    assessment_checks = [_normalize_auxiliary_detector(c) for c in checks]
    checks_by_id = {c.id: c for c in assessment_checks if c.id}
    egress_check = checks_by_id.get("egress_ip")
    ipv6_check = checks_by_id.get("ipv6_leak")

    dim_rep, assessment_mode, rep_cov = score_reputation(report.ip_type, checks_by_id)
    dim_svc = score_services(checks_by_id, target_services)
    dim_net = score_network(checks_by_id, target_services)
    dim_con, ipv6_verified = score_consistency(
        report.ipv4,
        report.country,
        conflicts,
        ipv6_check,
        egress_check=egress_check,
    )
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
        checks=assessment_checks,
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
    report.score = None if verdict == "UNKNOWN" else overall_score
    report.verdict = verdict
    report.verdict_label = verdict_label
    report.reason_codes = reason_codes
    report.manual_links = build_manual_links(report.ipv4)
    report.recommendations = build_recommendations(report)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ip-purity-check",
        allow_abbrev=False,
        description="检测 Codex、Claude、Gemini、Antigravity 的网络可达性、出口 IP 信誉和冷连、热连速度。默认不调用模型。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--proxy", help="显式指定代理，如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:1080")
    parser.add_argument("--direct", action="store_true", help="忽略显式代理、环境变量和 macOS 系统代理，仍受系统路由和 TUN 影响")
    parser.add_argument("--services", help="指定参与结论的服务，实时仍采集全部端点。可选 codex,claude,gemini,antigravity")
    parser.add_argument("--timeout", type=float, default=8.0, help="单项 HTTP 请求超时秒数，默认 8")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式结果，默认 schema 3")
    parser.add_argument("--schema-version", type=int, choices=(2, 3),
                        help="实时检测报告协议，旧客户端可显式指定 2")
    parser.add_argument("--no-cache", action="store_true", help="本次检测跳过风险库缓存读取和写入")
    parser.add_argument("--history", action="store_true", help="将出口与端点样本存入本机历史并汇总，最多 30 天、1000 次")
    parser.add_argument("--verbose", action="store_true",
                        help="展开风险库、连接诊断和补检链接，配合 --history 查看逐端点统计，单独使用不记录历史")
    parser.add_argument("--spur", action="store_true", help="使用环境变量 SPUR_TOKEN 查询一次出口网络属性，可能消耗额度")
    parser.add_argument("--detect-clients", action="store_true",
                        help="只读探测本机已安装的 CLI 与常见 macOS 桌面端（不联网、不启动客户端、不消耗额度）")
    parser.add_argument("--verify", metavar="SERVICES", action="append",
                        help="仅实测点名的本机客户端（如 codex,claude），每项限时 45 秒。会发送短提示词，可能计费")
    parser.add_argument("--recompute", action="store_true", help="从 stdin 读取 JSON 报告并离线重算，不执行客户端或读写历史")
    parser.add_argument("--no-color", action="store_true", help="禁用终端颜色")
    args = parser.parse_args(argv)
    if args.detect_clients:
        if (args.services is not None or args.recompute or args.verify is not None
                or args.history or args.spur or args.schema_version is not None):
            parser.error("--detect-clients 不能与 --services、--recompute、--verify、--history、--spur 或 --schema-version 同时使用")
        inventory = detect_installed_clients()
        if args.json:
            print(json.dumps(inventory, ensure_ascii=False, indent=2))
        else:
            print("本机客户端安装情况（只读探测，未启动任何客户端）：")
            for svc, info in inventory["clients"].items():
                title = SERVICE_ENDPOINTS_MAP[svc]["title"]
                if info["cli_installed"]:
                    src = f" [{info['cli_source']}]" if info.get("cli_source") else ""
                    line = f"  - {title}: CLI 已安装 ({info['cli_command']}{src})"
                else:
                    line = f"  - {title}: CLI 未检测到 ({info['cli_command']})"
                if info.get("desktop_apps"):
                    line += f" · 桌面端: {', '.join(info['desktop_apps'])}"
                print(line)
        return 0
    if args.spur and (args.recompute or args.schema_version == 2):
        parser.error("--spur 仅支持实时 v3 检测")
    if args.verify is not None and (args.recompute or args.schema_version == 2 or len(args.verify) != 1
                                    or not all(s.strip() for s in args.verify[0].split(","))
                                    or (args.services is not None and not args.services.strip())):
        parser.error("--verify 仅支持实时 v3 检测，并须明确指定客户端")
    if args.history and (args.recompute or args.schema_version == 2):
        parser.error("--history 仅支持实时 v3 检测")
    if args.recompute:
        if args.schema_version is not None:
            parser.error("--recompute 沿用输入协议，不支持 --schema-version")
        try:
            explicit_services = _parse_target_services(args.services) if args.services is not None else None
            payload = json.loads(sys.stdin.read())
            if not isinstance(payload, dict):
                raise ValueError("stdin 必须为 JSON 对象")
            report = recompute_report_from_dict(payload, target_services=explicit_services)
        except Exception as exc:
            parser.error(f"--recompute 输入无效: {exc}")
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
        if report.verdict in ("PASS", "WARN"):
            return 0
        if report.verdict == "UNKNOWN":
            return 3
        return 2
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout 必须为大于 0 的有限数值")

    try:
        target_services = _parse_target_services(args.services)
        verify = _parse_target_services(args.verify[0]) if args.verify else ()
        if not set(verify).issubset(target_services):
            parser.error("--verify 指定的客户端必须在 --services 目标范围内")
    except ValueError as exc:
        parser.error(str(exc))
    load_local_env()
    proxy, source, sys_proxy = detect_proxy_config(args.proxy, args.direct)
    run_kwargs: Dict[str, Any] = {
        "proxy": proxy,
        "proxy_source": source,
        "direct": args.direct,
        "timeout": args.timeout,
        "target_services": target_services,
        "schema_version": args.schema_version or SCHEMA_VERSION,
        "use_cache": not args.no_cache,
    }
    if sys_proxy is not None:
        run_kwargs["system_proxy"] = sys_proxy
    report = run_all_checks(**run_kwargs)

    if verify or args.spur:
        start = time.monotonic()
        if args.spur:
            if sys_proxy is not None:
                def _spur_get(url: str, p: str, d: bool, **kw: Any) -> HttpResponse:
                    req_proxy, req_direct = resolve_url_proxy(url, p, d, sys_proxy)
                    return http_get(url, req_proxy, req_direct, **kw)
                report.spur = read_spur(report.ipv4, proxy, args.direct, args.timeout, _spur_get)
            else:
                report.spur = read_spur(report.ipv4, proxy, args.direct, args.timeout, http_get)
        if verify:
            print("将执行所选客户端的单次模型请求，可能消耗账号额度。检测结果独立于网络探测。", file=sys.stderr)
            report.client_checks = (
                verify_clients(verify, proxy, args.direct, system_proxy=sys_proxy)
                if sys_proxy is not None
                else verify_clients(verify, proxy, args.direct)
            )
        report.elapsed_ms += int((time.monotonic() - start) * 1000)
        assess_report(report, target_services)
    if args.history:
        from .history import record_history
        report.history = (
            record_history(report, proxy=proxy, system_proxy=sys_proxy)
            if sys_proxy is not None
            else record_history(report, proxy=proxy)
        )
        report.recommendations = readiness_recommendations(report)
    if args.json:
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_report(report, use_color=use_color, verbose=args.verbose))

    if report.verdict in ("PASS", "WARN"):
        return 0
    if report.verdict == "UNKNOWN":
        return 3
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
