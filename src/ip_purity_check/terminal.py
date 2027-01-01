"""V3 中文终端视图。JSON 和 macOS 共用同一份结构化评价。"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional

from .guidance import WEB_ENTRY_NAMES, web_challenge_advice
from .history import MIN_SAMPLES, RECENT_DAYS
from .models import (
    ALL_SERVICE_ENDPOINT_IDS, GATEWAY_IDS, REPUTATION_CHECK_IDS, SERVICE_ENDPOINTS_MAP, TARGET_PRIMARY_API_IDS,
    CheckResult, ReadinessReport, ServiceReadiness, is_scorable_check,
    service_auxiliary_endpoints,
)
from .scoring import has_expected_response
from .system_proxy import SYSTEM_MACOS_PAC_SOURCE, SYSTEM_MACOS_SOURCE

_PROXY_SOURCE_LABELS = {
    SYSTEM_MACOS_SOURCE: "macOS 系统代理",
    SYSTEM_MACOS_PAC_SOURCE: "macOS PAC 自动代理（CLI 无法解析，走默认网络）",
}
_ROUTES = {
    "system_proxy": "系统代理", "system_bypass": "绕过系统代理", "configured_proxy": "指定代理",
    "no_proxy": "NO_PROXY 可能绕过", "direct": "未使用显式代理", "default": "默认网络 / TUN 未确认",
    "pac_skipped": "PAC 未执行", "webkit_system": "WebKit 系统设置", "webkit_custom": "WebKit 指定代理",
}


def proxy_source_label(source: str) -> str:
    return _PROXY_SOURCE_LABELS.get(source, source)

_RISK = {"low": "低风险", "elevated": "轻度风险", "high": "较高风险", "critical": "高风险"}
_EVIDENCE = {"full": "完整", "partial": "部分", "basic": "未配置风险库", "none": "无有效结果"}
_TIER = {"fast": "极速", "smooth": "流畅", "slow": "偏慢", "sluggish": "卡顿"}
_POLICY = {"supported": "列入支持范围", "unsupported": "未列入支持范围", "unknown": "支持情况待核实"}
_ADVICE = {"blocked": "核心 API 受阻", "policy_risk": "主力账号存在地区风险",
           "unverified": "证据不足"}
_STATUS = {"pass": "可达", "warn": "有提示", "fail": "受阻", "unknown": "未验证", "skip": "未检测"}
_CLIENT = {"verified": "回答匹配", "missing": "未找到客户端", "timeout": "超时", "failed": "运行失败",
           "unexpected": "未收到预期回答", "unavailable": "无法启动"}
_CLIENT_REASON = {
    "invalid_flag": "参数不兼容，请检查 CLI 版本",
    "auth_required": "未登录或凭证无效",
    "quota_exceeded": "额度或余额不足",
    "rate_limited": "触发限流",
    "network_error": "网络连接失败",
    "permission_denied": "权限受限",
}
_NETWORK = {"residential": "住宅特征", "isp": "固定宽带 ISP", "datacenter": "机房特征",
            "corporate": "企业网络", "education": "教育网络", "mobile": "移动网络"}
_SHARING = {"likely_shared": "IPQS 标记可能共享", "not_flagged": "IPQS 未标记共享，无法确认独享",
            "unknown": "共享程度未知"}
_NETWORK_WARNINGS = {"PROXY_TAGGED": "代理特征", "HOSTING_NETWORK": "机房特征",
                     "TOR_EXIT": "Tor 出口", "ANONYMOUS_TUNNEL": "匿名隧道", "SHARED_CONNECTION": "可能共享"}
_ENDPOINT_NAMES = {
    **WEB_ENTRY_NAMES,
    "openai_api": "OpenAI API", "claude_api": "Claude API", "google_gemini_api": "Gemini 网关",
    "antigravity_api": "Antigravity 网关", "antigravity_daily": "Antigravity Daily",
}
_REASON = {
    "API_CHALLENGE": "质询", "WEB_CHALLENGE": "质询", "SERVICE_RATE_LIMITED": "限流",
    "SLOW_RESPONSE": "偏慢", "SERVICE_UNAVAILABLE": "服务异常", "PROBE_ERROR": "探测异常",
    "PROXY_AUTH_REQUIRED": "代理需认证", "NETWORK_OFFLINE": "设备离线",
    "API_ACCESS_DENIED": "访问被拒", "WEB_ACCESS_DENIED": "访问被拒",
    "API_TIMEOUT": "连接超时", "WEB_TIMEOUT": "连接超时", "CONNECT_TIMEOUT": "连接超时",
    "DNS_FAILURE": "DNS 解析失败", "TLS_FAILURE": "TLS 失败", "CONNECT_REFUSED": "连接被拒",
    "CONNECTION_RESET": "连接重置", "PROXY_UNSUPPORTED": "代理不受支持", "CLIENT_UNAVAILABLE": "客户端不可用",
}


def _endpoint(label: str, check: Optional[CheckResult], *, compact: bool = False) -> str:
    if not is_scorable_check(check):
        return f"{label} 未验证"
    reason, meta = check.effective_reason_code, check.meta or {}
    state = _REASON.get(reason, _STATUS[check.status])
    if meta.get("response_issue"):
        detail = "最终来源不符" if meta["response_issue"] == "origin" else "返回网页或非预期内容"
        state = f"响应异常，{detail}，待确认"
    elif meta.get("region_denied"):
        state = "明确拒绝该地区"
    elif meta.get("unexpected_status"):
        state = "非预期响应"
    elif check.id in GATEWAY_IDS and has_expected_response(check):
        state = "仅网关可达，响应偏慢" if reason == "SLOW_RESPONSE" else "仅网关可达"
        if compact and label == "API":
            label = ""
    elif reason == "SLOW_RESPONSE" and check.status == "warn":
        state = "可达，响应偏慢"
    parts = []
    if meta.get("http_status") and (not compact or check.status != "pass" or label == "API"):
        parts.append(f"HTTP {meta['http_status']}")
    if not compact and check.latency_ms is not None:
        parts.append(f"{check.latency_ms}ms")
    if not compact and reason == "WEB_CHALLENGE" and check.client_mode:
        parts.append(check.client_mode)
    route = meta.get("probe_route")
    if route in _ROUTES and (not compact or route in ("system_bypass", "no_proxy")):
        parts.append(_ROUTES[route])
    if meta.get("proxy_connection_failed"):
        parts.append("代理端口连接失败")
    if not compact and isinstance(meta.get("error"), str) and meta["error"]:
        # 服务错误可能带完整请求地址或凭据，仅展示已分类的原因和 curl 错误码。
        if reason in _REASON:
            parts.append(reason)
        match = re.match(r"curl: \([0-9]{1,3}\)", meta["error"])
        if match:
            parts.append(match.group())
    return f"{label} {state}".strip() + (" (" + " · ".join(parts) + ")" if parts else "")


def _speed(service: ServiceReadiness, api: Optional[CheckResult], *, compact: bool = False) -> str:
    speed = service.speed
    warm = "未验证"
    if speed.warm_ms is not None:
        warm = f"{speed.warm_ms}ms {_TIER[speed.warm_tier]}"
    elif "WARM_PROBE_FAILED" in speed.reason_codes:
        timing = (api.timing or {}) if api else {}
        code = timing.get("warm_http_status")
        reason = _REASON.get(timing.get("warm_reason_code"), "")
        error = f"HTTP {code}" if code else "响应无效"
        if timing.get("warm_exit_code"):
            error = f"curl {timing['warm_exit_code']}"
        if reason:
            error += f" · {reason}"
        warm = f"异常 ({error}，未计入)"
    elif "WARM_NOT_REUSED" in speed.reason_codes:
        warm = "未复用连接"
    if speed.score is None:
        info = f" · 热连 {warm}" if "WARM_PROBE_FAILED" in speed.reason_codes else ""
        return "N/A · 缺少有效的 API 响应或计时" + info
    metric = "首字节  " if speed.metric == "ttfb" else "总耗时  "
    if compact and speed.metric == "ttfb":
        metric = ""
    scope = "（仅冷连）" if speed.warm_ms is None else ""
    return f"{metric}冷连 {speed.cold_ms}ms {_TIER[speed.cold_tier]}{scope} · 热连 {warm}"


def _speed_summary(selected: List[ServiceReadiness]) -> str:
    def span(samples: list) -> str:
        values = sorted((ms, tier) for ms, tier in samples if ms is not None)
        if not values:
            return "未验证"
        (low, best), (high, worst) = values[0], values[-1]
        duration = f"{low}ms" if low == high else f"{low}–{high}ms"
        tiers = "至".join(dict.fromkeys((_TIER[best], _TIER[worst])))
        if len(values) < len(selected):
            return f"{duration}（{len(values)}/{len(selected)}）"
        return f"{duration} {tiers}"

    parts = []
    for metric, name in (("ttfb", "首字节"), ("total", "总耗时")):
        measured = [s for s in selected if s.speed.metric == metric and s.speed.cold_ms is not None]
        speeds = [s.speed for s in measured]
        if not speeds:
            continue
        if len(measured) < len(selected):
            name += " · 仅 " + measured[0].title if len(measured) == 1 else " · 部分有效"
        cold = span([(s.cold_ms, s.cold_tier) for s in speeds])
        warm = span([(s.warm_ms, s.warm_tier) for s in speeds])
        parts.append(f"{name}  冷连 {cold} · 热连 {warm}")
    return "  |  ".join(parts) or "没有有效计时"


def _history_means(stats: Optional[dict]) -> List[str]:
    if not stats or stats.get("runs", 0) < 2:
        return []
    lines = []
    for row in stats.get("timing_means", []):
        name = "首字节" if row["metric"] == "ttfb" else "总耗时"
        lines.append(f"   当前 IP 历史  平均冷连 {row['cold_ms']}ms · 平均热连 {row['warm_ms']}ms"
                     f"（{row['client']} · {name} · {row['pairs']} 对）")
    return lines


def _observation_span(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}秒" if seconds > 0 else "不足1秒"
    hours, minutes = divmod(seconds // 60, 60)
    days, hours = divmod(hours, 24)
    return "".join(f"{n}{unit}" for n, unit in ((days, "天"), (hours, "小时"), (minutes, "分钟")) if n)


def _history_lines(stats: dict, *, verbose: bool) -> List[str]:
    if "unavailable" in stats:
        return ["出口或代理路径不确定，本次未记入历史。" if stats["unavailable"] == "unverified_path"
                else "本地历史不可用，请检查文件权限和 SQLite 支持。"]

    def rate(count: int, total: int) -> str:
        if not total:
            return "无有效响应"
        if total < MIN_SAMPLES:
            return f"{count}/{total}（样本不足）"
        return f"{count}/{total} ({round(100 * count / total, 1):g}%)"

    def distribution(record: dict) -> str:
        if not record["n"]:
            return "无样本"
        p95 = f" · P95 {record['p95']}ms" if record["p95"] is not None else ""
        return f"中位 {record['median']:g}ms{p95} (n={record['n']})"

    def date(key: str) -> str:
        return datetime.fromtimestamp(stats[key], timezone.utc).strftime("%m-%d %H:%M")

    def changes(key: str, observations: int) -> str:
        return f"{stats[key + '_changes']} (n={observations})" if observations >= 2 else "样本不足"

    rows = stats["endpoints"]
    attempts = sum(r["attempts"] for r in rows)
    responses = sum(r["responses"] for r in rows)
    collecting = " · 样本积累中" if stats["runs"] < MIN_SAMPLES else ""
    current_ip = f"当前 IP {stats['runs']} 次"
    if verbose or stats["runs"] == 1:
        current_ip += f"（始于 {date('first')} UTC）"
    if stats["runs"] >= 2:
        current_ip += f" · 观察跨度 {_observation_span(stats['last'] - stats['first'])}"
    path = f"IP {changes('ip', stats['path_runs'])} · ASN {changes('asn', stats['asn_observations'])}"
    if stats["country_observations"] >= 2 or not stats.get("geo_streak"):
        path += f" · 国家 {changes('country', stats['country_observations'])}"
    lines = [
        current_ip + collecting,
        f"出口变化  同代理配置 {stats['path_runs']} 次 · {path}",
    ]
    if stats.get("geo_streak"):
        streak = stats["geo_streak"]
        span = f"连续 {streak} 次" if streak > 1 else "本次"
        missing = stats.get("geo_missing_runs", 0)
        note = f"（早期 {missing} 次缺少可比定位）" if missing else ""
        lines.append(f"地区定位  {span}出现 {' / '.join(stats['geo_candidates'])} 定位分歧，未计入国家变化{note}")
    lines.append(f"首次请求  {responses}/{attempts} 次收到响应" if attempts else "首次请求  暂无可比样本")
    if verbose:
        lines.append(f"同配置观测范围  {date('path_first')} 至 {date('last')} UTC · 各项满 {MIN_SAMPLES} 个样本显示百分比或 P95")
        providers = {"abuseipdb": "AbuseIPDB", "scamalytics": "Scamalytics", "ipqs": "IPQS"}
        counts = stats.get("reputation_counts", {})
        facts = [f"{label} {counts[k]}" for k, label in providers.items() if counts.get(k)]
        if stats.get("runs_without_reputation_time"):
            facts.append(f"{stats['runs_without_reputation_time']} 次检测缺少来源时间")
        if facts:
            lines.append("信誉观测去重后  " + " · ".join(facts))
    for row in rows:
        notes = []
        if verbose or row["connection_failures"]:
            notes.append(f"连接失败 {rate(row['connection_failures'], row['attempts'])}")
        if verbose or row["challenges"]:
            streak = row.get("challenge_streak", 0)
            label = f"连续 {streak} 次触发质询" if streak > 1 else "探测质询"
            notes.append(f"{label} {rate(row['challenges'], row['responses'])}")
        for code, count in row.get("response_errors", {}).items():
            label = "非预期响应" if code == "PROBE_ERROR" else _REASON[code]
            notes.append(f"{label} {count} 次")
        if row["second_failures"]:
            notes.append(f"第二次异常 {row['second_failures']} 次")
        if notes:
            endpoint = row["endpoint"] if verbose else _ENDPOINT_NAMES[row["endpoint"]]
            lines.append(f"{endpoint} ({row['client']})  " + " · ".join(notes))
        if not verbose:
            continue
        for metric, values in row["timings"].items():
            unit = "首字节" if metric == "ttfb" else "总耗时"
            lines.append(f"  {unit}  冷连 {distribution(values['cold'])}  |  热连 {distribution(values['warm'])}")
    if verbose:
        lines.extend(_recent_service_lines(rows))
    hint = "" if verbose else " · 加 --verbose 查看诊断、端点明细和补检链接"
    lines.append("探测质询率不能推断账号验证频率" + hint)
    return lines


def _recent_service_lines(rows: List[dict]) -> List[str]:
    lines = []
    for row in rows:
        recent, previous = row.get("recent", {}), row.get("previous", {})
        if row["endpoint"] not in TARGET_PRIMARY_API_IDS or not recent.get("attempts"):
            continue
        total = recent["expected_observations"]
        expected = recent["expected_responses"]
        label = f"预期响应 {expected}/{total}" if total else "预期响应未记录"
        if total < recent["attempts"]:
            label += f" · 旧样本缺少标记 {recent['attempts'] - total} 次"
        if total >= MIN_SAMPLES:
            rate = 100 * expected / total
            label += f" ({rate:g}%)"
            if previous.get("expected_observations", 0) >= MIN_SAMPLES:
                baseline = 100 * previous["expected_responses"] / previous["expected_observations"]
                label += f" · 较前期 {rate - baseline:+g} 个百分点"
        lines.append(f"{_ENDPOINT_NAMES[row['endpoint']]} ({row['client']})  {label}")
        for metric, values in recent["timings"].items():
            unit = "首字节" if metric == "ttfb" else "总耗时"
            for key, phase in (("cold", "冷连"), ("warm", "热连")):
                dist = values[key]
                if not dist["n"]:
                    continue
                text = f"  {unit} {phase}  P50 {dist['median']:g}ms"
                if dist["p95"] is not None:
                    text += f" · P95 {dist['p95']}ms"
                text += f" (n={dist['n']})"
                old = previous.get("timings", {}).get(metric, {}).get(key, {})
                if dist["p95"] is not None and old.get("p95") is not None:
                    text += (f" · 较前期 P50 {dist['median'] - old['median']:+g}ms"
                             f" · P95 {dist['p95'] - old['p95']:+g}ms")
                lines.append(text)
    if lines:
        lines.insert(0, f"近 {RECENT_DAYS} 天各主探测最近 {MIN_SAMPLES} 次与此前 {MIN_SAMPLES} 次对比"
                     " · 两期各满 20 个有效样本显示变化 · 网关响应不代表模型可用")
    return lines


def _usage_lines(report: ReadinessReport) -> List[str]:
    if not report.usage:
        return []
    checks = {c.id: c for c in report.checks}

    def names(scenario: str) -> str:
        return "、".join(SERVICE_ENDPOINTS_MAP[k]["title"] for k in report.usage[scenario].targets)

    def web_name(endpoint: str) -> str:
        check = checks.get(endpoint)
        client = check.client_mode if check else None
        return _ENDPOINT_NAMES[endpoint] + (f"（{client}）" if client else "")

    agent = names("agent")
    browser = "、".join(map(web_name, report.usage["browser"].targets))
    account = names("account")
    agent_text = {
        "blocked": f"{agent} 主探测受阻或连接失败，请排查",
        "unexpected": f"{agent} 主探测响应异常，请核对状态码",
        "unverified": f"{agent} 主探测未确认，请核对网络及代理配置",
        "client": f"{agent} 客户端实测未通过，请核对登录和配置",
        "second": f"{agent} 第二次请求异常，请复测连接复用",
        "daily": "Antigravity Daily 需复核",
        "gateway_only": f"{agent} 仅确认网关响应，需另测实际调用",
        "client_verified": f"{agent} 客户端本次回答匹配，网络探测仅覆盖网关",
        "slow": f"{agent} 主探测响应偏慢",
        "cold_slow": f"主探测网络正常，{agent} 首次连接偏慢",
        "responded": "主探测网络正常",
    }[report.usage["agent"].code]
    challenge = web_challenge_advice(report)
    web_text = {
        "blocked": f"{browser} 受阻或连接失败，请用日常浏览器复核",
        "challenge": challenge,
        "unexpected": f"{browser} 响应异常，请复核",
        "unverified": f"{browser} 未确认，请用日常浏览器复核",
        "slow": f"{browser} 响应偏慢",
        "responded": "网页入口返回预期响应，未测浏览器登录",
    }[report.usage["browser"].code]
    if challenge and report.usage["browser"].code != "challenge":
        web_text = challenge if report.usage["browser"].code == "responded" else web_text + " · " + challenge
    account_text = {
        "restricted": f"{account} 有地区限制，请先核实服务资格",
        "high": "信誉库有高风险记录，建议暂停使用该出口并核实",
        "route": "请先核实服务出口和地区支持情况",
        "elevated": "请先核实 IP 风险提示和网络属性",
        "shared": "出口可能共享，请核实共享情况和出口稳定性",
        "no_records": "缺少有效信誉记录，请先补查并观察出口稳定性",
        "observe": "继续观察出口稳定性和共享情况",
    }[report.usage["account"].code]
    return [f"日常 Agent        {agent_text.strip()}", f"浏览器使用        {web_text.strip()}",
            f"主力账号长期使用  {account_text}"]


def _risk_signal(report: ReadinessReport) -> str:
    risk = report.risk
    traits = [text for code, text in _NETWORK_WARNINGS.items() if code in risk.reason_codes]
    unverified = "EGRESS_UNVERIFIED" in risk.reason_codes
    if risk.observation == "no_alert":
        if traits:
            signal = "、".join(traits) + " · 现有举报与欺诈分未触发警告"
        elif unverified or "ASN_UNKNOWN" in risk.reason_codes:
            signal = "已有信誉记录未见明显异常"
        else:
            signal = "低风险" if risk.level == "low" else "暂未发现明显风险"
    else:
        observation = {"warning": "信誉库有风险提示", "high": "信誉库有高风险记录",
                       "unavailable": "暂无有效信誉记录，证据不足"}[risk.observation]
        signal = " · ".join(filter(None, [_RISK.get(risk.level), observation, *traits]))
    if unverified:
        signal += "（出口归属待核）"
    return signal


def _network_traits(report: ReadinessReport, *, verbose: bool) -> List[str]:
    names = {"abuseipdb": "AbuseIPDB", "ipqs": "IPQS", "spur": "Spur"}
    traits = []
    for provider, kind in report.risk.network_types.items():
        trait = _NETWORK[kind]
        if verbose:
            trait = f"{names[provider]} · {trait}"
        if trait not in traits:
            traits.append(trait)
    if verbose and "TOR_EXIT" in report.risk.reason_codes:
        traits.append("AbuseIPDB 标记 Tor 出口")
    if report.spur:
        if report.spur.status != "observed":
            traits.append({"no_token": "Spur 缺少有效的 SPUR_TOKEN", "no_ip": "Spur 缺少 IPv4",
                           "unavailable": "Spur 查询无有效结果"}[report.spur.status])
        if report.spur.client_count is not None:
            traits.append(f"Spur 观测连接数 {report.spur.client_count}，不能换算为人数")
        if verbose and report.spur.anonymous_tunnel:
            traits.append("Spur 标记匿名隧道")
    return traits


def _risk_facts(report: ReadinessReport) -> List[str]:
    risk, cov = report.risk, report.coverage
    facts = []
    cached = 0
    for c in report.checks:
        if (c.id not in REPUTATION_CHECK_IDS or not is_scorable_check(c) or c.layer != "reputation"
                or c.status == "skip"):
            continue
        meta = c.meta or {}
        if c.reason_code == "DATA_QUALITY" or c.status == "unknown":
            if c.id == "ipqs" and meta.get("api_message") == "Insufficient credits":
                facts.append("IPQS 额度不足")
            continue
        cached += int(meta.get("cached") is True)
        if c.id == "abuseipdb" and "reports" in meta:
            fact = f"AbuseIPDB 近 90 天举报 {meta['reports']} 次"
            if meta.get("score", 0) >= 15:
                fact += f"（置信分 {meta['score']}）"
            facts.append(fact)
        if c.id == "scamalytics" and "score" in meta:
            fact = f"Scamalytics {meta['score']}/100"
            if meta.get("risk") in ("medium", "high", "very high", "very_high"):
                fact += f"（{meta['risk']}）"
            facts.append(fact)
        if c.id == "ipqs" and "score" in meta:
            fact = f"IPQS {meta['score']}/100"
            if meta.get("flags"):
                fact += f"（{', '.join(meta['flags'])}）"
            facts.append(fact)
    count = f"{cov.reputation_succeeded}/{risk.providers_total}"
    evidence = _EVIDENCE[risk.evidence_level]
    if risk.evidence_level == "partial" and cov.reputation_succeeded == risk.providers_total:
        # 出口归属尚待核实，所有风险库都有结果也无法确认证据完整。
        evidence += f" · 风险库 {count}"
    else:
        evidence += f"（{count}）"
    if cached:
        evidence += f" · 缓存 {cached} 项"
    ipv6 = "IPv6 未验证" if not cov.ipv6_verified else (
        "IPv6 地区不一致" if "IPV6_COUNTRY_MISMATCH" in report.reason_codes else "IPv6 已验证")
    context = [evidence, _SHARING[risk.sharing], ipv6, *_network_traits(report, verbose=False)]
    lines = ["   证据完整度  " + " · ".join(context)]
    if facts:
        lines.append("   信誉记录    " + " · ".join(facts))
    return lines


def _answers(report: ReadinessReport, selected: List[ServiceReadiness]) -> List[str]:
    counts = []
    for scope, label in (("api", "接口可达"), ("gateway", "仅网关可达")):
        if any(s.probe_scope == scope for s in selected):
            counts.append(f"{label} {sum(s.expected_response and s.probe_scope == scope for s in selected)}")
    for state, label in (("fail", "受阻或连接失败"), ("warn", "响应异常"), ("unknown", "未确认")):
        count = sum(s.api_status == state and not s.expected_response for s in selected)
        if count:
            counts.append(f"{label} {count}")
    clients = [report.client_checks[s.id] for s in selected if s.id in report.client_checks]
    usage = "账号登录、模型调用未验证"
    if clients:
        usage = f"客户端实测通过 {sum(c.status == 'verified' for c in clients)}/{len(clients)}"
        if len(clients) < len(selected):
            usage += f" · 其余 {len(selected) - len(clients)} 项未测"
    return [
        "① 服务可用性  " + " · ".join(counts) + "  |  " + usage,
        f"② IP 纯净度   {_risk_signal(report)}  |  验证频率和封控风险未知",
        *_risk_facts(report),
        "③ 网络速度    " + _speed_summary(selected),
    ]


def format_readiness(report: ReadinessReport, use_color: bool, *, verbose: bool = False) -> str:
    def style(message: str, code: str = "1") -> str:
        return f"\033[{code}m{message}\033[0m" if use_color else message

    def badge(status: str) -> str:
        color = {"pass": "32", "gate": "36", "warn": "33", "fail": "31"}.get(status, "90")
        return style(f"[{status.upper()}]", color)

    selected = [s for s in report.services if s.target]
    passed = sum(s.expected_response for s in selected)
    by_id = {c.id: c for c in report.checks}
    cov = report.coverage
    location = " ".join(dict.fromkeys(filter(None, (report.country, report.region, report.city))))
    if "GEO_DISAGREEMENT" in report.reason_codes and selected:
        location = " / ".join(selected[0].region_policy.candidates) + "（定位分歧）"
    provider = " ".join(filter(None, (report.asn, report.isp or report.org)))
    identity = "  |  ".join(filter(None, (report.ipv4 or "未知", location, provider, report.timezone)))
    lookup = by_id.get("egress_ip")
    sources = (lookup.meta or {}).get("ip_sources", []) if is_scorable_check(lookup) else []
    bypass = {s.get("probe_route") for s in sources}
    if "system_bypass" in bypass:
        identity += "  |  IP 查询绕过系统代理，服务出口待核"
    elif "no_proxy" in bypass:
        identity += "  |  IP 查询可能因 NO_PROXY 绕过代理，服务出口待核"
    lines = [
        style(f"=== IP 纯净度与 AI 服务体检 (v{report.scoring_version}) ===", "1;36"),
        f"当前出口  {identity}",
        f"代理配置  {report.proxy_used}  [{proxy_source_label(report.proxy_source)}]",
        f"{badge(report.verdict.lower())} {report.verdict_label}",
        f"主探测预期响应 {passed}/{len(selected)}  ·  核心证据覆盖 {cov.core_passed}/{cov.core_total}"
        f"  ·  耗时 {report.elapsed_ms / 1000:.2f}s",
        "",
        *[style(line) for line in _answers(report, selected)],
        *_history_means(report.history),
        "",
        *_usage_lines(report),
        "",
        style("各服务探测") + ("  网页与账号入口仅记录 HTTP 请求，未测登录耗时。路径为探测配置，服务实际出口未确认" if verbose else
                              "  冷连和热连优先显示主探测首字节耗时，未测模型生成速度或登录耗时"),
    ]
    visited = set()
    common_policy = not verbose and len(selected) > 1 and all(
        s.region_policy.status == "supported" and s.region_policy.candidates == selected[0].region_policy.candidates
        for s in selected
    )
    for service in selected:
        api_id = SERVICE_ENDPOINTS_MAP[service.id]["primary_api"]
        channels = [(api_id, "API"), *service_auxiliary_endpoints(service.id)]
        if service.id == "claude" and "claude_web_safari" in by_id:
            channels.append(("claude_web_safari", "Safari"))
        descriptions = []
        for endpoint, label in channels:
            check = by_id.get(endpoint)
            if endpoint == "google_oauth":
                label = "Google 账号入口"
            if endpoint in visited and verbose:
                descriptions.append(f"{label} 同上")
            elif endpoint in visited and is_scorable_check(check) and check.status == "pass":
                continue
            elif check and not is_scorable_check(check):
                descriptions.append(f"{label} 未计入")
            else:
                descriptions.append(_endpoint(label, check, compact=not verbose))
            visited.add(endpoint)
        delimiter = "  |  " if verbose else " · "
        # GATE 只标注成功的网关探测，保留渠道异常和报告协议中的原始状态。
        gateway = service.status == "pass" and service.probe_scope == "gateway" and service.expected_response
        row = f"{badge('gate' if gateway else service.status)} {service.title:<12} " + delimiter.join(descriptions)
        if not verbose:
            row += "  |  " + _speed(service, by_id.get(api_id), compact=True)
        lines.append(row)
        client = report.client_checks.get(service.id)
        if client:
            detail = f"（{_CLIENT_REASON[client.reason]}）" if client.reason in _CLIENT_REASON else ""
            lines.append(f"       客户端实测  {_CLIENT[client.status]}{detail} · 含启动总耗时 {client.elapsed_ms}ms")
        policy = service.region_policy
        association = "，另查账号关联地区和方案资格" if policy.basis == "account" else ""
        policy_label = _POLICY[policy.status]
        if len(policy.candidates) > 1:
            policy_label = {"supported": "候选地区均在列", "unsupported": "候选地区均未列入",
                            "unknown": "候选地区支持情况待核实"}[policy.status]
        hint = _ADVICE.get(service.advice)
        if not common_policy:
            lines.append(f"       地区 {' / '.join(policy.candidates) or '未知'} {policy_label}{association}"
                         + (f"  ·  {hint}" if hint else ""))
        elif hint:
            lines.append(f"       {hint}")
    if common_policy:
        regions = selected[0].region_policy.candidates
        label = "候选地区均在列" if len(regions) > 1 else "列入支持范围"
        account = " · Antigravity 另查账号关联地区和方案资格" if any(
            s.region_policy.basis == "account" for s in selected) else ""
        lines.append(f"       地区 {' / '.join(regions)} {label} · 实际分流可能不同{account}")
    if selected and verbose:
        lines.append(f"       名单核验于 {selected[0].region_policy.checked_at}，按查询出口比对，实际分流可能不同。")
    if any(s.id in report.client_checks for s in selected):
        lines.append("       客户端仅验证本地配置下的一次回答，使用的模型、账号和出口可能与 HTTP 探测不同。")

    if not verbose:
        lines.append("")
        if report.history:
            summary = _history_lines(report.history, verbose=False)
            lines.extend([style("本机探测历史") + "  " + summary[0], *summary[1:]])
        else:
            lines.append("加 --history 记录本机样本，查看出口变化、质询次数和冷连、热连均值。")
        if not report.history or "unavailable" in report.history:
            lines.append("加 --verbose 查看风险库、连接诊断和补检链接。")
        return "\n".join(lines)

    risk = report.risk
    reference = f" · 信誉参考 {risk.score}/100" if risk.score is not None else ""
    lines.extend((
        "", style("IP 纯净度") + f"  {_risk_signal(report)}{reference}",
        f"风险库有效 {cov.reputation_succeeded}/{risk.providers_total} · 已配置 {cov.reputation_configured}"
        f"  |  IPv6 {'已验证' if cov.ipv6_verified else '未验证'}",
    ))
    traits = _network_traits(report, verbose=True)
    lines.append("网络属性  " + "  |  ".join([_SHARING[risk.sharing], *traits]))
    for check in report.checks:
        if check.id in ALL_SERVICE_ENDPOINT_IDS or not is_scorable_check(check) or check.status == "skip":
            continue
        meta = check.meta or {}
        cached = ""
        if meta.get("cached"):
            observed = datetime.fromtimestamp(meta["observed_at"], timezone.utc)
            cached = f" · 缓存 {observed:%Y-%m-%d %H:%M} UTC"
        lines.append(f"{badge(check.status)} {check.name}  {check.summary}{cached}")
        if check.id == "egress_ip":
            for source in sources:
                if source.get("probe_route") in _ROUTES:
                    lines.append(f"       {source['source']} · {_ROUTES[source['probe_route']]}")
        if check.details and check.status != "pass":
            lines.append(f"       {check.details}")

    lines.extend(("", style("网络速度") + "  仅计主探测预期响应，未测模型首字或生成速度"))
    for service in selected:
        check = by_id.get(SERVICE_ENDPOINTS_MAP[service.id]["primary_api"])
        lines.append(f"{service.title:<12} {_speed(service, check)}")
        timing = check.timing if is_scorable_check(check) else None
        if timing:
            parts = [f"{name} {timing[key]}ms" for key, name in
                     (("connect_ms", "TCP"), ("tls_ms", "TLS"), ("ttfb_ms", "TTFB")) if key in timing]
            if parts:
                lines.append("             " + " · ".join(parts))
    if report.history:
        lines.extend(("", style("本机探测历史"), *_history_lines(report.history, verbose=verbose)))
    if report.recommendations:
        lines.extend(("", style("进一步排查")))
        lines.extend(f"  - {item}" for item in report.recommendations)
    if report.manual_links:
        lines.extend(("", style("网页补检链接（含查询出口 IP）")))
        lines.extend(f"  - {link['name']}  {link['url']}" for link in report.manual_links)
    return "\n".join(lines)
