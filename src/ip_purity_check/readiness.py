"""V3 的证据归属、分级和目标服务判定。实时和离线重算不依赖历史或网络。"""

from __future__ import annotations

from dataclasses import replace
from typing import Dict, List, Optional, Tuple

from .evidence import IP_SOURCES
from .guidance import usage_advice, web_challenge_advice
from .models import (
    ALL_SERVICE_ENDPOINT_IDS,
    EXPECTED_API_STATUSES,
    EXPECTED_WEB_STATUSES,
    GATEWAY_IDS,
    REPUTATION_CHECK_IDS,
    SERVICE_ENDPOINTS_MAP,
    TARGET_PRIMARY_API_IDS,
    CheckResult,
    CoverageInfo,
    ReadinessReport,
    RiskAssessment,
    ServiceReadiness,
    SpurObservation,
    has_endpoint_evidence,
    is_scorable_check,
    service_auxiliary_endpoints,
    target_endpoint_ids,
)
from .policy import assess_services
from .regions import region_policy
from .risk_cache import risk_result, valid_risk_meta
from .scoring import assess_speed, has_expected_response
from .system_proxy import SYSTEM_MACOS_PAC_SOURCE, SYSTEM_MACOS_SOURCE


def _provider_evidence(check: CheckResult) -> Optional[CheckResult]:
    """校验原始供应商字段并按同一规则重建明细，保留缓存时间。"""
    if (not is_scorable_check(check) or check.status in ("skip", "unknown")
            or check.reason_code == "DATA_QUALITY" or check.layer != "reputation"):
        return None
    record = {k: v for k, v in (check.meta or {}).items() if k not in ("cached", "observed_at")}
    if not valid_risk_meta(check.id, record):
        return None
    result = replace(risk_result(check.id, check.meta), penalty=0)
    if check.id == "abuseipdb" and result.status == "pass" and not record["reports"]:
        return replace(result, summary=f"近 90 天未见举报（置信分 {record['score']}）")
    if check.id == "abuseipdb" and result.status == "pass" and record["reports"] > 0:
        detail = f"置信分 {record['score']}, 举报 {record['reports']} 次"
        return replace(result, status="warn", summary=f"有历史举报 ({detail})")
    return result


def assess_risk(
    ip_type: str, checks: Dict[str, CheckResult], *, trusted: bool, spur: Optional[SpurObservation] = None,
) -> Tuple[RiskAssessment, str, CoverageInfo]:
    """只看可归属到出口的风险库与网络属性。访问质询、限流、地区策略不计入 IP 信誉。"""
    risk = RiskAssessment()
    coverage = CoverageInfo()
    signals: List[str] = []
    valid: Dict[str, CheckResult] = {}
    for provider in REPUTATION_CHECK_IDS:
        check = checks.get(provider)
        if not check or not is_scorable_check(check) or check.status == "skip":
            continue
        coverage.reputation_configured += 1
        evidence = _provider_evidence(check)
        if evidence is not None:
            valid[provider] = evidence
    coverage.reputation_succeeded = len(valid)
    if spur:
        if spur.status != "observed":
            signals.append("CONTEXT_UNAVAILABLE")
        if spur.network_type:
            risk.network_types["spur"] = spur.network_type
        if spur.anonymous_tunnel:
            signals.append("ANONYMOUS_TUNNEL")
    for provider, record in valid.items():
        meta = record.meta or {}
        if "network_type" in meta:
            risk.network_types[provider] = meta["network_type"]
        if meta.get("is_tor"):
            signals.append("TOR_EXIT")
        if "shared_connection" in meta:
            risk.sharing = "likely_shared" if meta["shared_connection"] else "not_flagged"
            if meta["shared_connection"]:
                signals.append("SHARED_CONNECTION")
    if not coverage.reputation_configured:
        mode, risk.evidence_level = "basic", "basic"
        signals.append("REPUTATION_UNCONFIGURED")
    else:
        mode = "enriched" if len(valid) == coverage.reputation_configured else "partial"
        if not valid:
            signals.append("REPUTATION_UNAVAILABLE")
        elif len(valid) < len(REPUTATION_CHECK_IDS) or not trusted:
            risk.evidence_level = "partial"
            signals.append("REPUTATION_PARTIAL")
        else:
            risk.evidence_level = "full"

    if ip_type == "proxy/vpn":
        signals.append("PROXY_TAGGED")
    elif ip_type == "hosting":
        signals.append("HOSTING_NETWORK")
    elif ip_type not in ("isp/residential", "mobile"):
        signals.append("ASN_UNKNOWN")
    if not trusted:
        signals.append("EGRESS_UNVERIFIED")
    if "datacenter" in risk.network_types.values() and "HOSTING_NETWORK" not in signals:
        signals.append("HOSTING_NETWORK")

    severe = sum(result.status == "fail" for result in valid.values())
    if valid:
        risk.observation = "no_alert"
    if severe:
        risk.observation = "high"
        signals.append("REPUTATION_HIGH_RISK")
        risk.level = "critical" if severe > 1 else "high"
    elif any(result.status == "warn" for result in valid.values()):
        risk.observation = "warning"
        risk.level = "elevated"
        signals.append("REPUTATION_WARNING")
    elif any(code in signals for code in ("PROXY_TAGGED", "HOSTING_NETWORK", "TOR_EXIT", "ANONYMOUS_TUNNEL")):
        risk.level = "elevated"
    elif risk.evidence_level == "full" and "ASN_UNKNOWN" not in signals:
        risk.level = "low"
        # 两家的低风险分段不同。仅当两项都落在较窄的低分段时才给参考值。
        worst = max(valid[key].meta["score"] for key in ("scamalytics", "ipqs"))
        if worst < 20 and risk.sharing != "likely_shared":
            risk.score = 100 - worst
    risk.reason_codes = signals
    return risk, mode, coverage


def ip_type_observation(ip_type: str, details: str) -> CheckResult:
    status, description, penalty, reason = {
        "isp/residential": ("pass", "ISP 网络倾向，住宅属性未经验证", 0, ""),
        "mobile": ("pass", "移动蜂窝网络倾向", 0, ""),
        "hosting": ("warn", "机房或云厂商 IP，未确认滥用", 8, "HOSTING_NETWORK"),
        "proxy/vpn": ("warn", "公共库标记为 Proxy / VPN，需结合滥用库判断", 12, "PROXY_TAGGED"),
        "unknown": ("unknown", "未能明确识别 IP 类型", 0, "ASN_UNKNOWN"),
    }[ip_type]
    return CheckResult(name="IP 类型", status=status, summary=description, details=details, penalty=penalty,
                       id="ip_type", reason_code=reason, layer="reputation")


def egress_observation(
    report: ReadinessReport, trusted: bool, conflict: bool, details: str = "",
    sources: Optional[List[Dict[str, str]]] = None,
) -> CheckResult:
    """出口检查只描述观测质量。是否支持这个地区由各服务单独判断。"""
    address_conflict = False
    ip_trusted = trusted and not conflict and bool(report.country)
    candidates = []
    if sources:
        same = [s for s in sources if s["ipv4"] == report.ipv4]
        candidates = list(dict.fromkeys(s["country"] for s in same if s["country"]))
        if sources[0]["ipv4"] != report.ipv4 or (candidates[0] if candidates else "") != report.country:
            raise ValueError("出口地址或主要地区与 ip_sources 不一致")
        address_conflict = len(same) != len(sources)
        secure = [s for s in same if IP_SOURCES[s["source"]] == "https"]
        trusted = bool(report.country) and any(s["country"] == report.country for s in secure)
        ip_trusted = bool(secure) and not address_conflict
        # 旧版仅有冲突位。缺少可解释该位的证据时保留保守结论。
        if conflict and not address_conflict and len(candidates) < 2:
            ip_trusted = False
    if address_conflict:
        status, reason, state = "warn", "IP_SOURCE_MISMATCH", "address_conflict"
        label = "出口 IP 观测不一致，服务路径待核实"
    elif len(candidates) > 1:
        status, reason, state = "warn", "GEO_DISAGREEMENT", "geo_disagreement"
        label = "同一 IP 定位存在分歧（" + " / ".join(candidates) + "）"
    elif not report.country:
        status, reason, state = "unknown", "COUNTRY_UNKNOWN", "country_unknown"
        label = "缺少地区信息"
    elif conflict:
        status, reason, state = "warn", "IP_SOURCE_MISMATCH", "conflict"
        label = "出口来源冲突，缺少可区分地址和定位的证据"
    elif not trusted:
        status, reason, state = "warn", "EGRESS_UNVERIFIED", "unverified"
        label = "缺少 HTTPS 地区证据"
    else:
        status, reason, state = "pass", "", "verified"
        label = "HTTPS 地区查询成功"
    location = " ".join(filter(None, (report.country, report.city)))
    meta = {"egress_state": state, "country_trusted": trusted, "ip_trusted": ip_trusted,
            "source_conflict": conflict or address_conflict or len(candidates) > 1}
    if sources:
        meta["ip_sources"] = sources
    return CheckResult(
        name="出口 IP 与地区", id="egress_ip", status=status, reason_code=reason, layer="egress",
        summary=f"{report.ipv4} {location} — {label}", details=details,
        meta=meta,
    )


def _assess_services(
    checks: Dict[str, CheckResult], targets: Tuple[str, ...], country: str,
    trusted: bool, candidates: List[str],
) -> List[ServiceReadiness]:
    results = []
    egress = checks.get("egress_ip")
    sources = (egress.meta or {}).get("ip_sources", []) if is_scorable_check(egress) else []
    lookup_bypass = any(row.get("probe_route") in ("system_bypass", "no_proxy") for row in sources)
    for base in assess_services(checks, targets):
        api_id = SERVICE_ENDPOINTS_MAP[base.id]["primary_api"]
        api = checks.get(api_id)
        observed = has_endpoint_evidence(api)
        status = api.status if observed else "unknown"
        aux = [has_endpoint_evidence(checks.get(eid)) or (
            eid == "claude_web" and has_endpoint_evidence(checks.get("claude_web_safari"))
        ) for eid, _ in service_auxiliary_endpoints(base.id)]
        evidence = "full" if observed and all(aux) else "partial" if observed or any(aux) else "none"
        # IP 查询出口未必适用于配置了例外规则的服务。共享登录入口同样影响相关产品。
        routes_differ = lookup_bypass or any(
            c and is_scorable_check(c) and c.status != "skip"
            and (c.meta or {}).get("probe_route") in ("system_bypass", "no_proxy")
            for c in (checks.get(eid) for eid in target_endpoint_ids([base.id]))
        )
        policy = region_policy(base.id, country, trusted=trusted and not routes_differ, candidates=candidates)
        speed = assess_speed(api)
        item = ServiceReadiness(**vars(base), api_status=status, region_policy=policy,
                                probe_scope="gateway" if api_id in GATEWAY_IDS else "api",
                                expected_response=has_expected_response(api),
                                evidence_level=evidence, speed=speed)
        # Web / OAuth / Daily / Safari 受阻时保留渠道细节，不能把主 API 判死。
        if status in ("fail", "unknown"):
            item.status = status
        elif item.status != "pass" or not all(aux):
            item.status = "warn"
        if "WARM_PROBE_FAILED" in speed.reason_codes:
            item.reason_codes.append("WARM_PROBE_FAILED")
            item.detail_codes = [*(item.detail_codes or []), "api:warm_failed"]
            item.detail = " · ".join(filter(None, (item.detail, "第二次请求异常")))
            if item.status == "pass":
                item.status = "warn"
        slow = (speed.score is not None and speed.score < 60) or "sluggish" in (speed.cold_tier, speed.warm_tier)
        if slow and "SLOW_RESPONSE" not in item.reason_codes:
            item.reason_codes.append("SLOW_RESPONSE")
        if routes_differ:
            item.reason_codes.append("PROXY_ROUTE_EXCEPTION")
        if policy.status != "supported":
            item.reason_codes.append("REGION_UNSUPPORTED" if policy.status == "unsupported" else "REGION_UNKNOWN")
        if status == "fail":
            item.advice = "blocked"
        elif policy.status == "unsupported":
            item.advice = "policy_risk"
        elif status == "unknown" or policy.status == "unknown" or evidence != "full":
            item.advice = "unverified"
        elif item.status == "warn" or slow:
            item.advice = "caution"
        else:
            item.advice = "reachable"
        results.append(item)
    return results


def _normalize_endpoint(c: CheckResult) -> CheckResult:
    """重算时拒绝将与协议或结构化观测冲突的通过记录当成有效响应。"""
    if c.status == "skip":
        return c
    meta = c.meta or {}
    code = meta.get("http_status")
    api = c.id in EXPECTED_API_STATUSES
    denial = "API_ACCESS_DENIED" if api else "WEB_ACCESS_DENIED"

    def corrected(status: str, reason: str, layer: str, message: str) -> CheckResult:
        if (c.status, c.reason_code, c.layer) == (status, reason, layer):
            return c
        return replace(c, status=status, reason_code=reason, layer=layer,
                       summary=message, details="")

    def invalid() -> CheckResult:
        status = "unknown" if c.id in TARGET_PRIMARY_API_IDS else "warn"
        return corrected(status, "PROBE_ERROR", "detector", "缺少有效的 HTTP 探测证据")

    if meta.get("response_issue"):
        return corrected("unknown" if c.id in TARGET_PRIMARY_API_IDS else "warn",
                         "PROBE_ERROR", "detector", "响应异常，待确认")
    if meta.get("invalid_response") or (
        c.layer == "detector" and c.reason_code == "PROBE_ERROR" and not meta.get("incomplete_response")
    ):
        return invalid()
    if (c.status == "unknown" or c.layer == "detector") and not meta.get("incomplete_response"):
        return c
    if code == 407:
        return corrected("warn", "PROXY_AUTH_REQUIRED", "L1", "HTTP 407 代理需要认证")
    if meta.get("region_denied"):
        return corrected("fail", denial, "L2", "服务明确拒绝该地区")
    if c.effective_reason_code in ("WEB_CHALLENGE", "API_CHALLENGE"):
        expected_reason = "API_CHALLENGE" if api else "WEB_CHALLENGE"
        must_fail = api or c.client_mode == "browser-tls"
        if must_fail and (c.status != "fail" or c.reason_code != expected_reason or c.layer != "L2"):
            return corrected("fail", expected_reason, "L2", "收到访问质询")
        if not must_fail and (c.status == "pass" or c.reason_code != expected_reason or c.layer != "L2"):
            return corrected("warn", expected_reason, "L2", "收到访问质询")
        return c
    if code == 429:
        return corrected("warn", "SERVICE_RATE_LIMITED", "L2", "HTTP 429 触发限流")
    if code and 500 <= code <= 599:
        return corrected("warn", "SERVICE_UNAVAILABLE", "L2", f"HTTP {code} 目标服务异常")
    if code in (403, 451) or c.effective_reason_code == denial:
        return corrected("fail", denial, "L2", "访问被拒")
    if meta.get("incomplete_response"):
        status = "unknown" if c.id in TARGET_PRIMARY_API_IDS else "warn"
        return corrected(status, "PROBE_ERROR", "detector", "响应超出解析限制")
    if meta.get("partial_response"):
        return corrected("warn", "PROBE_ERROR", "L1", "响应未完成")
    if c.status == "pass" and c.reason_code and not (c.id == "claude_web_safari" and c.reason_code == "WEB_OK"):
        return invalid()
    if c.status == "pass" or c.reason_code == "SLOW_RESPONSE":
        if not code and c.id != "claude_web_safari":
            return corrected("unknown", "PROBE_ERROR", "L1", "缺少 HTTP 状态")
        if code and (code not in EXPECTED_API_STATUSES.get(c.id, EXPECTED_WEB_STATUSES)
                     or meta.get("unexpected_status")):
            c.meta = dict(meta, unexpected_status=True)
            return corrected("warn", "PROBE_ERROR", "L1", f"非预期 HTTP {code}")
    return c


def _normalize_check(check: CheckResult, *, has_ipv4: bool) -> CheckResult:
    """对 V3 证据重建关键性，忽略总分和旧版扣分。"""
    c = replace(check, penalty=0, critical=False)
    if not is_scorable_check(c):
        return c
    if c.id in ALL_SERVICE_ENDPOINT_IDS:
        c = _normalize_endpoint(c)
        c.critical = c.id in TARGET_PRIMARY_API_IDS and c.status == "fail"
    elif c.id in REPUTATION_CHECK_IDS and c.status != "skip":
        if not has_ipv4:
            return replace(c, status="unknown", reason_code="DATA_QUALITY", summary="缺少 IPv4，未执行查询",
                           meta={"missing_ipv4": True}, details="")
        if c.reason_code == "DATA_QUALITY" and c.status in ("warn", "unknown"):
            return c
        return _provider_evidence(c) or replace(
            c, status="unknown", reason_code="DATA_QUALITY", summary="缺少有效的风险库观测",
            meta={"invalid_response": True}, details="",
        )
    return c


def normalize_checks(report: ReadinessReport, checks: List[CheckResult]) -> List[CheckResult]:
    normalized = [_normalize_check(c, has_ipv4=bool(report.ipv4)) for c in checks]
    if not report.ipv4 or report.ip_type not in ("isp/residential", "mobile", "proxy/vpn", "hosting"):
        report.ip_type = "unknown"
    for i, check in enumerate(normalized):
        if check.id != "ip_type" or not is_scorable_check(check) or check.status == "skip":
            continue
        # 结构化代理或机房标记优先于仅由运营商名称推测出的普通 ISP 属性。
        if report.ipv4 and check.layer == "reputation":
            if check.reason_code == "PROXY_TAGGED":
                report.ip_type = "proxy/vpn"
            elif check.reason_code == "HOSTING_NETWORK" and report.ip_type != "proxy/vpn":
                report.ip_type = "hosting"
        normalized[i] = replace(ip_type_observation(report.ip_type, check.details), penalty=0)
    return normalized


def assess_report(report: ReadinessReport, targets: Tuple[str, ...]) -> ReadinessReport:
    """同一组观测只裁决一次。按所选目标合并机器判定，不计算加权总分。"""
    by_id = {c.id: c for c in report.checks if c.id}
    egress = by_id.get("egress_ip")
    v6 = by_id.get("ipv6_leak")
    observed = has_endpoint_evidence(egress)
    meta = (egress.meta or {}) if is_scorable_check(egress) and egress.layer == "egress" else {}
    address_only = (meta.get("egress_state") == "country_unknown" and meta.get("ip_sources")
                    and not report.country)
    ip_trusted = bool(report.ipv4 and (observed or address_only) and meta.get("ip_trusted") is True)
    trusted = bool(ip_trusted and report.country and meta.get("country_trusted") is True)
    candidates = list(dict.fromkeys(s["country"] for s in meta.get("ip_sources", [])
                                    if s["country"] and s["ipv4"] == report.ipv4))
    if report.ipv6 and report.ipv6_country and is_scorable_check(v6):
        if not trusted or (len(candidates) > 1 and report.ipv6_country in candidates):
            v6.status, v6.reason_code = "unknown", "IPV6_UNVERIFIED"
            v6.summary = "IPv4 定位未确定，无法验证 IPv6 地区一致性"
            v6.details = f"IPv6: {report.ipv6} ({report.ipv6_country})"
            v6.meta = {"ipv6_state": "unverified_location"}
        elif len(candidates) > 1:
            v6.summary = f"IPv6 地区 {report.ipv6_country} 与 IPv4 候选地区 {' / '.join(candidates)} 均不同"
            v6.details = f"IPv6: {report.ipv6}，请核实实际分流"
    v6_reason = v6.effective_reason_code if v6 else ""
    mismatch = v6_reason == "IPV6_COUNTRY_MISMATCH"
    risk, mode, coverage = assess_risk(report.ip_type, by_id, trusted=ip_trusted and not mismatch, spur=report.spur)
    report.risk, report.assessment_mode = risk, mode
    coverage.ipv6_verified = bool(is_scorable_check(v6) and (v6.status == "pass" or mismatch))
    # 出口及信誉是所有服务共用的证据，保留总体告警，按产品单独处理地区适用性。
    shared_warning = (mode == "partial" or risk.level in ("elevated", "high", "critical")
                      or risk.evidence_level == "partial" or risk.sharing == "likely_shared" or mismatch
                      or "CONTEXT_UNAVAILABLE" in risk.reason_codes or len(candidates) > 1)
    report.services = _assess_services(by_id, targets, report.country, trusted, candidates)
    selected = [s for s in report.services if s.target]
    for service in selected:
        client = report.client_checks.get(service.id)
        if client and client.status != "verified":
            service.reason_codes.append("CLIENT_CHECK_UNVERIFIED")
            if service.advice == "reachable":
                service.advice = "caution"
    core = [bool(report.ipv4), bool(report.country), observed]
    core.extend(s.api_status in ("pass", "warn", "fail") for s in selected)
    coverage.core_total, coverage.core_passed = len(core), sum(core)
    report.coverage = coverage
    reasons = [egress.effective_reason_code if egress else "EGRESS_UNVERIFIED", v6_reason, *risk.reason_codes]
    for service in selected:
        reasons.extend(service.reason_codes)
    report.reason_codes = list(dict.fromkeys(filter(None, reasons)))
    if any(s.api_status == "fail" for s in selected):
        report.verdict, report.verdict_label = "FAIL", "所选服务有核心 API 受阻或连接失败"
    elif not all(core) or not selected:
        report.verdict, report.verdict_label = "UNKNOWN", "核心探测证据不足"
    elif shared_warning or any(s.advice != "reachable" for s in selected):
        report.verdict, report.verdict_label = "WARN", _warning_summary(report, selected)
    else:
        report.verdict, report.verdict_label = "PASS", "所选服务的网络探测通过"
    report.usage = usage_advice(report)
    report.recommendations = recommendations(report)
    return report


def _warning_summary(report: ReadinessReport, selected: List[ServiceReadiness]) -> str:
    """先说明本次告警缘由，避免使用者把网络通过误读为账号建议。"""
    labels = {
        "PROXY_ROUTE_EXCEPTION": "代理分流待核实",
        "REGION_UNSUPPORTED": "地区支持受限", "REGION_UNKNOWN": "地区待核实",
        "WEB_CHALLENGE": "Web 质询", "WEB_ACCESS_DENIED": "网页受阻",
        "API_ACCESS_DENIED": "辅助接口受阻", "API_CHALLENGE": "辅助接口质询",
        "SERVICE_RATE_LIMITED": "服务限流", "SERVICE_UNAVAILABLE": "服务异常",
        "PROXY_AUTH_REQUIRED": "代理需认证", "SLOW_RESPONSE": "部分请求偏慢",
        "WARM_PROBE_FAILED": "第二次请求异常", "IP_SOURCE_MISMATCH": "出口冲突",
        "GEO_DISAGREEMENT": "同一 IP 定位分歧",
        "CLIENT_CHECK_UNVERIFIED": "客户端实测未通过",
        "SHARED_CONNECTION": "可能共享出口",
        "CONTEXT_UNAVAILABLE": "Spur 未取得观测",
        "IPV6_COUNTRY_MISMATCH": "IPv6 地区不一致", "PROBE_ERROR": "探测异常",
    }
    issues = [message for code, message in labels.items() if code in report.reason_codes
              and not (code == "REGION_UNKNOWN" and "PROXY_ROUTE_EXCEPTION" in report.reason_codes)]
    if any(s.evidence_level != "full" for s in selected):
        issues.append("渠道证据不足")
    if report.risk.level in ("elevated", "high", "critical"):
        issues.append("IP 存在风险信号")
    if report.assessment_mode == "partial" or 0 < report.coverage.reputation_succeeded < report.risk.providers_total:
        issues.append("风险库证据不完整")
    return " · ".join(issues) or "部分服务渠道存在异常"


def recommendations(report: ReadinessReport) -> List[str]:
    """从当前所选服务的判定生成建议，忽略历史报告中的旧文案。"""
    selected = [s for s in report.services if s.target]
    codes = set(report.reason_codes)
    items = []
    restricted = [s.title for s in selected if s.region_policy.status == "unsupported"]
    if restricted:
        regions = " / ".join(selected[0].region_policy.candidates)
        items.append(f"{'、'.join(restricted)} 未将 {regions} 列入支持范围。"
                     "如实际访问也使用该出口，不建议用于这些服务的主力账号。")
    if any(s.region_policy.basis == "account" for s in selected):
        items.append("Antigravity 还需核对 Google 账号关联地区及方案资格。")
    if any(s.api_status == "fail" for s in selected):
        items.append("请先排查受阻的核心 API，区分连接故障、明确的地区拒绝和访问质询。")
    if "CLIENT_CHECK_UNVERIFIED" in codes:
        items.append("请检查本机客户端版本、登录、额度及实际代理配置。客户端实测失败无法单独归因于 IP。")
    challenge = web_challenge_advice(report)
    if challenge:
        items.append(challenge + "。探测结果无法判断账号的验证频率。")
    if "PROXY_AUTH_REQUIRED" in codes:
        items.append("请检查代理认证信息。")
    if "GEO_DISAGREEMENT" in codes:
        items.append("查询源对同一 IPv4 的定位不同，无法据此判断出口漂移。请结合实际服务路径核实。")
    has_egress_mismatch = "IP_SOURCE_MISMATCH" in codes or "IPV6_COUNTRY_MISMATCH" in codes
    if has_egress_mismatch:
        items.append("出口观测不一致，请检查 IPv4、IPv6 和目标服务的实际分流。")
    endpoint_ids = target_endpoint_ids(s.id for s in selected)
    probes = [c for c in report.checks if c.id in endpoint_ids and is_scorable_check(c) and c.status != "skip"]
    if any(c.reason_code == "CONNECT_REFUSED" and (c.meta or {}).get("proxy_connection_failed") for c in probes):
        items.append("代理端口连接失败，请检查代理软件是否正在运行及端口配置。")
    elif "CONNECT_REFUSED" in codes and report.proxy_used not in ("", "none"):
        items.append("拒绝连接的位置尚未确认，请检查对应端点、代理及绕过规则。")
    if "PROXY_ROUTE_EXCEPTION" in codes:
        items.append("IP 查询或服务探测命中代理例外，请核实二者实际出口是否相同。")
    if report.proxy_source == SYSTEM_MACOS_SOURCE:
        note = "本次选用 macOS 系统代理。终端未设置代理环境变量，若未开启 TUN，部分本机 CLI 或 SDK 可能仍走默认网络。"
        if any(s.id in report.client_checks for s in selected):
            note += "本轮 --verify 已临时注入该系统代理，不代表当前终端已持久化代理变量。"
        items.append(note)
    elif report.proxy_source == SYSTEM_MACOS_PAC_SOURCE:
        items.append("检测到 macOS 已启用 PAC 自动代理，命令行探测无法执行 PAC 脚本，本次走默认网络。请使用 --proxy 显式指定代理端口。")
    elif not has_egress_mismatch and "GEO_DISAGREEMENT" not in codes and (
        "EGRESS_UNVERIFIED" in codes or report.proxy_source.startswith("system/TUN")
    ):
        items.append("请核对服务和 IP 查询的出口是否一致。终端未设置代理变量时仍可能经 TUN 分流。")
    if report.assessment_mode == "partial":
        items.append("部分风险库未返回有效结果，请检查查询额度、网络或配置。")
    if report.risk.level in ("high", "critical"):
        items.append("风险库报告高危信号。请复核对应来源后再决定是否使用主力账号。")
    if "WARM_PROBE_FAILED" in codes:
        items.append("第二次请求异常，相关热连数据已排除，建议复测。")
    if "SERVICE_RATE_LIMITED" in codes or "SERVICE_UNAVAILABLE" in codes:
        items.append("服务限流或暂时异常，请稍后重试。")
    return items
