"""独立服务判定与综合结论策略（纯离线、与语言文案解耦）。"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import (
    ALL_SERVICE_ENDPOINT_IDS,
    ALL_TARGET_SERVICES,
    DIMENSION_PASS_THRESHOLDS,
    ENDPOINT_TO_SERVICE,
    REPUTATION_REASONS,
    SERVICE_ENDPOINTS_MAP,
    TRANSPORT_FAIL_CODES,
    CheckResult,
    CoverageInfo,
    DimensionScore,
    ServiceAssessment,
    has_endpoint_evidence,
    has_usable_result,
    is_scorable_check,
)


def _warning_hint(check: CheckResult, label: str) -> str:
    reason = check.effective_reason_code
    if reason in ("WEB_CHALLENGE", "API_CHALLENGE"):
        return f"{label} 需验证"
    if reason == "PROBE_ERROR" and check.layer == "detector":
        return f"{label} 检测异常"
    hint = {
        "SERVICE_RATE_LIMITED": "限流",
        "SERVICE_UNAVAILABLE": "服务异常",
        "SLOW_RESPONSE": "响应偏慢",
        "PROXY_AUTH_REQUIRED": "代理需要认证",
        "NETWORK_OFFLINE": "本地网络离线",
    }.get(reason, "异常")
    return f"{label} {hint}"


def assess_services(
    checks_by_id: Dict[str, CheckResult],
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
) -> List[ServiceAssessment]:
    """由 Python 统一输出四大 Agent 服务的结构化状态（供 CLI 与 macOS 共用）。"""
    assessments: List[ServiceAssessment] = []
    target_set = set(target_services)

    for svc_id in ALL_TARGET_SERVICES:
        cfg = SERVICE_ENDPOINTS_MAP[svc_id]
        api = checks_by_id.get(cfg["primary_api"])
        aux = checks_by_id.get(cfg["auxiliary"])
        is_target = svc_id in target_set
        reasons: List[str] = []
        proxy_auth = api is not None and api.effective_reason_code == "PROXY_AUTH_REQUIRED"
        latency = api.latency_ms if api and not proxy_auth else None

        if not api or not is_scorable_check(api) or api.status == "skip":
            assessments.append(ServiceAssessment(
                id=svc_id, title=cfg["title"], status="skip", layer="L1",
                latency_ms=latency, reason_codes=[], detail="未检测", target=is_target,
            ))
            continue

        aux_eff = aux if is_scorable_check(aux) else None
        safari = checks_by_id.get("claude_web_safari") if svc_id == "claude" else None
        for check in (api, aux_eff, safari):
            reason = check.effective_reason_code if check else ""
            if reason and reason not in reasons:
                reasons.append(reason)

        if has_endpoint_evidence(safari) and not has_usable_result(aux_eff):
            # 保留 curl 原因，交由下方 Safari 合并逻辑给出 Web 结果。
            aux_eff = None

        if api.status == "unknown":
            status, layer, detail = "unknown", api.layer or "L1", "未知"
        elif api.status == "fail":
            # L02/I07: 保留原始故障层级，统一复用 TRANSPORT_FAIL_CODES 区分网络异常与访问限制
            layer = api.layer or "L2"
            if api.effective_reason_code in TRANSPORT_FAIL_CODES:
                status, detail = "fail", "网络异常"
            else:
                status, detail = "fail", "API 受阻"
        elif aux_eff and aux_eff.status == "fail":
            layer = aux_eff.layer or "L2"
            if aux_eff.effective_reason_code in TRANSPORT_FAIL_CODES:
                status, detail = "fail", f"{cfg['aux_label']} 网络异常"
            else:
                status, detail = "fail", f"{cfg['aux_label']} 受阻"
        elif proxy_auth:
            status, layer, detail = "warn", "L1", "代理需要认证"
        elif aux_eff and aux_eff.effective_reason_code == "PROXY_AUTH_REQUIRED":
            status, layer, detail = "warn", "L1", f"{cfg['aux_label']} 代理需要认证"
        elif aux_eff and aux_eff.status == "unknown":
            status, layer, detail = "unknown", aux_eff.layer or "L1", "未知"
        elif aux_eff and aux_eff.status == "warn" and api.status == "warn":
            # X04: 主 API 与辅助端点同时告警时，优先展示主导告警并保留次要提示
            api_severe = api.effective_reason_code not in ("", "SLOW_RESPONSE")
            aux_severe = aux_eff.effective_reason_code not in ("", "SLOW_RESPONSE")
            api_hint = _warning_hint(api, "API")
            aux_hint = _warning_hint(aux_eff, cfg["aux_label"])
            status = "warn"
            if api_severe or not aux_severe:
                layer = api.layer or "L2"
                detail = f"{api_hint} · {aux_hint}"
            else:
                layer = aux_eff.layer or "L2"
                detail = f"{aux_hint} · {api_hint}"
        elif aux_eff and aux_eff.status == "warn":
            status, layer = "warn", aux_eff.layer or "L2"
            hint = _warning_hint(aux_eff, cfg["aux_label"])
            detail = f"{latency}ms · {hint}" if latency is not None else hint
        elif api.status == "warn":
            status, layer = "warn", api.layer or "L1"
            hint = _warning_hint(api, "API")
            detail = f"{latency}ms · {hint}" if latency is not None else hint
        elif aux_eff and aux_eff.status == "pass":
            status, layer = "pass", "L1"
            if svc_id == "antigravity":
                detail = f"{latency}ms · 网关可达" if latency is not None else "网关可达"
            else:
                detail = f"{latency}ms" if latency is not None else "正常"
        elif api.status == "pass":
            status, layer = "pass", "L1"
            if svc_id == "antigravity":
                detail = f"{latency}ms · 网关可达" if latency is not None else "网关可达"
            else:
                detail = f"{latency}ms" if latency is not None else "正常"
        else:
            status, layer, detail = "unknown", "L1", "未知"

        # D06/D08: 合并独立补充证据（排除 PROBE_CANCELLED 与不同路径的 supplemental 观测，保留原始层级）
        if is_scorable_check(safari):
            if safari.status == "fail" and status not in ("fail", "unknown"):
                status = "fail"
                layer = safari.layer or "L2"
                if safari.effective_reason_code in TRANSPORT_FAIL_CODES:
                    detail = "Safari 网络异常"
                else:
                    detail = "Safari 受阻"
            elif safari.status == "warn" and status == "pass":
                status, layer = "warn", (safari.layer or "L2")
                hint = _warning_hint(safari, "Safari")
                detail = f"{latency}ms · {hint}" if latency is not None else hint
        if proxy_auth and status == "fail":
            detail += " · API 代理需要认证"
        assessments.append(ServiceAssessment(
            id=svc_id,
            title=cfg["title"],
            status=status,
            layer=layer,
            latency_ms=latency,
            reason_codes=reasons,
            detail=detail,
            target=is_target,
        ))

    return assessments


def decide_overall_verdict(
    overall_score: Optional[int],
    dimensions: Dict[str, DimensionScore],
    checks: List[CheckResult],
    assessment_mode: str,
    ipv4: str,
    country: str,
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
    conflicts: Optional[List[str]] = None,
) -> Tuple[str, str, List[str], CoverageInfo]:
    """根据关键失败、必要证据、综合分及维度门槛统一裁决最终状态。"""
    reasons: List[str] = []
    reputation = dimensions.get("reputation")
    for name, dim in dimensions.items():
        for code in dim.reason_codes:
            if name != "reputation" and code in REPUTATION_REASONS:
                continue
            if code not in reasons:
                reasons.append(code)
    for code in (conflicts or []):
        if code not in reasons:
            reasons.append(code)

    checks_by_id = {c.id: c for c in checks if c.id}

    # 核心必要证据清单：IPv4、国家、出口证据（E03: 有 ipv4 时校验 egress_ip）、所选服务的 primary_api
    egress_chk = checks_by_id.get("egress_ip")
    core_items = [bool(ipv4), bool(country)]
    if ipv4 and egress_chk is not None:
        core_items.append(egress_chk.status in ("pass", "warn", "fail"))
    elif ipv4 and egress_chk is None:
        core_items.append(False)
    # 按服务卡片的固定顺序汇总原因码，避免命令行顺序及集合迭代影响重算。
    target_api_ids = tuple(
        SERVICE_ENDPOINTS_MAP[s]["primary_api"]
        for s in ALL_TARGET_SERVICES
        if s in target_services
    )
    for api_id in target_api_ids:
        chk = checks_by_id.get(api_id)
        core_items.append(has_endpoint_evidence(chk))

    core_passed = sum(1 for ok in core_items if ok)
    core_total = len(core_items)
    has_required_evidence = (core_passed == core_total)

    if not ipv4 and "IPV4_UNAVAILABLE" not in reasons:
        reasons.append("IPV4_UNAVAILABLE")
    if ipv4 and not country and "COUNTRY_UNKNOWN" not in reasons:
        reasons.append("COUNTRY_UNKNOWN")
    if ipv4 and (egress_chk is None or egress_chk.status in ("unknown", "skip")):
        eg_code = (egress_chk.effective_reason_code if egress_chk else "") or "COUNTRY_UNKNOWN"
        if eg_code not in reasons:
            reasons.append(eg_code)

    # 补充缺失目标核心 API 的原因码（例如 CLIENT_UNAVAILABLE / PROXY_UNSUPPORTED）
    for api_id in target_api_ids:
        chk = checks_by_id.get(api_id)
        if chk and chk.status == "unknown":
            reason = chk.effective_reason_code
            if reason and reason not in reasons:
                reasons.append(reason)

    # 1. 已确认关键失败优先判定 FAIL（保留原始分，不强压至 54 分）；忽略非目标服务的失败
    target_set = set(target_services)
    target_endpoint_ids = {
        eid
        for eid, svc_id in ENDPOINT_TO_SERVICE.items()
        if svc_id in target_set
    }
    target_service_failed = any(
        is_scorable_check(chk := checks_by_id.get(eid)) and chk.status == "fail"
        for eid in target_endpoint_ids
    )
    safari_claude_chk = checks_by_id.get("claude_web_safari")
    safari_active = "claude" in target_set and is_scorable_check(safari_claude_chk)
    if safari_active and safari_claude_chk.status in ("warn", "fail"):
        safari_reason = safari_claude_chk.effective_reason_code
        if not safari_claude_chk.reason_code:
            safari_reason = "WEB_ACCESS_DENIED" if safari_claude_chk.status == "fail" else "PROBE_ERROR"
        if safari_reason and safari_reason not in reasons:
            reasons.append(safari_reason)
        target_service_failed = target_service_failed or safari_claude_chk.status == "fail"

    has_critical_fail = any(
        is_scorable_check(c)
        and c.status == "fail"
        and (
            (c.critical and (c.id not in ALL_SERVICE_ENDPOINT_IDS or c.id in target_endpoint_ids))
            or c.id in target_api_ids
        )
        for c in checks
    )
    # 只有出口项能确认全局地区限制，服务失败仍按目标范围裁决。
    country_restricted = (
        is_scorable_check(egress_chk)
        and egress_chk.reason_code == "COUNTRY_RESTRICTED"
        and egress_chk.critical
        and egress_chk.status == "fail"
    )
    if country_restricted and "COUNTRY_RESTRICTED" not in reasons:
        reasons.append("COUNTRY_RESTRICTED")

    cov = CoverageInfo(core_passed=core_passed, core_total=core_total)

    if has_critical_fail or country_restricted:
        return "FAIL", "不推荐用于主力账号（存在已确认关键失败或受限地区）", reasons, cov

    # 2. 必要证据不足且无已确认关键失败 -> UNKNOWN
    if not has_required_evidence or overall_score is None:
        return "UNKNOWN", "必要证据不足，暂无法给出确定性结论", reasons, cov

    # 3. 证据充分且总分 < 55 -> FAIL
    if overall_score < 55:
        return "FAIL", "不推荐用于主力账号（综合评分过低）", reasons, cov

    # 4. 维度门槛、部分检测缺失、重要警告 -> WARN
    below_threshold = False
    for dim_name, threshold in DIMENSION_PASS_THRESHOLDS.items():
        dim = dimensions.get(dim_name)
        if dim is None:
            continue
        if dim.evidence_level == "none":
            continue
        if dim.score is not None and dim.score < threshold:
            below_threshold = True
            break

    has_important_warn = (
        assessment_mode == "partial"
        or bool(conflicts)
        or (reputation is not None and "REPUTATION_HIGH_RISK" in reputation.reason_codes)
        or target_service_failed
        or (safari_active and safari_claude_chk.status == "warn")
        or any(
            is_scorable_check(c)
            and c.status in ("warn", "fail")
            and (c.id not in ALL_SERVICE_ENDPOINT_IDS or c.id in target_endpoint_ids)
            and c.effective_reason_code in (
                "COUNTRY_UNLISTED",
                "COUNTRY_UNVERIFIED_HTTP",
                "IPV6_COUNTRY_MISMATCH",
                "SERVICE_RATE_LIMITED",
                "SERVICE_UNAVAILABLE",
                "API_CHALLENGE",
                "WEB_CHALLENGE",
                "API_ACCESS_DENIED",
                "WEB_ACCESS_DENIED",
                "PROXY_AUTH_REQUIRED",
                "PROBE_ERROR",
            )
            for c in checks
        )
    )

    if overall_score < 80 or below_threshold or has_important_warn:
        return "WARN", "可用，但存在风险提示或部分维度未达标", reasons, cov

    return "PASS", "推荐用于所选 AI Agent 服务（仅覆盖网络层与已验证风控信号）", reasons, cov
