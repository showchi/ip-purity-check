"""独立服务判定与综合结论策略（纯离线、与语言文案解耦）。"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import (
    ALL_TARGET_SERVICES,
    DIMENSION_PASS_THRESHOLDS,
    SERVICE_ENDPOINTS_MAP,
    CheckResult,
    CoverageInfo,
    DimensionScore,
    ServiceAssessment,
)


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
        latency = api.latency_ms if api else None

        if not api or api.status == "skip":
            assessments.append(ServiceAssessment(
                id=svc_id, title=cfg["title"], status="skip", layer="L1",
                latency_ms=latency, reason_codes=[], detail="未检测", target=is_target,
            ))
            continue

        if api.reason_code:
            reasons.append(api.reason_code)
        if aux and aux.reason_code and aux.reason_code not in reasons:
            reasons.append(aux.reason_code)

        if api.status == "unknown":
            status, layer, detail = "unknown", "L1", "未知"
        elif api.status == "fail":
            status, layer, detail = "fail", "L2", "API 受阻"
        elif aux and aux.status == "fail":
            status, layer, detail = "fail", "L2", f"{cfg['aux_label']} 受阻"
        elif aux and aux.status == "unknown":
            status, layer, detail = "unknown", "L1", "未知"
        elif aux and aux.status == "warn":
            status, layer = "warn", "L2"
            hint = "Web 需验证" if aux.reason_code in ("WEB_CHALLENGE", "API_CHALLENGE") else f"{cfg['aux_label']} 异常"
            detail = f"{latency}ms · {hint}" if latency is not None else hint
        elif api.status == "warn":
            status, layer, detail = "warn", "L1", f"{latency}ms" if latency is not None else "偏慢"
        elif api.status == "pass":
            status, layer = "pass", "L1"
            if svc_id == "antigravity":
                detail = f"{latency}ms · 网关可达" if latency is not None else "网关可达"
            else:
                detail = f"{latency}ms" if latency is not None else "正常"
        else:
            status, layer, detail = "unknown", "L1", "未知"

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
    for dim in dimensions.values():
        for code in dim.reason_codes:
            if code not in reasons:
                reasons.append(code)
    for code in (conflicts or []):
        if code not in reasons:
            reasons.append(code)

    checks_by_id = {c.id: c for c in checks if c.id}

    # 核心必要证据清单：IPv4、国家、所选服务的 primary_api
    core_items = [bool(ipv4), bool(country)]
    target_api_ids = {
        SERVICE_ENDPOINTS_MAP[s]["primary_api"]
        for s in target_services
        if s in SERVICE_ENDPOINTS_MAP
    }
    for api_id in target_api_ids:
        chk = checks_by_id.get(api_id)
        core_items.append(bool(chk and chk.status in ("pass", "warn", "fail")))

    core_passed = sum(1 for ok in core_items if ok)
    core_total = len(core_items)
    has_required_evidence = (core_passed == core_total)

    if not ipv4 and "IPV4_UNAVAILABLE" not in reasons:
        reasons.append("IPV4_UNAVAILABLE")
    if ipv4 and not country and "COUNTRY_UNKNOWN" not in reasons:
        reasons.append("COUNTRY_UNKNOWN")

    # 1. 已确认关键失败优先判定 FAIL（保留原始分，不强压至 54 分）；忽略非目标服务的失败
    all_service_endpoint_ids = {
        eid
        for cfg in SERVICE_ENDPOINTS_MAP.values()
        for eid in (cfg["primary_api"], cfg["auxiliary"])
    }
    target_endpoint_ids = {
        eid
        for s in target_services
        if s in SERVICE_ENDPOINTS_MAP
        for eid in (SERVICE_ENDPOINTS_MAP[s]["primary_api"], SERVICE_ENDPOINTS_MAP[s]["auxiliary"])
    }
    has_critical_fail = any(
        c.critical
        and c.status == "fail"
        and (c.id not in all_service_endpoint_ids or c.id in target_endpoint_ids)
        for c in checks
    )
    # 地区受限也属于关键失败
    country_restricted = any(
        c.reason_code == "COUNTRY_RESTRICTED" and c.critical and c.status == "fail"
        for c in checks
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
        or any(
            c.status in ("warn", "fail")
            and (c.id not in all_service_endpoint_ids or c.id in target_endpoint_ids)
            and c.reason_code in (
                "COUNTRY_UNLISTED",
                "IPV6_COUNTRY_MISMATCH",
                "REPUTATION_HIGH_RISK",
                "SERVICE_RATE_LIMITED",
                "SERVICE_UNAVAILABLE",
                "API_CHALLENGE",
                "WEB_CHALLENGE",
            )
            for c in checks
        )
    )

    if overall_score < 80 or below_threshold or has_important_warn:
        return "WARN", "可用，但存在风险提示或部分维度未达标", reasons, cov

    return "PASS", "推荐用于所选 AI Agent 服务（仅覆盖网络层与已验证风控信号）", reasons, cov
