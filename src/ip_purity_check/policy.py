"""独立服务判定与综合结论策略（纯离线、与语言文案解耦）。"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import (
    ALL_SERVICE_ENDPOINT_IDS,
    ALL_TARGET_SERVICES,
    DIMENSION_PASS_THRESHOLDS,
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
    service_auxiliary_endpoints,
    target_endpoint_ids as resolve_target_endpoint_ids,
)


def _warning_hint(check: CheckResult, label: str) -> Tuple[str, str]:
    reason = check.effective_reason_code
    scope = label.lower()
    if reason in ("WEB_CHALLENGE", "API_CHALLENGE"):
        return f"{label} 需验证", f"{scope}:challenge"
    if reason == "PROBE_ERROR" and check.layer == "detector":
        return f"{label} 检测异常", f"{scope}:probe_error"
    hint_map = {
        "SERVICE_RATE_LIMITED": ("限流", "rate_limited"),
        "SERVICE_UNAVAILABLE": ("服务异常", "service_unavailable"),
        "SLOW_RESPONSE": ("响应偏慢", "slow"),
        "PROXY_AUTH_REQUIRED": ("代理需要认证", "proxy_auth"),
        "NETWORK_OFFLINE": ("本地网络离线", "offline"),
    }
    zh_hint, code_hint = hint_map.get(reason, ("异常", "warning"))
    return f"{label} {zh_hint}", f"{scope}:{code_hint}"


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
        is_target = svc_id in target_set
        reasons: List[str] = []
        proxy_auth = api is not None and api.effective_reason_code == "PROXY_AUTH_REQUIRED"
        latency = api.latency_ms if api and not proxy_auth else None

        if not api or not is_scorable_check(api) or api.status == "skip":
            assessments.append(ServiceAssessment(
                id=svc_id, title=cfg["title"], status="skip", layer="L1",
                latency_ms=latency, reason_codes=[], detail="未检测",
                detail_codes=["not_checked"], target=is_target,
            ))
            continue

        safari = checks_by_id.get("claude_web_safari") if svc_id == "claude" else None
        raw_aux_entries: List[Tuple[Optional[CheckResult], str]] = [
            (checks_by_id.get(eid), label) for eid, label in service_auxiliary_endpoints(svc_id)
        ]

        # 保持主 API -> 辅助端点 -> Safari 的原因码收集顺序
        api_reason = api.effective_reason_code
        if api_reason:
            reasons.append(api_reason)

        aux_effs: List[Tuple[CheckResult, str]] = []
        for aux_chk, aux_label in raw_aux_entries:
            if not is_scorable_check(aux_chk):
                continue
            reason = aux_chk.effective_reason_code
            if reason and reason not in reasons:
                reasons.append(reason)
            if svc_id == "claude" and aux_chk.id == "claude_web" and has_endpoint_evidence(safari) and not has_usable_result(aux_chk):
                # 保留 curl 原因，交由下方 Safari 合并逻辑给出 Web 结果。
                continue
            aux_effs.append((aux_chk, aux_label))

        if safari:
            safari_reason = safari.effective_reason_code
            if safari_reason and safari_reason not in reasons:
                reasons.append(safari_reason)

        failed_aux = next(((a, lbl) for a, lbl in aux_effs if a.status == "fail"), None)
        proxy_auth_aux = next(((a, lbl) for a, lbl in aux_effs if a.effective_reason_code == "PROXY_AUTH_REQUIRED"), None)
        unknown_aux = next(((a, lbl) for a, lbl in aux_effs if a.status == "unknown"), None)
        ordered_warn_auxs = sorted(
            ((a, lbl) for a, lbl in aux_effs if a.status == "warn"),
            key=lambda pair: pair[0].effective_reason_code in ("", "SLOW_RESPONSE"),
        )

        if api.status == "unknown":
            status, layer, detail, detail_codes = "unknown", api.layer or "L1", "未知", ["unknown"]
        elif api.status == "fail":
            # L02/I07: 保留原始故障层级，统一复用 TRANSPORT_FAIL_CODES 区分网络异常与访问限制
            layer = api.layer or "L2"
            if api.effective_reason_code in TRANSPORT_FAIL_CODES:
                status, detail, detail_codes = "fail", "网络异常", ["network_error"]
            else:
                status, detail, detail_codes = "fail", "API 受阻", ["api:blocked"]
        elif failed_aux is not None:
            aux_chk, aux_label = failed_aux
            aux_scope = aux_label.lower()
            layer = aux_chk.layer or "L2"
            if aux_chk.effective_reason_code in TRANSPORT_FAIL_CODES:
                status, detail, detail_codes = "fail", f"{aux_label} 网络异常", [f"{aux_scope}:network_error"]
            else:
                status, detail, detail_codes = "fail", f"{aux_label} 受阻", [f"{aux_scope}:blocked"]
        elif proxy_auth:
            status, layer, detail, detail_codes = "warn", "L1", "代理需要认证", ["proxy_auth"]
        elif proxy_auth_aux is not None:
            _, aux_label = proxy_auth_aux
            status, layer, detail, detail_codes = "warn", "L1", f"{aux_label} 代理需要认证", [f"{aux_label.lower()}:proxy_auth"]
        elif unknown_aux is not None:
            aux_chk, _ = unknown_aux
            status, layer, detail, detail_codes = "unknown", aux_chk.layer or "L1", "未知", ["unknown"]
        elif ordered_warn_auxs and api.status == "warn":
            # X04: 主 API 与辅助端点同时告警时，优先展示主导告警并保留次要提示
            lead_aux, _ = ordered_warn_auxs[0]
            api_severe = api.effective_reason_code not in ("", "SLOW_RESPONSE")
            aux_severe = lead_aux.effective_reason_code not in ("", "SLOW_RESPONSE")
            api_hint, api_code = _warning_hint(api, "API")
            aux_pairs = [_warning_hint(a, lbl) for a, lbl in ordered_warn_auxs]
            aux_hints = [p[0] for p in aux_pairs]
            aux_codes = [p[1] for p in aux_pairs]
            status = "warn"
            if api_severe or not aux_severe:
                layer = api.layer or "L2"
                detail = " · ".join([api_hint, *aux_hints])
                detail_codes = [api_code, *aux_codes]
            else:
                layer = lead_aux.layer or "L2"
                detail = " · ".join([*aux_hints, api_hint])
                detail_codes = [*aux_codes, api_code]
        elif ordered_warn_auxs:
            lead_aux, _ = ordered_warn_auxs[0]
            status, layer = "warn", lead_aux.layer or "L2"
            aux_pairs = [_warning_hint(a, lbl) for a, lbl in ordered_warn_auxs]
            hint = " · ".join(p[0] for p in aux_pairs)
            codes = [p[1] for p in aux_pairs]
            if latency is not None:
                detail = f"{latency}ms · {hint}"
                detail_codes = ["latency", *codes]
            else:
                detail = hint
                detail_codes = codes
        elif api.status == "warn":
            status, layer = "warn", api.layer or "L1"
            hint, code = _warning_hint(api, "API")
            if latency is not None:
                detail = f"{latency}ms · {hint}"
                detail_codes = ["latency", code]
            else:
                detail = hint
                detail_codes = [code]
        elif api.status == "pass":
            status, layer = "pass", "L1"
            if svc_id == "antigravity":
                if latency is not None:
                    detail = f"{latency}ms · 网关可达"
                    detail_codes = ["latency", "gateway_ok"]
                else:
                    detail = "网关可达"
                    detail_codes = ["gateway_ok"]
            else:
                if latency is not None:
                    detail = f"{latency}ms"
                    detail_codes = ["latency"]
                else:
                    detail = "正常"
                    detail_codes = ["ok"]
        else:
            status, layer, detail, detail_codes = "unknown", "L1", "未知", ["unknown"]

        # D06/D08: 合并独立补充证据（排除 PROBE_CANCELLED 与不同路径的 supplemental 观测，保留原始层级）
        if is_scorable_check(safari):
            if safari.status == "fail" and status not in ("fail", "unknown"):
                status = "fail"
                layer = safari.layer or "L2"
                if safari.effective_reason_code in TRANSPORT_FAIL_CODES:
                    detail, detail_codes = "Safari 网络异常", ["safari:network_error"]
                else:
                    detail, detail_codes = "Safari 受阻", ["safari:blocked"]
            elif safari.status == "warn" and status == "pass":
                status, layer = "warn", (safari.layer or "L2")
                hint, code = _warning_hint(safari, "Safari")
                if latency is not None:
                    detail = f"{latency}ms · {hint}"
                    detail_codes = ["latency", code]
                else:
                    detail = hint
                    detail_codes = [code]
        if proxy_auth and status == "fail":
            detail += " · API 代理需要认证"
            detail_codes = [*detail_codes, "api:proxy_auth"]
        assessments.append(ServiceAssessment(
            id=svc_id,
            title=cfg["title"],
            status=status,
            layer=layer,
            latency_ms=latency,
            reason_codes=reasons,
            detail=detail,
            detail_codes=detail_codes,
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
    target_endpoint_ids = resolve_target_endpoint_ids(target_set)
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
