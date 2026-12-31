"""四维评分引擎（纯离线、无副作用、不重分配缺失权重）。"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import (
    ALL_TARGET_SERVICES,
    DIMENSION_PASS_THRESHOLDS,
    DIMENSION_WEIGHTS,
    EXPECTED_API_STATUSES,
    REPUTATION_CHECK_IDS,
    SERVICE_ENDPOINTS_MAP,
    CheckResult,
    CoverageInfo,
    DimensionScore,
    ServiceSpeed,
    TRANSPORT_FAIL_CODES,
    has_endpoint_evidence,
    has_usable_result,
    is_scorable_check,
    service_auxiliary_endpoints,
)


def _clamp_score(val: float) -> int:
    return max(0, min(100, int(round(val))))


def _piecewise_linear(val: float, points: Tuple[Tuple[float, float], ...]) -> float:
    """按有序 (x, y) 控制点做连续分段线性插值，避免阶梯断崖跳变。"""
    if val <= points[0][0]:
        return points[0][1]
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if val <= x1:
            ratio = (val - x0) / (x1 - x0) if x1 > x0 else 1.0
            return y0 + (y1 - y0) * ratio
    return points[-1][1]


def network_speed_tier(score: Optional[int]) -> Optional[str]:
    """根据网络质量维度分映射语言无关的速度档位码（fast / smooth / slow / sluggish）。"""
    if score is None:
        return None
    if score >= 90:
        return "fast"
    if score >= 80:
        return "smooth"
    if score >= 60:
        return "slow"
    return "sluggish"


def _status_from_score(score: Optional[int], threshold: int) -> str:
    if score is None:
        return "unknown"
    if score >= threshold:
        return "pass"
    if score >= 55:
        return "warn"
    return "fail"


def score_reputation(
    ip_type: str,
    checks_by_id: Dict[str, CheckResult],
) -> Tuple[DimensionScore, str, CoverageInfo]:
    """计算 IP 信誉维度（按风险类型去重，避免重复叠加扣分）。"""
    reasons: List[str] = []
    penalty = 0

    # 1. 静态网络属性（轻权重，符合代理用户工具定位）
    if ip_type == "hosting":
        penalty += 8
        reasons.append("HOSTING_NETWORK")
    elif ip_type == "proxy/vpn":
        penalty += 12
        reasons.append("PROXY_TAGGED")
    elif ip_type == "unknown":
        reasons.append("ASN_UNKNOWN")

    # 2. 风险库情报（分别按历史滥用/近期滥用/综合欺诈分去重取最大有效风险）
    configured = 0
    succeeded = 0
    rep_penalties: List[int] = []

    for rid in REPUTATION_CHECK_IDS:
        chk = checks_by_id.get(rid)
        if not chk or not is_scorable_check(chk) or chk.status == "skip":
            continue
        configured += 1
        if chk.status in ("pass", "warn", "fail") and chk.reason_code != "DATA_QUALITY":
            succeeded += 1
            rep_penalties.append(chk.penalty)
            if chk.status == "fail" and "REPUTATION_HIGH_RISK" not in reasons:
                reasons.append("REPUTATION_HIGH_RISK")

    if rep_penalties:
        # 同一风险类型不无限叠加：取最高单源扣分 + 次高源的 25% 有限累积（上限 45）
        sorted_p = sorted(rep_penalties, reverse=True)
        combined = sorted_p[0] + (sorted_p[1] * 0.25 if len(sorted_p) > 1 else 0)
        penalty += min(45, int(round(combined)))

    if configured == 0:
        assessment_mode = "basic"
        evidence_level = "basic"
        reasons.append("REPUTATION_UNCONFIGURED")
    elif succeeded == 0:
        # 已配置风险库但全部查询失败：不回退为 100 分，避免失效后分数反升
        reasons.append("REPUTATION_UNAVAILABLE")
        cov = CoverageInfo(reputation_configured=configured, reputation_succeeded=0)
        return DimensionScore(
            score=None,
            status="unknown",
            evidence_level="none",
            reason_codes=reasons,
        ), "partial", cov
    elif succeeded == configured:
        assessment_mode = "enriched"
        evidence_level = "full"
    else:
        assessment_mode = "partial"
        evidence_level = "partial"
        reasons.append("REPUTATION_PARTIAL")

    dim_score = _clamp_score(100 - penalty)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["reputation"])
    if (assessment_mode == "partial" or "REPUTATION_HIGH_RISK" in reasons) and dim_status == "pass":
        dim_status = "warn"

    cov = CoverageInfo(reputation_configured=configured, reputation_succeeded=succeeded)
    return DimensionScore(
        score=dim_score,
        status=dim_status,
        evidence_level=evidence_level,
        reason_codes=reasons,
    ), assessment_mode, cov


def score_services(
    checks_by_id: Dict[str, CheckResult],
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
) -> DimensionScore:
    """计算目标服务可达性维度（共享端点只计一次，绝不重复扣分）。"""
    seen_endpoints: List[str] = []
    for svc_id in ALL_TARGET_SERVICES:
        if svc_id not in target_services:
            continue
        cfg = SERVICE_ENDPOINTS_MAP[svc_id]
        for eid in (cfg["primary_api"], *(aeid for aeid, _ in service_auxiliary_endpoints(svc_id))):
            if eid and eid not in seen_endpoints:
                seen_endpoints.append(eid)

    if not seen_endpoints:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=["PROBE_ERROR"])

    penalty = 0
    reasons: List[str] = []
    valid_count = 0

    for eid in seen_endpoints:
        chk = checks_by_id.get(eid)
        safari = checks_by_id.get("claude_web_safari") if eid == "claude_web" else None
        # 双探针共享一个覆盖名额，告警独立保留，扣分只取较大值。
        if has_endpoint_evidence(chk) or has_endpoint_evidence(safari):
            valid_count += 1
        eff_penalty = 0
        if has_usable_result(chk):
            reason = chk.effective_reason_code
            if reason and reason not in reasons:
                reasons.append(reason)
            if chk.status == "fail":
                # C02: 仅在未指定扣分时才按 critical 回退默认扣分，禁止 critical 隐式放大既有 penalty
                eff_penalty = chk.penalty if chk.penalty > 0 else (12 if chk.critical else 8)
            elif chk.status == "warn" and reason in (
                "WEB_CHALLENGE",
                "SERVICE_RATE_LIMITED",
                "SERVICE_UNAVAILABLE",
                "SLOW_RESPONSE",
                "PROBE_ERROR",
                "PROXY_AUTH_REQUIRED",
            ):
                eff_penalty = chk.penalty

        if is_scorable_check(safari) and safari.status in ("warn", "fail"):
            reason = safari.effective_reason_code
            if reason and reason not in reasons:
                reasons.append(reason)
            safari_pen = safari.penalty if reason or not safari.reason_code else 0
            if safari_pen == 0 and safari.status == "fail" and has_endpoint_evidence(safari):
                safari_pen = 6 if reason in TRANSPORT_FAIL_CODES else 10
            eff_penalty = max(eff_penalty, safari_pen)
        penalty += eff_penalty

    if valid_count == 0:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=reasons or ["PROBE_ERROR"])

    dim_score = _clamp_score(100 - penalty)
    evidence_level = "full" if valid_count == len(seen_endpoints) else "partial"
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["services"])
    if evidence_level == "partial" and dim_status == "pass":
        dim_status = "warn"
    return DimensionScore(score=dim_score, status=dim_status, evidence_level=evidence_level, reason_codes=reasons)


def score_network(
    checks_by_id: Dict[str, CheckResult],
    target_services: Tuple[str, ...] = ALL_TARGET_SERVICES,
) -> DimensionScore:
    """v2.1 网络质量评分：按传输失败比例 + 冷连均延平滑 Apdex + 尾延迟毛刺 + 热连均延计算。"""
    api_ids: List[str] = []
    for svc_id in ALL_TARGET_SERVICES:
        if svc_id not in target_services:
            continue
        cfg = SERVICE_ENDPOINTS_MAP[svc_id]
        eid = cfg["primary_api"]
        if eid not in api_ids:
            api_ids.append(eid)

    latencies: List[int] = []
    warm_latencies: List[int] = []
    timeouts = 0
    reasons: List[str] = []

    for eid in api_ids:
        chk = checks_by_id.get(eid)
        if not has_endpoint_evidence(chk):
            if chk and chk.effective_reason_code == "PROXY_AUTH_REQUIRED" and "PROXY_AUTH_REQUIRED" not in reasons:
                reasons.append("PROXY_AUTH_REQUIRED")
            continue
        reason = chk.effective_reason_code
        if reason in ("API_TIMEOUT", "CONNECT_TIMEOUT"):
            timeouts += 1
            if "API_TIMEOUT" not in reasons:
                reasons.append("API_TIMEOUT")
        elif reason in (
            "DNS_FAILURE",
            "CONNECT_REFUSED",
            "CONNECTION_RESET",
            "TLS_FAILURE",
        ) or (chk.status == "fail" and reason == "PROBE_ERROR"):
            timeouts += 1
            if reason not in reasons:
                reasons.append(reason)
        elif chk.latency_ms is not None and chk.latency_ms >= 0:
            latencies.append(chk.latency_ms)
            timing = chk.timing
            if isinstance(timing, dict) and timing.get("reused") is True:
                warm_val = timing.get("warm_ttfb_ms")
                if warm_val is None:
                    warm_val = timing.get("warm_ms")
                if isinstance(warm_val, int) and not isinstance(warm_val, bool) and warm_val >= 0:
                    warm_latencies.append(warm_val)

    total_observed = len(latencies) + timeouts
    if total_observed == 0:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=reasons or ["PROBE_ERROR"])

    dim_score = _latency_score(latencies, warm_latencies, timeouts)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["network"])
    evidence_level = "full" if total_observed == len(api_ids) else "partial"
    return DimensionScore(score=dim_score, status=dim_status, evidence_level=evidence_level, reason_codes=reasons)


def _latency_score(latencies: List[int], warm_latencies: List[int], timeouts: int = 0) -> int:
    """沿用 v2.1 延迟曲线。v3 仅传入该服务可比较的有效样本。"""
    penalty = 100.0 * timeouts / (len(latencies) + timeouts)

    if latencies:
        # 2. 冷连接均延平滑分段扣分（500ms 覆盖优质专线与美西物理下限，500-2500ms 拉开梯度）
        avg_ms = sum(latencies) / len(latencies)
        penalty += _piecewise_linear(
            avg_ms,
            ((500.0, 0.0), (900.0, 18.0), (1500.0, 42.0), (2500.0, 65.0), (4000.0, 75.0)),
        )
        # 3. 尾延迟毛刺惩罚（捕捉 1000ms+ TCP SYN 丢包重传造成的单点卡顿）
        max_ms = max(latencies)
        if max_ms > 2200:
            penalty += 12.0
        elif max_ms > 1500:
            penalty += 6.0

    if warm_latencies:
        # 4. 真实复用连接的热连均延（反映基础地理/链路 RTT 底噪）
        warm_avg = sum(warm_latencies) / len(warm_latencies)
        penalty += _piecewise_linear(
            warm_avg,
            ((250.0, 0.0), (500.0, 10.0), (1000.0, 22.0), (1500.0, 25.0)),
        )

    return _clamp_score(100.0 - penalty)


def has_expected_response(api: Optional[CheckResult]) -> bool:
    """响应慢仍可达。计时和业务验证单独判断。"""
    if not has_endpoint_evidence(api):
        return False
    meta = api.meta or {}
    return ((api.status, api.reason_code) in (("pass", ""), ("warn", "SLOW_RESPONSE"))
            and meta.get("http_status") in EXPECTED_API_STATUSES.get(api.id, ())
            and not any(meta.get(k) for k in ("region_denied", "partial_response", "incomplete_response",
                                              "unexpected_status", "invalid_response", "response_issue")))


def _phase_tier(ms: int, *, warm: bool) -> str:
    """复用原延迟曲线的三个分界点，分别给出冷连、热连档位。"""
    bounds = (250, 500, 1000) if warm else (500, 900, 1500)
    return ("fast", "smooth", "slow", "sluggish")[sum(ms > bound for bound in bounds)]


def assess_speed(api: Optional[CheckResult]) -> ServiceSpeed:
    """每个主 API 独立评级。保留异常耗时供诊断，不将拒绝、错误或重连视为有效热样本。"""
    if api is None or not has_endpoint_evidence(api):
        return ServiceSpeed(reason_codes=["NO_API_EVIDENCE"])
    if not has_expected_response(api):
        return ServiceSpeed(reason_codes=["NO_VALID_RESPONSE"])
    timing = api.timing or {}
    expected = EXPECTED_API_STATUSES.get(api.id, ())
    ttfb = timing.get("ttfb_ms")
    metric = "ttfb" if ttfb and ttfb > 0 else "total"
    cold = ttfb if metric == "ttfb" else timing.get("total_ms") or api.latency_ms
    warm = None
    reasons: List[str] = []
    code, rc = timing.get("warm_http_status"), timing.get("warm_exit_code")
    if timing.get("warm_reason_code") or rc not in (None, 0) or (code is not None and code not in expected):
        reasons.append("WARM_PROBE_FAILED")
    elif code is None or rc is None:
        reasons.append("WARM_UNVERIFIED")
    elif timing.get("reused") is not True:
        reasons.append("WARM_NOT_REUSED")
    else:
        value = timing.get("warm_ttfb_ms" if metric == "ttfb" else "warm_ms")
        if value is not None and value > 0:
            warm = value
        else:
            reasons.append("WARM_UNVERIFIED")
    if cold is None or cold <= 0:
        return ServiceSpeed(reason_codes=["NO_VALID_TIMING", *reasons])
    return ServiceSpeed(
        score=_latency_score([cold], [warm] if warm is not None else []),
        metric=metric, cold_ms=cold, warm_ms=warm,
        cold_tier=_phase_tier(cold, warm=False), warm_tier=_phase_tier(warm, warm=True) if warm else None,
        evidence_level="full" if warm is not None else "partial", reason_codes=reasons,
    )


def score_consistency(
    ipv4: str,
    country: str,
    conflicts: List[str],
    ipv6_check: Optional[CheckResult],
    egress_check: Optional[CheckResult] = None,
) -> Tuple[DimensionScore, bool]:
    """出口一致性维度：多源 IP/国家冲突、地区可信度与 IPv4/IPv6 一致性（返回维度分及 ipv6 是否已验证）。"""
    reasons: List[str] = []
    penalty = 0
    has_comparable = False

    if "IP_SOURCE_MISMATCH" in conflicts:
        has_comparable = True
        penalty += 25
        reasons.append("IP_SOURCE_MISMATCH")

    if egress_check is not None and egress_check.reason_code in ("COUNTRY_UNVERIFIED_HTTP", "COUNTRY_UNLISTED"):
        if egress_check.reason_code not in reasons:
            reasons.append(egress_check.reason_code)
        if egress_check.penalty > 0:
            penalty += egress_check.penalty

    ipv6_verified = False
    if ipv6_check is not None and is_scorable_check(ipv6_check):
        if ipv6_check.status == "unknown" or ipv6_check.reason_code == "IPV6_UNVERIFIED":
            if "IPV6_UNVERIFIED" not in reasons:
                reasons.append("IPV6_UNVERIFIED")
        elif ipv6_check.reason_code == "IPV6_COUNTRY_MISMATCH":
            has_comparable = True
            ipv6_verified = True
            penalty += 15
            reasons.append("IPV6_COUNTRY_MISMATCH")
        elif ipv6_check.status == "pass":
            has_comparable = True
            ipv6_verified = True

    if not ipv4 or not country:
        return DimensionScore(
            score=None,
            status="unknown",
            evidence_level="none",
            reason_codes=reasons or ["COUNTRY_UNKNOWN"],
        ), ipv6_verified

    if not has_comparable:
        return DimensionScore(
            score=_clamp_score(100 - penalty),
            status="warn" if penalty > 0 or "COUNTRY_UNVERIFIED_HTTP" in reasons else "pass",
            evidence_level="partial",
            reason_codes=reasons,
        ), ipv6_verified

    dim_score = _clamp_score(100 - penalty)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["consistency"])
    if ("COUNTRY_UNVERIFIED_HTTP" in reasons or "IPV6_COUNTRY_MISMATCH" in reasons) and dim_status == "pass":
        dim_status = "warn"
    evidence_level = "full" if ipv6_verified else "partial"
    return DimensionScore(
        score=dim_score,
        status=dim_status,
        evidence_level=evidence_level,
        reason_codes=reasons,
    ), ipv6_verified


def compute_weighted_overall_score(dimensions: Dict[str, DimensionScore]) -> Optional[int]:
    """计算四维加权综合分；缺失维度不重分配权重，网络维度低于门槛时施加短板软封顶（下限保护 58）。"""
    # 先累计整数百分比，避免 93.5 在逐项浮点加权后变成 93.499999…。
    total = 0
    for dim_name, weight in DIMENSION_WEIGHTS.items():
        dim = dimensions.get(dim_name)
        if dim is None or dim.score is None:
            return None
        total += dim.score * round(weight * 100)
    weighted = _clamp_score(total / 100)

    # 木桶短板约束：当网络质量低于 PASS 门槛（60）时，避免其余维度长板把明显卡顿节点拉回 85+；
    # 同时设下限 58，确保单纯偏慢不会把无关键失败的干净节点误压入 < 55 FAIL。
    net_dim = dimensions.get("network")
    net_threshold = DIMENSION_PASS_THRESHOLDS["network"]
    if net_dim is not None and net_dim.score is not None and net_dim.score < net_threshold:
        soft_cap = max(58, net_dim.score + 24)
        return min(weighted, soft_cap)
    return weighted
