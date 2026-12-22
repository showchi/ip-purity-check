"""四维评分引擎（纯离线、无副作用、不重分配缺失权重）。"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .models import (
    ALL_TARGET_SERVICES,
    DIMENSION_PASS_THRESHOLDS,
    DIMENSION_WEIGHTS,
    SERVICE_ENDPOINTS_MAP,
    CheckResult,
    CoverageInfo,
    DimensionScore,
)


def _clamp_score(val: float) -> int:
    return max(0, min(100, int(round(val))))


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
    rep_ids = ("abuseipdb", "scamalytics", "ipqs")
    configured = 0
    succeeded = 0
    rep_penalties: List[int] = []

    for rid in rep_ids:
        chk = checks_by_id.get(rid)
        if not chk or chk.status == "skip":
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
    elif succeeded == configured:
        assessment_mode = "enriched"
        evidence_level = "full"
    else:
        assessment_mode = "partial"
        evidence_level = "partial"
        reasons.append("REPUTATION_PARTIAL")

    dim_score = _clamp_score(100 - penalty)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["reputation"])
    if assessment_mode == "partial" and dim_status == "pass":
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
    for svc_id in target_services:
        cfg = SERVICE_ENDPOINTS_MAP.get(svc_id)
        if not cfg:
            continue
        for key in ("primary_api", "auxiliary"):
            eid = cfg[key]
            if eid and eid not in seen_endpoints:
                seen_endpoints.append(eid)

    if not seen_endpoints:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=["PROBE_ERROR"])

    penalty = 0
    reasons: List[str] = []
    valid_count = 0

    for eid in seen_endpoints:
        chk = checks_by_id.get(eid)
        if not chk or chk.status in ("skip", "unknown"):
            continue
        valid_count += 1
        if chk.reason_code and chk.reason_code not in reasons:
            reasons.append(chk.reason_code)
        if chk.status == "fail":
            penalty += max(chk.penalty, 12 if chk.critical else 8)
        elif chk.status == "warn" and chk.reason_code in ("WEB_CHALLENGE", "SERVICE_RATE_LIMITED", "SERVICE_UNAVAILABLE", "SLOW_RESPONSE"):
            penalty += chk.penalty

    if valid_count == 0:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=["PROBE_ERROR"])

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
    """仅基于有效 API 端点的请求耗时与连接失败评分，不虚构稳定性/丢包率。"""
    api_ids: List[str] = []
    for svc_id in target_services:
        cfg = SERVICE_ENDPOINTS_MAP.get(svc_id)
        if not cfg:
            continue
        eid = cfg["primary_api"]
        if eid not in api_ids:
            api_ids.append(eid)

    latencies: List[int] = []
    timeouts = 0
    reasons: List[str] = []

    for eid in api_ids:
        chk = checks_by_id.get(eid)
        if not chk or chk.status in ("skip", "unknown"):
            continue
        if chk.reason_code == "API_TIMEOUT":
            timeouts += 1
            if "API_TIMEOUT" not in reasons:
                reasons.append("API_TIMEOUT")
        elif chk.latency_ms is not None and chk.latency_ms >= 0:
            latencies.append(chk.latency_ms)

    if not latencies and timeouts == 0:
        return DimensionScore(score=None, status="unknown", evidence_level="none", reason_codes=["PROBE_ERROR"])

    penalty = timeouts * 20
    if latencies:
        avg_ms = sum(latencies) / len(latencies)
        if avg_ms > 4000:
            penalty += 30
        elif avg_ms > 2500:
            penalty += 18
        elif avg_ms > 1500:
            penalty += 8

    dim_score = _clamp_score(100 - penalty)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["network"])
    evidence_level = "full" if (len(latencies) + timeouts) == len(api_ids) else "partial"
    return DimensionScore(score=dim_score, status=dim_status, evidence_level=evidence_level, reason_codes=reasons)


def score_consistency(
    ipv4: str,
    country: str,
    conflicts: List[str],
    ipv6_check: Optional[CheckResult],
) -> Tuple[DimensionScore, bool]:
    """出口一致性维度：多源 IP/国家冲突与 IPv4/IPv6 一致性（返回维度分及 ipv6 是否已验证）。"""
    reasons: List[str] = []
    penalty = 0
    has_comparable = False

    if "IP_SOURCE_MISMATCH" in conflicts:
        has_comparable = True
        penalty += 25
        reasons.append("IP_SOURCE_MISMATCH")

    ipv6_verified = False
    if ipv6_check is not None:
        if ipv6_check.status == "unknown":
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
            score=100,
            status="pass",
            evidence_level="partial",
            reason_codes=reasons,
        ), ipv6_verified

    dim_score = _clamp_score(100 - penalty)
    dim_status = _status_from_score(dim_score, DIMENSION_PASS_THRESHOLDS["consistency"])
    evidence_level = "full" if ipv6_verified else "partial"
    return DimensionScore(
        score=dim_score,
        status=dim_status,
        evidence_level=evidence_level,
        reason_codes=reasons,
    ), ipv6_verified


def compute_weighted_overall_score(dimensions: Dict[str, DimensionScore]) -> Optional[int]:
    """仅在全部四个维度均有可计算分值时计算加权综合分；绝不重分配缺失权重。"""
    total = 0.0
    for dim_name, weight in DIMENSION_WEIGHTS.items():
        dim = dimensions.get(dim_name)
        if dim is None or dim.score is None:
            return None
        total += dim.score * weight
    return _clamp_score(total)
