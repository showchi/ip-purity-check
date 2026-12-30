"""基于当次有效证据给出场景建议，历史样本不改变裁决。"""
from __future__ import annotations

from typing import Dict, List, Set

from .models import (
    PROBE_CLIENTS, CheckResult, ReadinessReport, ServiceReadiness, UsageAdvice, has_endpoint_evidence,
    is_scorable_check, target_endpoint_ids,
)

WEB_ENTRY_NAMES = {
    "openai_web": "ChatGPT Web", "claude_web": "Claude Web",
    "claude_web_safari": "Claude Web", "google_oauth": "Google 账号入口",
}


def web_challenge_advice(report: ReadinessReport) -> str:
    """只给本次遇到质询的目标渠道加上同客户端的连续次数。"""
    selected = target_endpoint_ids(s.id for s in report.services if s.target)
    streaks = {(r["endpoint"], r["client"]): r.get("challenge_streak", 0)
               for r in (report.history or {}).get("endpoints", [])}
    observations = []
    follow_up = "请用日常浏览器复核"
    for check in report.checks:
        if (check.id not in selected or check.id not in WEB_ENTRY_NAMES or not has_endpoint_evidence(check)
                or check.effective_reason_code != "WEB_CHALLENGE"):
            continue
        name = WEB_ENTRY_NAMES[check.id]
        mode = check.client_mode if check.client_mode in PROBE_CLIENTS else ""
        count = streaks.get((check.id, mode), 0)
        if count > 1 and mode:
            observations.append(f"{name} 连续 {count} 次 {mode} 探测触发质询")
            follow_up = "请优先确认日常浏览器是否也反复要求验证"
        else:
            observations.append(name + (f"（{mode}）" if mode else " ") + "触发质询")
    return "，".join([*observations, follow_up]) if observations else ""


def _agent(services: List[ServiceReadiness], checks: Dict[str, CheckResult], verified: Set[str]) -> UsageAdvice:
    for code, affected in (
        ("blocked", [s.id for s in services if s.api_status == "fail"]),
        ("unverified", [s.id for s in services if s.api_status == "unknown"]),
        ("unexpected", [s.id for s in services if not s.expected_response]),
        ("client", [s.id for s in services if "CLIENT_CHECK_UNVERIFIED" in s.reason_codes]),
        ("second", [s.id for s in services if "WARM_PROBE_FAILED" in s.reason_codes]),
    ):
        if affected:
            return UsageAdvice(code, affected)
    if not services:
        return UsageAdvice("unverified")
    daily = checks.get("antigravity_daily")
    if any(s.id == "antigravity" for s in services) and (
            not has_endpoint_evidence(daily) or daily.status != "pass"):
        return UsageAdvice("daily", ["antigravity"])
    if all(s.probe_scope == "gateway" for s in services):
        untested = [s.id for s in services if s.id not in verified]
        if untested:
            return UsageAdvice("gateway_only", untested)
        return UsageAdvice("client_verified", [s.id for s in services])
    slow = [s.id for s in services if s.api_status == "warn" or s.speed.cold_tier == "sluggish"
            or s.speed.warm_tier in ("slow", "sluggish")]
    if slow:
        return UsageAdvice("slow", slow)
    cold = [s.id for s in services if s.speed.cold_tier == "slow"]
    return UsageAdvice("cold_slow" if cold else "responded", cold)


def _browser(endpoints: Set[str], checks: Dict[str, CheckResult]) -> UsageAdvice:
    web = [k for k in ("openai_web", "claude_web", "google_oauth") if k in endpoints]
    safari = checks.get("claude_web_safari")
    if "claude_web" in web and is_scorable_check(safari) and safari.status != "skip":
        if has_endpoint_evidence(safari) and not has_endpoint_evidence(checks.get("claude_web")):
            web.remove("claude_web")
        web.append("claude_web_safari")
    signals: Dict[str, List[str]] = {}
    for endpoint in web:
        item = checks.get(endpoint)
        if not has_endpoint_evidence(item):
            code = "unverified"
        elif item.effective_reason_code == "WEB_CHALLENGE":
            code = "challenge"
        elif item.status == "fail":
            code = "blocked"
        elif item.effective_reason_code == "SLOW_RESPONSE":
            code = "slow"
        elif item.status != "pass":
            code = "unexpected"
        else:
            continue
        signals.setdefault(code, []).append(endpoint)
    for code in ("blocked", "challenge", "unexpected", "unverified", "slow"):
        if code in signals:
            return UsageAdvice(code, signals[code])
    return UsageAdvice("responded" if web else "unverified")


def _account(report: ReadinessReport, services: List[ServiceReadiness]) -> UsageAdvice:
    denied = {c.id for c in report.checks if has_endpoint_evidence(c) and (c.meta or {}).get("region_denied")}
    restricted = [s.id for s in services if s.region_policy.status == "unsupported"
                  or denied.intersection(target_endpoint_ids([s.id]))]
    if restricted:
        return UsageAdvice("restricted", restricted)
    if report.risk.level in ("high", "critical"):
        return UsageAdvice("high")
    if (not services or any(s.region_policy.status == "unknown" for s in services)
            or "EGRESS_UNVERIFIED" in report.reason_codes):
        return UsageAdvice("route")
    if report.risk.level == "elevated":
        return UsageAdvice("elevated")
    if report.risk.sharing == "likely_shared":
        return UsageAdvice("shared")
    if not report.coverage.reputation_succeeded:
        return UsageAdvice("no_records")
    return UsageAdvice("observe")


def usage_advice(report: ReadinessReport) -> Dict[str, UsageAdvice]:
    services = [s for s in report.services if s.target]
    checks = {c.id: c for c in report.checks}
    verified = {k for k, result in report.client_checks.items() if result.status == "verified"}
    return {
        "agent": _agent(services, checks, verified),
        "browser": _browser(target_endpoint_ids(s.id for s in services), checks),
        "account": _account(report, services),
    }
