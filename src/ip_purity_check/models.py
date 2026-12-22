"""v2.0 结构化数据模型与协议常量（零第三方依赖、纯离线）。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = 2
SCORING_VERSION = "2.0"

ALL_TARGET_SERVICES = ("codex", "claude", "gemini", "antigravity")

SERVICE_ENDPOINTS_MAP: Dict[str, Dict[str, Any]] = {
    "codex": {
        "title": "Codex",
        "primary_api": "openai_api",
        "auxiliary": "openai_web",
        "aux_label": "Web",
    },
    "claude": {
        "title": "Claude",
        "primary_api": "claude_api",
        "auxiliary": "claude_web",
        "aux_label": "Web",
    },
    "gemini": {
        "title": "Gemini",
        "primary_api": "google_gemini_api",
        "auxiliary": "google_oauth",
        "aux_label": "OAuth",
    },
    "antigravity": {
        "title": "Antigravity",
        "primary_api": "antigravity_api",
        "auxiliary": "antigravity_daily",
        "aux_label": "Daily",
    },
}

# 初始维度权重（按二次复核建议保留 35/35/15/15 作为初始参数）
DIMENSION_WEIGHTS: Dict[str, float] = {
    "reputation": 0.35,
    "services": 0.35,
    "network": 0.15,
    "consistency": 0.15,
}

# 各维度 PASS 最低门槛（任一适用维度低于门槛，综合结论最多为 WARN）
DIMENSION_PASS_THRESHOLDS: Dict[str, int] = {
    "reputation": 70,
    "services": 80,
    "network": 60,
    "consistency": 80,
}


@dataclass
class HttpResponse:
    ok: bool
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    latency_ms: int = 0
    error: str = ""


@dataclass
class CheckResult:
    name: str
    status: str  # "pass" | "warn" | "fail" | "unknown" | "skip"
    summary: str
    details: str = ""
    penalty: int = 0
    critical: bool = False
    id: str = ""
    reason_code: str = ""
    latency_ms: Optional[int] = None
    layer: str = ""  # "L1" | "L2" | "reputation" | "egress"


@dataclass
class DimensionScore:
    score: Optional[int]  # 0..100 或不可计算时 None
    status: str  # "pass" | "warn" | "fail" | "unknown"
    evidence_level: str  # "full" | "partial" | "basic" | "none"
    reason_codes: List[str] = field(default_factory=list)


@dataclass
class ServiceAssessment:
    id: str
    title: str
    status: str  # "pass" | "warn" | "fail" | "unknown" | "skip"
    layer: str  # "L1" | "L2"
    latency_ms: Optional[int] = None
    reason_codes: List[str] = field(default_factory=list)
    detail: str = ""
    target: bool = True


@dataclass
class CoverageInfo:
    core_passed: int = 0
    core_total: int = 0
    ipv6_verified: bool = False
    reputation_configured: int = 0
    reputation_succeeded: int = 0


@dataclass
class Report:
    proxy_used: str
    proxy_source: str
    schema_version: int = SCHEMA_VERSION
    scoring_version: str = SCORING_VERSION
    assessment_mode: str = "basic"  # "basic" | "enriched" | "partial"
    ipv4: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    asn: str = ""
    isp: str = ""
    org: str = ""
    ip_type: str = "unknown"  # "isp/residential" | "hosting" | "proxy/vpn" | "mobile" | "unknown"
    timezone: str = ""
    ipv6: str = ""
    ipv6_country: str = ""
    score: Optional[int] = 100
    verdict: str = "PASS"  # "PASS" | "WARN" | "FAIL" | "UNKNOWN"
    verdict_label: str = ""
    reason_codes: List[str] = field(default_factory=list)
    dimensions: Dict[str, DimensionScore] = field(default_factory=dict)
    services: List[ServiceAssessment] = field(default_factory=list)
    coverage: CoverageInfo = field(default_factory=CoverageInfo)
    checks: List[CheckResult] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    manual_links: List[Dict[str, str]] = field(default_factory=list)
    elapsed_ms: int = 0
