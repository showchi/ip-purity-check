"""报告数据模型与协议常量。V2 字段与类型保留给历史报告和旧客户端。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .regions import RegionPolicy

SCHEMA_VERSION = 3
SCORING_VERSION = "3.1"

ALL_TARGET_SERVICES = ("codex", "claude", "gemini", "antigravity")
PROBE_CLIENTS = ("curl", "browser-tls", "urllib", "webkit")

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
        "shared_auxiliaries": (("google_oauth", "OAuth"),),
    },
}


def service_auxiliary_endpoints(svc_id: str) -> Tuple[Tuple[str, str], ...]:
    """返回某服务关联的全部辅助端点 (endpoint_id, label)，含共享端点。"""
    cfg = SERVICE_ENDPOINTS_MAP[svc_id]
    items: List[Tuple[str, str]] = []
    primary_aux = cfg.get("auxiliary")
    if primary_aux:
        items.append((primary_aux, cfg.get("aux_label", "")))
    for shared in cfg.get("shared_auxiliaries", ()):
        if shared and shared[0] and all(existing[0] != shared[0] for existing in items):
            items.append(shared)
    return tuple(items)


TARGET_PRIMARY_API_IDS = frozenset(
    cfg["primary_api"] for cfg in SERVICE_ENDPOINTS_MAP.values()
)
GATEWAY_IDS = frozenset(("google_gemini_api", "antigravity_api", "antigravity_daily"))

# GET 无鉴权探测能验证的响应。网关根目录的 404 不能套用到业务路径。
EXPECTED_API_STATUSES = {
    "openai_api": (200, 401),
    "claude_api": (200, 401, 405),
    "google_gemini_api": (200, 404),
    "antigravity_api": (200, 404),
    "antigravity_daily": (200, 404),
}
EXPECTED_WEB_STATUSES = (200, 301, 302, 303, 307, 308)
WARM_FAILURE_CODES = frozenset((
    "API_ACCESS_DENIED", "API_CHALLENGE", "PROBE_ERROR", "PROXY_AUTH_REQUIRED",
    "SERVICE_RATE_LIMITED", "SERVICE_UNAVAILABLE",
))

# 多对多端点归属映射（共享端点如 google_oauth 同时归属 gemini 与 antigravity）
_ENDPOINT_TO_SERVICES_MUT: Dict[str, List[str]] = {}
for _svc_id, _cfg in SERVICE_ENDPOINTS_MAP.items():
    for _eid in (_cfg["primary_api"], *(aeid for aeid, _ in service_auxiliary_endpoints(_svc_id))):
        _ENDPOINT_TO_SERVICES_MUT.setdefault(_eid, [])
        if _svc_id not in _ENDPOINT_TO_SERVICES_MUT[_eid]:
            _ENDPOINT_TO_SERVICES_MUT[_eid].append(_svc_id)
_ENDPOINT_TO_SERVICES_MUT.setdefault("claude_web_safari", []).append("claude")

ENDPOINT_TO_SERVICES: Dict[str, Tuple[str, ...]] = {
    eid: tuple(svcs) for eid, svcs in _ENDPOINT_TO_SERVICES_MUT.items()
}

# 向后兼容的单值归属映射（共享端点保留首个归属服务）
ENDPOINT_TO_SERVICE: Dict[str, str] = {
    eid: svcs[0] for eid, svcs in ENDPOINT_TO_SERVICES.items()
}

ALL_SERVICE_ENDPOINT_IDS = frozenset(ENDPOINT_TO_SERVICES.keys())


def target_endpoint_ids(target_services: Iterable[str]) -> Set[str]:
    """返回目标服务集合对应的全部端点 ID（含共享端点）。"""
    target_set = set(target_services)
    return {
        eid
        for eid, svc_ids in ENDPOINT_TO_SERVICES.items()
        if any(svc_id in target_set for svc_id in svc_ids)
    }
_IPV4_REASONS = frozenset((
    "IP_SOURCE_MISMATCH", "GEO_DISAGREEMENT", "IPV4_UNAVAILABLE", "COUNTRY_RESTRICTED",
    "COUNTRY_UNKNOWN", "COUNTRY_UNVERIFIED_HTTP", "COUNTRY_UNLISTED",
))
_IPV6_REASONS = frozenset(("IPV6_UNVERIFIED", "IPV6_COUNTRY_MISMATCH"))
REPUTATION_CHECK_IDS = ("abuseipdb", "scamalytics", "ipqs")
_IP_TYPE_REASONS = frozenset(("HOSTING_NETWORK", "PROXY_TAGGED", "ASN_UNKNOWN"))
_RISK_REASONS = frozenset(("REPUTATION_HIGH_RISK", "DATA_QUALITY"))
# 配置和查询覆盖仅由信誉维度汇总产生，不能从单项检查继承。
_DERIVED_REPUTATION_REASONS = frozenset((
    "REPUTATION_UNCONFIGURED", "REPUTATION_UNAVAILABLE", "REPUTATION_PARTIAL",
))
REPUTATION_REASONS = _IP_TYPE_REASONS | _RISK_REASONS | _DERIVED_REPUTATION_REASONS
CAPABILITY_ERROR_CODES = frozenset(("PROXY_UNSUPPORTED", "CLIENT_UNAVAILABLE"))
TRANSPORT_FAIL_CODES = frozenset((
    "API_TIMEOUT",
    "WEB_TIMEOUT",
    "CONNECT_TIMEOUT",
    "DNS_FAILURE",
    "TLS_FAILURE",
    "CONNECT_REFUSED",
    "CONNECTION_RESET",
))
_API_ENDPOINT_IDS = TARGET_PRIMARY_API_IDS | {"antigravity_daily"}
_WEB_ENDPOINT_IDS = ALL_SERVICE_ENDPOINT_IDS - _API_ENDPOINT_IDS
_API_REASONS = frozenset(("API_TIMEOUT", "API_ACCESS_DENIED", "API_CHALLENGE"))
_WEB_REASONS = frozenset(("WEB_TIMEOUT", "WEB_ACCESS_DENIED", "WEB_CHALLENGE", "WEB_OK"))
_SERVICE_REASONS = TRANSPORT_FAIL_CODES | CAPABILITY_ERROR_CODES | frozenset((
    "SERVICE_RATE_LIMITED", "SERVICE_UNAVAILABLE", "SLOW_RESPONSE", "PROBE_ERROR",
    "PROXY_AUTH_REQUIRED", "NETWORK_OFFLINE",
))
_LOCAL_OR_PROXY_REASONS = CAPABILITY_ERROR_CODES | {"PROXY_AUTH_REQUIRED", "NETWORK_OFFLINE"}
SUPPORTED_RECOMPUTE_SCHEMA_VERSIONS = frozenset((1, 2, 3))
VALID_CHECK_STATUSES = frozenset(("pass", "warn", "fail", "unknown", "skip"))


def is_scorable_check(chk: Optional["CheckResult"]) -> bool:
    """E02: 统一有效评分证据过滤（排除已取消探测与不可比独立路径 supplemental）。"""
    if chk is None:
        return False
    return chk.reason_code != "PROBE_CANCELLED" and chk.layer != "supplemental"


def has_usable_result(chk: Optional["CheckResult"]) -> bool:
    """保留可比较的确定结果，包括本地和代理告警。"""
    return chk is not None and is_scorable_check(chk) and chk.status in ("pass", "warn", "fail")


def has_endpoint_evidence(chk: Optional["CheckResult"]) -> bool:
    """本地探测器和代理认证告警不能补足目标端点覆盖。"""
    return (has_usable_result(chk) and chk.layer != "detector"
            and chk.effective_reason_code not in _LOCAL_OR_PROXY_REASONS)


# v2.1 维度权重（35/30/25/10：释放出口一致保底权重给区分度更高的网络质量）
DIMENSION_WEIGHTS: Dict[str, float] = {
    "reputation": 0.35,
    "services": 0.30,
    "network": 0.25,
    "consistency": 0.10,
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
    error_type: str = ""
    client_mode: str = ""
    connect_ms: Optional[int] = None
    tls_ms: Optional[int] = None
    ttfb_ms: Optional[int] = None
    warm_latency_ms: Optional[int] = None
    warm_ttfb_ms: Optional[int] = None
    connection_reused: Optional[bool] = None
    warm_http_status: Optional[int] = None
    warm_exit_code: Optional[int] = None
    warm_response: Optional[HttpResponse] = field(default=None, repr=False)
    # 只保留与请求源的比较结果。最终 URL 可能含临时票据。
    unexpected_origin: bool = False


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
    client_mode: str = ""  # "curl" | "urllib" | "browser-tls" | "webkit"
    timing: Optional[Dict[str, Any]] = None
    meta: Optional[Dict[str, Any]] = None

    @property
    def effective_reason_code(self) -> str:
        """原始原因保留在 checks，仅汇总可比较且归属正确的证据。"""
        if not is_scorable_check(self):
            return ""
        if self.reason_code in _IPV4_REASONS and self.id != "egress_ip":
            return ""
        if self.reason_code in _IPV6_REASONS and self.id != "ipv6_leak":
            return ""
        if self.reason_code in _IP_TYPE_REASONS and self.id != "ip_type":
            return ""
        if self.reason_code in _RISK_REASONS and self.id not in REPUTATION_CHECK_IDS:
            return ""
        if self.reason_code in _DERIVED_REPUTATION_REASONS:
            return ""
        if self.reason_code in _API_REASONS and self.id not in _API_ENDPOINT_IDS:
            return ""
        if self.reason_code in _WEB_REASONS and self.id not in _WEB_ENDPOINT_IDS:
            return ""
        if self.reason_code in _SERVICE_REASONS and self.id not in ALL_SERVICE_ENDPOINT_IDS:
            return ""
        return self.reason_code


@dataclass
class DimensionScore:
    score: Optional[int]  # 0..100 或不可计算时 None
    status: str  # "pass" | "warn" | "fail" | "unknown"
    evidence_level: str  # "full" | "partial" | "basic" | "none"
    reason_codes: List[str] = field(default_factory=list)


@dataclass
class ServiceSpeed:
    score: Optional[int] = None
    metric: str = "none"
    cold_ms: Optional[int] = None
    warm_ms: Optional[int] = None
    cold_tier: Optional[str] = None
    warm_tier: Optional[str] = None
    evidence_level: str = "none"
    reason_codes: List[str] = field(default_factory=list)


@dataclass
class RiskAssessment:
    level: str = "unknown"
    observation: str = "unavailable"
    network_types: Dict[str, str] = field(default_factory=dict)
    sharing: str = "unknown"
    score: Optional[int] = None
    evidence_level: str = "none"
    reason_codes: List[str] = field(default_factory=list)
    providers_total: int = len(REPUTATION_CHECK_IDS)


@dataclass
class ServiceAssessment:
    id: str
    title: str
    status: str  # "pass" | "warn" | "fail" | "unknown" | "skip"
    layer: str  # "L1" | "L2"
    latency_ms: Optional[int] = None
    reason_codes: List[str] = field(default_factory=list)
    detail: str = ""
    detail_codes: Optional[List[str]] = None
    target: bool = True


@dataclass
class ServiceReadiness(ServiceAssessment):
    api_status: str = "unknown"
    probe_scope: str = "api"
    expected_response: bool = False
    evidence_level: str = "none"
    region_policy: Optional[RegionPolicy] = None
    advice: str = "unverified"
    speed: ServiceSpeed = field(default_factory=ServiceSpeed)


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
    schema_version: int = 2
    scoring_version: str = "2.1"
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


@dataclass(frozen=True)
class SpurObservation:
    status: str
    ipv4: str = ""
    client_count: Optional[int] = None
    network_type: Optional[str] = None
    anonymous_tunnel: Optional[bool] = None


@dataclass(frozen=True)
class ClientCheck:
    status: str
    elapsed_ms: int
    reason: Optional[str] = None


@dataclass
class UsageAdvice:
    """每个场景的首要结论。浏览器指向端点，其余场景指向产品。"""
    code: str
    targets: List[str] = field(default_factory=list)


@dataclass
class ReadinessReport(Report):
    schema_version: int = SCHEMA_VERSION
    scoring_version: str = SCORING_VERSION
    score: Optional[int] = None
    risk: RiskAssessment = field(default_factory=RiskAssessment)
    services: List[ServiceReadiness] = field(default_factory=list)
    history: Optional[Dict[str, Any]] = None
    client_checks: Dict[str, ClientCheck] = field(default_factory=dict)
    spur: Optional[SpurObservation] = None
    usage: Dict[str, UsageAdvice] = field(default_factory=dict)
