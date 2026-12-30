"""本地风险库观测。实时与缓存命中共用相同的判定和报告格式。"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Optional

from .models import REPUTATION_CHECK_IDS, CheckResult

_TTL = 12 * 60 * 60
_MAX_ENTRIES = 256
SCAMALYTICS_RISK_LEVELS = ("very low", "very_low", "low", "medium", "high", "very high", "very_high")

NETWORK_TYPES = {
    "abuseipdb": {"fixed line isp": "isp", "mobile isp": "mobile", "commercial": "corporate",
                  "data center/web hosting/transit": "datacenter", "education": "education"},
    "ipqs": {"residential": "residential", "corporate": "corporate", "education": "education",
             "mobile": "mobile", "data center": "datacenter"},
}


def network_fields(provider: str, data: dict) -> dict:
    """只采集有定义的可选枚举和布尔值。缺失时不补成阴性。"""
    source_type, flag, key = (("usageType", "isTor", "is_tor") if provider == "abuseipdb"
                              else ("connection_type", "shared_connection", "shared_connection"))
    raw = data.get(source_type)
    kind = NETWORK_TYPES[provider].get(raw.strip().lower()) if isinstance(raw, str) else None
    result = {"network_type": kind} if kind else {}
    if isinstance(data.get(flag), bool):
        result[key] = data[flag]
    return result


def risk_result(provider: str, meta: dict[str, Any]) -> CheckResult:
    """根据已校验的供应商结构化观测生成检查结果。"""
    score = meta["score"]
    if provider == "abuseipdb":
        name = "AbuseIPDB 滥用库"
        reports = meta["reports"]
        detail = f"置信分 {score}, 举报 {reports} 次"
        if score >= 50:
            label, penalty = "高风险", 25
        elif score >= 15 or reports >= 5:
            label, penalty = ("轻中度历史举报" if reports else "置信分偏高"), 10
        else:
            label, penalty = "干净", 0
    elif provider == "ipqs":
        name = "IPQualityScore 欺诈分"
        flags = meta["flags"]
        detail = f"分值 {score}/100, 标记: {', '.join(flags) or '无'}"
        if "recent_abuse" in flags or score >= 90:
            label, penalty = "高风险", 25
        elif score >= 85:
            label, penalty = "偏高风险", 12
        elif score >= 70 or flags:
            label, penalty = "中度风险/代理特征", 6
        else:
            label, penalty = "低风险", 0
    elif provider == "scamalytics":
        name = "Scamalytics 欺诈分"
        risk = meta.get("risk")
        detail = f"分值 {score}/100" + (f", 风险: {risk}" if risk else "")
        if score >= 75 or risk in ("very high", "very_high"):
            label, penalty = "高风险", 25
        elif score >= 40 or risk == "high":
            label, penalty = "偏高风险", 12
        elif score >= 20 or risk == "medium":
            label, penalty = "中度风险", 5
        else:
            label, penalty = "低风险", 0
    else:
        raise ValueError("未知风险库")

    status = "fail" if penalty == 25 else "warn" if penalty else "pass"
    return CheckResult(
        name=name, id=provider, layer="reputation", status=status, penalty=penalty,
        reason_code="REPUTATION_HIGH_RISK" if status == "fail" else "",
        summary=f"{label} ({detail})", meta=meta,
    )


def _identity(provider: str, ip: str) -> Optional[bytes]:
    if provider not in REPUTATION_CHECK_IDS or not ip:
        return None
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    key = os.environ.get(f"{provider.upper()}_API_KEY", "").strip()
    if not key:
        return None
    url = ""
    if provider == "scamalytics":
        # 使用 CLI 已按同一来源加载的配对字段，不读取或合并 .env。
        url = os.environ.get("SCAMALYTICS_API_URL", "").strip()
        if not url.lower().startswith("https://") or "?" in url or "key=" in url.lower():
            return None
    context = json.dumps(["risk-v1", provider, ip, url]).encode()
    return hmac.digest(os.fsencode(key), context, "sha256")


def _cache_path(identity: bytes) -> Optional[Path]:
    base = Path(os.environ.get("XDG_CACHE_HOME", ""))
    if not base.is_absolute():
        try:
            base = Path.home() / ("Library/Caches" if sys.platform == "darwin" else ".cache")
        except (OSError, RuntimeError):
            return None
        if not base.is_absolute():
            return None
    return base / "ip-purity-check" / "risk-v1" / (hashlib.sha256(identity).hexdigest() + ".cache")


def _check_path(path: Path, *, create: bool) -> None:
    """只使用本用户私有的应用目录和普通文件，不跟随符号链接。"""
    for item in (path.parent.parent, path.parent, path):
        is_dir = item != path
        if create and is_dir:
            item.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = item.lstat()
        except FileNotFoundError:
            if create and not is_dir:
                return
            raise
        if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise PermissionError("缓存权限不符合要求")
        if is_dir and not stat.S_ISDIR(info.st_mode):
            raise PermissionError("缓存目录不可用")
        if not is_dir and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise PermissionError("缓存文件不可用")


def valid_network_fields(provider: str, meta: dict) -> bool:
    """只接受该来源实际提供的规范化网络字段。"""
    for field, owner in (("is_tor", "abuseipdb"), ("shared_connection", "ipqs")):
        if field in meta and (provider != owner or not isinstance(meta[field], bool)):
            return False
    return "network_type" not in meta or meta["network_type"] in NETWORK_TYPES.get(provider, {}).values()


def valid_risk_meta(provider: str, meta: Any) -> bool:
    """验证纯观测字段，缓存与离线重算共用。调用前剥离缓存来源和时间戳。"""
    if not isinstance(meta, dict) or type(meta.get("score")) is not int or not 0 <= meta["score"] <= 100:
        return False
    if not valid_network_fields(provider, meta):
        return False
    meta = {k: v for k, v in meta.items() if k not in ("is_tor", "shared_connection", "network_type")}
    if provider == "abuseipdb":
        reports = meta.get("reports")
        return set(meta) == {"score", "reports"} and type(reports) is int and 0 <= reports < 2**63
    if provider == "ipqs":
        flags = meta.get("flags")
        known = ("proxy", "vpn", "tor", "recent_abuse")
        return (set(meta) == {"score", "flags"} and isinstance(flags, list)
                and flags == [name for name in known if name in flags])
    if provider == "scamalytics":
        return set(meta) == {"score"} or (set(meta) == {"score", "risk"} and meta["risk"] in SCAMALYTICS_RISK_LEVELS)
    return False


def _read(path: Path, identity: bytes, provider: str) -> Optional[CheckResult]:
    _check_path(path, create=False)
    with path.open("rb") as fh:
        raw = fh.read(4097)
    if len(raw) > 4096:
        return None
    tag, _, payload = raw.partition(b"\n")
    if not hmac.compare_digest(tag, hmac.digest(identity, payload, "sha256").hex().encode()):
        return None
    observed_at, meta = json.loads(payload)
    if type(observed_at) is not int or not 0 <= int(time.time()) - observed_at < _TTL:
        return None
    if not valid_risk_meta(provider, meta):
        return None
    return risk_result(provider, dict(meta, cached=True, observed_at=observed_at))


def _prune(current: Path) -> None:
    """只清理本版本命名的普通缓存，保留刚落盘的一条。"""
    cutoff = current.stat().st_mtime - _TTL
    entries = []
    for path in current.parent.iterdir():
        if path == current or not re.fullmatch(r"[0-9a-f]{64}\.cache", path.name):
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            entries.append((info.st_mtime, path))
    for rank, (mtime, path) in enumerate(sorted(entries, reverse=True), start=1):
        if mtime <= cutoff or rank >= _MAX_ENTRIES:
            path.unlink(missing_ok=True)


def _write(path: Path, identity: bytes, observed_at: int, meta: dict[str, Any]) -> None:
    payload = json.dumps([observed_at, meta]).encode()
    tag = hmac.digest(identity, payload, "sha256").hex().encode()
    _check_path(path, create=True)
    fh = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with fh:
            fh.write(tag + b"\n" + payload)
        os.replace(fh.name, path)
    finally:
        Path(fh.name).unlink(missing_ok=True)
    _prune(path)


def cached_risk_check(
    provider: str, ip: str, query: Callable[[], CheckResult], *, enabled: bool = True,
) -> CheckResult:
    """无有效缓存时只调用一次供应商查询。"""
    identity = _identity(provider, ip)
    if not identity:
        return query()
    path = _cache_path(identity) if enabled else None
    if path:
        try:
            hit = _read(path, identity, provider)
            if hit and identity == _identity(provider, ip):
                return hit
        except (OSError, ValueError):
            pass

    result = query()
    if result.id != provider or result.layer != "reputation" or not valid_risk_meta(provider, result.meta):
        return result
    canonical = risk_result(provider, result.meta)
    if (result.status, result.penalty, result.reason_code, result.critical) != (
        canonical.status, canonical.penalty, canonical.reason_code, canonical.critical,
    ):
        return result
    observed_at = int(time.time())
    if path and identity == _identity(provider, ip):
        try:
            _write(path, identity, observed_at, result.meta)
        except OSError:
            pass
    return replace(result, meta=dict(result.meta, cached=False, observed_at=observed_at))
