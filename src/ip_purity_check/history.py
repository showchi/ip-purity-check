"""仅在 --history 启用时保存本机探测样本，不参与当次判定。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from contextlib import closing
from pathlib import Path
from statistics import median
from typing import Any, Dict, List, Optional

from urllib.parse import unquote, urlsplit

from .models import (
    ALL_SERVICE_ENDPOINT_IDS, EXPECTED_API_STATUSES, PROBE_CLIENTS, REPUTATION_CHECK_IDS,
    SERVICE_ENDPOINTS_MAP, TRANSPORT_FAIL_CODES, ReadinessReport,
    has_endpoint_evidence, is_scorable_check, target_endpoint_ids,
)
from .risk_cache import valid_risk_meta
from .scoring import has_expected_response
from .system_proxy import (
    SYSTEM_MACOS_PAC_SOURCE, SYSTEM_MACOS_SOURCE, SystemProxyConfig, bypass_fingerprint_parts,
)

_MAX_RUNS = 1000
_DAYS = 30
MIN_SAMPLES = 20
RECENT_DAYS = 7
_RESPONSE_ERRORS = ("API_ACCESS_DENIED", "WEB_ACCESS_DENIED", "SERVICE_RATE_LIMITED",
                    "SERVICE_UNAVAILABLE", "PROBE_ERROR")


def _proxy_account_digest(raw_proxy: str) -> str:
    raw = raw_proxy.strip()
    if not raw or any(ch.isspace() for ch in raw) or "\\" in raw:
        return ""
    candidate = raw if "://" in raw else f"http://{raw}"
    if candidate.count("@") != 1:
        return ""
    auth_part = candidate.split("://", 1)[1].split("@", 1)[0]
    if any(ch in auth_part for ch in "/?#"):
        return ""
    try:
        user = urlsplit(candidate).username
    except ValueError:
        return ""
    if not user:
        return ""
    return hashlib.sha256(unquote(user).encode()).hexdigest()


def _path_id(
    report: ReadinessReport, proxy: str = "", system_proxy: Optional[SystemProxyConfig] = None,
) -> Optional[str]:
    mode = report.proxy_source
    if mode.startswith("system/TUN"):
        mode = "system/TUN"
    elif mode == SYSTEM_MACOS_PAC_SOURCE:
        mode = SYSTEM_MACOS_PAC_SOURCE
    elif mode != "direct (--direct)" and not (
            (mode in ("cli (--proxy)", SYSTEM_MACOS_SOURCE) or mode.startswith("env ("))
            and report.proxy_used not in ("", "***", "none")):
        return None
    if "*" in report.proxy_used.split("@")[-1] or "\\" in report.proxy_used:
        return None
    # 只存配置摘要，不保留代理主机、凭证明文和绕过规则列表。相同配置仍可能按域名分流。
    bypass: list = [] if mode == "direct (--direct)" else [os.getenv(k, "") for k in ("NO_PROXY", "no_proxy")]
    if mode in (SYSTEM_MACOS_SOURCE, SYSTEM_MACOS_PAC_SOURCE) and system_proxy is not None:
        bypass.extend(bypass_fingerprint_parts(system_proxy))
    components: list = [mode, report.proxy_used, bypass]
    if mode != "direct (--direct)" and "@" in report.proxy_used:
        user_digest = _proxy_account_digest(proxy)
        if user_digest:
            components.append(user_digest)
    return hashlib.sha256(json.dumps(components).encode()).hexdigest()


def _samples(report: ReadinessReport) -> list:
    speeds = {SERVICE_ENDPOINTS_MAP[s.id]["primary_api"]: s.speed for s in report.services}
    result = []
    for c in report.checks:
        if c.id not in ALL_SERVICE_ENDPOINT_IDS or c.client_mode not in PROBE_CLIENTS or not is_scorable_check(c):
            continue
        meta = c.meta or {}
        anomaly = (c.layer == "detector" and c.reason_code == "PROBE_ERROR" and c.status in ("warn", "unknown")
                   and c.id in EXPECTED_API_STATUSES and meta.get("response_issue") in ("origin", "content"))
        if not anomaly and (not has_endpoint_evidence(c) or c.layer not in ("L1", "L2")):
            continue
        # 完整的非预期 HTTP 状态也收到了响应。残缺响应和探测器异常不计入分母。
        if any(meta.get(key) for key in ("partial_response", "incomplete_response", "invalid_response")):
            continue
        if c.reason_code == "PROBE_ERROR" and not anomaly and not (c.layer == "L1" and meta.get("unexpected_status") is True):
            continue
        code = meta.get("http_status")
        received = type(code) is int and 100 <= code <= 599 and code != 407
        failed = c.reason_code in TRANSPORT_FAIL_CODES
        challenged = c.reason_code in ("API_CHALLENGE", "WEB_CHALLENGE")
        if not failed and not received and not (
                c.id == "claude_web_safari" and (challenged or c.reason_code == "WEB_OK")):
            continue
        expected = has_expected_response(c) if c.id in speeds else None
        speed = speeds.get(c.id) if expected else None
        issue = c.reason_code if received and c.reason_code in _RESPONSE_ERRORS else None
        result.append([c.id, c.client_mode, failed, challenged,
                       speed.metric if speed else None, speed.cold_ms if speed else None,
                       speed.warm_ms if speed else None, bool(speed and "WARM_PROBE_FAILED" in speed.reason_codes),
                       issue, expected])
    return result


def _reputation_times(report: ReadinessReport, now: int) -> Dict[str, int]:
    """仅保留有效来源及原始观测时刻。重复缓存不产生新的信誉证据。"""
    observations = {}
    for c in report.checks:
        if (c.id not in REPUTATION_CHECK_IDS or c.layer != "reputation" or not is_scorable_check(c)
                or c.status not in ("pass", "warn", "fail") or c.reason_code == "DATA_QUALITY"):
            continue
        meta = dict(c.meta or {})
        observed = meta.pop("observed_at", None)
        meta.pop("cached", None)
        if (type(observed) is int and 0 < observed <= now and now - observed <= _DAYS * 86400
                and valid_risk_meta(c.id, meta)):
            observations[c.id] = observed
    return observations


def _distribution(values: List[int]) -> dict:
    n = len(values)
    return {"n": n, "median": median(values) if n else None,
            "p95": sorted(values)[(95 * n + 99) // 100 - 1] if n >= MIN_SAMPLES else None}


def _window(samples: list) -> dict:
    # 旧样本没有记录是否符合预期，不能用耗时反推，也不能计为失败。
    known = [s[9] for s in samples if len(s) > 9 and type(s[9]) is bool]
    timings: dict = {}
    for sample in samples:
        metric, cold, warm, second_failure = sample[4:8]
        if metric not in ("ttfb", "total") or type(cold) is not int or cold <= 0:
            continue
        times = timings.setdefault(metric, {"cold": [], "warm": []})
        times["cold"].append(cold)
        if type(warm) is int and warm > 0 and not second_failure:
            times["warm"].append(warm)
    return {
        "attempts": len(samples), "responses": sum(not s[2] for s in samples),
        "challenges": sum(bool(s[3]) for s in samples),
        "expected_responses": sum(known), "expected_observations": len(known),
        "timings": {metric: {phase: _distribution(ms) for phase, ms in times.items()}
                    for metric, times in timings.items()},
    }


def _summarize(rows: list, report: ReadinessReport) -> Dict[str, Any]:
    def changes(index: int) -> int:
        series = [row[index] for row in rows if row[index]]
        return sum(a != b for a, b in zip(series, series[1:]))

    endpoints = target_endpoint_ids(s.id for s in report.services if s.target)
    grouped: dict = {}
    current = [row for row in rows if row[1] == report.ipv4]
    candidates = current[-1][5].split("/") if current[-1][5] else []
    # 旧版可能有已确认的国家但没有候选列。两者都缺失才算无可比定位。
    geo_missing_runs = sum(1 for row in current if not row[3] and not row[5])
    geo_streak = 0
    if candidates:
        for row in reversed(rows):
            if row[1] != report.ipv4 or not isinstance(row[5], str) or set(row[5].split("/")) != set(candidates):
                break
            geo_streak += 1

    # 从本次向前计数。漏测、更换客户端和切换出口都中断连续记录。
    pairs: dict = {}
    recent: dict = {}
    observed = {key: set() for key in REPUTATION_CHECK_IDS}
    missing_times = 0
    latest = rows[-1][0]
    for offset, (timestamp, ip, _, _, samples, _, reputation) in enumerate(reversed(rows)):
        if ip != report.ipv4:
            continue
        times = json.loads(reputation or "{}")
        has_time = False
        for key, values in observed.items():
            when = times.get(key) if isinstance(times, dict) else None
            if type(when) is int and when > 0 and latest - _DAYS * 86400 <= when <= timestamp:
                values.add(when)
                has_time = True
        missing_times += int(not has_time)
        for sample in json.loads(samples):
            # 最初的八列没有记录 HTTP 异常类型，保留已有计数，不补推旧状态。
            endpoint, client, failed, challenged, metric, cold, warm, second_failure = sample[:8]
            issue = sample[8] if len(sample) > 8 else None
            if endpoint not in endpoints or client not in PROBE_CLIENTS:
                continue
            if timestamp >= latest - RECENT_DAYS * 86400:
                window = recent.setdefault((endpoint, client), [])
                if len(window) < 2 * MIN_SAMPLES:
                    window.append(sample)
            item = grouped.setdefault((endpoint, client), {
                "endpoint": endpoint, "client": client, "attempts": 0, "connection_failures": 0,
                "challenges": 0, "challenge_streak": 0, "response_errors": {}, "second_failures": 0,
                "timings": {}, "last": timestamp,
            })
            item["first"] = timestamp
            item["attempts"] += 1
            item["connection_failures"] += int(failed)
            item["challenges"] += int(challenged)
            if challenged and item["challenge_streak"] == offset:
                item["challenge_streak"] += 1
            if issue in _RESPONSE_ERRORS:
                issues = item["response_errors"]
                issues[issue] = issues.get(issue, 0) + 1
            item["second_failures"] += int(second_failure)
            if metric in ("ttfb", "total") and type(cold) is int and cold > 0:
                times = item["timings"].setdefault(metric, {"cold": [], "warm": []})
                times["cold"].append(cold)
                if type(warm) is int and warm > 0 and not second_failure:
                    times["warm"].append(warm)
                    pairs.setdefault((client, metric), []).append((cold, warm))
    for key, item in grouped.items():
        window = recent.get(key, [])
        item["recent"] = _window(window[:MIN_SAMPLES])
        item["previous"] = _window(window[MIN_SAMPLES:])
        item["responses"] = item["attempts"] - item["connection_failures"]
        for times in item["timings"].values():
            for phase in ("cold", "warm"):
                times[phase] = _distribution(times[phase])
    means = []
    for (client, metric), values in sorted(pairs.items()):
        n = len(values)
        means.append({"client": client, "metric": metric, "pairs": n,
                      "cold_ms": (sum(c for c, _ in values) + n // 2) // n,
                      "warm_ms": (sum(w for _, w in values) + n // 2) // n})
    return {
        "runs": len(current), "first": current[0][0], "last": current[-1][0],
        "path_runs": len(rows), "path_first": rows[0][0], "ip_changes": changes(1),
        "asn_observations": sum(bool(r[2]) for r in rows), "country_observations": sum(bool(r[3]) for r in rows),
        "asn_changes": changes(2), "country_changes": changes(3), "endpoints": list(grouped.values()),
        "geo_candidates": candidates, "geo_streak": geo_streak, "geo_missing_runs": geo_missing_runs,
        "timing_means": means, "reputation_counts": {k: len(v) for k, v in observed.items() if v},
        "runs_without_reputation_time": missing_times,
    }


def _database() -> Path:
    root = Path(os.environ.get("XDG_STATE_HOME", ""))
    if not root.is_absolute():
        root = Path.home() / ".local" / "state"
    directory = root / "ip-purity-check"
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    path = directory / "history.sqlite3"
    for target in (directory, path):
        if target == path:
            try:
                target.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        info = target.lstat()
        if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise PermissionError
        if target == directory and not stat.S_ISDIR(info.st_mode):
            raise PermissionError
        if target == path and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise PermissionError
    return path


def record_history(
    report: ReadinessReport, proxy: str = "", system_proxy: Optional[SystemProxyConfig] = None,
) -> dict:
    """相同版本和路径看出口变化，相同 IP 再按端点、客户端及计时口径汇总。"""
    path_id = _path_id(report, proxy=proxy, system_proxy=system_proxy)
    egress = next((c for c in report.checks if c.id == "egress_ip"), None)
    if (not path_id or not report.ipv4 or not is_scorable_check(egress) or egress.layer != "egress"
            or (egress.meta or {}).get("ip_trusted") is not True):
        return {"unavailable": "unverified_path"}
    try:
        import sqlite3
    except ImportError:
        return {"unavailable": "storage"}
    asn = report.asn if re.fullmatch(r"AS[0-9]{1,10}", report.asn) else ""
    country = report.country if egress.status == "pass" else ""
    geo = ""
    if egress.reason_code == "GEO_DISAGREEMENT":
        codes = list(dict.fromkeys(s["country"] for s in egress.meta.get("ip_sources", [])
                                    if s["ipv4"] == report.ipv4 and re.fullmatch(r"[A-Z]{2}", s["country"])))
        if len(codes) > 1:
            geo = "/".join(codes)
    try:
        with closing(sqlite3.connect(_database(), timeout=2)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # 等待写锁时其他进程可能已写入，清理时以取得锁之后的时间为准。
            now = int(time.time())
            db.execute("CREATE TABLE IF NOT EXISTS probes (ts INTEGER, version TEXT, path TEXT,"
                       " ip TEXT, asn TEXT, country TEXT, samples TEXT, geo_candidates TEXT, reputation_times TEXT)")
            # 旧版只知道国家是否可比，不能把旧空值还原成某次具体定位分歧。
            columns = {r[1] for r in db.execute("PRAGMA table_info(probes)")}
            if "geo_candidates" not in columns:
                db.execute("ALTER TABLE probes ADD COLUMN geo_candidates TEXT")
            if "reputation_times" not in columns:
                db.execute("ALTER TABLE probes ADD COLUMN reputation_times TEXT")
            db.execute("INSERT INTO probes(ts,version,path,ip,asn,country,samples,geo_candidates,reputation_times) "
                       "VALUES(?,?,?,?,?,?,?,?,?)",
                       (now, report.scoring_version, path_id, report.ipv4, asn, country, json.dumps(_samples(report)),
                        geo, json.dumps(_reputation_times(report, now))))
            db.execute("DELETE FROM probes WHERE ts < ? OR ts > ?", (now - _DAYS * 86400, now))
            db.execute("DELETE FROM probes WHERE rowid IN (SELECT rowid FROM probes ORDER BY rowid DESC LIMIT -1 OFFSET ?)",
                       (_MAX_RUNS,))
            rows = db.execute("SELECT ts, ip, asn, country, samples, geo_candidates, reputation_times FROM probes "
                              "WHERE version=? AND path=? ORDER BY ts, rowid", (report.scoring_version, path_id)).fetchall()
            return _summarize(rows, report)
    except (OSError, sqlite3.Error, TypeError, ValueError, IndexError, RuntimeError):
        return {"unavailable": "storage"}
