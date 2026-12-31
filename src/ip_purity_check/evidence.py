"""证据校验、IP 身份比对与类型归一化（纯离线，无网络/环境变量依赖）。"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from .system_proxy import PROBE_ROUTES

HOSTING_KEYWORDS = (
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "vultr", "linode", "akamai connected cloud", "hetzner",
    "ovh", "oracle", "alibaba", "aliyun", "tencent", "choopa", "contabo",
    "leaseweb", "scaleway", "hostinger", "quadranet", "zenlayer", "cloudflare",
    "g-core", "gcore",
    "datacenter", "data center", "hosting", "vps", "server", "cloud",
)


def clean_str(value: Any) -> str:
    """安全提取字符串，避免将 JSON null / 布尔 / 对象转换成 'None' 等脏值。"""
    if not isinstance(value, str):
        return ""
    return value.strip()


def normalize_country_code(raw: Any) -> str:
    """C07: 统一校验两位 ISO 国家码；非法值视为缺失，避免实时采集输出无法重算的脏数据。"""
    text = clean_str(raw)
    if not text or not re.fullmatch(r"[A-Za-z]{2}", text):
        return ""
    return text.upper()


def parse_valid_ip(raw: Any, version: Optional[int] = None) -> str:
    """使用标准库 ipaddress 校验 IP 地址及地址族。"""
    text = clean_str(raw)
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if version is not None and addr.version != version:
        return ""
    return str(addr)


def safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


IP_SOURCES = {"ipinfo.io": "https", "ipwho.is": "https", "ip-api.com": "http", "api.ipify.org": "https"}


def validated_sources(raw: Any) -> List[Dict[str, str]]:
    """信任等级取自固定查询路径，不接受重算输入自行声明 HTTPS。"""
    if not isinstance(raw, list) or not 1 <= len(raw) <= len(IP_SOURCES):
        raise ValueError("ip_sources 必须是非空的出口来源数组")
    sources = []
    seen = set()
    for row in raw:
        if not isinstance(row, dict):
            raise ValueError("ip_sources 来源格式错误")
        source = clean_str(row.get("source"))
        ip = parse_valid_ip(row.get("ipv4"), 4)
        country = normalize_country_code(row.get("country"))
        if (source not in IP_SOURCES or source in seen or not ip
                or (not country and row.get("country") != "") or (source == "api.ipify.org" and country)):
            raise ValueError("ip_sources 出口来源、地址或地区无效")
        seen.add(source)
        observation = {"source": source, "ipv4": ip, "country": country}
        if "probe_route" in row:
            route = row["probe_route"]
            if route not in PROBE_ROUTES or route.startswith("webkit_"):
                raise ValueError("ip_sources 查询路径无效")
            observation["probe_route"] = route
        sources.append(observation)
    return sources


def merge_ipv4_observation(
    info: Dict[str, Any],
    source: str,
    obs: Dict[str, Any],
    errors: List[str],
    conflicts: Optional[List[str]] = None,
    source_scheme: str = "https",
) -> None:
    """仅在同一有效 IP 身份下合并属性，严禁跨 IP 拼接国家/ASN/运营商。"""
    obs_ip = parse_valid_ip(obs.get("ip"), version=4)
    if not obs_ip:
        errors.append(f"{source}: invalid or empty IPv4")
        return

    obs_country = normalize_country_code(obs.get("country"))
    info.setdefault("ip_sources", []).append({"source": source, "ipv4": obs_ip, "country": obs_country})
    current_ip = info["ip"]
    if not current_ip:
        info["ip"] = obs_ip
    elif obs_ip != current_ip:
        msg = f"{source}: IP 冲突 ({current_ip} vs {obs_ip})，已跳过跨 IP 合并"
        errors.append(msg)
        if conflicts is not None:
            conflicts.append("IP_SOURCE_MISMATCH")
        return

    if obs_country:
        is_https = source_scheme.lower() == "https"
        if not info["country"]:
            info["country"] = obs_country
            info["country_trusted"] = is_https
        elif info["country"] == obs_country:
            if is_https:
                info["country_trusted"] = True
        else:
            msg = f"{source}: 国家冲突 ({info['country']} vs {obs_country})"
            errors.append(msg)
            if conflicts is not None:
                conflicts.append("IP_SOURCE_MISMATCH")

    for field_name in ("region", "city", "isp", "org", "asn", "timezone"):
        val = clean_str(obs.get(field_name))
        if val and not info[field_name]:
            info[field_name] = val

    for bool_field in ("hosting", "proxy", "mobile"):
        val = obs.get(bool_field)
        if isinstance(val, bool) and info[bool_field] is None:
            info[bool_field] = val


def classify_ip_type(
    org: str,
    isp: str,
    hosting: Optional[bool] = None,
    proxy_flag: Optional[bool] = None,
    mobile: Optional[bool] = None,
) -> str:
    combined = f"{org} {isp}".lower()
    if proxy_flag is True:
        return "proxy/vpn"
    if hosting is True:
        return "hosting"
    if mobile is True:
        return "mobile"
    if any(kw in combined for kw in HOSTING_KEYWORDS):
        return "hosting"
    if org or isp:
        return "isp/residential"
    return "unknown"
