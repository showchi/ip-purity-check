"""单独启用的 Spur 网络属性。只保留同 IP 的计数、类型和匿名隧道标记。"""
from __future__ import annotations

import json
import os
from typing import Any, Callable

from .evidence import clean_str, parse_valid_ip
from .models import HttpResponse, SpurObservation

_TYPES = {"DATACENTER": "datacenter", "RESIDENTIAL": "residential", "MOBILE": "mobile"}


def parse_spur(raw: Any, ip: str) -> SpurObservation:
    if not isinstance(raw, dict) or set(raw) - {"status", "ipv4", "client_count", "network_type", "anonymous_tunnel"}:
        raise ValueError("Spur 观测格式不合法")
    if raw.get("status") in ("unavailable", "no_token", "no_ip"):
        if raw.get("ipv4") not in (None, "") or any(
            raw.get(k) is not None for k in ("client_count", "network_type", "anonymous_tunnel")
        ):
            raise ValueError("非 observed 状态的 Spur 观测不得携带观测值")
        return SpurObservation(raw["status"])
    count, network, anonymous = raw.get("client_count"), raw.get("network_type"), raw.get("anonymous_tunnel")
    if (raw.get("status") != "observed" or not ip or ip != raw.get("ipv4")
            or (count is not None and (type(count) is not int or not 0 <= count < 2**63))
            or (network is not None and network not in _TYPES.values())
            or (anonymous is not None and not isinstance(anonymous, bool))
            or (count is None and network is None and anonymous is None)):
        raise ValueError("Spur 地址或观测值无效")
    return SpurObservation("observed", ip, count, network, anonymous)


def read_spur(ip: str, proxy: str, direct: bool, timeout: float, get: Callable[..., HttpResponse]) -> SpurObservation:
    token = os.environ.get("SPUR_TOKEN", "").strip()
    if not token or not token.isascii() or not token.isprintable():
        return SpurObservation("no_token")
    if not ip or parse_valid_ip(ip, 4) != ip:
        return SpurObservation("no_ip")
    missing = SpurObservation("unavailable")
    try:
        response = get("https://api.spur.us/v2/context/" + ip, proxy, direct, timeout=timeout,
                       headers={"Token": token, "Accept": "application/json"})
        if not response.ok or response.status != 200:
            return missing
        raw = json.loads(response.body)
        if not isinstance(raw, dict) or raw.get("ip") != ip or raw.get("error") is not None:
            return missing
        raw_client = raw.get("client")
        raw_tunnels = raw.get("tunnels")
        client = {} if raw_client is None else raw_client
        tunnels = [] if raw_tunnels is None else raw_tunnels
        if not isinstance(client, dict) or not isinstance(tunnels, list) or any(not isinstance(t, dict) for t in tunnels):
            return missing
        markers = [t["anonymous"] for t in tunnels if "anonymous" in t]
        if any(not isinstance(flag, bool) for flag in markers):
            return missing
        return parse_spur({
            "status": "observed", "ipv4": ip, "client_count": client.get("count"),
            "network_type": _TYPES.get(clean_str(raw.get("infrastructure")).upper()),
            "anonymous_tunnel": any(markers) if markers else None,
        }, ip)
    except (ValueError, TypeError, OSError, RecursionError):
        return missing
