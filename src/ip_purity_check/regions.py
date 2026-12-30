"""各产品公开地区政策的离线快照。名单仅用于提示，不能证明账号或实际路由。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

CHECKED_AT = "2026-12-30"
SOURCES = {
    "codex": "https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories",
    "claude": "https://www.anthropic.com/legal/supported-regions",
    "gemini": "https://aistudio.google.com/docs/available-regions",
    "antigravity": "https://antigravity.google/docs/faq/",
}

# 以固定快照中的 ISO 3166-1 alpha-2（加 XK）为全集，记录官方名单未列出的码。
# 新码、未知地理位置、依赖省区的例外不做推断。更新时按来源逐一核对，勿从其他产品继承。
_COUNTRIES = frozenset("""
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ
    BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM
    DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS
    GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN
    KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
    MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM
    PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV
    SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI
    VN VU WF WS XK YE YT ZA ZM ZW
""".split())
_UNLISTED = {
    "codex": frozenset("""
        AI AQ AS BQ BV BY CC CK CN CU CW CX EH FK GG GI GS GU HK HM IM IO IR JE KP MO MP MS NF NU
        PN PR RU SX SY TC TK UM VE VG VI XK
    """.split()),  # 官方列出 208 项
    "claude": frozenset("""
        AF AI AQ AS AW AX BL BM BQ BV BY CC CK CN CU CW CX EH FK FO GF GG GI GL GP GS GU HK HM IM
        IO IR JE KP KY MF MM MO MP MQ MS NC NF NU PF PM PN PR RE RU SH SJ SX SY TC TF TK UM VE VG
        VI WF XK YE YT
    """.split()),  # 官方列出 185 项
    "gemini": frozenset("""
        AF BV BY CN CU GP HK IR KP MF MM MO MQ PF RU SJ SX TF YT
    """.split()),  # 官方列出 231 项
    "antigravity": frozenset("""
        AD AF AX BV BY CN CU GF GP IR KP MC MD MF MM MQ PF RE RU SJ SM SX SY TF VA YT
    """.split()),  # 官方列出 224 项
}

# Anthropic 同时覆盖已支持国家的属地和依附地区（官网明确举例 Puerto Rico）。
_CLAUDE_DEPENDENCIES = frozenset("""
    AI AS AW AX BL BM BQ BV CC CW CX FK FO GF GG GI GL GP GS GU HM IM IO JE KY
    MF MP MQ MS NC NF PF PM PN PR RE SH SJ SX TC TF TK UM VG VI WF YT
""".split())


@dataclass(frozen=True)
class RegionPolicy:
    status: str
    source: str
    checked_at: str
    basis: str
    candidates: List[str] = field(default_factory=list)


def _listing(product: str, country: str) -> str:
    status = "unknown"
    if country in _COUNTRIES and not (country == "UA" and product != "gemini"):
        if product == "claude" and country in _CLAUDE_DEPENDENCIES:
            status = "supported"
        elif product == "claude" and country in {"AQ", "CK", "NU", "EH"}:
            status = "unknown"
        else:
            status = "unsupported" if country in _UNLISTED[product] else "supported"
    return status


def region_policy(product: str, country: str, *, trusted: bool,
                  candidates: Optional[List[str]] = None) -> RegionPolicy:
    """仅同一地址、至少一个可信地区且所有候选结论相同时给出名单判断。"""
    regions = list(dict.fromkeys(filter(None, [country, *(candidates or [])])))
    states = {_listing(product, code) for code in regions} if trusted else set()
    status = states.pop() if len(states) == 1 else "unknown"
    return RegionPolicy(status, SOURCES[product], CHECKED_AT,
                        "account" if product == "antigravity" else "egress", regions)
