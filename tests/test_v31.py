"""用户报告的脱敏回放。仅替换网络边界，不发出真实请求。"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli


def observe(country="CA", address="192.0.2.8", *, partial=False, ipqs=None, abuse=None, responses_override=None):
    endpoints = {p["url"]: p["id"] for p in cli.SERVICE_PROBES}
    # HTTP、总耗时、冷 TTFB、热 TTFB。
    responses = {
        "openai_api": (401, 1186, 1186, 306), "claude_api": (405, 1156, 1155, 248),
        "google_gemini_api": (404, 1178, 1178, 256), "antigravity_api": (404, 1240, 1240, 264),
        "antigravity_daily": (404, 1137, None, None), "google_oauth": (200, 7529, None, None),
        "openai_web": (200, 6610, None, None), "claude_web": (403, 1191, None, None),
    }
    responses.update(responses_override or {})

    def respond(url, *args, **kwargs):
        if "v6.ipinfo.io" in url:
            return cli.HttpResponse(False, error="TLS", error_type="TLS_FAILURE")
        if "ipinfo.io" in url:
            return cli.HttpResponse(True, 406)
        if "ipwho.is" in url:
            data = {"ip": "192.0.2.8", "country_code": "US", "connection": {"isp": "Example ISP"}}
        elif "ip-api.com" in url:
            data = {"status": "success", "query": address, "countryCode": country}
        elif "api.abuseipdb.com" in url:
            data = {"data": {"ipAddress": "192.0.2.8", "abuseConfidenceScore": 0, "totalReports": 0}}
            data["data"].update(abuse or {})
        elif "risk.example" in url:
            data = {"status": "ok", "score": 0, "risk": "low"}
        elif "ipqualityscore.com" in url:
            data = ({"success": False, "message": "Insufficient credits"} if partial else
                    {"success": True, "fraud_score": 0})
            data.update(ipqs or {})
        else:
            code, total, cold, warm = responses[endpoints[url]]
            return cli.HttpResponse(
                True, code, latency_ms=total, ttfb_ms=cold, client_mode="curl",
                headers={"cf-mitigated": "challenge"} if code == 403 else {},
                warm_ttfb_ms=warm, warm_latency_ms=warm, warm_http_status=code if warm else None,
                warm_exit_code=0 if warm else None, connection_reused=True if warm else None,
            )
        return cli.HttpResponse(True, 200, body=json.dumps(data))

    env = {"SCAMALYTICS_API_KEY": "dummy", "SCAMALYTICS_API_URL": "https://risk.example/",
           "IPQS_API_KEY": "dummy", "ABUSEIPDB_API_KEY": "dummy"}
    with patch.dict(os.environ, env, clear=True), patch.object(cli, "http_get", side_effect=respond), \
            patch.object(cli, "has_browser_tls_client", return_value=False):
        return cli.run_all_checks("", "system/TUN", False, 1, use_cache=False)


def history_sample(index=0, *, challenge=True, country="CA", partial=True, ipqs=None):
    """四次 --history 的脱敏回放。第四次仅有首字节计时，HTTP 总耗时使用测试值。"""
    rows = {
        "openai_api": [(401, 836, 833, 304), (401, 830, 828, 279), (401, 731, 731, 313), (401, 812, 812, 276)],
        "claude_api": [(405, 744, 743, 238), (405, 729, 729, 234), (405, 751, 750, 240), (405, 785, 785, 246)],
        "google_gemini_api": [(404, 757, 757, 248), (404, 777, 777, 251), (404, 1166, 1166, 252), (404, 746, 746, 243)],
        "antigravity_api": [(404, 1185, 1182, 248), (404, 905, 905, 262), (404, 831, 829, 256), (404, 866, 866, 257)],
        "openai_web": [(200, ms, None, None) for ms in (1728, 1865, 2128, 2000)],
        "google_oauth": [(200, ms, None, None) for ms in (2385, 2437, 2532, 2200)],
        "antigravity_daily": [(404, ms, None, None) for ms in (840, 785, 749, 750)],
        "claude_web": [(403 if challenge else 200, ms, None, None) for ms in (757, 803, 770, 800)],
    }
    report = observe(country, partial=partial, ipqs=ipqs, abuse={"usageType": "Fixed Line ISP"},
                     responses_override={key: row[index] for key, row in rows.items()})
    report.asn = "AS64508"
    if index:
        for check in report.checks:
            if check.id in ("abuseipdb", "scamalytics"):
                check.meta.update(cached=True, observed_at=1798602780)
    return report


class TestEgress(unittest.TestCase):
    def test_invalid_layers_cannot_be_replayed_as_evidence(self):
        for check_id, layer in (("egress_ip", "detector"), ("ipv6_leak", "L1"),
                                ("openai_api", "egress"), ("openai_api", "reputation"),
                                ("ip_type", "L1"), ("abuseipdb", "L1"),
                                ("scamalytics", "egress"), ("ipqs", "detector")):
            data = asdict(observe("US"))
            row = next(c for c in data["checks"] if c["id"] == check_id)
            row["layer"] = layer
            with self.subTest(check_id=check_id, layer=layer), self.assertRaises(ValueError):
                cli.recompute_report_from_dict(data)

    def test_contradictory_ip_sources_rejected_even_when_egress_is_unknown(self):
        data = asdict(observe("US"))
        egress = next(c for c in data["checks"] if c["id"] == "egress_ip")
        egress["status"] = "unknown"
        egress["meta"]["ip_sources"] = [{"source": "ipwho.is", "ipv4": "198.51.100.99", "country": "US"}]
        with self.assertRaises(ValueError):
            cli.recompute_report_from_dict(data)

    def test_ipv6_cannot_break_a_tie_or_create_a_leak_from_order(self):
        base = asdict(observe())
        for country in ("CA", "US", "GB"):
            with self.subTest(country=country):
                report = cli.recompute_report_from_dict(dict(base, ipv6="2001:db8::5", ipv6_country=country))
                self.assertEqual(report.coverage.ipv6_verified, country == "GB")
                self.assertEqual("IPV6_COUNTRY_MISMATCH" in report.reason_codes, country == "GB")
                self.assertEqual(report.risk.level, "unknown" if country == "GB" else "low")
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        conflict = asdict(observe(address="192.0.2.7"))
        conflict.update(ipv6="2001:db8::5", ipv6_country="US")
        self.assertFalse(cli.recompute_report_from_dict(conflict).coverage.ipv6_verified)

    def test_address_trust_is_not_country_trust(self):
        base = asdict(observe("US"))
        base["country"] = ""
        for source in base["checks"][0]["meta"]["ip_sources"]:
            source["country"] = ""
        report = cli.recompute_report_from_dict(base)
        self.assertEqual((report.verdict, report.risk.level), ("UNKNOWN", "low"))
        self.assertTrue(all(s.region_policy.status == "unknown" for s in report.services))
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        base["checks"][0]["layer"] = "supplemental"
        self.assertEqual(cli.recompute_report_from_dict(base).risk.level, "unknown")

    def test_geo_disagreement_preserves_ip_evidence_and_product_policies(self):
        for country, address, expected, reason, risk in (
            ("CA", "192.0.2.8", ["supported"] * 4, "GEO_DISAGREEMENT", "low"),
            ("HK", "192.0.2.8", ["unknown"] * 3 + ["supported"], "GEO_DISAGREEMENT", "low"),
            ("CA", "192.0.2.9", ["unknown"] * 4, "IP_SOURCE_MISMATCH", "unknown"),
        ):
            with self.subTest(country=country, address=address):
                report = observe(country, address)
                self.assertEqual(report.verdict, "WARN")
                self.assertEqual([s.region_policy.status for s in report.services], expected)
                self.assertEqual(report.risk.level, risk)
                self.assertIn(reason, report.reason_codes)
                if reason == "GEO_DISAGREEMENT":
                    self.assertNotIn("IP_SOURCE_MISMATCH", report.reason_codes)
                    self.assertEqual(report.services[0].region_policy.candidates, ["US", country])
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_sources_must_match_the_address_and_cannot_upgrade_http(self):
        data = asdict(observe())
        meta = data["checks"][0]["meta"]
        self.assertEqual([x["source"] for x in meta["ip_sources"]], ["ipwho.is", "ip-api.com"])
        for bad in ([], None, [meta["ip_sources"][0]] * 2, [{"source": "ipwho.is"}],
                    [{"source": "fake", "ipv4": data["ipv4"], "country": "US"}],
                    [{"source": "ip-api.com", "ipv4": "192.0.2.9", "country": "US"}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                row = dict(data["checks"][0], meta=dict(meta, ip_sources=bad))
                cli.recompute_report_from_dict(dict(data, checks=[row, *data["checks"][1:]]))
        meta["ip_sources"] = [{"source": "ip-api.com", "ipv4": data["ipv4"], "country": "US"}]
        meta.update(source_conflict=False, country_trusted=True, ip_trusted=True)
        data["checks"][0].update(reason_code="", status="pass")
        report = cli.recompute_report_from_dict(data)
        self.assertEqual(report.services[0].region_policy.status, "unknown")
        self.assertEqual(report.risk.level, "unknown")


class TestAnswers(unittest.TestCase):
    def test_gateway_badge_only_replaces_successful_gateway_probe_labels(self):
        report = history_sample(country="US", partial=False, challenge=False)
        before = asdict(report)
        self.assertEqual(report.verdict, "PASS")
        for verbose in (False, True):
            output = cli.format_report(report, False, verbose=verbose)
            for label in ("[PASS] Codex", "[PASS] Claude", "[GATE] Gemini", "[GATE] Antigravity",
                          "主探测预期响应 4/4", "接口可达 2 · 仅网关可达 2"):
                self.assertIn(label, output)
            self.assertEqual(output.count("[GATE]"), 2)
        self.assertEqual(asdict(report), before)
        self.assertTrue(all(s.status == "pass" for s in report.services))
        self.assertEqual(cli.recompute_report_from_dict(before), report)
        for endpoint, http, expected in (
            ("google_oauth", 451, "WARN"), ("google_gemini_api", 429, "WARN"),
            ("google_gemini_api", 403, "FAIL"), ("google_gemini_api", 407, "UNKNOWN"),
        ):
            with self.subTest(endpoint=endpoint, http=http):
                bad = observe(responses_override={endpoint: (http, 600, None, None)})
                for verbose in (False, True):
                    output = cli.format_report(bad, False, verbose=verbose)
                    self.assertIn(f"[{expected}] Gemini", output)
                    self.assertNotIn("[GATE] Gemini", output)

    def test_compact_summary_distinguishes_provider_coverage_from_unverified_egress(self):
        conflict = observe(address="192.0.2.18")
        text = cli.format_report(conflict, False)
        self.assertIn("出口归属待核", text)
        self.assertIn("风险库 3/3", text)
        self.assertNotIn("部分（3/3）", text)
        blocked = observe(responses_override={"openai_api": (403, 700, None, None)})
        self.assertEqual(blocked.verdict, "FAIL")
        self.assertEqual(blocked.risk.score, 100)
        self.assertNotIn("信誉参考 100/100", cli.format_report(blocked, False))
        full = cli.format_report(blocked, False, verbose=True)
        self.assertEqual(full.count("信誉参考 100/100"), 1)

    def test_each_affected_service_names_its_shared_sign_in_failure(self):
        report = observe(responses_override={"google_oauth": (451, 700, None, None)})
        compact = cli.format_report(report, False)
        for service in ("Gemini", "Antigravity"):
            line = next(x for x in compact.splitlines() if x.startswith(f"[WARN] {service}"))
            self.assertIn("Google 账号入口 访问被拒 (HTTP 451)", line)
        self.assertIn("Google 账号入口 同上", cli.format_report(report, False, verbose=True))
        normal = cli.format_report(history_sample(), False)
        self.assertEqual(normal.count("Google 账号入口 可达"), 1)

    def test_partial_reputation_separates_observation_coverage_and_cached_evidence(self):
        data = asdict(history_sample(2))
        report = cli.recompute_report_from_dict(data)
        before = asdict(report)
        for verbose in (False, True):
            text = cli.format_report(report, False, verbose=verbose)
            top = text.split("各服务探测")[0]
            for label in ("暂未发现明显风险", "证据完整度", "部分（2/3）", "共享程度未知", "缓存 2 项",
                          "IPQS 额度不足", "IPv6 未验证", "验证频率和封控风险未知"):
                self.assertIn(label, top)
            self.assertNotIn("证据不足", text)
            self.assertNotIn("已有查询仅供参考", text)
        self.assertEqual(before, asdict(report))
        self.assertEqual((report.risk.level, report.risk.observation), ("unknown", "no_alert"))
        for other, label in (
            (observe(address="192.0.2.18"), "出口归属待核"),
            (observe(ipqs={"shared_connection": True}), "可能共享"),
            (observe(ipqs={"fraud_score": 95}), "高风险记录"),
            (observe(abuse={"totalReports": 1}), "风险提示"),
            (observe(abuse={"isTor": True}), "Tor 出口"),
        ):
            with self.subTest(label=label):
                rendered = cli.format_report(other, False)
                self.assertIn(label, rendered)
                self.assertNotIn("暂未发现明显风险", rendered)

    def test_scenario_guidance_is_grounded_in_selected_services_and_recomputed(self):
        report = history_sample()
        top, details = cli.format_report(report, False).split("各服务探测", 1)
        for phrase in ("日常 Agent", "主探测网络正常", "Antigravity 首次连接偏慢",
                       "浏览器使用", "Claude Web", "curl", "主力账号长期使用", "出口稳定性和共享情况",
                       "近 90 天举报 0 次", "Scamalytics 0/100", "共享程度未知"):
            self.assertIn(phrase, top)
        self.assertEqual(details.count("候选地区均在列"), 1)
        self.assertEqual(report.usage["browser"].targets, ["claude_web"])
        data = asdict(report)
        data["usage"] = {"agent": {"code": "unsafe-input"}}
        self.assertEqual(report, cli.recompute_report_from_dict(data))
        gemini = cli.recompute_report_from_dict(data, ("gemini",))
        single = cli.format_report(gemini, False)
        self.assertIn("仅确认网关响应", single)
        self.assertNotIn("Claude", single)
        self.assertNotIn("Antigravity", single)
        self.assertNotIn("主探测网络正常", single)
        self.assertEqual(gemini.usage["browser"].code, "responded")
        for code, label in ((403, "主探测受阻"), (429, "主探测响应异常"), (407, "主探测未确认")):
            with self.subTest(code=code):
                api = next(c for c in data["checks"] if c["id"] == "openai_api")
                api["meta"]["http_status"] = code
                result = cli.recompute_report_from_dict(data, ("codex",))
                top = cli.format_report(result, False).split("各服务探测")[0]
                self.assertIn(f"Codex {label}", top)
                self.assertNotIn("主探测网络正常", top)

    def test_account_advice_respects_location_and_risk_evidence(self):
        for report, code in (
            (observe(address="192.0.2.47"), "route"),
            (observe("HK"), "route"),
            (observe("US", ipqs={"shared_connection": True}), "shared"),
            (observe("US", ipqs={"fraud_score": 97}), "high"),
            (observe("US", abuse={"totalReports": 1}), "elevated"),
        ):
            with self.subTest(code=code):
                self.assertEqual(report.usage["account"].code, code)
                self.assertNotIn("继续观察出口稳定性", cli.format_report(report, False))
        data = asdict(history_sample())
        api = next(c for c in data["checks"] if c["id"] == "openai_api")
        api["meta"].update(http_status=403, region_denied=True)
        result = cli.recompute_report_from_dict(data)
        self.assertEqual(result.usage["account"].code, "restricted")
        self.assertEqual(result.usage["account"].targets, ["codex"])
        self.assertEqual(cli.recompute_report_from_dict(data, ("claude",)).usage["account"].code, "observe")

    def test_gateway_advice_respects_independent_client_results(self):
        data = asdict(history_sample())
        data["client_checks"] = {"gemini": {"status": "verified", "elapsed_ms": 600}}
        for targets, code, ids in (
            (("gemini",), "client_verified", ["gemini"]),
            (("gemini", "antigravity"), "gateway_only", ["antigravity"]),
            (("antigravity",), "gateway_only", ["antigravity"]),
        ):
            with self.subTest(targets=targets):
                report = cli.recompute_report_from_dict(data, targets)
                self.assertEqual((report.usage["agent"].code, report.usage["agent"].targets), (code, ids))
                message = next(line for line in cli.format_report(report, False).splitlines() if line.startswith("日常 Agent"))
                if code == "client_verified":
                    self.assertIn("Gemini 客户端本次回答匹配", message)
                    self.assertNotIn("另测", message)
                else:
                    self.assertIn("Antigravity 仅确认网关响应", message)
                    self.assertNotIn("Gemini", message)
        data["client_checks"]["gemini"]["status"] = "failed"
        self.assertEqual(cli.recompute_report_from_dict(data, ("gemini",)).usage["agent"].code, "client")

    def test_shared_warnings_stay_in_overall_verdict(self):
        for country in ("US", "CA"):
            for partial in (False, True):
                for challenge in (False, True):
                    with self.subTest(country=country, partial=partial, challenge=challenge):
                        report = history_sample(country=country, partial=partial, challenge=challenge)
                        self.assertEqual(report.verdict, "WARN" if country == "CA" or partial or challenge else "PASS")
                        self.assertEqual([s.advice for s in report.services],
                                         ["reachable", "caution" if challenge else "reachable", "reachable", "reachable"])
                        self.assertNotIn("请留意风险提示", cli.format_report(report, False))
                        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        for ipqs in ({"shared_connection": True}, {"fraud_score": 99}):
            report = history_sample(country="US", partial=False, challenge=False, ipqs=ipqs)
            self.assertEqual(report.verdict, "WARN")
            self.assertTrue(all(s.advice == "reachable" for s in report.services))

    def test_invalid_network_fields_cannot_silently_remove_a_high_score(self):
        data = asdict(observe("US", ipqs={"fraud_score": 98}))
        self.assertEqual(cli.recompute_report_from_dict(data).risk.level, "high")
        for provider, attrs in (("ipqs", {"network_type": "unknown"}), ("ipqs", {"is_tor": True}),
                                ("abuseipdb", {"shared_connection": False}),
                                ("scamalytics", {"network_type": "residential"})):
            with self.subTest(provider=provider, attrs=attrs), self.assertRaises(ValueError):
                rows = [dict(c, meta=dict(c["meta"], **attrs)) if c["id"] == provider else c
                        for c in data["checks"]]
                cli.recompute_report_from_dict(dict(data, checks=rows))

    def test_separate_shared_network_from_abuse_and_residential_claims(self):
        report = observe(ipqs={"connection_type": "Residential", "shared_connection": True},
                         abuse={"usageType": "Fixed Line ISP", "isTor": False})
        self.assertEqual(report.risk.sharing, "likely_shared")
        self.assertIsNone(report.risk.score)
        self.assertEqual(report.risk.observation, "no_alert")
        self.assertEqual(report.risk.network_types, {"abuseipdb": "isp", "ipqs": "residential"})
        self.assertIn("可能共享", cli.format_report(report, False))
        self.assertIn("住宅特征", cli.format_report(report, False))
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        contradictory = observe(ipqs={"connection_type": "Residential", "shared_connection": False},
                                abuse={"usageType": "Data Center/Web Hosting/Transit", "isTor": True})
        self.assertEqual(contradictory.risk.sharing, "not_flagged")
        self.assertEqual(contradictory.risk.level, "elevated")
        self.assertIn("HOSTING_NETWORK", contradictory.reason_codes)
        self.assertIn("TOR_EXIT", contradictory.reason_codes)
        self.assertIsNone(contradictory.risk.score)
        top = cli.format_report(contradictory, False).split("各服务探测")[0]
        self.assertIn("Tor 出口", top)
        self.assertNotIn("未见明显异常", top)
        self.assertEqual(contradictory, cli.recompute_report_from_dict(asdict(contradictory)))
        unknown = observe(ipqs={"shared_connection": "false", "connection_type": "private marker"})
        self.assertEqual(unknown.risk.sharing, "unknown")
        self.assertNotIn("private marker", json.dumps(asdict(unknown)))
        self.assertIn("共享程度未知", cli.format_report(unknown, False))

    def test_compact_risk_facts_surface_alert_flags_grades_and_confidence(self):
        report = observe("US", ipqs={"fraud_score": 0, "recent_abuse": True},
                         abuse={"abuseConfidenceScore": 55, "totalReports": 0})
        data = asdict(report)
        scam = next(c for c in data["checks"] if c["id"] == "scamalytics")
        scam["meta"]["risk"] = "very high"
        replayed = cli.recompute_report_from_dict(data)
        top = cli.format_report(replayed, False).split("各服务探测")[0]
        self.assertIn("置信分 55", top)
        self.assertIn("Scamalytics 0/100（very high）", top)
        self.assertIn("IPQS 0/100（recent_abuse）", top)

    def test_speed_summary_explicitly_scopes_a_single_result(self):
        data = asdict(history_sample(3, challenge=False))
        for c in data["checks"]:
            if c["id"] in ("claude_api", "google_gemini_api", "antigravity_api"):
                c.update(status="fail", layer="L1", reason_code="CONNECT_REFUSED",
                         meta={"error": "CONNECT_REFUSED"})
        text = cli.format_report(cli.recompute_report_from_dict(data), False)
        line = next(row for row in text.splitlines() if "③ 网络速度" in row)
        self.assertIn("仅 Codex", line)
        self.assertIn("1/4", line)
        self.assertNotIn("流畅", line)

    def test_report_answers_all_three_questions_before_details(self):
        report = observe(partial=True)
        text = cli.format_report(report, False)
        summary = text.split("[WARN] Codex")[0]
        for expected in ("服务可用性", "接口可达 2", "仅网关可达 2", "模型调用未验证",
                         "IP 纯净度", "暂未发现明显风险", "部分（2/3）", "验证频率和封控风险未知",
                         "网络速度", "冷连 1155–1240ms", "热连 248–306ms"):
            self.assertIn(expected, summary)
        self.assertIn("冷连 1155–1240ms 偏慢", summary)
        self.assertIn("热连 248–306ms 极速至流畅", summary)
        for expected in ("US / CA", "候选地区均在列", "冷连 1186ms 偏慢", "热连 306ms 流畅",
                         "Web 可达，响应偏慢", "Google 账号入口 可达，响应偏慢"):
            self.assertIn(expected, text)
        for excluded in ("出口冲突", "主 API 通过", "地区待核实", "登录偏慢", "干净"):
            self.assertNotIn(excluded, text)
        self.assertEqual(report.risk.level, "unknown")
        self.assertEqual(report.risk.observation, "no_alert")
        self.assertEqual([s.probe_scope for s in report.services], ["api", "api", "gateway", "gateway"])
        self.assertEqual([s.speed.cold_tier for s in report.services], ["slow"] * 4)
        self.assertEqual([s.speed.warm_tier for s in report.services], ["smooth", "fast", "smooth", "smooth"])
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
