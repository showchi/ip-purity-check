"""V3 本地契约测试，仅用合成网络响应和离线报告。"""
import io
import json
import os
import pathlib
import sys
import unittest
from dataclasses import asdict
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli


PROBES = {p["id"]: p for p in cli.SERVICE_PROBES}


def curl_check(warm=401, exit_code=0, cold=401, new_connections=0):
    probe = PROBES["openai_api"]
    output = (
        f"HTTP/2 {cold}\r\ncontent-type: application/json\r\n\r\n{{}}"
        f"\n__CURL_META__:{cold}:0.540:0.040:0.180:0.510:1:0"
        f"\n__CURL_WARM_META__:{warm:03d}:0.120:0.090:{new_connections}:{exit_code}"
    )
    proc = SimpleNamespace(stdout=output, stderr="", returncode=exit_code)
    with patch("shutil.which", return_value="/test/curl"), patch("subprocess.run", return_value=proc):
        response = cli.http_get(probe["url"], "", True, timeout=2, include_headers=True, warm_probe=True)
    return cli.evaluate_service_probe(probe, response)


class TestV3Probes(unittest.TestCase):
    def test_foreign_origin_and_html_are_not_api_or_speed_evidence(self):
        probe = PROBES["openai_api"]
        portal = "https://login.example.invalid/welcome?ticket=do-not-store"
        for final, content_type, body, issue in (
            (portal, "application/json", "{}", "origin"),
            (portal, "text/html", "<html>Login</html>", "origin"),
            (probe["url"], "text/html; charset=UTF-8", "Maintenance", "content"),
            (probe["url"], "application/json", "  <!doctype html><body>Login</body>", "content"),
            (probe["url"], "application/json", "<div>Please sign in</div>", "content"),
            (probe["url"], "application/json", "Temporarily unavailable", "content"),
            (probe["url"], "", "Maintenance", "content"),
            (probe["url"], "application/json", '{"data":', "content"),
            (probe["url"], "application/json", '{"data":[]}', None),
        ):
            with self.subTest(issue=issue, content_type=content_type):
                payload = (f"HTTP/2 200\ncontent-type: {content_type}\n\n{body}"
                           f"\n__CURL_EFFECTIVE__:{final}\n__CURL_META__:200:0.32:0.04:0.18:0.31:1:0")
                with patch("shutil.which", return_value="/test/curl"), patch("subprocess.run",
                        return_value=SimpleNamespace(stdout=payload, stderr="", returncode=0)) as run:
                    response = cli.http_get(probe["url"], "", True, include_headers=True)
                api = cli.evaluate_service_probe(probe, response)
                d = sample("JP", targets=("codex",))
                d["checks"][2] = asdict(api)
                report = cli.recompute_report_from_dict(d)
                service = report.services[0]
                self.assertEqual(service.expected_response, issue is None)
                self.assertEqual(service.speed.cold_ms, None if issue else 310)
                self.assertEqual(api.meta.get("response_issue"), issue)
                self.assertIn("%{url_effective}", run.call_args.args[0][run.call_args.args[0].index("-w") + 1])
                self.assertNotIn("do-not-store", json.dumps(asdict(report)))
                if issue:
                    self.assertEqual((api.status, report.verdict), ("unknown", "UNKNOWN"))
                    self.assertIn("响应异常", cli.format_report(report, False))
                    self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_foreign_api_407_cannot_claim_our_proxy_needs_authentication(self):
        probe = PROBES["openai_api"]
        for foreign in (True, False):
            response = cli.HttpResponse(True, 407, unexpected_origin=foreign, client_mode="curl")
            api = cli.evaluate_service_probe(probe, response)
            self.assertEqual(api.reason_code, "PROBE_ERROR" if foreign else "PROXY_AUTH_REQUIRED")
            self.assertEqual(api.meta.get("response_issue"), "origin" if foreign else None)

    def test_expected_warm_http_can_still_be_a_denial_or_challenge(self):
        from ip_purity_check.scoring import assess_speed

        for code, header, body, reason in (
            (401, "content-type: application/json", '{"error":{"code":"unsupported_country"}}', "API_ACCESS_DENIED"),
            (200, "cf-mitigated: challenge", "sensitive warm body", "API_CHALLENGE"),
            (401, "content-type: application/json", '{"error":"missing key"}', None),
            (200, "content-type: text/html", "<html>Maintenance</html>", "PROBE_ERROR"),
            (200, "content-type: application/json", "<div>Sign in</div>", "PROBE_ERROR"),
            (200, "content-type: application/json", "Maintenance", "PROBE_ERROR"),
        ):
            with self.subTest(reason=reason):
                def run(cmd, **kwargs):
                    cold = cmd[cmd.index("-w") + 1]
                    self.assertIn("include", kwargs["input"].split("\nnext\n")[1].splitlines())
                    self.assertIn("%{url_effective}", kwargs["input"].split("\nnext\n")[1])
                    delimiter = cold.split("%{exitcode}", 1)[1]
                    self.assertTrue(delimiter)
                    return SimpleNamespace(stderr="", returncode=0, stdout=(
                        "HTTP/2 401\ncontent-type: application/json\n\n{}"
                        "\n__CURL_META__:401:0.540:0.040:0.180:0.510:1:0"
                        f"{delimiter}HTTP/2 {code}\n{header}\n\n{body}"
                        f"\n__CURL_WARM_META__:{code}:0.120:0.090:0:0"
                    ))

                probe = PROBES["openai_api"]
                with patch("shutil.which", return_value="/test/curl"), patch("subprocess.run", side_effect=run):
                    response = cli.http_get(probe["url"], "", True, timeout=2, include_headers=True, warm_probe=True)
                self.assertEqual(response.body, "{}")
                api = cli.evaluate_service_probe(probe, response)
                self.assertEqual(api.timing.get("warm_reason_code"), reason)
                self.assertEqual(assess_speed(api).warm_ms, None if reason else 90)
                payload = sample("JP", targets=("codex",))
                payload["checks"][2] = asdict(api)
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(report.verdict, "WARN" if reason else "PASS")
                self.assertEqual(report.services[0].speed, assess_speed(api))
                self.assertNotIn(body, json.dumps(asdict(report)))
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_unrelated_warm_origin_and_gateway_404_are_distinct(self):
        from ip_purity_check.scoring import assess_speed
        p = PROBES["google_gemini_api"]
        def fake(cmd, **kwargs):
            delimiter = cmd[cmd.index("-w") + 1].split("%{exitcode}", 1)[1]
            return SimpleNamespace(stderr="", returncode=0, stdout=(
                "HTTP/2 404\ncontent-type: text/html\n\n<html>Not found</html>"
                f"\n__CURL_EFFECTIVE__:{p['url']}\n__CURL_META__:404:0.33:0.04:0.18:0.31:1:0"
                f"{delimiter}HTTP/2 404\ncontent-type: application/json\n\n{{}}"
                "\n__CURL_EFFECTIVE__:https://other.invalid/\n__CURL_WARM_META__:404:0.11:0.09:0:0"
            ))
        with patch("shutil.which", return_value="/test/curl"), patch("subprocess.run", side_effect=fake):
            resp = cli.http_get(p["url"], "", True, include_headers=True, warm_probe=True)
        checked = cli.evaluate_service_probe(p, resp)
        self.assertEqual(checked.status, "pass")
        self.assertEqual(checked.timing.get("warm_reason_code"), "PROBE_ERROR")
        self.assertEqual(assess_speed(checked).cold_ms, 310)
        self.assertIsNone(assess_speed(checked).warm_ms)
        self.assertNotIn("other.invalid", json.dumps(asdict(checked)))

    def test_warm_result_survives_transport_and_serialization(self):
        for code, rc in ((401, 0), (403, 0), (429, 0), (503, 0), (0, 28)):
            with self.subTest(code=code):
                check = curl_check(code, rc)
                self.assertEqual(check.meta["http_status"], 401)
                self.assertEqual(check.timing["warm_http_status"], code)
                self.assertEqual(check.timing["warm_exit_code"], rc)
                if rc:
                    self.assertNotIn("warm_ttfb_ms", check.timing)

    def test_expected_response_depends_on_endpoint(self):
        cases = {
            "openai_api": {200, 401},
            "claude_api": {200, 401, 405},
            "google_gemini_api": {200, 404},
            "antigravity_api": {200, 404},
            "antigravity_daily": {200, 404},
        }
        for endpoint, expected in cases.items():
            for code in (200, 400, 401, 404, 405):
                with self.subTest(endpoint=endpoint, code=code):
                    result = cli.evaluate_service_probe(
                        PROBES[endpoint], cli.HttpResponse(True, code, latency_ms=300))
                    if code in expected:
                        self.assertEqual(result.status, "pass")
                    else:
                        self.assertEqual((result.status, result.reason_code), ("warn", "PROBE_ERROR"))
                        self.assertTrue(result.meta["unexpected_status"])

    def test_error_responses_cannot_buy_a_fast_rating(self):
        from ip_purity_check.scoring import assess_speed

        ok = assess_speed(curl_check())
        self.assertEqual((ok.metric, ok.cold_ms, ok.warm_ms, ok.evidence_level), ("ttfb", 510, 90, "full"))
        for code, rc in ((403, 0), (429, 0), (503, 0), (404, 0), (0, 28)):
            with self.subTest(code=code):
                failed_warm = assess_speed(curl_check(code, rc))
                self.assertEqual((failed_warm.cold_ms, failed_warm.warm_ms), (510, None))
                self.assertEqual(failed_warm.evidence_level, "partial")
                self.assertIn("WARM_PROBE_FAILED", failed_warm.reason_codes)
                failed_cold = assess_speed(curl_check(cold=code))
                self.assertIsNone(failed_cold.score)
                self.assertEqual(failed_cold.evidence_level, "none")
        self.assertIsNone(assess_speed(curl_check(new_connections=1)).warm_ms)
        unverified = curl_check()
        del unverified.timing["warm_http_status"]
        self.assertIsNone(assess_speed(unverified).warm_ms)
        fallback = curl_check()
        del fallback.timing["ttfb_ms"]
        total = assess_speed(fallback)
        self.assertEqual((total.metric, total.cold_ms, total.warm_ms), ("total", 540, 120))


class TestRegionPolicy(unittest.TestCase):
    def test_country_is_product_specific_and_requires_reliable_evidence(self):
        from ip_purity_check.regions import region_policy

        for product in ("codex", "claude", "gemini", "antigravity"):
            with self.subTest(product=product):
                hk = region_policy(product, "HK", trusted=True)
                self.assertEqual(hk.status, "supported" if product == "antigravity" else "unsupported")
                self.assertEqual(hk.basis, "account" if product == "antigravity" else "egress")
                self.assertTrue(hk.source.startswith("https://"))
                self.assertTrue(hk.checked_at)
                for country in ("US", "JP", "SG", "IN"):
                    self.assertEqual(region_policy(product, country, trusted=True).status, "supported")
                for country in ("HK", "US"):
                    self.assertEqual(region_policy(product, country, trusted=False).status, "unknown")
                for country in ("", "ZZ", "XX"):
                    self.assertEqual(region_policy(product, country, trusted=True).status, "unknown")
                self.assertEqual(region_policy(product, "CN", trusted=True).status, "unsupported")
        self.assertEqual(region_policy("claude", "PR", trusted=True).status, "supported")
        self.assertEqual(region_policy("claude", "UA", trusted=True).status, "unknown")
        self.assertEqual(region_policy("gemini", "VE", trusted=True).status, "supported")
        self.assertEqual(region_policy("codex", "VE", trusted=True).status, "unsupported")


class TestRiskEvidence(unittest.TestCase):
    def test_quality_loss_cannot_manufacture_a_better_rating(self):
        from ip_purity_check.readiness import assess_risk
        from ip_purity_check.risk_cache import risk_result

        checks = {
            "scamalytics": risk_result("scamalytics", {"score": 4, "risk": "low"}),
            "ipqs": risk_result("ipqs", {"score": 92, "flags": []}),
            "abuseipdb": cli.CheckResult("abuseipdb", "warn", "TLS", id="abuseipdb",
                                        reason_code="DATA_QUALITY", layer="reputation"),
        }

        def evaluate():
            return assess_risk("isp/residential", checks, trusted=True)[0]

        self.assertEqual(evaluate().level, "high")
        checks["ipqs"] = cli.CheckResult("ipqs", "warn", "No credits", id="ipqs",
                                        reason_code="DATA_QUALITY", layer="reputation")
        self.assertEqual((evaluate().level, evaluate().score), ("unknown", None))
        checks.pop("ipqs")
        checks.pop("abuseipdb")
        self.assertEqual(evaluate().evidence_level, "partial")
        self.assertIsNone(evaluate().score)
        checks["abuseipdb"] = risk_result("abuseipdb", {"score": 0, "reports": 0})
        checks["ipqs"] = risk_result("ipqs", {"score": 7, "flags": []})
        self.assertEqual((evaluate().level, evaluate().evidence_level), ("low", "full"))
        self.assertEqual(evaluate().score, 93)
        checks["ipqs"] = risk_result("ipqs", {"score": 69, "flags": []})
        self.assertEqual((evaluate().level, evaluate().score), ("low", None))
        checks["ipqs"] = risk_result("ipqs", {"score": 0, "flags": ["recent_abuse"]})
        self.assertEqual(evaluate().level, "high")
        self.assertIsNone(evaluate().score)
        checks["abuseipdb"] = risk_result("abuseipdb", {"score": 85, "reports": 20})
        self.assertEqual(evaluate().level, "critical")


def sample(country="HK", *, targets=None, warm=401):
    """三个 API 和网关的模拟证据，服务端点沿用 CLI 的真实分类规则。"""
    checks = [
        cli.CheckResult("出口 IP 与地区", "pass", "", id="egress_ip", layer="egress",
                        meta={"country_trusted": True, "source_conflict": False, "egress_state": "verified"}),
        cli.evaluate_ipv6_leak(country, "", "", ipv6_status="unverified"),
        curl_check(warm),
    ]
    for eid, code in (("openai_web", 200), ("claude_web", 200), ("claude_api", 405),
                      ("google_gemini_api", 404), ("antigravity_api", 404),
                      ("antigravity_daily", 404), ("google_oauth", 200)):
        checks.append(cli.evaluate_service_probe(PROBES[eid], cli.HttpResponse(True, code, latency_ms=150)))
    return {
        "schema_version": 3, "scoring_version": "3.0", "country": country,
        "ipv4": "192.0.2.26", "ip_type": "isp/residential",
        "checks": [asdict(c) for c in checks],
        "services": [{"id": k, "target": targets is None or k in targets} for k in cli.ALL_TARGET_SERVICES],
    }


class TestV3Report(unittest.TestCase):
    def test_hk_policy_is_independent_of_access_and_limited_to_targets(self):
        payload = sample()
        report = cli.recompute_report_from_dict(payload)
        self.assertEqual((report.schema_version, report.scoring_version), (3, "3.1"))
        self.assertIsNone(report.score)
        self.assertEqual(report.dimensions, {})
        self.assertEqual(report.verdict, "WARN")
        self.assertEqual(report.risk.level, "unknown")
        self.assertEqual((report.coverage.core_passed, report.coverage.core_total), (7, 7))
        self.assertNotIn("COUNTRY_RESTRICTED", report.reason_codes)
        self.assertTrue(all(c.penalty == 0 for c in report.checks))
        for service in report.services:
            self.assertEqual(service.status, "pass")
            self.assertEqual(service.api_status, "pass")
            self.assertEqual(service.advice, "reachable" if service.id == "antigravity" else "policy_risk")
            self.assertIsNotNone(service.speed.score)
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        ag_only = cli.recompute_report_from_dict(asdict(report), ("antigravity",))
        self.assertEqual(ag_only.verdict, "PASS")
        self.assertEqual([s.id for s in ag_only.services if s.target], ["antigravity"])
        self.assertEqual(ag_only, cli.recompute_report_from_dict(asdict(ag_only)))
        self.assertNotIn("REGION_UNSUPPORTED", ag_only.reason_codes)

    @patch.dict(os.environ, {}, clear=True)
    def test_live_hk_cli_with_partial_providers_and_web_challenge(self):
        urls = {p["url"]: p["id"] for p in cli.SERVICE_PROBES}
        codes = {"openai_api": 401, "claude_api": 405, "claude_web": 403, "google_gemini_api": 404,
                 "antigravity_api": 404, "antigravity_daily": 404}
        # 用户报告中的 HTTP 结果和计时，采用文档示例 IP 替代真实出口。
        timings = {
            "openai_api": (511, 511, 338), "openai_web": (1329, 662, None),
            "claude_api": (444, 443, 139), "claude_web": (695, 435, None),
            "google_gemini_api": (209, 209, 281), "google_oauth": (3051, 333, None),
            "antigravity_api": (234, 234, 61), "antigravity_daily": (172, 172, None),
        }

        def respond(url, *args, **kwargs):
            if url == "https://ipinfo.io/json":
                return cli.HttpResponse(True, 200, body='{"ip":"192.0.2.21","country":"HK","org":"AS123 ISP"}')
            if url.startswith("http://ip-api.com/"):
                body = '{"status":"success","countryCode":"HK","query":"192.0.2.21","hosting":false}'
                return cli.HttpResponse(True, 200, body=body)
            if url.startswith("https://risk.example/"):
                return cli.HttpResponse(True, 200, body='{"status":"ok","score":0,"risk":"low"}')
            if url.startswith("https://ipqualityscore.com/"):
                return cli.HttpResponse(True, 200, body='{"success":false,"message":"out of credits"}')
            if url not in urls:
                return cli.HttpResponse(False, error="timeout", error_type="CONNECT_TIMEOUT")
            eid = urls[url]
            total, cold, warm = timings[eid]
            return cli.HttpResponse(
                True, codes.get(eid, 200), latency_ms=total,
                headers={"cf-mitigated": "challenge"} if eid == "claude_web" else {}, ttfb_ms=cold,
                warm_http_status=codes[eid] if warm else None, warm_exit_code=0 if warm else None,
                warm_ttfb_ms=warm, warm_latency_ms=warm, connection_reused=True if warm else None,
            )

        env = {"SCAMALYTICS_API_KEY": "dummy", "SCAMALYTICS_API_URL": "https://risk.example/",
               "IPQS_API_KEY": "dummy", "ABUSEIPDB_API_KEY": "dummy"}
        with patch.dict(os.environ, env), patch.object(cli, "http_get", side_effect=respond), \
                patch.object(cli, "has_browser_tls_client", return_value=False):
            report = cli.run_all_checks("", "direct", True, 1, use_cache=False)
            legacy = cli.run_all_checks("", "direct", True, 1, schema_version=2, use_cache=False)
        self.assertEqual((legacy.score, legacy.verdict), (98, "FAIL"))
        self.assertEqual(cli.recompute_report_from_dict(asdict(legacy)), legacy)
        self.assertEqual(report.schema_version, 3)
        self.assertEqual((report.verdict, report.score), ("WARN", None))
        self.assertEqual((report.risk.level, report.risk.score, report.risk.evidence_level), ("unknown", None, "partial"))
        self.assertEqual((report.coverage.reputation_succeeded, report.coverage.reputation_configured), (1, 3))
        self.assertFalse(report.coverage.ipv6_verified)
        self.assertEqual(len([c for c in report.checks if c.id == "google_oauth"]), 1)
        self.assertEqual([s.status for s in report.services], ["pass", "warn", "warn", "warn"])
        self.assertEqual(report.services[3].advice, "caution")
        self.assertEqual([s.speed.score for s in report.services], [96, 100, 99, 100])
        self.assertEqual([s.speed.warm_ms for s in report.services], [338, 139, 281, 61])
        rendered = cli.format_report(report, False)
        self.assertIn("接口可达 2 · 仅网关可达 2", rendered)
        self.assertIn("主探测预期响应 4/4", rendered)
        self.assertIn("证据完整度  部分（1/3）", rendered)
        self.assertIn("风险库有效 1/3", cli.format_report(report, False, verbose=True))
        self.assertNotIn("证据不足  |  证据不完整", rendered)
        for reason in ("地区", "质询", "偏慢", "风险库"):
            self.assertIn(reason, report.verdict_label)
        self.assertTrue(all(c.penalty == 0 for c in report.checks))
        self.assertEqual(cli.recompute_report_from_dict(asdict(report)), report)

    def test_cli_explains_the_three_questions_without_fake_deductions(self):
        payload = sample(warm=403)
        web = next(c for c in payload["checks"] if c["id"] == "claude_web")
        web.update(status="warn", reason_code="WEB_CHALLENGE", layer="L2", meta={"http_status": 403})
        report = cli.recompute_report_from_dict(payload)
        text = cli.format_report(report, use_color=False)
        for expected in ("服务可用性", "IP 纯净度", "网络速度", "账号", "未验证", "HTTP 401",
                         "地区", "未列入", "Antigravity", "关联地区", "证据不足", "热连", "HTTP 403", "质询"):
            self.assertIn(expected, text)
        for unexpected in ("综合评分", "四维评分", "(-40)", "(-2)", "\x1b"):
            self.assertNotIn(unexpected, text)
        self.assertTrue(any("Codex" in r and "Antigravity" not in r for r in report.recommendations))
        ag = cli.recompute_report_from_dict(payload, ("antigravity",))
        self.assertNotIn("Codex", cli.format_report(ag, False))
        self.assertNotIn("WEB_CHALLENGE", ag.reason_codes)
        self.assertFalse(any("Claude" in r for r in ag.recommendations))

    def test_recompute_only_uses_current_evidence_and_unambiguous_targets(self):
        payload = sample("US", targets=("codex",))
        payload.update(score=1, verdict="FAIL", recommendations=["old advice"], reason_codes=["IP_SOURCE_MISMATCH"],
                       risk={"level": "critical", "score": 0}, dimensions={"network": {"score": 0}})
        payload["services"][0].update(advice="blocked", speed={"score": 0})
        report = cli.recompute_report_from_dict(payload)
        self.assertEqual(report.verdict, "PASS")
        self.assertEqual(report.services[0].advice, "reachable")
        self.assertNotIn("IP_SOURCE_MISMATCH", report.reason_codes)
        self.assertNotIn("old advice", report.recommendations)
        for services in (None, [], [{}], [{"id": "claude", "target": False}],
                         [{"id": "claude", "target": 1}], [{"id": "another", "target": True}],
                         [{"id": "claude", "target": True}] * 2):
            with self.subTest(services=services), self.assertRaises(ValueError):
                cli.recompute_report_from_dict(dict(payload, services=services))
        del payload["services"]
        explicit = cli.recompute_report_from_dict(payload, ("claude",))
        self.assertEqual([s.id for s in explicit.services if s.target], ["claude"])

    def test_v3_contract_refuses_mixed_versions_and_invalid_observations(self):
        for invalid in (None, " ", "", 42):
            payload = sample()
            payload["checks"][1]["id"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                cli.recompute_report_from_dict(payload)
        for changes in ({"schema_version": 2}, {"schema_version": None}, {"scoring_version": "2.1"},
                        {"scoring_version": "4.0"}, {"elapsed_ms": 1e100}, {"elapsed_ms": -1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                cli.recompute_report_from_dict(dict(sample(), **changes))
        for field, changes in (("timing", {"warm_http_status": 999}), ("timing", {"warm_exit_code": -5}),
                               ("timing", {"warm_reason_code": "WEB_CHALLENGE"}),
                               ("timing", {"ttfb_ms": 10**30}), ("meta", {"http_status": 2000}),
                               ("meta", {"cached": True}), ("meta", {"cached": True, "observed_at": 10**12})):
            payload = sample()
            payload["checks"][2][field].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                cli.recompute_report_from_dict(payload)

    def test_one_slow_service_produces_a_specific_warning_without_affecting_others(self):
        payload = sample("US")
        api = payload["checks"][2]
        api["latency_ms"] = 1900
        api["timing"].update(ttfb_ms=1800, total_ms=1900)
        result = cli.recompute_report_from_dict(payload)
        self.assertEqual(result.verdict, "WARN")
        self.assertIn("偏慢", result.verdict_label)
        self.assertIn("SLOW_RESPONSE", result.services[0].reason_codes)
        self.assertLess(result.services[0].speed.score, 60)
        self.assertNotIn("SLOW_RESPONSE", result.services[1].reason_codes)
        restricted = cli.recompute_report_from_dict(asdict(result), ("claude",))
        self.assertEqual(restricted.verdict, "PASS")
        self.assertNotIn("SLOW_RESPONSE", restricted.reason_codes)
        self.assertEqual(result, cli.recompute_report_from_dict(asdict(result)))

    def test_recompute_cannot_turn_invalid_api_samples_into_success(self):
        for code, extra, expected, verdict, reason in (
            (401, {"region_denied": True}, "fail", "FAIL", "API_ACCESS_DENIED"),
            (200, {"partial_response": True}, "warn", "WARN", "PROBE_ERROR"),
            (200, {"incomplete_response": True}, "unknown", "UNKNOWN", "PROBE_ERROR"),
            (407, {}, "unknown", "UNKNOWN", "PROXY_AUTH_REQUIRED"),
            (403, {}, "fail", "FAIL", "API_ACCESS_DENIED"),
            (451, {}, "fail", "FAIL", "API_ACCESS_DENIED"),
            (429, {}, "warn", "WARN", "SERVICE_RATE_LIMITED"),
            (503, {}, "warn", "WARN", "SERVICE_UNAVAILABLE"),
            (404, {}, "warn", "WARN", "PROBE_ERROR"),
            (None, {}, "unknown", "UNKNOWN", "PROBE_ERROR"),
        ):
            with self.subTest(code=code, extra=extra):
                payload = sample("US", targets=("codex",))
                payload["checks"][2]["meta"] = dict(extra, http_status=code)
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual((report.services[0].api_status, report.verdict), (expected, verdict))
                self.assertIn(reason, report.reason_codes)
                self.assertIsNone(report.services[0].speed.score)
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_challenge_and_incomplete_detector_cannot_be_downgraded_on_recompute(self):
        payload = sample("US", targets=("codex",))
        payload["checks"][2].update(status="warn", reason_code="API_CHALLENGE", layer="L2", meta={"http_status": 403})
        blocked = cli.recompute_report_from_dict(payload)
        self.assertEqual((blocked.services[0].api_status, blocked.verdict), ("fail", "FAIL"))
        self.assertEqual(blocked, cli.recompute_report_from_dict(asdict(blocked)))

        web_payload = sample("US", targets=("claude",))
        web = next(c for c in web_payload["checks"] if c["id"] == "claude_web")
        web.update(status="warn", reason_code="WEB_CHALLENGE", layer="L2",
                   client_mode="browser-tls", meta={"http_status": 403})
        web_report = cli.recompute_report_from_dict(web_payload)
        web_after = next(c for c in web_report.checks if c.id == "claude_web")
        self.assertEqual(web_after.status, "fail")
        self.assertEqual(web_report, cli.recompute_report_from_dict(asdict(web_report)))

        aux_payload = sample("US", targets=("codex",))
        aux = next(c for c in aux_payload["checks"] if c["id"] == "openai_web")
        aux.update(status="unknown", layer="detector", reason_code="PROBE_ERROR",
                   meta={"http_status": 200, "incomplete_response": True})
        aux_report = cli.recompute_report_from_dict(aux_payload)
        aux_after = next(c for c in aux_report.checks if c.id == "openai_web")
        self.assertEqual((aux_after.status, aux_after.summary), ("warn", "响应超出解析限制"))
        self.assertEqual(aux_report, cli.recompute_report_from_dict(asdict(aux_report)))

    def test_web_or_safari_does_not_overrule_api_or_hide_access_warnings(self):
        payload = sample("JP", targets=("claude",))
        web = next(c for c in payload["checks"] if c["id"] == "claude_web")
        web["meta"]["http_status"] = 403
        report = cli.recompute_report_from_dict(payload)
        self.assertEqual(report.verdict, "WARN")
        self.assertIn("WEB_ACCESS_DENIED", report.reason_codes)
        self.assertEqual(report.services[1].api_status, "pass")
        web.update(status="warn", reason_code="WEB_CHALLENGE", layer="L2", client_mode="curl")
        safari = dict(web, id="claude_web_safari", status="fail", layer="supplemental")
        payload["checks"].append(safari)
        report = cli.recompute_report_from_dict(payload)
        self.assertEqual(report.verdict, "WARN")
        self.assertEqual(report.services[1].status, "warn")
        self.assertIn("WEB_CHALLENGE", report.reason_codes)
        self.assertNotIn("WEB_ACCESS_DENIED", report.reason_codes)
        web.update(status="pass", reason_code="", layer="L1", meta={"http_status": 200})
        self.assertEqual(cli.recompute_report_from_dict(payload).verdict, "PASS")

    def test_reputation_check_detail_matches_evidence_and_ignores_missing_ip(self):
        from ip_purity_check.risk_cache import risk_result

        payload = sample("US", targets=("codex",))
        ipqs = asdict(risk_result("ipqs", {"score": 1, "flags": []}))
        payload["checks"].append(ipqs)
        ipqs["meta"].update(score=93, cached=True, observed_at=1798675200)
        report = cli.recompute_report_from_dict(payload)
        self.assertEqual((report.verdict, report.risk.level, report.checks[-1].status), ("WARN", "high", "fail"))
        self.assertIn("93/100", report.checks[-1].summary)
        self.assertIn("缓存", cli.format_report(report, False))
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        missing = cli.recompute_report_from_dict(dict(payload, ipv4=""))
        self.assertEqual((missing.risk.level, missing.coverage.reputation_succeeded), ("unknown", 0))
        ipqs["meta"].pop("flags")
        malformed = cli.recompute_report_from_dict(payload)
        self.assertEqual(malformed.checks[-1].status, "unknown")
        self.assertEqual(malformed.checks[-1].reason_code, "DATA_QUALITY")
        self.assertEqual((malformed.risk.evidence_level, malformed.risk.score), ("none", None))
        self.assertEqual(malformed, cli.recompute_report_from_dict(asdict(malformed)))

    def test_verdict_and_exit_codes_only_follow_supported_target_evidence(self):
        for resp, verdict, exit_code in (
            (cli.HttpResponse(True, 401, latency_ms=95), "PASS", 0),
            (cli.HttpResponse(True, 429, latency_ms=8), "WARN", 0),
            (cli.HttpResponse(True, 403, latency_ms=10), "FAIL", 2),
            (cli.HttpResponse(True, 401, body='{"error":{"code":"unsupported_country"}}'), "FAIL", 2),
            (cli.HttpResponse(False, error_type="TLS_FAILURE", error="TLS"), "FAIL", 2),
            (cli.HttpResponse(False, error_type="PROBE_ERROR", error="client could not start"), "UNKNOWN", 3),
            (cli.HttpResponse(True, 407), "UNKNOWN", 3),
            (cli.HttpResponse(False, error_type="CLIENT_UNAVAILABLE"), "UNKNOWN", 3),
        ):
            payload = sample("US", targets=("codex",))
            payload["checks"][2] = asdict(cli.evaluate_service_probe(PROBES["openai_api"], resp))
            with self.subTest(verdict=verdict, status=resp.status, error=resp.error_type), \
                    patch.object(cli, "load_local_env", side_effect=AssertionError), \
                    patch.object(cli, "cached_risk_check", side_effect=AssertionError), \
                    patch.object(cli, "http_get", side_effect=AssertionError), \
                    patch("sys.stdin", io.StringIO(json.dumps(payload))), patch("sys.stdout", io.StringIO()) as stream:
                self.assertEqual(cli.main(["--recompute"]), exit_code)
                data = json.loads(stream.getvalue())
                self.assertEqual((data["verdict"], data["score"]), (verdict, None))
                self.assertEqual(asdict(cli.recompute_report_from_dict(data)), data)
                if verdict != "PASS":
                    self.assertIsNone(data["services"][0]["speed"]["score"])
                self.assertEqual(cli.recompute_report_from_dict(data, ("gemini",)).verdict, "PASS")

    def test_egress_conflict_and_partial_evidence_are_explicit(self):
        payload = sample("US", targets=("codex",))
        payload["checks"][0]["meta"]["source_conflict"] = True
        conflict = cli.recompute_report_from_dict(payload)
        self.assertEqual((conflict.verdict, conflict.services[0].region_policy.status), ("WARN", "unknown"))
        self.assertIn("IP_SOURCE_MISMATCH", conflict.reason_codes)
        payload["checks"][0]["meta"] = {"country_trusted": False}
        untrusted = cli.recompute_report_from_dict(payload)
        self.assertEqual(untrusted.services[0].advice, "unverified")
        self.assertIn("EGRESS_UNVERIFIED", untrusted.reason_codes)
        payload["checks"][0]["meta"] = {"country_trusted": True}
        payload["checks"][1].update(status="pass", meta={"ipv6_state": "match"}, reason_code="")
        empty = cli.recompute_report_from_dict(payload)
        self.assertFalse(empty.coverage.ipv6_verified)
        self.assertIn("IPV6_UNVERIFIED", empty.reason_codes)
        mismatch = cli.recompute_report_from_dict(dict(payload, ipv6="2001:db8::10", ipv6_country="HK"))
        self.assertEqual(mismatch.verdict, "WARN")
        self.assertIn("IPV6_COUNTRY_MISMATCH", mismatch.reason_codes)
        self.assertNotIn("REGION_UNSUPPORTED", mismatch.reason_codes)
        payload["checks"][1]["layer"] = "supplemental"
        ignored = cli.recompute_report_from_dict(dict(payload, ipv6="2001:db8::10", ipv6_country="HK"))
        self.assertFalse(ignored.coverage.ipv6_verified)
        self.assertEqual(ignored.verdict, "PASS")

    def test_display_distinguishes_cold_only_and_does_not_infer_browser_reputation(self):
        payload = sample("US", warm=403)
        for mode in ("curl", "browser-tls"):
            cf = cli.HttpResponse(True, 403, headers={"cf-mitigated": "challenge"}, client_mode=mode)
            web = cli.evaluate_service_probe(PROBES["claude_web"], cf)
            payload["checks"][4] = asdict(web)
            report = cli.recompute_report_from_dict(payload)
            text = cli.format_report(report, False)
            self.assertIn("仅冷连", text)
            self.assertNotIn("已降权", report.checks[4].details)
            self.assertNotIn("信誉偏低", report.checks[4].details)
            self.assertEqual(report.risk.level, "unknown")

    @patch.dict(os.environ, {}, clear=True)
    def test_live_detector_errors_are_stable_on_recompute(self):
        def respond(url, *args, **kwargs):
            if url == "https://ipinfo.io/json":
                return cli.HttpResponse(True, 200, body='{"ip":"192.0.2.11","country":"US","org":"ISP"}')
            if url in {p["url"] for p in cli.SERVICE_PROBES if p["id"] in cli.TARGET_PRIMARY_API_IDS}:
                return cli.HttpResponse(True, 200, latency_ms=213)
            return cli.HttpResponse(False, error="probe could not start", error_type="PROBE_ERROR")

        with patch.object(cli, "http_get", side_effect=respond), patch.object(cli, "has_browser_tls_client", return_value=False):
            result = cli.run_all_checks("", "direct", True, 1)
        self.assertEqual(result.verdict, "WARN")
        self.assertEqual([s.api_status for s in result.services], ["pass"] * 4)
        self.assertEqual([s.evidence_level for s in result.services], ["partial"] * 4)
        self.assertEqual(cli.recompute_report_from_dict(asdict(result)), result)

    def test_derive_missing_egress_after_correcting_http_observations(self):
        payload = sample("", targets=("codex",))
        payload["ipv4"] = ""
        for check in payload["checks"]:
            if check["id"].startswith("openai"):
                check["meta"]["http_status"] = 403
        result = cli.recompute_report_from_dict(payload)
        self.assertEqual(result.verdict, "FAIL")
        self.assertEqual(result.checks[0].meta["egress_state"], "missing_ipv4_unconfirmed")
        self.assertEqual(result, cli.recompute_report_from_dict(asdict(result)))

    def test_sensitive_proxy_components_never_appear_in_display_or_replay(self):
        for proxy in ("https://proxy.invalid:4000/private?token=synthetic", "proxy.invalid:4000?private",
                      "http://proxy.invalid/#private", "http://private:123#abc@proxy.invalid:4000",
                      "http://private:123?abc@proxy.invalid:4000", "http://private:123/abc@proxy.invalid:4000"):
            with self.subTest(proxy=proxy):
                payload = dict(sample(), proxy_used=proxy)
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(cli._redact_proxy_url(proxy), "***")
                self.assertEqual(report.proxy_used, "***")
                self.assertNotIn("private", cli.format_report(report, False))
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_known_second_failure_survives_missing_or_zero_cold_timing(self):
        for ttfb, total in ((0, 7), (0, 0), (None, None)):
            with self.subTest(ttfb=ttfb, total=total):
                payload = sample("US", targets=("codex",), warm=403)
                check = payload["checks"][2]
                check["latency_ms"] = total
                check["timing"].update(ttfb_ms=ttfb, total_ms=total)
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(report.verdict, "WARN")
                self.assertIn("WARM_PROBE_FAILED", report.reason_codes)
                self.assertIn("HTTP 403", cli.format_report(report, False))
                self.assertEqual(report.services[0].speed.cold_ms, total or None)
                self.assertIsNone(report.services[0].speed.warm_ms)
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_stale_reason_cannot_override_an_http_warning_or_manufacture_pass(self):
        for extra, reason, http, verdict, actual in (
            ({"invalid_response": True}, "", 401, "UNKNOWN", "PROBE_ERROR"),
            ({}, "API_ACCESS_DENIED", 429, "WARN", "SERVICE_RATE_LIMITED"),
            ({}, "API_ACCESS_DENIED", 503, "WARN", "SERVICE_UNAVAILABLE"),
            ({"region_denied": True}, "SERVICE_UNAVAILABLE", 503, "FAIL", "API_ACCESS_DENIED"),
            ({}, "API_TIMEOUT", 401, "UNKNOWN", "PROBE_ERROR"),
            ({}, "SERVICE_RATE_LIMITED", 401, "UNKNOWN", "PROBE_ERROR"),
            ({}, "REGION_UNSUPPORTED", 401, "UNKNOWN", "PROBE_ERROR"),
        ):
            with self.subTest(extra=extra, reason=reason, http=http):
                payload = sample("US", targets=("codex",))
                payload["checks"][2].update(meta=dict(extra, http_status=http), reason_code=reason)
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(report.verdict, verdict)
                self.assertIn(actual, report.reason_codes)
                self.assertIsNone(report.services[0].speed.score)
                self.assertNotIn("REGION_UNSUPPORTED", report.reason_codes)
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_live_non_http_status_numbers_do_not_break_offline_protocol(self):
        for cold, warm, verdict in ((600, 401, "UNKNOWN"), (401, 600, "WARN")):
            with self.subTest(cold=cold, warm=warm):
                payload = sample("US", targets=("codex",))
                payload["checks"][2] = asdict(curl_check(warm, cold=cold))
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(report.verdict, verdict)
                self.assertIsNone(report.services[0].speed.warm_ms)
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_ip_type_and_historical_reports_do_not_claim_clean(self):
        from ip_purity_check.risk_cache import risk_result

        payload = sample("US", targets=("codex",))
        for provider, meta in (("ipqs", {"score": 0, "flags": []}), ("scamalytics", {"score": 0}),
                               ("abuseipdb", {"score": 3, "reports": 1})):
            payload["checks"].append(asdict(risk_result(provider, meta)))
        historical = cli.recompute_report_from_dict(payload)
        self.assertEqual((historical.risk.level, historical.checks[-1].status), ("elevated", "warn"))
        self.assertIn("举报", historical.checks[-1].summary)
        self.assertNotIn("干净", historical.checks[-1].summary)
        self.assertEqual(historical, cli.recompute_report_from_dict(asdict(historical)))
        payload["checks"][-1]["meta"].update(score=0, reports=0)
        payload["checks"].append(asdict(cli.CheckResult("IP 类型", "warn", "proxy detected", id="ip_type",
                                                      layer="reputation", reason_code="PROXY_TAGGED")))
        tagged = cli.recompute_report_from_dict(payload)
        self.assertEqual((tagged.ip_type, tagged.risk.level, tagged.risk.score), ("proxy/vpn", "elevated", None))
        self.assertEqual(tagged.verdict, "WARN")
        self.assertIn("PROXY_TAGGED", tagged.reason_codes)
        self.assertEqual(tagged, cli.recompute_report_from_dict(asdict(tagged)))


class TestV3Privacy(unittest.TestCase):
    def test_verbose_service_diagnostics_only_show_classified_reason_and_curl_code(self):
        payload = sample("JP", targets=("codex",))
        response = cli.HttpResponse(False, error="curl: (35) TLS https://private-marker.invalid/",
                                    error_type="TLS_FAILURE", client_mode="curl")
        payload["checks"][2] = asdict(cli.evaluate_service_probe(PROBES["openai_api"], response))
        report = cli.recompute_report_from_dict(payload)
        compact = cli.format_report(report, False)
        verbose = cli.format_report(report, False, verbose=True)
        for text in (compact, verbose):
            self.assertIn("TLS 失败", text)
            self.assertNotIn("private-marker", text)
        self.assertNotIn("curl: (35)", compact)
        self.assertIn("TLS_FAILURE", verbose)
        self.assertIn("curl: (35)", verbose)

    @patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "example-test-key"}, clear=True)
    def test_wrong_provider_ip_cannot_be_used_or_cached(self):
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_CACHE_HOME": path}):
            ip = "192.0.2.1"
            for observed in ("192.0.2.222", "", None, "2001:db8::1", []):
                raw = {"data": {"ipAddress": observed, "abuseConfidenceScore": 95, "totalReports": 42}}
                response = cli.HttpResponse(True, 200, body=json.dumps(raw))
                with self.subTest(observed=observed), patch.object(cli, "http_get", return_value=response) as transport:
                    for _ in range(2):
                        result = cli.cached_risk_check("abuseipdb", ip, lambda: cli.check_abuseipdb(ip, "", True, 1))
                        self.assertEqual(result.reason_code, "DATA_QUALITY")
                    self.assertEqual(transport.call_count, 2)
                    self.assertFalse(list(pathlib.Path(path).rglob("*.cache")))

    @patch.dict(os.environ, {}, clear=True)
    def test_risk_failure_messages_cannot_echo_credentials_or_request_urls(self):
        secret = "private-marker+word"
        env = {"ABUSEIPDB_API_KEY": secret, "IPQS_API_KEY": secret, "SCAMALYTICS_API_KEY": secret,
               "SCAMALYTICS_API_URL": "https://risk.example/user-secret/"}

        def respond(url, *args, **kwargs):
            if "ipqualityscore" in url:
                return cli.HttpResponse(True, 200, body=json.dumps({
                    "success": False, "message": f"Insufficient credits for {url} {secret}"}))
            return cli.HttpResponse(False, error=f"Unable to fetch {url} {secret}", error_type="TLS_FAILURE")

        with patch.dict(os.environ, env), patch.object(cli, "http_get", side_effect=respond):
            payload = sample("JP")
            for fn in (cli.check_ipqs, cli.check_abuseipdb, cli.check_scamalytics):
                result = fn(payload["ipv4"], "", True, 2)
                self.assertEqual(result.reason_code, "DATA_QUALITY")
                self.assertNotIn("private-marker", json.dumps(asdict(result)))
                self.assertNotIn("user-secret", json.dumps(asdict(result)))
                payload["checks"].append(asdict(result))
        report = cli.recompute_report_from_dict(payload)
        self.assertIn("IPQS 额度不足", cli.format_report(report, False))
        self.assertIn("Insufficient credits", cli.format_report(report, False, verbose=True))
        for verbose in (False, True):
            self.assertNotIn("private-marker", cli.format_report(report, False, verbose=verbose))
            self.assertNotIn("user-secret", cli.format_report(report, False, verbose=verbose))
        self.assertNotIn("user-secret", json.dumps(asdict(report)))
        self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))

    def test_proxy_in_transport_diagnostic_is_not_in_export(self):
        proxy = "http://private-marker:123#456@proxy.invalid:3128"
        response = cli.HttpResponse(False, error=f"Unsupported proxy syntax in '{proxy}'", error_type="PROXY_UNSUPPORTED")
        with patch("shutil.which", return_value="/test/curl"), patch.object(cli, "_http_via_curl", return_value=response):
            actual = cli.http_get(PROBES["claude_api"]["url"], proxy, False)
        check = cli.evaluate_service_probe(PROBES["claude_api"], actual)
        self.assertEqual(check.reason_code, "PROXY_UNSUPPORTED")
        self.assertNotIn("private-marker", json.dumps(asdict(check)))

    @patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "dummy", "IPQS_API_KEY": "dummy",
                             "SCAMALYTICS_API_URL": "https://risk.example",
                             "SCAMALYTICS_API_KEY": "dummy"}, clear=True)
    def test_nonstandard_provider_responses_remain_replayable(self):
        for status in (0, 95, 600, 999):
            payload = sample("JP")
            with self.subTest(status=status), patch.object(cli, "http_get", return_value=cli.HttpResponse(True, status)):
                for query in (cli.check_ipqs, cli.check_abuseipdb, cli.check_scamalytics):
                    check = query(payload["ipv4"], "", True, 2)
                    self.assertEqual(check.meta, {"invalid_response": True})
                    self.assertEqual(check.reason_code, "DATA_QUALITY")
                    payload["checks"].append(asdict(check))
                report = cli.recompute_report_from_dict(payload)
                self.assertEqual(report.verdict, "WARN")
                self.assertEqual(report.coverage.reputation_succeeded, 0)
                self.assertEqual(report, cli.recompute_report_from_dict(asdict(report)))
        ok_body = json.dumps({"status": "ok", "score": 12, "risk": None, "scamalytics_risk": "low"})
        with patch.object(cli, "http_get", return_value=cli.HttpResponse(True, 200, body=ok_body)):
            good = cli.check_scamalytics("192.0.2.1", "", True, 2)
            self.assertEqual((good.status, good.meta), ("pass", {"score": 12, "risk": "low"}))
        bad_grade = json.dumps({"status": "ok", "score": 80, "risk": "extreme"})
        with patch.object(cli, "http_get", return_value=cli.HttpResponse(True, 200, body=bad_grade)):
            bad = cli.check_scamalytics("192.0.2.1", "", True, 2)
            self.assertEqual(bad.reason_code, "DATA_QUALITY")
