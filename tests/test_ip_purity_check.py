#!/usr/bin/env python3
"""单元测试：验证评分、IP 类型识别、IPv6 泄漏、Cloudflare 拦截与 CLI 输出。"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ip_purity_check import __version__
from ip_purity_check import cli as ipc


class TestClassificationAndScoring(unittest.TestCase):
    def test_version_defined(self) -> None:
        self.assertTrue(__version__)

    def test_classify_ip_type(self) -> None:
        self.assertEqual(ipc.classify_ip_type("AS16509 Amazon.com, Inc.", ""), "hosting")
        self.assertEqual(ipc.classify_ip_type("AS199524 G-Core Labs", "G-Core Labs"), "hosting")
        self.assertEqual(ipc.classify_ip_type("AS199524 Gcore", ""), "hosting")
        self.assertEqual(ipc.classify_ip_type("AS7922 Comcast Cable", "Comcast", hosting=False, proxy_flag=False), "isp/residential")
        self.assertEqual(ipc.classify_ip_type("AS7922 Comcast", "Comcast", proxy_flag=True), "proxy/vpn")
        self.assertEqual(ipc.classify_ip_type("AS21928 T-Mobile", "T-Mobile", mobile=True), "mobile")
        self.assertEqual(ipc.classify_ip_type("", ""), "unknown")

    def test_detect_cloudflare_challenge(self) -> None:
        r_hdr = ipc.HttpResponse(ok=True, status=403, headers={"cf-mitigated": "challenge"})
        self.assertTrue(ipc.detect_cloudflare_challenge(r_hdr))

        r_body = ipc.HttpResponse(ok=True, status=403, body="<html><title>Just a moment...</title></html>")
        self.assertTrue(ipc.detect_cloudflare_challenge(r_body))

        r_ok = ipc.HttpResponse(ok=True, status=200, body="<html>Hello</html>")
        self.assertFalse(ipc.detect_cloudflare_challenge(r_ok))

    def test_evaluate_service_probe_api_401_is_pass(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI / Codex API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        res_401 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=401, latency_ms=280))
        self.assertEqual(res_401.status, "pass")
        self.assertEqual(res_401.penalty, 0)
        self.assertIn("未带 Key 属正常", res_401.summary)

        res_404 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=404, latency_ms=300))
        self.assertEqual(res_404.status, "pass")
        self.assertIn("根路径无内容属正常", res_404.summary)

        res_405 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=405, latency_ms=320))
        self.assertEqual(res_405.status, "pass")
        self.assertIn("GET 探测属正常", res_405.summary)

    def test_evaluate_service_probe_cf_challenge_curl_vs_browser_tls(self) -> None:
        probe = {"id": "claude_web", "name": "Claude Web", "url": "https://claude.ai/", "kind": "web"}
        resp = ipc.HttpResponse(ok=True, status=403, headers={"cf-mitigated": "challenge"}, latency_ms=350)

        # 默认 curl 模式：避免 TLS 指纹假阳性拖垮总分，降级为 WARN (-2)
        res_curl = ipc.evaluate_service_probe(probe, resp, client_mode="curl")
        self.assertEqual(res_curl.status, "warn")
        self.assertEqual(res_curl.penalty, 2)
        self.assertIn("Cloudflare", res_curl.summary)
        self.assertIn("curl 指纹", res_curl.summary)

        # 可选 browser-tls 模式：仍触发质询说明信誉真偏低，判 FAIL (-10)
        res_browser = ipc.evaluate_service_probe(probe, resp, client_mode="browser-tls")
        self.assertEqual(res_browser.status, "fail")
        self.assertEqual(res_browser.penalty, 10)
        self.assertIn("Cloudflare", res_browser.summary)

    def test_evaluate_ipv6_leak(self) -> None:
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "", "").status, "pass")
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "2001:db8::1", "US").status, "pass")
        missing_country = ipc.evaluate_ipv6_leak("US", "2001:db8::1", "")
        self.assertEqual(missing_country.status, "unknown")
        self.assertEqual(missing_country.reason_code, "IPV6_UNVERIFIED")
        self.assertIn("无法确认", missing_country.summary)
        leak = ipc.evaluate_ipv6_leak("US", "240e::1", "CN")
        self.assertEqual(leak.status, "warn")
        self.assertEqual(leak.penalty, 15)
        self.assertEqual(leak.reason_code, "IPV6_COUNTRY_MISMATCH")
        self.assertFalse(leak.critical)

    def test_antigravity_404_label_states_gateway_only(self) -> None:
        probe = {"id": "antigravity_api", "name": "Antigravity API", "url": "https://cloudcode-pa.googleapis.com/", "kind": "api"}
        res = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=404, latency_ms=500))
        self.assertEqual(res.status, "pass")
        self.assertIn("仅网关可达", res.summary)

    @patch("ip_purity_check.cli.http_get")
    def test_fetch_ipv4_info_blocks_cross_ip_merge_and_null_ip(self, mock_http) -> None:
        def fake_get(
            url, proxy, direct, timeout=8.0, ip_version=None,
            include_headers=False, prefer_browser_tls=False, headers=None,
        ):
            if "ipinfo.io" in url:
                return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"ip": "192.0.2.1"}))
            if "ipwho.is" in url:
                return ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({
                        "success": True,
                        "ip": "198.51.100.2",
                        "country_code": "JP",
                        "connection": {"asn": 123, "isp": "Other ISP"},
                    }),
                )
            if "ip-api.com" in url:
                return ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({"status": "success", "query": "192.0.2.1", "countryCode": "US"}),
                )
            return ipc.HttpResponse(ok=False, error="timeout")

        mock_http.side_effect = fake_get
        info = ipc.fetch_ipv4_info("", False, 5.0)
        self.assertEqual(info["ip"], "192.0.2.1")
        self.assertEqual(info["country"], "US")
        self.assertEqual(info["asn"], "")
        self.assertTrue(any("IP 冲突" in e for e in info["errors"]))

    @patch("ip_purity_check.cli.http_get")
    def test_fetch_ipv4_info_rejects_null_and_invalid_ip(self, mock_http) -> None:
        def fake_get(
            url, proxy, direct, timeout=8.0, ip_version=None,
            include_headers=False, prefer_browser_tls=False, headers=None,
        ):
            if "ipinfo.io" in url:
                return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"ip": None}))
            if "ipwho.is" in url:
                return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"success": True, "ip": "not-an-ip"}))
            if "ip-api.com" in url:
                return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"status": "success", "query": "2001:db8::1"}))
            return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"ip": None}))

        mock_http.side_effect = fake_get
        info = ipc.fetch_ipv4_info("", False, 5.0)
        self.assertEqual(info["ip"], "")

    def test_compute_score_and_verdict(self) -> None:
        score, verdict, _ = ipc.compute_score_and_verdict([ipc.CheckResult("A", "pass", "ok")])
        self.assertEqual((score, verdict), (100, "PASS"))

        score, verdict, _ = ipc.compute_score_and_verdict([ipc.CheckResult("A", "warn", "hosting", penalty=25)])
        self.assertEqual((score, verdict), (75, "WARN"))

        score, verdict, _ = ipc.compute_score_and_verdict([ipc.CheckResult("A", "fail", "restricted", penalty=40, critical=True)])
        self.assertEqual(verdict, "FAIL")

    def test_build_recommendations_when_ipv4_missing(self) -> None:
        report = ipc.Report(
            proxy_used="none", proxy_source="system/TUN",
            score=None, verdict="UNKNOWN", reason_codes=["IPV4_UNAVAILABLE"],
        )
        recs = ipc.build_recommendations(report)
        self.assertTrue(any("未能获取有效 IPv4" in r for r in recs))
        self.assertFalse(any("当前出口表现良好" in r for r in recs))

    @patch("ip_purity_check.cli.check_ipqs")
    @patch("ip_purity_check.cli.check_abuseipdb")
    @patch("ip_purity_check.cli.fetch_ipv6_info")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_run_all_checks_end_to_end_mocked(
        self,
        mock_http,
        mock_v4,
        mock_v6,
        mock_abuse,
        mock_ipqs,
    ) -> None:
        mock_v4.return_value = {
            "ip": "203.0.113.10",
            "country": "US",
            "region": "California",
            "city": "Los Angeles",
            "org": "AS7922 Comcast Cable Communications, LLC",
            "isp": "Comcast Cable",
            "asn": "AS7922",
            "timezone": "America/Los_Angeles",
            "hosting": False,
            "proxy": False,
            "mobile": False,
        }
        mock_v6.return_value = ("", "")
        mock_abuse.return_value = ipc.CheckResult("AbuseIPDB 滥用库", "pass", "干净", id="abuseipdb", layer="reputation")
        mock_ipqs.return_value = ipc.CheckResult("IPQualityScore 欺诈分", "skip", "未配置", id="ipqs", layer="reputation")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=220)

        report = ipc.run_all_checks("http://127.0.0.1:7890", "cli (--proxy)", False, 5.0)
        self.assertEqual(report.schema_version, 2)
        self.assertEqual(report.scoring_version, "2.0")
        self.assertEqual(report.assessment_mode, "enriched")
        self.assertEqual(report.verdict, "PASS")
        self.assertEqual(report.score, 100)
        self.assertEqual(set(report.dimensions.keys()), {"reputation", "services", "network", "consistency"})
        self.assertEqual(len(report.services), 4)
        self.assertTrue(all(s.status == "pass" and s.target for s in report.services))
        self.assertEqual(report.coverage.core_passed, report.coverage.core_total)
        self.assertTrue(any("scamalytics.com/ip/203.0.113.10" in x["url"] for x in report.manual_links))

        text = ipc.format_report(report, use_color=False)
        self.assertIn("203.0.113.10", text)
        self.assertIn("PASS", text)
        self.assertIn("四维评分", text)
        self.assertIn("检测覆盖", text)
        self.assertTrue(json.dumps(ipc.asdict(report), ensure_ascii=False))

    @patch("ip_purity_check.cli.http_get")
    def test_fetch_ipv4_info_falls_back_to_ipwho_on_429(self, mock_http) -> None:
        def fake_get(
            url, proxy, direct, timeout=8.0, ip_version=None,
            include_headers=False, prefer_browser_tls=False, headers=None,
        ):
            if "ipinfo.io" in url:
                return ipc.HttpResponse(ok=True, status=429, body="rate limited")
            if "ipwho.is" in url:
                return ipc.HttpResponse(
                    ok=True,
                    status=200,
                    body=json.dumps({
                        "success": True,
                        "ip": "198.51.100.7",
                        "country_code": "JP",
                        "region": "Tokyo",
                        "city": "Tokyo",
                        "connection": {"asn": 199524, "isp": "G-Core Labs", "org": "G-Core Labs"},
                        "timezone": {"id": "Asia/Tokyo"},
                    }),
                )
            return ipc.HttpResponse(ok=False, error="timeout")

        mock_http.side_effect = fake_get
        info = ipc.fetch_ipv4_info("", False, 5.0)
        self.assertEqual(info["ip"], "198.51.100.7")
        self.assertEqual(info["country"], "JP")
        self.assertEqual(info["asn"], "AS199524")
        self.assertTrue(any("ipinfo.io: HTTP 429" in e for e in info["errors"]))

    @patch("ip_purity_check.cli.fetch_ipv6_info")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_missing_ipv4_warns_when_services_are_reachable(self, mock_http, mock_v4, mock_v6) -> None:
        mock_v4.return_value = {
            "ip": "", "country": "", "region": "", "city": "",
            "org": "", "isp": "", "asn": "", "timezone": "",
            "hosting": None, "proxy": None, "mobile": None,
            "errors": ["ipinfo.io: HTTP 429 (限流)", "ipwho.is: timeout"],
        }
        mock_v6.return_value = ("", "")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=500)

        report = ipc.run_all_checks("", "system/TUN", False, 5.0)
        ip_check = report.checks[0]
        self.assertEqual(ip_check.status, "warn")
        self.assertFalse(ip_check.critical)
        self.assertEqual(report.verdict, "UNKNOWN")
        self.assertIsNone(report.score)
        self.assertIn("限流", ip_check.summary)
        self.assertIn("ipinfo.io: HTTP 429", ip_check.details)

    def test_load_local_env_whitelist_and_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, ".env")
            with open(env_file, "w", encoding="utf-8") as fh:
                fh.write('ABUSEIPDB_API_KEY="abc123"\n')
                fh.write("IPQS_API_KEY='xyz789'\n")
                fh.write("HTTP_PROXY=http://evil.local:9999\n")
                fh.write("UNRELATED_KEY=nope\n")
            prev_cwd = os.getcwd()
            try:
                os.chdir(tmpdir)
                with patch.dict(os.environ, {}, clear=True):
                    ipc.load_local_env()
                    self.assertEqual(os.environ.get("ABUSEIPDB_API_KEY"), "abc123")
                    self.assertEqual(os.environ.get("IPQS_API_KEY"), "xyz789")
                    self.assertNotIn("HTTP_PROXY", os.environ)
                    self.assertNotIn("UNRELATED_KEY", os.environ)
            finally:
                os.chdir(prev_cwd)

    @patch("ip_purity_check.cli.http_get")
    def test_check_abuseipdb_error_classification_and_safe_int(self, mock_http) -> None:
        with patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "dummy"}, clear=False):
            mock_http.return_value = ipc.HttpResponse(ok=False, error="timeout")
            r_net = ipc.check_abuseipdb("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_net.status, "warn")
            self.assertIn("网络请求失败", r_net.summary)

            mock_http.return_value = ipc.HttpResponse(ok=True, status=429)
            r_429 = ipc.check_abuseipdb("203.0.113.10", "", False, 5.0)
            self.assertIn("429", r_429.summary)

            mock_http.return_value = ipc.HttpResponse(ok=True, status=401)
            r_401 = ipc.check_abuseipdb("203.0.113.10", "", False, 5.0)
            self.assertIn("鉴权失败", r_401.summary)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"data": {"abuseConfidenceScore": None, "totalReports": "bad"}}),
            )
            r_bad_num = ipc.check_abuseipdb("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_bad_num.status, "unknown")
            self.assertEqual(r_bad_num.reason_code, "DATA_QUALITY")

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"data": {"abuseConfidenceScore": 150, "totalReports": 1}}),
            )
            r_oor = ipc.check_abuseipdb("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_oor.status, "unknown")
            self.assertEqual(r_oor.reason_code, "DATA_QUALITY")

    @patch("ip_purity_check.cli.http_get")
    def test_check_ipqs_safe_int(self, mock_http) -> None:
        with patch.dict(os.environ, {"IPQS_API_KEY": "dummy"}, clear=False):
            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"success": True, "fraud_score": None, "proxy": False}),
            )
            res = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(res.status, "unknown")
            self.assertEqual(res.reason_code, "DATA_QUALITY")

    @patch("ip_purity_check.cli.shutil.which", return_value="/usr/bin/curl")
    @patch("ip_purity_check.cli.subprocess.run")
    def test_http_via_curl_passes_url_and_headers_via_stdin(self, mock_run, _mock_which) -> None:
        mock_run.return_value = type(
            "Proc", (), {"returncode": 0, "stdout": '{"ok":true}\n__CURL_META__:200:0.12', "stderr": ""}
        )()
        resp = ipc._http_via_curl(
            "https://ipqualityscore.com/api/json/ip/SECRET_KEY/1.2.3.4",
            proxy="http://user:PROXY_PASS@127.0.0.1:7890", direct=False, timeout=2.5,
            headers={"Key": "SECRET_HEADER"},
        )
        self.assertTrue(resp.ok)
        self.assertEqual(resp.status, 200)
        called_cmd = mock_run.call_args.args[0]
        called_stdin = mock_run.call_args.kwargs["input"]
        self.assertIn("-K", called_cmd)
        self.assertIn("2.50", called_cmd)
        self.assertFalse(any("SECRET_KEY" in a for a in called_cmd))
        self.assertFalse(any("SECRET_HEADER" in a for a in called_cmd))
        self.assertFalse(any("PROXY_PASS" in a for a in called_cmd))
        self.assertIn("SECRET_KEY", called_stdin)
        self.assertIn("SECRET_HEADER", called_stdin)
        self.assertIn("PROXY_PASS", called_stdin)

    def test_build_manual_links_escapes_ip(self) -> None:
        links = ipc.build_manual_links("1.2.3.4?x=1&y=2")
        self.assertTrue(all("1.2.3.4%3Fx%3D1%26y%3D2" in item["url"] for item in links[:3]))

    def test_redact_proxy_url(self) -> None:
        self.assertEqual(ipc._redact_proxy_url("http://user:secret@127.0.0.1:7890"), "http://***@127.0.0.1:7890")
        self.assertEqual(ipc._redact_proxy_url("socks5h://u:p@[::1]:1080"), "socks5h://***@[::1]:1080")
        self.assertEqual(ipc._redact_proxy_url("http://127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(ipc._redact_proxy_url("http://user:secret@host:abc"), "***")
        self.assertEqual(ipc._redact_proxy_url(""), "")

    def test_build_recommendations_cf_fail_matches_client_mode(self) -> None:
        report = ipc.Report(
            proxy_used="none",
            proxy_source="cli",
            ipv4="1.2.3.4",
            country="US",
            ip_type="isp/residential",
            reason_codes=["API_CHALLENGE"],
            checks=[ipc.CheckResult("服务: OpenAI API", "fail", "触发 Cloudflare 人机验证", id="openai_api", reason_code="API_CHALLENGE")],
        )
        recs = ipc.build_recommendations(report)
        self.assertFalse(any("curl 指纹" in r for r in recs))
        self.assertTrue(any("直接触发了 Cloudflare 质询" in r for r in recs))

    @patch("ip_purity_check.cli.http_get")
    def test_check_ipqs_escapes_slash_in_key(self, mock_http) -> None:
        with patch.dict(os.environ, {"IPQS_API_KEY": "a/b"}, clear=False):
            mock_http.return_value = ipc.HttpResponse(ok=True, status=200, body='{"success":true,"fraud_score":0}')
            ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            called_url = mock_http.call_args.args[0]
            self.assertIn("/a%2Fb/", called_url)

    @patch("ip_purity_check.cli.http_get")
    def test_check_scamalytics_v3_and_flat(self, mock_http) -> None:
        env = {"SCAMALYTICS_API_URL": "https://api11.scamalytics.com/v3/demo", "SCAMALYTICS_API_KEY": "s/k"}
        with patch.dict(os.environ, env, clear=False):
            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"scamalytics": {"status": "ok", "scamalytics_score": 12, "scamalytics_risk": "low"}}),
            )
            r_low = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_low.status, "pass")
            self.assertIn("s%2Fk", mock_http.call_args.args[0])

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"score": "85", "risk": "very high"}),
            )
            r_high = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_high.status, "fail")
            self.assertEqual(r_high.penalty, 25)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"score": "not-a-number", "risk": "low"}),
            )
            r_bad = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_bad.status, "unknown")
            self.assertEqual(r_bad.reason_code, "DATA_QUALITY")
            self.assertIn("非数字", r_bad.summary)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"score": 120, "risk": "low"}),
            )
            r_range = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_range.status, "unknown")
            self.assertEqual(r_range.reason_code, "DATA_QUALITY")
            self.assertIn("超出范围", r_range.summary)

        with patch.dict(os.environ, {"SCAMALYTICS_API_URL": "http://insecure.example/v3/u", "SCAMALYTICS_API_KEY": "k"}, clear=False):
            r_http = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_http.status, "warn")
            self.assertIn("https://", r_http.summary)

        with patch.dict(os.environ, {"SCAMALYTICS_API_URL": "https://api11.scamalytics.com/v3/u?key=x", "SCAMALYTICS_API_KEY": "k"}, clear=False):
            r_qs = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_qs.status, "warn")
            self.assertIn("查询参数", r_qs.summary)


class TestScoringV2(unittest.TestCase):
    def _base_checks(self) -> dict[str, ipc.CheckResult]:
        return {
            "openai_api": ipc.CheckResult("OpenAI API", "pass", "ok", id="openai_api", latency_ms=200, layer="L1"),
            "openai_web": ipc.CheckResult("ChatGPT Web", "pass", "ok", id="openai_web", latency_ms=300, layer="L1"),
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=220, layer="L1"),
            "claude_web": ipc.CheckResult("Claude Web", "pass", "ok", id="claude_web", latency_ms=310, layer="L1"),
            "google_gemini_api": ipc.CheckResult("Gemini API", "pass", "ok", id="google_gemini_api", latency_ms=240, layer="L1"),
            "google_oauth": ipc.CheckResult("Google OAuth", "pass", "ok", id="google_oauth", latency_ms=280, layer="L1"),
            "antigravity_api": ipc.CheckResult("Antigravity API", "pass", "ok", id="antigravity_api", latency_ms=250, layer="L1"),
            "antigravity_daily": ipc.CheckResult("Antigravity Daily", "pass", "ok", id="antigravity_daily", latency_ms=260, layer="L1"),
            "ipv6_leak": ipc.CheckResult("IPv6", "pass", "ok", id="ipv6_leak", layer="egress"),
        }

    def test_assessment_mode_basic_enriched_partial(self) -> None:
        from ip_purity_check.scoring import score_reputation

        dim_basic, mode_basic, _ = score_reputation("isp/residential", {})
        self.assertEqual(mode_basic, "basic")
        self.assertEqual(dim_basic.score, 100)
        self.assertEqual(dim_basic.status, "pass")
        self.assertIn("REPUTATION_UNCONFIGURED", dim_basic.reason_codes)

        dim_enriched, mode_enriched, _ = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("AbuseIPDB", "pass", "干净", id="abuseipdb"),
        })
        self.assertEqual(mode_enriched, "enriched")
        self.assertEqual(dim_enriched.score, 100)
        self.assertEqual(dim_enriched.status, "pass")

        # 已配置但失败 -> partial，不重新分配权重且降级为 warn
        dim_partial, mode_partial, _ = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("AbuseIPDB", "warn", "网络请求失败 (timeout)", id="abuseipdb", reason_code="DATA_QUALITY"),
        })
        self.assertEqual(mode_partial, "partial")
        self.assertEqual(dim_partial.status, "warn")
        self.assertIn("REPUTATION_PARTIAL", dim_partial.reason_codes)

    def test_no_weight_redistribution_when_dimension_missing(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.scoring import compute_weighted_overall_score

        dims = {
            "reputation": DimensionScore(score=None, status="unknown", evidence_level="none"),
            "services": DimensionScore(score=100, status="pass", evidence_level="full"),
            "network": DimensionScore(score=100, status="pass", evidence_level="full"),
            "consistency": DimensionScore(score=100, status="pass", evidence_level="full"),
        }
        self.assertIsNone(compute_weighted_overall_score(dims))

    def test_dimension_threshold_caps_verdict_at_warn(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.policy import decide_overall_verdict
        from ip_purity_check.scoring import compute_weighted_overall_score

        dims = {
            "reputation": DimensionScore(score=100, status="pass", evidence_level="full"),
            "services": DimensionScore(score=100, status="pass", evidence_level="full"),
            "network": DimensionScore(score=100, status="pass", evidence_level="full"),
            "consistency": DimensionScore(score=50, status="fail", evidence_level="full"),
        }
        overall = compute_weighted_overall_score(dims)
        self.assertEqual(overall, 92)
        verdict, _, _, _ = decide_overall_verdict(
            overall, dims, list(self._base_checks().values()), "enriched", "203.0.113.10", "US",
        )
        self.assertEqual(verdict, "WARN")

    def test_critical_fail_retains_raw_overall_score(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.policy import decide_overall_verdict

        checks = list(self._base_checks().values())
        checks[0] = ipc.CheckResult(
            "OpenAI API", "fail", "HTTP 403 被拦截", penalty=12, critical=True,
            id="openai_api", reason_code="API_ACCESS_DENIED", latency_ms=200, layer="L2",
        )
        dims = {
            "reputation": DimensionScore(score=100, status="pass", evidence_level="full"),
            "services": DimensionScore(score=88, status="pass", evidence_level="full"),
            "network": DimensionScore(score=100, status="pass", evidence_level="full"),
            "consistency": DimensionScore(score=100, status="pass", evidence_level="full"),
        }
        verdict, _, _, _ = decide_overall_verdict(96, dims, checks, "enriched", "203.0.113.10", "US")
        self.assertEqual(verdict, "FAIL")

    def test_http_429_and_503_attribution(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI / Codex API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_429 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=429, latency_ms=200))
        self.assertEqual(r_429.status, "warn")
        self.assertEqual(r_429.reason_code, "SERVICE_RATE_LIMITED")
        self.assertFalse(r_429.critical)

        r_503 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=503, latency_ms=200))
        self.assertEqual(r_503.status, "warn")
        self.assertEqual(r_503.reason_code, "SERVICE_UNAVAILABLE")
        self.assertFalse(r_503.critical)

    @patch("ip_purity_check.cli.http_get")
    def test_check_ipqs_v2_thresholds_and_range_guard(self, mock_http) -> None:
        with patch.dict(os.environ, {"IPQS_API_KEY": "dummy"}, clear=False):
            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200, body=json.dumps({"success": True, "fraud_score": 75}),
            )
            r_75 = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_75.status, "warn")
            self.assertEqual(r_75.penalty, 6)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200, body=json.dumps({"success": True, "fraud_score": 86}),
            )
            r_86 = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_86.status, "warn")
            self.assertEqual(r_86.penalty, 12)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200, body=json.dumps({"success": True, "fraud_score": 92}),
            )
            r_92 = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_92.status, "fail")
            self.assertEqual(r_92.penalty, 25)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200, body=json.dumps({"success": True, "fraud_score": 150}),
            )
            r_oor = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_oor.status, "unknown")
            self.assertEqual(r_oor.reason_code, "DATA_QUALITY")

    def test_target_services_filter_and_shared_endpoint_dedup(self) -> None:
        from ip_purity_check.policy import assess_services
        from ip_purity_check.scoring import score_services

        checks = self._base_checks()
        checks["claude_api"] = ipc.CheckResult(
            "Claude API", "fail", "timeout", penalty=10, critical=True,
            id="claude_api", reason_code="API_TIMEOUT", layer="L1",
        )
        # 仅选择 codex，claude 失败不应拉低 services 维度分
        dim_codex = score_services(checks, target_services=("codex",))
        self.assertEqual(dim_codex.score, 100)
        svcs = assess_services(checks, target_services=("codex",))
        by_id = {s.id: s for s in svcs}
        self.assertTrue(by_id["codex"].target)
        self.assertFalse(by_id["claude"].target)

    def test_score_consistency_with_conflicts_and_ipv6(self) -> None:
        from ip_purity_check.scoring import score_consistency

        ipv6_mismatch = ipc.CheckResult(
            "IPv6", "warn", "mismatch", penalty=15,
            id="ipv6_leak", reason_code="IPV6_COUNTRY_MISMATCH", layer="egress",
        )
        dim, verified = score_consistency("203.0.113.10", "US", ["IP_SOURCE_MISMATCH"], ipv6_mismatch)
        self.assertTrue(verified)
        self.assertEqual(dim.score, 60)
        self.assertEqual(dim.status, "warn")
        self.assertIn("IP_SOURCE_MISMATCH", dim.reason_codes)
        self.assertIn("IPV6_COUNTRY_MISMATCH", dim.reason_codes)

    def test_scoring_invariants_monotonic_and_deduplicated(self) -> None:
        from ip_purity_check.scoring import score_reputation

        clean, _, _ = score_reputation("isp/residential", {})
        hosting, _, _ = score_reputation("hosting", {})
        hosting_plus_rep, _, _ = score_reputation("hosting", {
            "abuseipdb": ipc.CheckResult("Abuse", "warn", "score 50", penalty=15, id="abuseipdb"),
        })
        hosting_plus_two, _, _ = score_reputation("hosting", {
            "abuseipdb": ipc.CheckResult("Abuse", "fail", "high", penalty=25, id="abuseipdb"),
            "scamalytics": ipc.CheckResult("Scam", "fail", "high", penalty=20, id="scamalytics"),
        })
        self.assertGreaterEqual(clean.score, hosting.score)
        self.assertGreaterEqual(hosting.score, hosting_plus_rep.score)
        self.assertGreaterEqual(hosting_plus_rep.score, hosting_plus_two.score)
        for d in (clean, hosting, hosting_plus_rep, hosting_plus_two):
            self.assertTrue(0 <= d.score <= 100)

    @patch("ip_purity_check.cli.run_all_checks")
    def test_cli_exit_code_3_for_unknown(self, mock_run) -> None:
        mock_run.return_value = ipc.Report(
            proxy_used="none", proxy_source="system/TUN",
            score=None, verdict="UNKNOWN", verdict_label="证据不足",
        )
        with patch("sys.argv", ["ip-purity-check", "--json"]):
            with patch("sys.stdout"):
                code = ipc.main()
        self.assertEqual(code, 3)

    def test_review_fixes_regression(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.policy import decide_overall_verdict
        from ip_purity_check.scoring import score_services

        # 1. Web 超时应标记 WEB_TIMEOUT 而非 API_TIMEOUT
        web_probe = {"id": "claude_web", "name": "Claude Web", "url": "https://claude.ai/", "kind": "web"}
        r_web_timeout = ipc.evaluate_service_probe(web_probe, ipc.HttpResponse(ok=False, error="timeout"))
        self.assertEqual(r_web_timeout.reason_code, "WEB_TIMEOUT")

        # 2. 慢响应 warn 应带 SLOW_RESPONSE 并计入 services 维度扣分
        api_probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_slow = ipc.evaluate_service_probe(api_probe, ipc.HttpResponse(ok=True, status=401, latency_ms=3000))
        self.assertEqual(r_slow.status, "warn")
        self.assertEqual(r_slow.reason_code, "SLOW_RESPONSE")
        checks_slow = self._base_checks()
        checks_slow["openai_api"] = r_slow
        dim_slow = score_services(checks_slow, target_services=("codex",))
        self.assertEqual(dim_slow.score, 97)

        # 3. 非目标服务的关键失败不得导致所选服务判 FAIL
        checks_other_fail = list(self._base_checks().values())
        checks_other_fail[0] = ipc.CheckResult(
            "OpenAI API", "fail", "timeout", penalty=10, critical=True,
            id="openai_api", reason_code="API_TIMEOUT", latency_ms=8000, layer="L1",
        )
        dims = {
            "reputation": DimensionScore(score=100, status="pass", evidence_level="full"),
            "services": DimensionScore(score=100, status="pass", evidence_level="full"),
            "network": DimensionScore(score=100, status="pass", evidence_level="full"),
            "consistency": DimensionScore(score=100, status="pass", evidence_level="full"),
        }
        verdict, _, _, _ = decide_overall_verdict(
            100, dims, checks_other_fail, "enriched", "203.0.113.10", "US",
            target_services=("gemini",),
        )
        self.assertEqual(verdict, "PASS")

        # 4. 非法 --services 抛 ValueError
        with self.assertRaises(ValueError):
            ipc._parse_target_services("codex,unknown_agent")

        # 5. 明文 HTTP 源报告的国家标记 country_trusted=False
        info = {
            "ip": "", "country": "", "region": "", "city": "",
            "org": "", "isp": "", "asn": "", "timezone": "",
            "hosting": None, "proxy": None, "mobile": None,
            "country_trusted": False,
        }
        ipc._merge_ipv4_observation(info, "ip-api.com", {"ip": "203.0.113.10", "country": "CN"}, [], [], source_scheme="http")
        self.assertEqual(info["country"], "CN")
        self.assertFalse(info["country_trusted"])
        ipc._merge_ipv4_observation(info, "ipinfo.io", {"ip": "203.0.113.10", "country": "CN"}, [], [], source_scheme="https")
        self.assertTrue(info["country_trusted"])

        # 6. 非目标服务的 WEB_CHALLENGE / 429 等重要警告不得将所选目标服务压为 WARN
        from ip_purity_check.policy import assess_services
        checks_other_warn = list(self._base_checks().values())
        checks_other_warn[3] = ipc.CheckResult(
            "Claude Web", "warn", "challenge", penalty=2,
            id="claude_web", reason_code="WEB_CHALLENGE", latency_ms=500, layer="L2",
        )
        verdict_codex, _, _, _ = decide_overall_verdict(
            100, dims, checks_other_warn, "enriched", "203.0.113.10", "US",
            target_services=("codex",),
        )
        self.assertEqual(verdict_codex, "PASS")

        # 7. Antigravity 卡片即使有延迟也保留“网关可达”文案
        ag_svcs = {s.id: s for s in assess_services(self._base_checks())}
        self.assertIn("网关可达", ag_svcs["antigravity"].detail)

        # 8. Web 403 使用 WEB_ACCESS_DENIED
        r_web_403 = ipc.evaluate_service_probe(web_probe, ipc.HttpResponse(ok=True, status=403, latency_ms=100))
        self.assertEqual(r_web_403.reason_code, "WEB_ACCESS_DENIED")

        # 9. 统一风险分值校验区分非数字/非整数/越界并支持 "50.0"
        self.assertEqual(ipc._parse_score_0_100("50.0"), (50, ""))
        self.assertIn("非数字", ipc._parse_score_0_100("abc")[1])
        self.assertIn("非整数", ipc._parse_score_0_100("12.9")[1])
        self.assertIn("超出范围", ipc._parse_score_0_100(150)[1])


if __name__ == "__main__":
    unittest.main()
