#!/usr/bin/env python3
"""单元测试：验证评分、IP 类型识别、IPv6 泄漏、Cloudflare 拦截与 CLI 输出。"""

from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from dataclasses import asdict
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

        # V2 兼容路径保留原来的宽泛状态码契约，V3 按端点校验。
        res_404 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=404, latency_ms=300), schema_version=2)
        self.assertEqual(res_404.status, "pass")
        self.assertIn("根路径无内容属正常", res_404.summary)

        res_405 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=405, latency_ms=320), schema_version=2)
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
    @patch("ip_purity_check.cli.check_scamalytics")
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
        mock_scam,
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
        mock_scam.return_value = ipc.CheckResult("Scamalytics 欺诈分", "skip", "未配置", id="scamalytics", layer="reputation")
        mock_ipqs.return_value = ipc.CheckResult("IPQualityScore 欺诈分", "skip", "未配置", id="ipqs", layer="reputation")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=220)

        report = ipc.run_all_checks("http://127.0.0.1:7890", "cli (--proxy)", False, 5.0, schema_version=2)
        self.assertEqual(report.schema_version, 2)
        self.assertEqual(report.scoring_version, "2.1")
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
            "egress_ip": ipc.CheckResult("出口 IP 与地区", "pass", "US", id="egress_ip", layer="egress"),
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

        # 已配置但全部失败 -> partial + unknown，不回退满分
        dim_unavail, mode_unavail, _ = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("AbuseIPDB", "warn", "网络请求失败 (timeout)", id="abuseipdb", reason_code="DATA_QUALITY"),
        })
        self.assertEqual(mode_unavail, "partial")
        self.assertIsNone(dim_unavail.score)
        self.assertEqual(dim_unavail.status, "unknown")
        self.assertIn("REPUTATION_UNAVAILABLE", dim_unavail.reason_codes)

        # 部分成功、部分失败 -> partial + warn，保留有效信誉分
        dim_partial, mode_partial, _ = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("AbuseIPDB", "pass", "干净", id="abuseipdb"),
            "scamalytics": ipc.CheckResult("Scamalytics", "warn", "网络请求失败 (timeout)", id="scamalytics", reason_code="DATA_QUALITY"),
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
        self.assertEqual(overall, 95)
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

    @patch("ip_purity_check.cli.read_macos_system_proxy", return_value=ipc.SystemProxyConfig())
    @patch("ip_purity_check.cli.load_local_env")
    @patch("ip_purity_check.cli.run_all_checks")
    def test_cli_exit_code_3_for_unknown(self, mock_run, mock_env, _mock_sys_proxy) -> None:
        mock_run.return_value = ipc.Report(
            proxy_used="none", proxy_source="system/TUN",
            score=None, verdict="UNKNOWN", verdict_label="证据不足",
        )
        with patch.dict("os.environ", {}, clear=True):
            with patch("sys.argv", ["ip-purity-check", "--json"]):
                with patch("sys.stdout"):
                    code = ipc.main()
        mock_env.assert_called_once()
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


class TestAuditRegressionsV2(unittest.TestCase):
    def _clean_v4(self, **overrides):
        base = {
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
            "country_trusted": True,
            "errors": [],
            "conflicts": [],
        }
        base.update(overrides)
        return base

    def test_a01_target_service_fail_cannot_pass(self) -> None:
        from ip_purity_check.cli import SERVICE_PROBES, evaluate_service_probe
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.policy import decide_overall_verdict

        probe_map = {p["id"]: p for p in SERVICE_PROBES}
        # Gemini API 403 -> critical=True -> FAIL
        r_gem = evaluate_service_probe(probe_map["google_gemini_api"], ipc.HttpResponse(ok=True, status=403, latency_ms=100))
        self.assertTrue(r_gem.critical)
        dims = {k: DimensionScore(96, "pass", "full") for k in ("reputation", "services", "network", "consistency")}
        verdict, _, _, _ = decide_overall_verdict(96, dims, [r_gem], "enriched", "203.0.113.10", "US", target_services=("gemini",))
        self.assertEqual(verdict, "FAIL")

        # Antigravity API timeout -> FAIL
        r_ag = evaluate_service_probe(
            probe_map["antigravity_api"],
            ipc.HttpResponse(ok=False, error="timeout", error_type="CONNECT_TIMEOUT", latency_ms=8000),
        )
        self.assertTrue(r_ag.critical)
        verdict_ag, _, _, _ = decide_overall_verdict(90, dims, [r_ag], "enriched", "203.0.113.10", "US", target_services=("antigravity",))
        self.assertEqual(verdict_ag, "FAIL")

        # Codex Web 403 (auxiliary fail) -> must be WARN (not PASS), with valid egress_ip
        egress_ok = ipc.CheckResult("出口 IP 与地区", "pass", "US", id="egress_ip", layer="egress")
        r_web = evaluate_service_probe(probe_map["openai_web"], ipc.HttpResponse(ok=True, status=403, latency_ms=120))
        r_api = evaluate_service_probe(probe_map["openai_api"], ipc.HttpResponse(ok=True, status=401, latency_ms=120))
        verdict_web, _, _, _ = decide_overall_verdict(96, dims, [egress_ok, r_api, r_web], "enriched", "203.0.113.10", "US", target_services=("codex",))
        self.assertEqual(verdict_web, "WARN")
        r_web_ok = evaluate_service_probe(probe_map["openai_web"], ipc.HttpResponse(ok=True, status=200, latency_ms=120))
        verdict_pass, _, _, _ = decide_overall_verdict(100, dims, [egress_ok, r_api, r_web_ok], "enriched", "203.0.113.10", "US", target_services=("codex",))
        self.assertEqual(verdict_pass, "PASS")

    @patch("ip_purity_check.cli.http_get")
    def test_a02_ipv6_timeout_is_unverified(self, mock_http) -> None:
        mock_http.return_value = ipc.HttpResponse(ok=False, error="timeout", error_type="CONNECT_TIMEOUT")
        obs = ipc.fetch_ipv6_observation("", True, 4.0)
        self.assertEqual(obs["status"], "unverified")
        chk = ipc.evaluate_ipv6_leak("US", "", "", ipv6_status=obs["status"], error=obs["error"])
        self.assertEqual(chk.status, "unknown")
        self.assertEqual(chk.reason_code, "IPV6_UNVERIFIED")
        from ip_purity_check.scoring import score_consistency
        dim, verified = score_consistency("203.0.113.10", "US", [], chk)
        self.assertFalse(verified)
        self.assertIn("IPV6_UNVERIFIED", dim.reason_codes)

    def test_a03_http_restricted_country_warns_overall(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.policy import decide_overall_verdict
        from ip_purity_check.scoring import score_consistency

        egress = ipc.CheckResult(
            "出口 IP 与地区", "warn", "HTTP 受限地区", penalty=15,
            id="egress_ip", reason_code="COUNTRY_UNVERIFIED_HTTP", layer="egress",
        )
        dim_con, _ = score_consistency("203.0.113.10", "CN", [], None, egress_check=egress)
        self.assertEqual(dim_con.score, 85)
        self.assertEqual(dim_con.status, "warn")
        self.assertIn("COUNTRY_UNVERIFIED_HTTP", dim_con.reason_codes)
        dims = {
            "reputation": DimensionScore(100, "pass", "basic"),
            "services": DimensionScore(100, "pass", "full"),
            "network": DimensionScore(100, "pass", "full"),
            "consistency": dim_con,
        }
        api_ok = ipc.CheckResult("服务: OpenAI API", "pass", "ok", id="openai_api", latency_ms=100, layer="L1")
        verdict, _, reasons, _ = decide_overall_verdict(
            98, dims, [egress, api_ok], "basic", "203.0.113.10", "CN", target_services=("codex",),
        )
        self.assertEqual(verdict, "WARN")
        self.assertIn("COUNTRY_UNVERIFIED_HTTP", reasons)

    @patch("ip_purity_check.cli.check_ipqs")
    @patch("ip_purity_check.cli.check_scamalytics")
    @patch("ip_purity_check.cli.check_abuseipdb")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_a04_non_target_service_does_not_flip_verdict(
        self, mock_http, mock_v4, mock_abuse, mock_scam, mock_ipqs,
    ) -> None:
        mock_v4.return_value = self._clean_v4(ip="", country="")
        mock_abuse.return_value = ipc.CheckResult("Abuse", "skip", "skip", id="abuseipdb")
        mock_scam.return_value = ipc.CheckResult("Scam", "skip", "skip", id="scamalytics")
        mock_ipqs.return_value = ipc.CheckResult("IPQS", "skip", "skip", id="ipqs")

        def make_http(openai_status: int):
            def _fake(url, *args, **kwargs):
                if "openai" in url or "chatgpt" in url:
                    return ipc.HttpResponse(ok=True, status=openai_status, latency_ms=100)
                if "generativelanguage" in url or "accounts.google" in url:
                    return ipc.HttpResponse(ok=True, status=503, latency_ms=100)
                return ipc.HttpResponse(ok=False, error="timeout", error_type="CONNECT_TIMEOUT")
            return _fake

        mock_http.side_effect = make_http(200)
        r1 = ipc.run_all_checks("none", "system/TUN", False, 5.0, target_services=("gemini",))
        mock_http.side_effect = make_http(503)
        r2 = ipc.run_all_checks("none", "system/TUN", False, 5.0, target_services=("gemini",))
        self.assertEqual(r1.verdict, r2.verdict)

    def test_a05_probe_error_penalty_applied(self) -> None:
        from ip_purity_check.scoring import score_services

        chk = ipc.CheckResult(
            "服务: Claude API", "warn", "HTTP 407", penalty=4,
            id="claude_api", reason_code="PROBE_ERROR", latency_ms=100, layer="L1",
        )
        dim = score_services({"claude_api": chk}, target_services=("claude",))
        self.assertEqual(dim.score, 96)

    def test_a06_transport_error_classification(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_socks = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=False, error="标准库不支持 SOCKS 代理", error_type="PROXY_UNSUPPORTED"),
        )
        self.assertEqual(r_socks.status, "unknown")
        self.assertEqual(r_socks.reason_code, "PROXY_UNSUPPORTED")
        self.assertFalse(r_socks.critical)

        r_dns = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=False, error="Could not resolve host", error_type="DNS_FAILURE"),
        )
        self.assertEqual(r_dns.reason_code, "DNS_FAILURE")

    def test_a07_all_reputation_failed_is_unknown(self) -> None:
        from ip_purity_check.scoring import score_reputation

        dim, mode, cov = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("Abuse", "unknown", "HTTP 429", id="abuseipdb", reason_code="RATE_LIMITED"),
        })
        self.assertIsNone(dim.score)
        self.assertEqual(dim.status, "unknown")
        self.assertEqual(mode, "partial")
        self.assertIn("REPUTATION_UNAVAILABLE", dim.reason_codes)
        self.assertEqual(cov.reputation_configured, 1)
        self.assertEqual(cov.reputation_succeeded, 0)

        # Single source high risk (75) should NOT show dim_status == "pass"
        dim_hr, _, _ = score_reputation("isp/residential", {
            "abuseipdb": ipc.CheckResult("Abuse", "fail", "score 95", penalty=25, id="abuseipdb"),
        })
        self.assertEqual(dim_hr.score, 75)
        self.assertEqual(dim_hr.status, "warn")

    def test_a08_recompute_with_safari_challenge_downgrades_verdict(self) -> None:
        payload = {
            "proxy_used": "none",
            "proxy_source": "system/TUN",
            "ipv4": "203.0.113.10",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "出口 IP 与地区", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "IP 类型", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "IPv6 泄漏检测", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "claude_api", "name": "服务: Claude API", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
                {"id": "claude_web", "name": "服务: Claude Web", "status": "pass", "summary": "ok", "latency_ms": 150, "layer": "L1"},
                {
                    "id": "claude_web_safari",
                    "name": "服务: Claude Web (Safari 内核)",
                    "status": "warn",
                    "summary": "触发人机验证",
                    "reason_code": "WEB_CHALLENGE",
                    "layer": "L2",
                    "client_mode": "webkit",
                },
            ],
            "services": [{"id": "claude", "target": True}],
        }
        report = ipc.recompute_report_from_dict(payload)
        self.assertEqual(report.verdict, "WARN")
        self.assertIn("WEB_CHALLENGE", report.reason_codes)
        claude_svc = next(s for s in report.services if s.id == "claude")
        self.assertEqual(claude_svc.status, "warn")
        self.assertTrue(any("Safari 内核" in r for r in report.recommendations))

    def test_a10_browser_tls_recommendation_not_mislabeled_as_curl(self) -> None:
        chk = ipc.CheckResult(
            "服务: Claude Web", "fail", "触发 Cloudflare 人机验证",
            penalty=10, id="claude_web", reason_code="WEB_CHALLENGE",
            layer="L2", client_mode="browser-tls",
        )
        report = ipc.Report(
            proxy_used="none", proxy_source="system/TUN",
            verdict="WARN", reason_codes=["WEB_CHALLENGE"], checks=[chk],
        )
        recs = ipc.build_recommendations(report)
        self.assertTrue(any("模拟浏览器 TLS 指纹" in r for r in recs))
        self.assertFalse(any("curl 指纹" in r for r in recs))

    @patch("ip_purity_check.cli.check_ipqs")
    @patch("ip_purity_check.cli.check_scamalytics")
    @patch("ip_purity_check.cli.check_abuseipdb")
    @patch("ip_purity_check.cli.fetch_ipv6_info")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_a11_end_to_end_isolated_from_scamalytics_env(
        self, mock_http, mock_v4, mock_v6, mock_abuse, mock_scam, mock_ipqs,
    ) -> None:
        mock_v4.return_value = self._clean_v4()
        mock_v6.return_value = ("2001:db8::1", "US")
        mock_abuse.return_value = ipc.CheckResult("Abuse", "pass", "ok", id="abuseipdb", layer="reputation",
                                                  meta={"score": 0, "reports": 0})
        mock_scam.return_value = ipc.CheckResult("Scam", "skip", "skip", id="scamalytics", layer="reputation")
        mock_ipqs.return_value = ipc.CheckResult("IPQS", "skip", "skip", id="ipqs", layer="reputation")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=100)
        with patch.dict("os.environ", {"SCAMALYTICS_API_KEY": "fake", "SCAMALYTICS_API_URL": "https://invalid.example"}):
            report = ipc.run_all_checks("none", "system/TUN", False, 5.0)
        self.assertEqual(report.assessment_mode, "enriched")
        self.assertTrue(report.coverage.ipv6_verified)


class TestAuditRound2Regressions(unittest.TestCase):
    def test_b01_unknown_verdict_forces_null_score_and_reason(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "203.0.113.10",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "openai_api", "name": "Codex API", "status": "unknown", "summary": "no curl", "reason_code": "CLIENT_UNAVAILABLE", "layer": "L1"},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "summary": "ok", "latency_ms": 100, "layer": "L1"},
                {"id": "google_gemini_api", "name": "Gemini API", "status": "pass", "summary": "ok", "latency_ms": 100, "layer": "L1"},
                {"id": "antigravity_api", "name": "AG API", "status": "pass", "summary": "ok", "latency_ms": 100, "layer": "L1"},
            ],
        }
        report = ipc.recompute_report_from_dict(payload)
        self.assertEqual(report.verdict, "UNKNOWN")
        self.assertIsNone(report.score)
        self.assertIn("CLIENT_UNAVAILABLE", report.reason_codes)

    @patch("ip_purity_check.cli.check_ipqs")
    @patch("ip_purity_check.cli.check_scamalytics")
    @patch("ip_purity_check.cli.check_abuseipdb")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_b02_all_capability_limited_is_unknown_not_fail(
        self, mock_http, mock_v4, mock_abuse, mock_scam, mock_ipqs,
    ) -> None:
        mock_v4.return_value = {
            "ip": "", "country": "", "region": "", "city": "",
            "org": "", "isp": "", "asn": "", "timezone": "",
            "hosting": None, "proxy": None, "mobile": None,
            "country_trusted": False, "errors": ["unsupported socks"], "conflicts": [],
        }
        mock_abuse.return_value = ipc.CheckResult("Abuse", "skip", "skip", id="abuseipdb")
        mock_scam.return_value = ipc.CheckResult("Scam", "skip", "skip", id="scamalytics")
        mock_ipqs.return_value = ipc.CheckResult("IPQS", "skip", "skip", id="ipqs")
        mock_http.return_value = ipc.HttpResponse(
            ok=False, error="标准库不支持 SOCKS 代理", error_type="PROXY_UNSUPPORTED", client_mode="urllib",
        )
        report = ipc.run_all_checks("socks5h://127.0.0.1:1080", "cli (--proxy)", False, 5.0)
        self.assertEqual(report.verdict, "UNKNOWN")
        self.assertIsNone(report.score)
        egress = next(c for c in report.checks if c.id == "egress_ip")
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

    def test_b03_non_target_safari_challenge_ignored(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "203.0.113.10",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "openai_api", "name": "Codex API", "status": "pass", "summary": "ok", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "Codex Web", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
                {
                    "id": "claude_web_safari",
                    "name": "Safari Claude",
                    "status": "warn",
                    "summary": "触发人机验证",
                    "reason_code": "WEB_CHALLENGE",
                    "layer": "L2",
                    "client_mode": "webkit",
                },
            ],
        }
        report = ipc.recompute_report_from_dict(payload, target_services=("codex",))
        self.assertEqual(report.verdict, "PASS")
        self.assertEqual(report.score, 100)
        self.assertFalse(any("Safari" in r for r in report.recommendations))

    def test_b04_switching_target_recomputes_critical_state(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "",
            "country": "",
            "ip_type": "unknown",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "fail", "critical": True, "penalty": 40, "summary": "no ip", "reason_code": "IPV4_UNAVAILABLE", "layer": "egress"},
                {"id": "openai_api", "name": "Codex API", "status": "unknown", "summary": "unavail", "reason_code": "CLIENT_UNAVAILABLE", "layer": "L1"},
                {"id": "google_gemini_api", "name": "Gemini API", "status": "pass", "summary": "ok", "latency_ms": 100, "layer": "L1"},
            ],
        }
        report = ipc.recompute_report_from_dict(payload, target_services=("gemini",))
        self.assertEqual(report.verdict, "UNKNOWN")
        self.assertIsNone(report.score)
        egress = next(c for c in report.checks if c.id == "egress_ip")
        self.assertFalse(egress.critical)

    def test_b05_recompute_input_validation(self) -> None:
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict({"schema_version": 999, "ipv4": "203.0.113.10", "country": "US", "checks": []})
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": "bad", "country": "US", "checks": []})
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": "203.0.113.10", "country": "!?", "checks": []})
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict({"checks": 1})
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict({"checks": [{"id": "a", "status": "pass"}, {"id": "a", "status": "pass"}]})

    def test_b06_timeout_4078ms_not_proxy_auth_and_real_407(self) -> None:
        self.assertEqual(
            ipc.classify_transport_error("Connection timed out after 4078 milliseconds", curl_rc=28),
            "CONNECT_TIMEOUT",
        )
        probe = {"id": "claude_api", "name": "Claude API", "url": "https://api.anthropic.com", "kind": "api"}
        r_407 = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=407, latency_ms=50))
        self.assertEqual(r_407.status, "warn")
        self.assertEqual(r_407.reason_code, "PROXY_AUTH_REQUIRED")

    def test_b07_safari_affects_services_dimension_and_reason(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "203.0.113.10",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "pass", "summary": "ok", "latency_ms": 150, "layer": "L1"},
                {
                    "id": "claude_web_safari",
                    "name": "Safari Claude",
                    "status": "fail",
                    "summary": "阻断",
                    "penalty": 12,
                    "layer": "L2",
                    "client_mode": "webkit",
                },
            ],
            "services": [{"id": "claude", "target": True}],
        }
        report = ipc.recompute_report_from_dict(payload)
        self.assertLess(report.dimensions["services"].score, 100)
        self.assertIn("WEB_ACCESS_DENIED", report.reason_codes)
        self.assertEqual(report.verdict, "WARN")

    def test_b09_urllib_client_mode_preserved(self) -> None:
        probe = {"id": "claude_web", "name": "Claude Web", "url": "https://claude.ai/", "kind": "web"}
        resp = ipc.HttpResponse(
            ok=True, status=403, headers={"cf-mitigated": "challenge"},
            latency_ms=100, client_mode="urllib",
        )
        chk = ipc.evaluate_service_probe(probe, resp, client_mode="curl")
        self.assertEqual(chk.client_mode, "urllib")
        report = ipc.Report(
            proxy_used="none", proxy_source="system/TUN",
            verdict="WARN", reason_codes=["WEB_CHALLENGE"], checks=[chk],
        )
        recs = ipc.build_recommendations(report)
        self.assertTrue(any("urllib 指纹" in r for r in recs))


class TestAuditRound3Regressions(unittest.TestCase):
    def test_c01_c02_missing_ipv4_and_cf_challenge_roundtrip_equivalent(self) -> None:
        # C01/D03: missing ipv4 + HTTP 407 (warn, no confirmed fail) -> identical UNKNOWN
        probe_api = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        probe_web = {"id": "openai_web", "name": "ChatGPT Web", "url": "https://chatgpt.com/", "kind": "web"}
        r_api = ipc.evaluate_service_probe(probe_api, ipc.HttpResponse(ok=True, status=407, latency_ms=50))
        r_web = ipc.evaluate_service_probe(probe_web, ipc.HttpResponse(ok=True, status=407, latency_ms=50))
        egress = ipc._derive_missing_ipv4_egress_check([r_api, r_web], ("codex",))
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

        # C02: API CF challenge keeps penalty=10 (not inflated to 12 by critical=True)
        from ip_purity_check.scoring import score_services
        r_cf = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=True, status=403, headers={"cf-mitigated": "challenge"}, latency_ms=120),
        )
        self.assertEqual(r_cf.penalty, 10)
        self.assertTrue(r_cf.critical)
        dim = score_services({"openai_api": r_cf}, target_services=("codex",))
        self.assertEqual(dim.score, 90)

    def test_c03_missing_egress_check_restricted_country_cannot_pass(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "192.0.2.1",
            "country": "CN",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }
        report = ipc.recompute_report_from_dict(payload, target_services=("codex",))
        self.assertNotEqual(report.verdict, "PASS")
        self.assertIn("COUNTRY_UNVERIFIED_HTTP", report.reason_codes)

    def test_c04_https_connect_407_classified_as_proxy_auth_required(self) -> None:
        err = "curl: (56) CONNECT tunnel failed, response 407"
        self.assertEqual(ipc.classify_transport_error(err, status=0, curl_rc=56), "PROXY_AUTH_REQUIRED")
        probe = {"id": "claude_api", "name": "Claude API", "url": "https://api.anthropic.com", "kind": "api"}
        chk = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=False, status=0, error=err, error_type="PROXY_AUTH_REQUIRED"))
        self.assertEqual(chk.status, "warn")
        self.assertEqual(chk.reason_code, "PROXY_AUTH_REQUIRED")

    def test_c05_safari_timeout_and_cancel_not_access_denied(self) -> None:
        base = {
            "schema_version": 2,
            "ipv4": "203.0.113.10",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
            ],
            "services": [{"id": "claude", "target": True}],
        }
        # Timeout -> WEB_TIMEOUT, penalty=6 (not 10 / WEB_ACCESS_DENIED)
        p_timeout = dict(base, checks=base["checks"] + [
            {"id": "claude_web_safari", "name": "Safari", "status": "fail", "summary": "timeout", "penalty": 6, "reason_code": "WEB_TIMEOUT", "layer": "L1", "client_mode": "webkit"},
        ])
        r_timeout = ipc.recompute_report_from_dict(p_timeout)
        self.assertEqual(r_timeout.dimensions["services"].score, 94)
        self.assertIn("WEB_TIMEOUT", r_timeout.reason_codes)
        self.assertNotIn("WEB_ACCESS_DENIED", r_timeout.reason_codes)

        # Cancelled -> ignored, score=100, verdict=PASS
        p_cancel = dict(base, checks=base["checks"] + [
            {"id": "claude_web_safari", "name": "Safari", "status": "warn", "summary": "cancelled", "penalty": 0, "reason_code": "PROBE_CANCELLED", "layer": "detector", "client_mode": "webkit"},
        ])
        r_cancel = ipc.recompute_report_from_dict(p_cancel)
        self.assertEqual(r_cancel.dimensions["services"].score, 100)
        self.assertEqual(r_cancel.verdict, "PASS")

    def test_c07_invalid_upstream_country_normalized_to_empty(self) -> None:
        from ip_purity_check.evidence import merge_ipv4_observation, normalize_country_code
        self.assertEqual(normalize_country_code("INVALID"), "")
        self.assertEqual(normalize_country_code("us"), "US")
        info = {"ip": "", "country": "", "region": "", "city": "", "isp": "", "org": "", "asn": "", "timezone": "", "hosting": None, "proxy": None, "mobile": None, "country_trusted": False}
        merge_ipv4_observation(info, "test", {"ip": "192.0.2.1", "country": "INVALID"}, [])
        self.assertEqual(info["country"], "")
        report = ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": info["ip"], "country": info["country"], "checks": []})
        self.assertEqual(report.verdict, "UNKNOWN")


class TestAuditRound4Regressions(unittest.TestCase):
    def test_d01_restricted_country_cannot_bypass_via_skip_or_pass_egress(self) -> None:
        base_checks = [
            {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
            {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
        ]
        for bad_egress in (
            {"id": "egress_ip", "name": "egress", "status": "skip", "summary": "skipped", "layer": "egress"},
            {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "no source", "layer": "egress"},
        ):
            r = ipc.recompute_report_from_dict({
                "schema_version": 2, "ipv4": "192.0.2.1", "country": "CN",
                "ip_type": "isp/residential", "checks": [bad_egress] + base_checks,
            }, target_services=("codex",))
            self.assertNotEqual(r.verdict, "PASS")
            self.assertIn("COUNTRY_UNVERIFIED_HTTP", r.reason_codes)

    def test_d02_missing_egress_stays_unknown_even_with_service_warn(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "203.0.113.10", "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "warn", "reason_code": "SLOW_RESPONSE", "penalty": 3, "latency_ms": 3500, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r.verdict, "UNKNOWN")
        self.assertIsNone(r.score)
        self.assertIn("COUNTRY_UNKNOWN", r.reason_codes)

    def test_d03_empty_report_is_unknown_not_fail(self) -> None:
        r = ipc.recompute_report_from_dict({"checks": []})
        self.assertEqual(r.verdict, "UNKNOWN")
        self.assertIsNone(r.score)
        egress = next(c for c in r.checks if c.id == "egress_ip")
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

    def test_d04_cancelled_safari_is_neutral_for_missing_ipv4_egress(self) -> None:
        base_checks = [
            {"id": "claude_api", "name": "Claude API", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
            {"id": "claude_web", "name": "Claude Web", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
        ]
        r_base = ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": "", "country": "", "checks": base_checks}, target_services=("claude",))
        r_cancel = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "",
            "checks": base_checks + [
                {"id": "claude_web_safari", "name": "Safari", "status": "warn", "summary": "cancelled", "penalty": 0, "reason_code": "PROBE_CANCELLED", "layer": "detector", "client_mode": "webkit"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r_base.verdict, r_cancel.verdict)

    def test_d05_non_target_critical_flag_preserved_across_recompute(self) -> None:
        probe_claude = {"id": "claude_api", "name": "Claude API", "url": "https://api.anthropic.com", "kind": "api"}
        r_claude_403 = ipc.evaluate_service_probe(probe_claude, ipc.HttpResponse(ok=True, status=403, latency_ms=100))
        self.assertTrue(r_claude_403.critical)
        report = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "claude_api", "name": "Claude API", "status": "fail", "critical": True, "penalty": 12, "reason_code": "API_ACCESS_DENIED", "latency_ms": 100, "layer": "L2"},
            ],
        }, target_services=("codex",))
        self.assertEqual(report.verdict, "PASS")
        self.assertEqual(report.score, 100)
        claude_chk = next(c for c in report.checks if c.id == "claude_api")
        self.assertTrue(claude_chk.critical)

    def test_d06_d08_safari_layer_preserved_and_supplemental_ignored(self) -> None:
        from ip_purity_check.policy import assess_services
        base = {
            "egress_ip": ipc.CheckResult("egress", "pass", "US", id="egress_ip", layer="egress"),
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=100, layer="L1"),
            "claude_web": ipc.CheckResult("Claude Web", "pass", "ok", id="claude_web", latency_ms=100, layer="L1"),
            "claude_web_safari": ipc.CheckResult("Safari", "fail", "timeout", penalty=6, id="claude_web_safari", reason_code="WEB_TIMEOUT", layer="L1"),
        }
        svcs = {s.id: s for s in assess_services(base, target_services=("claude",))}
        self.assertEqual(svcs["claude"].layer, "L1")
        self.assertIn("网络异常", svcs["claude"].detail)

        # supplemental (different proxy path) must NOT affect Claude card or verdict
        supp = dict(base, claude_web_safari=ipc.CheckResult("Safari", "fail", "blocked", penalty=0, id="claude_web_safari", reason_code="WEB_ACCESS_DENIED", layer="supplemental"))
        svcs_supp = {s.id: s for s in assess_services(supp, target_services=("claude",))}
        self.assertEqual(svcs_supp["claude"].status, "pass")


class TestAuditRound5Regressions(unittest.TestCase):
    def test_e01_restricted_country_fail_without_reason_cannot_pass(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "CN",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "fail", "summary": "bad", "layer": "egress"},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("claude",))
        self.assertNotEqual(r.verdict, "PASS")
        self.assertIn("COUNTRY_UNVERIFIED_HTTP", r.reason_codes)

    def test_e02_supplemental_safari_completely_neutral(self) -> None:
        base_checks = [
            {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
            {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
            {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
            {"id": "claude_api", "name": "Claude API", "status": "pass", "latency_ms": 100, "layer": "L1"},
            {"id": "claude_web", "name": "Claude Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
        ]
        r_base = ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "isp/residential", "checks": base_checks}, target_services=("claude",))
        for extra in (
            {"id": "claude_web_safari", "name": "Safari", "status": "fail", "summary": "blocked", "penalty": 0, "reason_code": "WEB_ACCESS_DENIED", "layer": "supplemental", "client_mode": "webkit"},
            {"id": "claude_web_safari", "name": "Safari", "status": "warn", "summary": "challenge", "penalty": 0, "reason_code": "WEB_CHALLENGE", "layer": "supplemental", "client_mode": "webkit"},
        ):
            r_supp = ipc.recompute_report_from_dict({"schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "isp/residential", "checks": base_checks + [extra]}, target_services=("claude",))
            self.assertEqual(r_supp.verdict, r_base.verdict)
            self.assertEqual(r_supp.score, r_base.score)
            self.assertEqual(r_supp.dimensions["services"].score, r_base.dimensions["services"].score)
            self.assertEqual(r_supp.reason_codes, r_base.reason_codes)

        # Missing IPv4 + 407 + supplemental Safari fail -> still UNKNOWN
        r_407 = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "",
            "checks": [
                {"id": "claude_api", "name": "Claude API", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
                {"id": "claude_web_safari", "name": "Safari", "status": "fail", "reason_code": "WEB_TIMEOUT", "penalty": 0, "layer": "supplemental", "client_mode": "webkit"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r_407.verdict, "UNKNOWN")

    def test_e03_missing_egress_coverage_and_low_score_stays_unknown(self) -> None:
        # 使用四目标服务构造真实 < 55 的低分场景，验证 UNKNOWN 优先级高于低分 FAIL
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "proxy/vpn",
            "checks": [
                {"id": "ip_type", "name": "type", "status": "warn", "penalty": 12, "reason_code": "PROXY_TAGGED", "layer": "reputation"},
                {"id": "ipqs", "name": "IPQS", "status": "fail", "penalty": 25, "reason_code": "REPUTATION_HIGH_RISK", "layer": "reputation"},
                {"id": "openai_api", "name": "OpenAI API", "status": "warn", "penalty": 6, "reason_code": "PROXY_AUTH_REQUIRED", "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "fail", "penalty": 12, "reason_code": "WEB_ACCESS_DENIED", "layer": "L2"},
                {"id": "claude_api", "name": "Claude API", "status": "warn", "penalty": 6, "reason_code": "PROXY_AUTH_REQUIRED", "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "fail", "penalty": 12, "reason_code": "WEB_ACCESS_DENIED", "layer": "L2"},
                {"id": "google_gemini_api", "name": "Gemini API", "status": "warn", "penalty": 6, "reason_code": "PROXY_AUTH_REQUIRED", "layer": "L1"},
                {"id": "google_oauth", "name": "Google OAuth", "status": "fail", "penalty": 12, "reason_code": "WEB_ACCESS_DENIED", "layer": "L2"},
                {"id": "antigravity_api", "name": "Antigravity API", "status": "warn", "penalty": 6, "reason_code": "PROXY_AUTH_REQUIRED", "layer": "L1"},
                {"id": "antigravity_daily", "name": "Antigravity Daily", "status": "fail", "penalty": 12, "reason_code": "WEB_ACCESS_DENIED", "layer": "L2"},
            ],
        })
        self.assertEqual(r.verdict, "UNKNOWN")
        self.assertIsNone(r.score)
        self.assertLess(r.coverage.core_passed, r.coverage.core_total)

    def test_e04_web_403_alone_not_egress_disconnect(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "",
            "checks": [
                {"id": "claude_api", "name": "Claude API", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "fail", "reason_code": "WEB_ACCESS_DENIED", "penalty": 12, "layer": "L2"},
            ],
        }, target_services=("claude",))
        egress = next(c for c in r.checks if c.id == "egress_ip")
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

    def test_e05_reputation_fail_without_reason_code_still_warns(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                {"id": "abuseipdb", "name": "Abuse", "status": "fail", "penalty": 25, "layer": "reputation"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("REPUTATION_HIGH_RISK", r.reason_codes)


class TestAuditRound6Regressions(unittest.TestCase):
    def test_f01_mixed_http_403_and_safari_timeout_not_egress_disconnect(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "",
            "checks": [
                {"id": "claude_api", "name": "Claude API", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "fail", "reason_code": "WEB_ACCESS_DENIED", "penalty": 12, "layer": "L2"},
                {"id": "claude_web_safari", "name": "Safari", "status": "fail", "reason_code": "WEB_TIMEOUT", "penalty": 6, "layer": "L1", "client_mode": "webkit"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r.verdict, "UNKNOWN")
        egress = next(c for c in r.checks if c.id == "egress_ip")
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

    def test_f01_redirect_limit_probe_error_not_egress_disconnect(self) -> None:
        probe_web = {"id": "claude_web", "name": "Claude Web", "url": "https://claude.ai/", "kind": "web"}
        r_api = ipc.CheckResult("Claude API", "warn", "407", penalty=6, id="claude_api", reason_code="PROXY_AUTH_REQUIRED", layer="L1")
        r_web = ipc.evaluate_service_probe(probe_web, ipc.HttpResponse(ok=False, status=302, error="curl exit 47", error_type="PROBE_ERROR"))
        egress = ipc._derive_missing_ipv4_egress_check([r_api, r_web], ("claude",))
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

    def test_f02_contradictory_egress_records_normalized(self) -> None:
        # CN + supplemental COUNTRY_UNVERIFIED_HTTP without penalty -> still WARN (-15)
        r_cn = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "CN", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "reason_code": "COUNTRY_UNVERIFIED_HTTP", "layer": "supplemental", "penalty": 0},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r_cn.verdict, "WARN")
        self.assertEqual(r_cn.dimensions["consistency"].score, 85)

        # US + valid IPv4 + IPV4_UNAVAILABLE -> UNKNOWN
        r_us = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "fail", "reason_code": "IPV4_UNAVAILABLE", "layer": "egress"},
                {"id": "claude_api", "name": "Claude API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r_us.verdict, "UNKNOWN")
        self.assertIsNone(r_us.score)

    def test_f03_ipv6_country_mismatch_recomputed_even_if_stale_pass(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US",
            "ipv6": "2001:db8::1", "ipv6_country": "CA",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "stale pass", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r.verdict, "WARN")
        self.assertEqual(r.dimensions["consistency"].score, 85)
        self.assertIn("IPV6_COUNTRY_MISMATCH", r.reason_codes)

        # IPv6 present with empty country -> unverified (not pass)
        r_unk = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US",
            "ipv6": "2001:db8::1", "ipv6_country": "",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "stale pass", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertFalse(r_unk.coverage.ipv6_verified)
        self.assertIn("IPV6_UNVERIFIED", r_unk.reason_codes)

    def test_f04_cancelled_or_supplemental_api_ignored_consistently(self) -> None:
        for reason, layer in (("PROBE_CANCELLED", "detector"), ("", "supplemental")):
            r = ipc.recompute_report_from_dict({
                "schema_version": 2, "ipv4": "203.0.113.10", "country": "US", "ip_type": "isp/residential",
                "checks": [
                    {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                    {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                    {"id": "ipv6_leak", "name": "v6", "status": "pass", "summary": "ok", "layer": "egress"},
                    {"id": "claude_api", "name": "Claude API", "status": "fail", "critical": True, "penalty": 12, "reason_code": reason, "layer": layer},
                    {"id": "claude_web", "name": "Claude Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
                ],
            }, target_services=("claude",))
            self.assertEqual(r.verdict, "UNKNOWN")
            self.assertIsNone(r.score)


class TestAuditRound7Regressions(unittest.TestCase):
    def test_g01_http_200_body_timeout_and_l2_safari_block_not_disconnect(self) -> None:
        probe_web = {"id": "claude_web", "name": "Claude Web", "url": "https://claude.ai/", "kind": "web"}
        r_body_timeout = ipc.evaluate_service_probe(
            probe_web,
            ipc.HttpResponse(ok=False, status=200, error="curl exit 28", error_type="CONNECT_TIMEOUT", latency_ms=8000),
        )
        self.assertEqual(r_body_timeout.status, "warn")
        self.assertEqual(r_body_timeout.reason_code, "PROBE_ERROR")

        r_api = ipc.CheckResult("Claude API", "warn", "407", penalty=6, id="claude_api", reason_code="PROXY_AUTH_REQUIRED", layer="L1")
        egress = ipc._derive_missing_ipv4_egress_check([r_api, r_body_timeout], ("claude",))
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)

        # Safari L2 fail without reason_code + Web timeout -> still UNKNOWN
        r_recomp = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "",
            "checks": [
                {"id": "claude_api", "name": "Claude API", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED", "penalty": 6, "layer": "L1"},
                {"id": "claude_web", "name": "Claude Web", "status": "fail", "reason_code": "WEB_TIMEOUT", "penalty": 6, "layer": "L1"},
                {"id": "claude_web_safari", "name": "Safari", "status": "fail", "summary": "blocked", "penalty": 12, "layer": "L2", "client_mode": "webkit"},
            ],
        }, target_services=("claude",))
        self.assertEqual(r_recomp.verdict, "UNKNOWN")
        self.assertFalse(next(c for c in r_recomp.checks if c.id == "egress_ip").critical)

    def test_g02_unlisted_country_and_reasonless_fail_and_preserve_summary(self) -> None:
        # IN (unlisted) with stale pass -> WARN, -6, COUNTRY_UNLISTED
        r_in = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "IN", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "stale pass", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_in.verdict, "WARN")
        self.assertIn("COUNTRY_UNLISTED", r_in.reason_codes)
        self.assertEqual(r_in.dimensions["consistency"].score, 94)

        # US with reasonless fail -> UNKNOWN
        r_us = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "fail", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_us.verdict, "UNKNOWN")
        self.assertIsNone(r_us.score)

        # CN valid COUNTRY_UNVERIFIED_HTTP preserves original summary
        orig_summary = "192.0.2.1 (CN) — 仅明文 HTTP 源报告受限地区（未单独判 FAIL）"
        r_cn = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "CN", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "summary": orig_summary, "reason_code": "COUNTRY_UNVERIFIED_HTTP", "penalty": 15, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(next(c for c in r_cn.checks if c.id == "egress_ip").summary, orig_summary)

    def test_g03_invalid_ipv6_country_normalized_to_unverified(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US",
            "ipv6": "2001:db8::1", "ipv6_country": "INVALID",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r.ipv6_country, "")
        self.assertFalse(r.coverage.ipv6_verified)
        self.assertIn("IPV6_UNVERIFIED", r.reason_codes)
        self.assertNotIn("IPV6_COUNTRY_MISMATCH", r.reason_codes)

    def test_g04_cancelled_web_does_not_mask_safari_and_invalid_rep_ignored(self) -> None:
        from ip_purity_check.scoring import score_reputation, score_services
        # Cancelled claude_web must NOT mask valid Safari fail
        dim_svc = score_services({
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=100, layer="L1"),
            "claude_web": ipc.CheckResult("Claude Web", "warn", "cancelled", id="claude_web", reason_code="PROBE_CANCELLED", layer="detector"),
            "claude_web_safari": ipc.CheckResult("Safari", "fail", "blocked", penalty=10, id="claude_web_safari", reason_code="WEB_ACCESS_DENIED", layer="L2"),
        }, target_services=("claude",))
        self.assertEqual(dim_svc.score, 90)

        # Supplemental / cancelled reputation checks must NOT affect reputation score
        dim_rep, mode, cov = score_reputation("isp/residential", {
            "ipqs": ipc.CheckResult("IPQS", "fail", "high", penalty=25, id="ipqs", layer="supplemental"),
            "abuseipdb": ipc.CheckResult("Abuse", "fail", "cancelled", penalty=25, id="abuseipdb", reason_code="PROBE_CANCELLED", layer="detector"),
        })
        self.assertEqual(mode, "basic")
        self.assertEqual(dim_rep.score, 100)
        self.assertEqual(cov.reputation_configured, 0)
        self.assertNotIn("REPUTATION_HIGH_RISK", dim_rep.reason_codes)


class TestAuditRound8Regressions(unittest.TestCase):
    def test_h01_l01_body_timeout_preserves_block_and_400_unsupported_country(self) -> None:
        probe_api = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        for st in (403, 451):
            r = ipc.evaluate_service_probe(
                probe_api,
                ipc.HttpResponse(ok=False, status=st, error="curl exit 28", error_type="CONNECT_TIMEOUT", latency_ms=8000),
            )
            self.assertEqual(r.status, "fail")
            self.assertTrue(r.critical)
            self.assertEqual(r.reason_code, "API_ACCESS_DENIED")

        r_429 = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=False, status=429, error="curl exit 28", error_type="CONNECT_TIMEOUT", latency_ms=8000),
        )
        self.assertEqual(r_429.reason_code, "SERVICE_RATE_LIMITED")

        # L01: HTTP 400 with unsupported_country body -> FAIL
        r_400_geo = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=True, status=400, body='{"error":{"code":"unsupported_country"}}', latency_ms=100),
        )
        self.assertEqual(r_400_geo.status, "fail")
        self.assertTrue(r_400_geo.critical)
        self.assertEqual(r_400_geo.reason_code, "API_ACCESS_DENIED")

    def test_h04_l02_connection_reset_not_valid_latency_and_layer_preserved(self) -> None:
        from ip_purity_check.policy import assess_services
        from ip_purity_check.scoring import score_network

        self.assertEqual(ipc.classify_transport_error("Recv failure: Connection reset by peer", curl_rc=56), "CONNECTION_RESET")
        probe_api = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_reset = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=False, status=0, error="Connection reset by peer", error_type="CONNECTION_RESET", latency_ms=120),
        )
        dim_net = score_network({"openai_api": r_reset}, target_services=("codex",))
        self.assertEqual(dim_net.score, 0)
        self.assertIn("CONNECTION_RESET", dim_net.reason_codes)

        # L02: service assessment preserves L1 layer for transport failures
        svcs = {s.id: s for s in assess_services({"openai_api": r_reset}, target_services=("codex",))}
        self.assertEqual(svcs["codex"].layer, "L1")
        self.assertEqual(svcs["codex"].detail, "网络异常")

    def test_h05_recompute_redacts_proxy_credentials(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2,
            "proxy_used": "http://alice:supersecret@127.0.0.1:7890",
            "checks": [],
        })
        self.assertNotIn("supersecret", r.proxy_used)
        self.assertNotIn("alice", r.proxy_used)
        self.assertIn("***@", r.proxy_used)

    def test_h06_unlisted_country_penalty_forced_and_us_contradiction_unknown(self) -> None:
        r_in = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "IN", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "reason_code": "COUNTRY_UNLISTED", "penalty": 100, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_in.dimensions["consistency"].score, 94)

        r_us = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "reason_code": "COUNTRY_UNVERIFIED_HTTP", "penalty": 15, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_us.verdict, "UNKNOWN")
        self.assertIsNone(r_us.score)

    def test_h07_supplemental_ipv6_leak_ignored_in_consistency(self) -> None:
        from ip_purity_check.scoring import score_consistency
        v6_supp = ipc.CheckResult(
            "IPv6 泄漏检测", "warn", "mismatch", penalty=15,
            id="ipv6_leak", reason_code="IPV6_COUNTRY_MISMATCH", layer="supplemental",
        )
        dim, verified = score_consistency("192.0.2.1", "US", [], v6_supp)
        self.assertFalse(verified)
        self.assertEqual(dim.score, 100)
        self.assertNotIn("IPV6_COUNTRY_MISMATCH", dim.reason_codes)


class TestAuditRound9Regressions(unittest.TestCase):
    @patch("ip_purity_check.cli.subprocess.run")
    def test_i02_curl_preserves_headers_and_body_on_nonzero_exit(self, mock_run) -> None:
        mock_run.return_value = type("CP", (), {
            "returncode": 56,
            "stdout": "HTTP/2 429\r\nretry-after: 30\r\n\r\nrate limited\n__CURL_META__:429:0.150",
            "stderr": "curl: (56) Recv failure: Connection reset by peer",
        })()
        resp = ipc._http_via_curl("https://api.openai.com/v1/models", "", True, 5.0, include_headers=True)
        self.assertFalse(resp.ok)
        self.assertEqual(resp.status, 429)
        self.assertEqual(resp.headers.get("retry-after"), "30")
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        chk = ipc.evaluate_service_probe(probe, resp)
        self.assertEqual(chk.status, "warn")
        self.assertEqual(chk.reason_code, "SERVICE_RATE_LIMITED")

    def test_i02_unsupported_country_on_401_and_400_body_timeout(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_401 = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=True, status=401, body='{"error":{"code":"unsupported_country"}}', latency_ms=100),
        )
        self.assertEqual(r_401.status, "fail")
        self.assertEqual(r_401.reason_code, "API_ACCESS_DENIED")

        r_400_to = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=False, status=400, body='{"error":{"code":"unsupported_country"}}', error="timeout", error_type="CONNECT_TIMEOUT"),
        )
        self.assertEqual(r_400_to.status, "fail")
        self.assertEqual(r_400_to.reason_code, "API_ACCESS_DENIED")

    def test_i03_recompute_is_idempotent_for_unlisted_and_preferred_country(self) -> None:
        initial = {
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "IN", "ip_type": "isp/residential",
            "checks": [
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }
        r1 = ipc.recompute_report_from_dict(initial, target_services=("codex",))
        r2 = ipc.recompute_report_from_dict(ipc.asdict(r1), target_services=("codex",))
        self.assertEqual(r1.verdict, "UNKNOWN")
        self.assertEqual(r2.verdict, r1.verdict)
        self.assertEqual(r2.score, r1.score)
        self.assertEqual(r2.reason_codes, r1.reason_codes)

        # US + stale COUNTRY_UNLISTED penalty=100 -> normalized to UNKNOWN (not 0 consistency)
        r_us = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "reason_code": "COUNTRY_UNLISTED", "penalty": 100, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_us.verdict, "UNKNOWN")
        self.assertIsNone(r_us.score)

    def test_i04_redacts_schemeless_proxy_credentials(self) -> None:
        self.assertEqual(ipc._redact_proxy_url("user:secret@host:8080"), "***@host:8080")
        self.assertEqual(ipc._redact_proxy_url("http://user:secret@host:8080"), "http://***@host:8080")

    def test_i07_connection_reset_safari_and_aux_layer(self) -> None:
        from ip_purity_check.policy import assess_services
        from ip_purity_check.scoring import score_services

        svcs = {s.id: s for s in assess_services({
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=100, layer="L1"),
            "claude_web": ipc.CheckResult("Claude Web", "pass", "ok", id="claude_web", latency_ms=100, layer="L1"),
            "claude_web_safari": ipc.CheckResult("Safari", "fail", "reset", penalty=0, id="claude_web_safari", reason_code="CONNECTION_RESET", layer="L1"),
        }, target_services=("claude",))}
        self.assertEqual(svcs["claude"].layer, "L1")
        self.assertEqual(svcs["claude"].detail, "Safari 网络异常")

        dim = score_services({
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=100, layer="L1"),
            "claude_web_safari": ipc.CheckResult("Safari", "fail", "reset", penalty=0, id="claude_web_safari", reason_code="CONNECTION_RESET", layer="L1"),
        }, target_services=("claude",))
        self.assertEqual(dim.score, 94)

        # Aux endpoint transport failure keeps L1
        svcs_aux = {s.id: s for s in assess_services({
            "openai_api": ipc.CheckResult("OpenAI API", "pass", "ok", id="openai_api", latency_ms=100, layer="L1"),
            "openai_web": ipc.CheckResult("ChatGPT Web", "fail", "timeout", id="openai_web", reason_code="WEB_TIMEOUT", layer="L1"),
        }, target_services=("codex",))}
        self.assertEqual(svcs_aux["codex"].layer, "L1")
        self.assertIn("网络异常", svcs_aux["codex"].detail)

    def test_i08_safari_network_offline_not_reachable(self) -> None:
        r_api = ipc.CheckResult("Claude API", "warn", "407", penalty=6, id="claude_api", reason_code="PROXY_AUTH_REQUIRED", layer="L1")
        r_web = ipc.CheckResult("Claude Web", "warn", "407", penalty=6, id="claude_web", reason_code="PROXY_AUTH_REQUIRED", layer="L1")
        r_off = ipc.CheckResult("Safari", "warn", "offline", penalty=0, id="claude_web_safari", reason_code="NETWORK_OFFLINE", layer="detector")
        egress = ipc._derive_missing_ipv4_egress_check([r_api, r_web, r_off], ("claude",))
        self.assertEqual(egress.status, "unknown")
        self.assertFalse(egress.critical)


class TestAuditRound10Regressions(unittest.TestCase):
    def test_j01_structured_unsupported_country_avoids_false_positive_and_truncation(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        # Boolean false must NOT be treated as region block
        r_false = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=True, status=200, body='{"unsupported_country": false}', latency_ms=100),
        )
        self.assertEqual(r_false.status, "pass")

        # Message longer than 3000 chars with error.code == unsupported_country MUST be detected
        long_msg = "x" * 4000
        body = json.dumps({"error": {"message": long_msg, "code": "unsupported_country"}})
        r_long = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=True, status=401, body=body, latency_ms=100),
        )
        self.assertEqual(r_long.status, "fail")
        self.assertEqual(r_long.reason_code, "API_ACCESS_DENIED")

    def test_j02_partial_transfer_429_and_503_keep_http_semantics(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_429 = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(ok=False, status=429, error="curl exit 18", error_type="PROBE_ERROR", latency_ms=200),
        )
        self.assertEqual(r_429.status, "warn")
        self.assertEqual(r_429.reason_code, "SERVICE_RATE_LIMITED")

        for err_type in ("CONNECTION_RESET", "CONNECT_TIMEOUT", "PROBE_ERROR"):
            r_503 = ipc.evaluate_service_probe(
                probe,
                ipc.HttpResponse(ok=False, status=503, error="interrupted", error_type=err_type, latency_ms=200),
            )
            self.assertEqual(r_503.status, "warn")
            self.assertEqual(r_503.reason_code, "SERVICE_UNAVAILABLE")

    def test_j03_invalid_unlisted_egress_and_stale_restricted_without_ipv4(self) -> None:
        for bad_egress in (
            {"id": "egress_ip", "name": "egress", "status": "skip", "layer": "egress"},
            {"id": "egress_ip", "name": "egress", "status": "unknown", "layer": "egress"},
        ):
            r = ipc.recompute_report_from_dict({
                "schema_version": 2, "ipv4": "192.0.2.1", "country": "IN", "ip_type": "isp/residential",
                "checks": [
                    bad_egress,
                    {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                    {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
                ],
            }, target_services=("codex",))
            self.assertEqual(r.verdict, "UNKNOWN")
            self.assertIsNone(r.score)

        # Missing IPv4 + stale COUNTRY_RESTRICTED + reachable services -> must NOT FAIL
        r_missing = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "", "country": "US",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "fail", "critical": True, "reason_code": "COUNTRY_RESTRICTED", "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertEqual(r_missing.verdict, "UNKNOWN")
        self.assertFalse(next(c for c in r_missing.checks if c.id == "egress_ip").critical)

    def test_j04_redacts_proxy_with_unescaped_hash(self) -> None:
        self.assertEqual(ipc._redact_proxy_url("http://user:p#ss@host:8080"), "***")


class TestAuditRound11Regressions(unittest.TestCase):
    def test_k01_deeply_nested_json_does_not_crash_cli(self) -> None:
        deep = "[" * 1500 + "0" + "]" * 1500
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        chk = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=401, body=deep, latency_ms=100))
        self.assertEqual(chk.status, "pass")

    def test_k02_error_string_phrase_and_error_list_detected(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        for body in (
            '{"error":"This service is not available in your country"}',
            '{"error":[{"code":"unsupported_country"}]}',
        ):
            chk = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=True, status=401, body=body, latency_ms=100))
            self.assertEqual(chk.status, "fail")
            self.assertEqual(chk.reason_code, "API_ACCESS_DENIED")

    @patch("ip_purity_check.cli.check_ipqs")
    @patch("ip_purity_check.cli.check_scamalytics")
    @patch("ip_purity_check.cli.check_abuseipdb")
    @patch("ip_purity_check.cli.fetch_ipv6_info")
    @patch("ip_purity_check.cli.fetch_ipv4_info")
    @patch("ip_purity_check.cli.http_get")
    def test_k03_missing_country_matches_live_and_recompute_coverage(
        self, mock_http, mock_v4, mock_v6, mock_abuse, mock_scam, mock_ipqs,
    ) -> None:
        mock_v4.return_value = {
            "ip": "203.0.113.10", "country": "", "region": "", "city": "",
            "org": "Example", "isp": "Example", "asn": "", "timezone": "",
            "hosting": False, "proxy": False, "mobile": False,
            "country_trusted": False, "errors": [], "conflicts": [],
        }
        mock_v6.return_value = ("", "")
        mock_abuse.return_value = ipc.CheckResult("Abuse", "skip", "skip", id="abuseipdb")
        mock_scam.return_value = ipc.CheckResult("Scam", "skip", "skip", id="scamalytics")
        mock_ipqs.return_value = ipc.CheckResult("IPQS", "skip", "skip", id="ipqs")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=100)
        live = ipc.run_all_checks("none", "system/TUN", False, 5.0, target_services=("codex",))
        recomp = ipc.recompute_report_from_dict(ipc.asdict(live), target_services=("codex",))
        self.assertEqual(live.coverage.core_passed, recomp.coverage.core_passed)
        self.assertEqual(live.coverage.core_total, recomp.coverage.core_total)
        live_eg = next(c for c in live.checks if c.id == "egress_ip")
        recomp_eg = next(c for c in recomp.checks if c.id == "egress_ip")
        self.assertEqual(live_eg.status, "unknown")
        self.assertEqual(live_eg.penalty, 0)
        self.assertEqual(live_eg.status, recomp_eg.status)

    def test_k03_us_stale_unlisted_idempotent_summary(self) -> None:
        r1 = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "warn", "reason_code": "COUNTRY_UNLISTED", "penalty": 6, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        r2 = ipc.recompute_report_from_dict(ipc.asdict(r1), target_services=("codex",))
        self.assertEqual(next(c for c in r1.checks if c.id == "egress_ip").summary, next(c for c in r2.checks if c.id == "egress_ip").summary)

    def test_k04_redacts_multi_special_char_proxy_credentials(self) -> None:
        for bad in (
            "http://user:p@s#s@host:8080",
            "http://user:p@s?s@host:8080",
            "http://user:p@s/s@host:8080",
        ):
            out = ipc._redact_proxy_url(bad)
            self.assertEqual(out, "***")
            self.assertNotIn("user", out)


class TestAuditRound12Regressions(unittest.TestCase):
    def evaluate(self, payload):
        return ipc.evaluate_service_probe(
            {"id": "openai_api", "kind": "api", "name": "OpenAI API"},
            ipc.HttpResponse(ok=True, status=401, body=json.dumps(payload), latency_ms=120),
        )

    def test_country_error_precedes_large_metadata_in_either_order(self):
        meta = [{}] * 1024
        for error in ({"code": "unsupported_country"}, ["unsupported_country"],
                      [["This service is not available in your country"]]):
            for payload in ({"error": error, "meta": meta}, {"meta": meta, "error": error}):
                result = self.evaluate(payload)
                self.assertEqual((result.status, result.reason_code), ("fail", "API_ACCESS_DENIED"))
        self.assertEqual(self.evaluate({"meta": ["unsupported_country"]}).status, "pass")

    def test_deep_metadata_preserves_explicit_country_code(self):
        deep = "[" * 1500 + "0" + "]" * 1500
        error = '"error":{"code":"unsupported_country"}'
        for fields in (error + ',"meta":' + deep, '"meta":' + deep + ',' + error):
            response = ipc.HttpResponse(ok=True, status=401, body="{" + fields + "}")
            self.assertIs(ipc._has_unsupported_country(response), True)

    def test_incomplete_country_search_is_not_a_pass(self):
        deep = {"code": "unsupported_country"}
        for _ in range(18):
            deep = {"nested": deep}
        for payload in ({"meta": [{}] * 1024}, deep):
            result = self.evaluate(payload)
            self.assertEqual((result.status, result.reason_code), ("unknown", "PROBE_ERROR"))
        self.assertEqual(self.evaluate({"meta": [{}] * 1022}).status, "pass")

    def test_missing_egress_is_stable_on_recompute(self):
        for country in ("US", "IN", "", "CN"):
            with self.subTest(country=country):
                first = ipc.recompute_report_from_dict({
                    "ipv4": "192.0.2.1", "country": country,
                    "checks": [{"id": endpoint, "status": "pass", "latency_ms": 120}
                               for endpoint in ("openai_api", "openai_web")],
                }, ("codex",))
                self.assertEqual(first, ipc.recompute_report_from_dict(asdict(first)))


class TestAuditRound13Regressions(unittest.TestCase):
    def test_web_region_denial_survives_transfer_interruption(self):
        for probe in ipc.SERVICE_PROBES:
            if probe["kind"] != "web":
                continue
            for ok in (True, False):
                with self.subTest(endpoint=probe["id"], ok=ok):
                    response = ipc.HttpResponse(
                        ok=ok, status=200, latency_ms=120, error="" if ok else "curl exit 18",
                        body='{"error":{"code":"unsupported_country"}}',
                    )
                    check = ipc.evaluate_service_probe(probe, response)
                    self.assertEqual((check.status, check.reason_code, check.layer),
                                     ("fail", "WEB_ACCESS_DENIED", "L2"))
                    self.assertFalse(check.critical)
                    response.body = '<html><script>const label = "unsupported_country"</script></html>'
                    ordinary = ipc.evaluate_service_probe(probe, response)
                    self.assertEqual(ordinary.status, "pass" if ok else "warn")

    def test_web_distinguishes_error_payloads_from_translations(self):
        probe = {"kind": "web", "name": "ChatGPT Web", "id": "openai_web"}
        for body, ok, expected in (
            ('{"translations":{"message":"not available in your country"}}', True, "pass"),
            ('{"translations":{"error":"unsupported_country"}}', True, "pass"),
            ('{"errors":[{"code":"unsupported_country"}]}', True, "fail"),
            ('{"unsupported_country":false', False, "warn"),
            ('{"error":["unsupported_country"', False, "fail"),
            ('{"error":{"code":"unsupported_country"', False, "fail"),
            ('{"translations":{"message":"not available in your country"', False, "warn"),
        ):
            with self.subTest(body=body):
                result = ipc.evaluate_service_probe(probe, ipc.HttpResponse(ok=ok, status=200, body=body))
                self.assertEqual(result.status, expected)

    def test_supplemental_egress_cannot_cross_fail_threshold(self):
        checks = [{"id": rid, "status": "fail", "reason_code": "REPUTATION_HIGH_RISK", "penalty": 28}
                  for rid in ("ipqs", "abuseipdb")]
        for probe in ipc.SERVICE_PROBES:
            primary = probe["id"] in ipc.TARGET_PRIMARY_API_IDS
            denied = "WEB_ACCESS_DENIED" if probe["kind"] == "web" else "API_ACCESS_DENIED"
            checks.append({"id": probe["id"], "status": "warn" if primary else "fail",
                           "reason_code": "SLOW_RESPONSE" if primary else denied,
                           "penalty": 3 if primary else 12, "latency_ms": 1200})
        payload = {"ipv4": "192.0.2.1", "country": "CN", "ip_type": "proxy/vpn", "checks": checks}
        baseline = ipc.recompute_report_from_dict(payload)
        self.assertEqual((baseline.score, baseline.verdict), (57, "WARN"))
        for reason in ("IP_SOURCE_MISMATCH", "PROBE_CANCELLED"):
            for codes in ([], ["IP_SOURCE_MISMATCH"]):
                extra = {"id": "egress_ip", "layer": "supplemental" if reason == "IP_SOURCE_MISMATCH" else "detector",
                         "status": "warn", "reason_code": reason}
                result = ipc.recompute_report_from_dict(dict(payload, checks=[extra] + checks, reason_codes=codes))
                self.assertEqual(result.dimensions, baseline.dimensions)
                self.assertEqual(result.reason_codes, baseline.reason_codes)
                self.assertEqual((result.score, result.verdict), (57, "WARN"))
                self.assertEqual(result, ipc.recompute_report_from_dict(asdict(result)))

    def test_genuine_egress_conflict_survives_recompute(self):
        for country, reason in (("US", "IP_SOURCE_MISMATCH"), ("IN", "COUNTRY_UNLISTED")):
            payload = {"ipv4": "192.0.2.1", "country": country,
                       "reason_codes": ["IP_SOURCE_MISMATCH"] if country == "IN" else [],
                       "checks": [{"id": "egress_ip", "status": "warn", "layer": "egress",
                                   "reason_code": reason, "penalty": 6 if country == "IN" else 0}]}
            report = ipc.recompute_report_from_dict(payload)
            self.assertIn("IP_SOURCE_MISMATCH", report.dimensions["consistency"].reason_codes)
            self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))

    def test_reversed_service_order_is_stable(self):
        payload = {"ipv4": "192.0.2.1", "country": "US", "checks": [
            {"id": "egress_ip", "status": "pass"},
            {"id": "openai_api", "status": "warn", "reason_code": "SERVICE_RATE_LIMITED", "latency_ms": 100, "penalty": 4},
            {"id": "claude_api", "status": "warn", "reason_code": "SERVICE_UNAVAILABLE", "latency_ms": 120, "penalty": 4},
        ]}
        report = ipc.recompute_report_from_dict(payload, ("claude", "codex"))
        self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))
        self.assertEqual(report, ipc.recompute_report_from_dict(payload, ("codex", "claude")))


class TestAuditRound14Regressions(unittest.TestCase):
    def test_partial_web_denial_is_independent_of_field_order(self):
        probe = {"id": "openai_web", "name": "ChatGPT Web", "kind": "web"}
        for body in (
            '{"error":{"code":"unsupported_country"},"request_id":"123"',
            '{"request_id":"123","error":{"code":"unsupported_country"}',
            '{"error":{"message":"blocked","code":"unsupported_country"',
            '{"error":{"code":"unsupported_country","message":"incomplete',
            '{"request_id":1,"errors":[{"type":"other"},{"code":"unsupported_country"',
            '[{"id":1},{"error":{"code":"unsupported\\u005fcountry"',
        ):
            with self.subTest(body=body):
                response = ipc.HttpResponse(ok=False, status=200, body=body, error="curl exit 18")
                check = ipc.evaluate_service_probe(probe, response)
                self.assertEqual((check.status, check.reason_code), ("fail", "WEB_ACCESS_DENIED"))
                self.assertFalse(check.critical)

    def test_partial_web_denial_requires_a_complete_error_value(self):
        for body in (
            '{"error":{"code":"unsupported_country',
            '{"translations":{"error":{"code":"unsupported_country"}}, "more":',
            '{"request_id":"unsupported_country","detail":',
            '{"message":"ordinary","error":' + '[' * 1500,
            '{"meta":"' + 'x' * 65536 + '","error":"unsupported_country"',
        ):
            self.assertFalse(ipc._partial_web_country_block(body))

    def test_non_target_api_cannot_declare_global_country_restriction(self):
        checks = [{"id": key, "status": "pass", "latency_ms": 120}
                  for key in ("egress_ip", "openai_api", "openai_web")]
        checks.append({"id": "claude_api", "status": "fail", "reason_code": "COUNTRY_RESTRICTED",
                       "layer": "L2", "latency_ms": 120})
        payload = {"ipv4": "192.0.2.1", "country": "US", "checks": checks}
        report = ipc.recompute_report_from_dict(payload, ("codex",))
        self.assertEqual((report.verdict, report.score), ("PASS", 100))
        self.assertNotIn("COUNTRY_RESTRICTED", report.reason_codes)
        self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))
        checks[-1]["reason_code"] = "API_ACCESS_DENIED"
        self.assertEqual(ipc.recompute_report_from_dict(payload, ("claude",)).verdict, "FAIL")

    def test_only_confirmed_egress_can_declare_country_restriction(self):
        for status, reason, layer, expected in (
            ("fail", "COUNTRY_RESTRICTED", "egress", "FAIL"),
            ("warn", "COUNTRY_UNVERIFIED_HTTP", "egress", "WARN"),
            ("fail", "COUNTRY_RESTRICTED", "supplemental", "WARN"),
            ("warn", "PROBE_CANCELLED", "detector", "WARN"),
        ):
            with self.subTest(reason=reason, layer=layer):
                report = ipc.recompute_report_from_dict({
                    "ipv4": "192.0.2.1", "country": "CN", "checks": [
                        {"id": "egress_ip", "status": status, "reason_code": reason, "layer": layer},
                        {"id": "openai_api", "status": "pass", "latency_ms": 120},
                        {"id": "openai_web", "status": "pass", "latency_ms": 120},
                    ],
                }, ("codex",))
                self.assertEqual(report.verdict, expected)
                self.assertEqual("COUNTRY_RESTRICTED" in report.reason_codes, expected == "FAIL")


class TestAuditRound15Regressions(unittest.TestCase):
    def test_api_truncated_json_verdict_and_exit_code(self):
        missing = '{"error":{"code":"invalid_api_key"},"metadata":{"unsupported_country":'
        blocked = '{"metadata":{"unsupported_country":false},"error":{"code":"unsupported_country"}'
        for body, status, reason, verdict, exit_code in (
            (missing, "unknown", "PROBE_ERROR", "UNKNOWN", 3),
            ('{"error":{"code":"unsupported_country', "unknown", "PROBE_ERROR", "UNKNOWN", 3),
            (blocked, "fail", "API_ACCESS_DENIED", "FAIL", 2),
            ('{"error":{"code":"unsupported_country"},"extra":', "fail", "API_ACCESS_DENIED", "FAIL", 2),
        ):
            for ok in (True, False):
                def fake_http(url, *args, **kwargs):
                    if "api.openai.com" in url:
                        return ipc.HttpResponse(ok=ok, status=401, body=body, latency_ms=120,
                                                error="" if ok else "curl exit 18")
                    return ipc.HttpResponse(ok=True, status=200, latency_ms=120,
                                            body='{"ip":"192.0.2.10","country":"US","org":"ISP"}')

                with self.subTest(body=body, ok=ok), patch.dict(os.environ, {}, clear=True), \
                        patch.object(ipc, "load_local_env"), \
                        patch.object(ipc, "read_macos_system_proxy", return_value=ipc.SystemProxyConfig()), \
                        patch.object(ipc, "http_get", side_effect=fake_http), \
                        patch("sys.stdout", new_callable=io.StringIO) as output:
                    code = ipc.main(["--json", "--services", "codex"])
                    report = json.loads(output.getvalue())
                    check = next(item for item in report["checks"] if item["id"] == "openai_api")
                    self.assertEqual((check["status"], check["reason_code"]), (status, reason))
                    self.assertEqual((report["verdict"], code), (verdict, exit_code))
                    self.assertEqual(ipc.recompute_report_from_dict(report).verdict, verdict)

    def test_deep_error_metadata_preserves_sibling_code(self):
        deep = "[" * 1500 + "0" + "]" * 1500
        for fields in ('"code":"unsupported_country","meta":' + deep,
                       '"meta":' + deep + ',"code":"unsupported_country"'):
            body = '{"error":{' + fields + '}}'
            for value in (body, body[:-1]):
                response = ipc.HttpResponse(ok=True, status=401, body=value)
                self.assertIs(ipc._has_unsupported_country(response), True)

    def test_api_prefix_recovery_and_plain_text_are_distinct(self):
        for body, expected in (
            ('{"metadata":{"unsupported_country":false}}', False),
            ('\ufeff {"unsupported_country":false}', False),
            ('\ufeff {"metadata":{"unsupported_country":', None),
            ('{"error":"invalid_api_key","note":"unsupported_country"', None),
            ('{"error":["unsupported\\u005fcountry"', True),
            ('{"metadata":"' + 'x' * 65536 + '","error":"unsupported_country"', None),
            ('This service is not available in your country', True),
            ('Unauthorized', False),
        ):
            with self.subTest(body=body[:60]):
                response = ipc.HttpResponse(ok=True, status=401, body=body)
                self.assertIs(ipc._has_unsupported_country(response), expected)


class TestAuditRound16Regressions(unittest.TestCase):
    def test_html_only_uses_visible_region_evidence(self):
        for body, expected in (
            ('<script>window.flags={"unsupported_country":false}</script>Unauthorized', False),
            ('<style>.unsupported_country {color:red}</style>Unauthorized', False),
            ('<!-- unsupported_country --><p>Unauthorized</p>', False),
            ('<p data-error="unsupported_country" title="country is not supported">Unauthorized</p>', False),
            ('<template><p>unsupported_country</p></template>', False),
            ('<div hidden><span>unsupported_country</span></div>', False),
            ('<div style="display: none">not available in your country</div>', False),
            ('<script>country_not_supported</script><p>Unauthorized</p>', False),
            ('<p>Service is <b>not available</b>&nbsp;in your country.</p>', True),
            ('<p>Unauthorized</p><p>unsupported_country</p>', True),
            ('<html><head><title>Auth</title><body>This service is not available in your country</body></html>', True),
            ('<head><title>unsupported_country</title></head><body>Unauthorized</body>', False),
            ('<script>window.flags={"unsupported_country":false}</script><p>Country is not supported</p>', True),
        ):
            with self.subTest(body=body):
                resp = ipc.HttpResponse(ok=True, status=401, body=body)
                self.assertIs(ipc._has_unsupported_country(resp), expected)
                self.assertFalse(ipc._has_unsupported_country(resp, structured_only=True))

    def test_plain_text_requires_explicit_region_denial(self):
        for body, expected in (
            ("unsupported_country=false", False), ("unsupported_country: 0", False),
            ('"unsupported_country": false', False), ("country_not_supported = no", False),
            ("not_unsupported_country", False), ("unsupported_country_suffix", False),
            ("not unsupported_country", False), ("unsupported_country", True),
            ("Error code: COUNTRY_NOT_SUPPORTED", True), ("unsupported_country=true", True),
            ("HTTP 401: unsupported_country", True), ("Error: unsupported_country (region blocked)", True),
            ("HTTP 401: unsupported_country=false", False), ("Error: unsupported_country (false)", False),
            ("error=unsupported_country_region_territory", True),
            ("This service is not available in your country.", True),
        ):
            with self.subTest(body=body):
                resp = ipc.HttpResponse(ok=True, status=401, body=body, headers={"content-type": "text/plain"})
                self.assertIs(ipc._has_unsupported_country(resp), expected)

    def test_non_json_api_cli_verdict_and_exit_code(self):
        for content_type, body, denied in (
            ("text/html; charset=utf-8", 'Unauthorized<script>window.flags={"unsupported_country":false}</script>', False),
            ("text/html", "<p>This service is not available in your country</p>", True),
            ("text/plain", "unsupported_country=false", False),
            ("text/plain", "unsupported_country", True),
        ):
            def fake_http(url, *args, **kwargs):
                if "api.openai.com" in url:
                    return ipc.HttpResponse(ok=True, status=401, body=body, latency_ms=120,
                                            headers={"content-type": content_type})
                return ipc.HttpResponse(ok=True, status=200, latency_ms=120,
                                        body='{"ip":"192.0.2.10","country":"US","org":"ISP"}')

            with self.subTest(body=body), patch.dict(os.environ, {}, clear=True), \
                    patch.object(ipc, "load_local_env"), \
                    patch.object(ipc, "read_macos_system_proxy", return_value=ipc.SystemProxyConfig()), \
                    patch.object(ipc, "http_get", side_effect=fake_http), \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                code = ipc.main(["--json", "--services", "codex", "--schema-version", "2"])
                report = json.loads(output.getvalue())
                check = next(item for item in report["checks"] if item["id"] == "openai_api")
                self.assertEqual((check["status"], check["reason_code"]),
                                 ("fail", "API_ACCESS_DENIED") if denied else ("pass", ""))
                self.assertEqual((report["verdict"], report["score"], code),
                                 ("FAIL", 96, 2) if denied else ("PASS", 100, 0))
                self.assertEqual(ipc.recompute_report_from_dict(report).verdict, report["verdict"])

    def test_empty_ipv6_clears_stale_mismatch_and_safari_pass_coverage(self) -> None:
        from ip_purity_check.scoring import score_services

        r = ipc.recompute_report_from_dict({
            "schema_version": 2, "ipv4": "192.0.2.1", "country": "US", "ipv6": "",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "egress", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "type", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "ipv6_leak", "name": "v6", "status": "fail", "reason_code": "IPV6_COUNTRY_MISMATCH", "penalty": 15, "layer": "egress"},
                {"id": "openai_api", "name": "OpenAI API", "status": "pass", "latency_ms": 100, "layer": "L1"},
                {"id": "openai_web", "name": "ChatGPT Web", "status": "pass", "latency_ms": 100, "layer": "L1"},
            ],
        }, target_services=("codex",))
        self.assertFalse(r.coverage.ipv6_verified)
        self.assertEqual(r.dimensions["consistency"].score, 100)
        self.assertIn("IPV6_UNVERIFIED", r.reason_codes)

        dim = score_services({
            "claude_api": ipc.CheckResult("Claude API", "pass", "ok", id="claude_api", latency_ms=100, layer="L1"),
            "claude_web_safari": ipc.CheckResult("Safari", "pass", "ok", id="claude_web_safari", layer="L2"),
        }, target_services=("claude",))
        self.assertEqual(dim.score, 100)
        self.assertEqual(dim.evidence_level, "full")


class TestAuditRound18Regressions(unittest.TestCase):
    def test_region_denial_across_formats(self) -> None:
        probe = {"id": "openai_api", "kind": "api", "name": "OpenAI"}
        wrappers = {
            "text": lambda v: v,
            "html": lambda v: f"<p>{v}</p>",
            "message": lambda v: json.dumps({"error": {"code": "invalid_api_key", "message": v}}),
            "detail": lambda v: json.dumps({"detail": v}),
            "reason": lambda v: json.dumps({"reason": v}),
            "error": lambda v: json.dumps({"error": v}),
            "array": lambda v: json.dumps({"error": [v]}),
            "partial": lambda v: json.dumps({"error": {"message": v}})[:-1],
        }
        positives = ("unsupported_country", "country_not_supported", "This service is not available in your country")
        negatives = ("unsupported_country=false", "not_unsupported_country", "unsupported_country_suffix",
                     "country_not_supported = no", "Unauthorized")
        for fmt, wrap in wrappers.items():
            for value in positives + negatives:
                with self.subTest(fmt=fmt, value=value):
                    response = ipc.HttpResponse(True, 401, body=wrap(value), latency_ms=100)
                    check = ipc.evaluate_service_probe(probe, response)
                    report = ipc.recompute_report_from_dict({
                        "country": "US", "ipv4": "192.0.2.1",
                        "checks": [{"id": "egress_ip", "status": "pass"}, asdict(check),
                                   {"id": "openai_web", "status": "pass"}],
                    }, target_services=("codex",))
                    if value in positives:
                        expected = ("fail", "API_ACCESS_DENIED", "FAIL")
                    elif fmt == "partial":
                        expected = ("unknown", "PROBE_ERROR", "UNKNOWN")
                    else:
                        expected = ("pass", "", "PASS")
                    self.assertEqual((check.status, check.reason_code, report.verdict), expected)

        body = json.dumps({"error": {"message": "unsupported_country=false", "code": "unsupported_country"}})
        check = ipc.evaluate_service_probe(probe, ipc.HttpResponse(True, 401, body=body, latency_ms=100))
        self.assertEqual(check.reason_code, "API_ACCESS_DENIED")

    def test_safari_fills_only_missing_web_evidence(self) -> None:
        for api, curl, safari, layer, reason, expected, coverage in (
            ("pass", "unknown", "pass", "L2", "", "pass", "full"),
            ("pass", "unknown", "warn", "L2", "WEB_CHALLENGE", "warn", "full"),
            ("pass", "unknown", "fail", "L2", "WEB_ACCESS_DENIED", "fail", "full"),
            ("pass", "skip", "pass", "L2", "", "pass", "full"),
            ("pass", "fail", "pass", "L2", "", "fail", "full"),
            ("fail", "unknown", "pass", "L2", "", "fail", "full"),
            ("unknown", "unknown", "pass", "L2", "", "unknown", "partial"),
            ("unknown", "unknown", "fail", "L2", "WEB_ACCESS_DENIED", "unknown", "partial"),
            ("pass", "unknown", "pass", "supplemental", "", "unknown", "partial"),
            ("pass", "unknown", "pass", "L2", "PROBE_CANCELLED", "unknown", "partial"),
        ):
            with self.subTest(api=api, curl=curl, safari=safari, layer=layer, reason=reason):
                report = ipc.recompute_report_from_dict({
                    "country": "US", "ipv4": "192.0.2.1",
                    "checks": [
                        {"id": "egress_ip", "status": "pass"},
                        {"id": "claude_api", "status": api, "latency_ms": 120},
                        {"id": "claude_web", "status": curl,
                         "reason_code": "CLIENT_UNAVAILABLE" if curl == "unknown" else ""},
                        {"id": "claude_web_safari", "status": safari, "layer": layer, "reason_code": reason},
                    ],
                }, target_services=("claude",))
                service = next(s for s in report.services if s.id == "claude")
                self.assertEqual((service.status, report.dimensions["services"].evidence_level), (expected, coverage))
                self.assertEqual(next(c.status for c in report.checks if c.id == "claude_web"), curl)
                if curl == "unknown":
                    self.assertIn("CLIENT_UNAVAILABLE", service.reason_codes)

    def test_missing_ipv6_preserves_excluded_observations(self) -> None:
        for status, layer, reason in (
            ("fail", "supplemental", "IPV6_COUNTRY_MISMATCH"),
            ("warn", "supplemental", "IPV6_COUNTRY_MISMATCH"),
            ("fail", "detector", "PROBE_CANCELLED"),
        ):
            with self.subTest(status=status, layer=layer, reason=reason):
                payload = {
                    "country": "US", "ipv4": "192.0.2.1", "ipv6": "",
                    "checks": [
                        {"id": "egress_ip", "status": "pass"},
                        {"id": "openai_api", "status": "pass", "latency_ms": 100},
                        {"id": "openai_web", "status": "pass"},
                        {"id": "ipv6_leak", "status": status, "layer": layer, "reason_code": reason, "penalty": 15},
                    ],
                }
                for _ in range(2):
                    report = ipc.recompute_report_from_dict(payload, target_services=("codex",))
                    v6 = next(c for c in report.checks if c.id == "ipv6_leak")
                    self.assertEqual((v6.status, v6.layer, v6.reason_code), (status, layer, reason))
                    self.assertEqual(report.dimensions["consistency"].reason_codes, [])
                    self.assertNotIn("IPV6_UNVERIFIED", report.reason_codes)
                    self.assertEqual((report.score, report.coverage.ipv6_verified), (100, False))
                    payload = asdict(report)


class TestAuditRound19Regressions(unittest.TestCase):
    def test_api_region_evidence_requires_error_context(self):
        probe = {"id": "openai_api", "kind": "api", "name": "OpenAI"}
        denial = {"code": "unsupported_country"}
        for payload, denied in (
            ({"error": {"code": "invalid_api_key"}, "meta": {"example": denial}}, False),
            ({"translations": {"message": "not available in your country"}}, False),
            ({"error": {"examples": [{"error": denial}]}}, False),
            ({"config": {"errors": [denial]}}, False),
            ({"data": {"message": "not available in your country"}}, False),
            ({"meta": {"response": {"error": denial}}}, False),
            ({"response": {"data": {"error": denial}}}, True),
            ({"result": {"error": "unsupported_country"}}, True),
            ({"error": {"details": [denial]}}, True),
            ({"errors": [{"extensions": denial}]}, True),
            ({"meta": {"example": denial}, "error": denial}, True),
        ):
            for partial in (False, True):
                with self.subTest(payload=payload, partial=partial):
                    body = json.dumps(payload)
                    check = ipc.evaluate_service_probe(probe, ipc.HttpResponse(
                        True, 401, body=body[:-1] if partial else body, latency_ms=100))
                    expected = ("unknown", "PROBE_ERROR") if partial else ("pass", "")
                    self.assertEqual((check.status, check.reason_code),
                                     ("fail", "API_ACCESS_DENIED") if denied else expected)

    def test_service_reason_isolation_and_recompute_stability(self):
        for status, layer, reason in (
            ("pass", "L1", "IP_SOURCE_MISMATCH"),
            ("unknown", "supplemental", "COUNTRY_RESTRICTED"),
            ("unknown", "supplemental", "IP_SOURCE_MISMATCH"),
            ("unknown", "supplemental", "CLIENT_UNAVAILABLE"),
            ("unknown", "detector", "PROBE_CANCELLED"),
        ):
            with self.subTest(status=status, layer=layer, reason=reason):
                payload = {"country": "US", "ipv4": "192.0.2.1", "checks": [
                    {"id": "egress_ip", "status": "pass"},
                    {"id": "openai_web", "status": "pass"},
                    {"id": "openai_api", "status": status, "layer": layer,
                     "reason_code": reason, "latency_ms": 100},
                ]}
                report = ipc.recompute_report_from_dict(payload, ("codex",))
                self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))
                self.assertNotIn(reason, report.reason_codes)
                self.assertNotIn(reason, report.dimensions["services"].reason_codes)
                self.assertNotIn(reason, next(s for s in report.services if s.id == "codex").reason_codes)
                self.assertEqual(next(c for c in report.checks if c.id == "openai_api").reason_code, reason)
                self.assertEqual(report.dimensions["consistency"].score, 100)
                self.assertFalse(any("受限地区" in rec or "多个 IP" in rec for rec in report.recommendations))
                self.assertEqual(report.verdict, "PASS" if status == "pass" else "UNKNOWN")


class TestAuditRound20Regressions(unittest.TestCase):
    def test_web_budget_exhaustion_cannot_pass(self):
        probe = {"id": "openai_web", "kind": "web", "name": "ChatGPT"}
        denial = {"code": "unsupported_country"}
        for payload, expected in (
            ({"errors": [{}] * 1021 + [denial]}, ("fail", "WEB_ACCESS_DENIED")),
            ({"errors": [{}] * 1022 + [denial]}, ("warn", "PROBE_ERROR")),
            ({"error": json.loads("[" * 17 + "{}" + "]" * 17)}, ("warn", "PROBE_ERROR")),
        ):
            for ok in (True, False):
                with self.subTest(ok=ok, size=len(json.dumps(payload))):
                    check = ipc.evaluate_service_probe(probe, ipc.HttpResponse(
                        ok, 200, body=json.dumps(payload), latency_ms=120, error="" if ok else "curl exit 18"))
                    self.assertEqual((check.status, check.reason_code), expected)
                    report = ipc.recompute_report_from_dict({
                        "ipv4": "192.0.2.1", "country": "US", "checks": [
                            {"id": "egress_ip", "status": "pass"},
                            {"id": "openai_api", "status": "pass", "latency_ms": 100}, asdict(check),
                        ],
                    }, ("codex",))
                    self.assertEqual(report.verdict, "WARN")

    def test_proxy_auth_is_not_api_latency_or_timeout(self):
        for blocked, targets, passed, net, level in (
            ({"openai_api"}, ("codex",), 3, None, "none"),
            ({"openai_api"}, ("codex", "claude"), 4, 100, "partial"),
            ({p["id"] for p in ipc.SERVICE_PROBES}, ipc.ALL_TARGET_SERVICES, 3, None, "none"),
        ):
            with self.subTest(targets=targets):
                checks = [{"id": "egress_ip", "status": "pass"}]
                for probe in ipc.SERVICE_PROBES:
                    status = 407 if probe["id"] in blocked else 200
                    checks.append(asdict(ipc.evaluate_service_probe(probe, ipc.HttpResponse(True, status, latency_ms=50))))
                report = ipc.recompute_report_from_dict(
                    {"ipv4": "192.0.2.1", "country": "US", "checks": checks}, targets)
                network = report.dimensions["network"]
                self.assertEqual((network.score, network.evidence_level), (net, level))
                self.assertEqual((report.coverage.core_passed, report.coverage.core_total), (passed, 3 + len(targets)))
                self.assertEqual((report.verdict, report.score), ("UNKNOWN", None))
                self.assertIn("PROXY_AUTH_REQUIRED", report.reason_codes)
                self.assertNotIn("API_TIMEOUT", report.reason_codes)
                for service in report.services:
                    if ipc.SERVICE_ENDPOINTS_MAP[service.id]["primary_api"] in blocked:
                        self.assertEqual((service.status, service.layer, service.latency_ms), ("warn", "L1", None))
                        self.assertIn("代理", service.detail)
                self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))

    def test_only_reputation_evidence_can_set_reputation_reasons(self):
        payload = {"ipv4": "192.0.2.1", "country": "US", "ip_type": "isp/residential", "checks": [
            {"id": "egress_ip", "status": "pass"},
            {"id": "openai_api", "status": "pass", "latency_ms": 80},
            {"id": "openai_web", "status": "pass"},
            {"id": "ipqs", "status": "pass"},
        ]}
        baseline = ipc.recompute_report_from_dict(payload, ("codex",))
        for reason in ("REPUTATION_HIGH_RISK", "REPUTATION_UNAVAILABLE", "REPUTATION_PARTIAL",
                       "REPUTATION_UNCONFIGURED", "HOSTING_NETWORK", "PROXY_TAGGED", "ASN_UNKNOWN", "DATA_QUALITY"):
            with self.subTest(reason=reason):
                payload["checks"][1]["reason_code"] = reason
                report = ipc.recompute_report_from_dict(payload, ("codex",))
                self.assertEqual((report.verdict, report.score), ("PASS", 100))
                self.assertEqual(report.reason_codes, baseline.reason_codes)
                self.assertEqual(report.services, baseline.services)
                self.assertEqual(report.recommendations, baseline.recommendations)
                self.assertEqual(report.checks[1].reason_code, reason)
        payload["checks"][-1].update(status="fail", penalty=25)
        report = ipc.recompute_report_from_dict(payload, ("codex",))
        self.assertIn("REPUTATION_HIGH_RISK", report.reason_codes)
        self.assertEqual(report.verdict, "WARN")

    def test_proxy_auth_precedes_proxy_challenge_but_keeps_web_block(self):
        probe = {"id": "claude_api", "kind": "api", "name": "Claude API"}
        for response in (
            ipc.HttpResponse(True, 407, headers={"cf-mitigated": "challenge"}, latency_ms=50),
            ipc.HttpResponse(False, 0, error="CONNECT tunnel failed, response 407", latency_ms=50),
        ):
            api = ipc.evaluate_service_probe(probe, response)
            self.assertEqual((api.status, api.reason_code, api.critical), ("warn", "PROXY_AUTH_REQUIRED", False))
            for web_id in ("claude_web", "claude_web_safari"):
                with self.subTest(web=web_id, status=response.status):
                    report = ipc.recompute_report_from_dict({
                        "country": "US", "ipv4": "192.0.2.1", "checks": [
                            {"id": "egress_ip", "status": "pass"}, asdict(api),
                            {"id": web_id, "status": "fail", "reason_code": "WEB_ACCESS_DENIED", "layer": "L2"},
                        ],
                    }, ("claude",))
                    service = next(s for s in report.services if s.id == "claude")
                    self.assertEqual((service.status, service.layer, service.latency_ms), ("fail", "L2", None))
                    self.assertIn("受阻", service.detail)
                    self.assertIn("代理需要认证", service.detail)
                    self.assertEqual(report.verdict, "UNKNOWN")
                    self.assertEqual(report.dimensions["network"].reason_codes, ["PROXY_AUTH_REQUIRED"])


class TestAuditRound21Regressions(unittest.TestCase):
    def test_auxiliary_timeout_cannot_confirm_outage(self):
        for target, cfg in ipc.SERVICE_ENDPOINTS_MAP.items():
            for aux in ([cfg["auxiliary"], "claude_web_safari"] if target == "claude" else [cfg["auxiliary"]]):
                for status, reason in (("warn", "PROXY_AUTH_REQUIRED"), ("unknown", "CLIENT_UNAVAILABLE"),
                                       ("fail", "API_TIMEOUT")):
                    with self.subTest(target=target, aux=aux, reason=reason):
                        checks = [
                            {"id": cfg["primary_api"], "status": status, "reason_code": reason, "layer": "L1"},
                            {"id": aux, "status": "fail", "layer": "L1",
                             "reason_code": "API_TIMEOUT" if aux == "antigravity_daily" else "WEB_TIMEOUT"},
                        ]
                        report = ipc.recompute_report_from_dict({"checks": checks}, (target,))
                        self.assertEqual(report.verdict, "FAIL" if status == "fail" else "UNKNOWN")
                        self.assertEqual(report.checks[0].critical, status == "fail")
                        self.assertEqual(report, ipc.recompute_report_from_dict(asdict(report)))

    def test_safari_local_failure_is_not_web_coverage(self):
        for web, web_reason in (("unknown", "CLIENT_UNAVAILABLE"), ("warn", "PROXY_AUTH_REQUIRED")):
            for status, reason, layer, level in (
                ("warn", "NETWORK_OFFLINE", "detector", "partial"),
                ("warn", "PROBE_ERROR", "detector", "partial"),
                ("pass", "WEB_OK", "L2", "full"),
                ("warn", "WEB_CHALLENGE", "L2", "full"),
            ):
                with self.subTest(web=web, reason=reason):
                    report = ipc.recompute_report_from_dict({
                        "country": "US", "ipv4": "192.0.2.1", "checks": [
                            {"id": "egress_ip", "status": "pass"},
                            {"id": "claude_api", "status": "pass", "latency_ms": 80},
                            {"id": "claude_web", "status": web, "reason_code": web_reason,
                             "penalty": 6 if web == "warn" else 0},
                            {"id": "claude_web_safari", "status": status, "reason_code": reason, "layer": layer},
                        ],
                    }, ("claude",))
                    dim = report.dimensions["services"]
                    self.assertEqual(dim.evidence_level, level)
                    if layer == "detector":
                        self.assertEqual((dim.status, report.verdict), ("warn", "WARN"))
                        self.assertIn(reason, dim.reason_codes)
                        self.assertIn(reason, report.reason_codes)
                        self.assertEqual(next(s.status for s in report.services if s.id == "claude"), web)

    def test_service_reasons_only_apply_to_matching_endpoints(self):
        for cid in ("ip_type", "ipv6_leak", "ipqs", "other", "openai_api", "openai_web"):
            for reason in ("WEB_CHALLENGE", "API_CHALLENGE", "PROXY_AUTH_REQUIRED", "SERVICE_UNAVAILABLE"):
                if (cid, reason) in (("openai_api", "API_CHALLENGE"), ("openai_web", "WEB_CHALLENGE")):
                    continue
                if cid.startswith("openai_") and not reason.endswith("_CHALLENGE"):
                    continue
                with self.subTest(cid=cid, reason=reason):
                    checks = [{"id": k, "status": "pass", "latency_ms": 100}
                              for k in ("egress_ip", "openai_api", "openai_web") if k != cid]
                    checks.append({"id": cid, "status": "warn", "reason_code": reason, "latency_ms": 100})
                    report = ipc.recompute_report_from_dict({
                        "country": "US", "ipv4": "192.0.2.1", "ip_type": "isp/residential", "checks": checks,
                    }, ("codex",))
                    self.assertEqual((report.verdict, report.score), ("PASS", 100))
                    self.assertNotIn(reason, report.reason_codes)
                    self.assertEqual(report.checks[-1].reason_code, reason)
                    self.assertFalse(any("质询" in rec or "认证" in rec for rec in report.recommendations))

    def test_safari_wrong_reason_does_not_invent_a_web_failure_code(self):
        for status in ("warn", "fail"):
            report = ipc.recompute_report_from_dict({
                "country": "US", "ipv4": "192.0.2.1", "checks": [
                    {"id": "egress_ip", "status": "pass"},
                    {"id": "claude_api", "status": "pass", "latency_ms": 80},
                    {"id": "claude_web", "status": "pass"},
                    {"id": "claude_web_safari", "status": status, "reason_code": "API_CHALLENGE"},
                ],
            }, ("claude",))
            self.assertFalse({"API_CHALLENGE", "WEB_ACCESS_DENIED", "PROBE_ERROR"} & set(report.reason_codes))
            self.assertEqual(report.checks[-1].reason_code, "API_CHALLENGE")

    def test_mixed_primary_evidence_does_not_confirm_global_outage(self):
        checks = [{"id": "openai_api", "status": "fail", "reason_code": "API_TIMEOUT"},
                  {"id": "claude_api", "status": "warn", "reason_code": "PROXY_AUTH_REQUIRED"}]
        report = ipc.recompute_report_from_dict({"checks": checks}, ("codex", "claude"))
        self.assertEqual(report.verdict, "FAIL")
        self.assertEqual([c.id for c in report.checks if c.critical], ["openai_api"])
        self.assertEqual(report.checks[0].status, "unknown")

    def test_urllib_connect_status_is_independent_of_reason_phrase(self):
        from urllib.error import URLError

        for phrase in ("", "Authentication Required", "Proxy Authentication Required", "Custom message"):
            with self.subTest(phrase=phrase), patch("urllib.request.build_opener") as opener:
                opener.return_value.open.side_effect = URLError(OSError(f"Tunnel connection failed: 407 {phrase}"))
                response = ipc._http_via_urllib("https://example.invalid", "http://localhost:8080", False, 1)
                check = ipc.evaluate_service_probe(
                    {"id": "google_gemini_api", "name": "Gemini", "kind": "api"}, response)
                self.assertEqual((check.status, check.critical, check.reason_code),
                                 ("warn", False, "PROXY_AUTH_REQUIRED"))
        for text in ("Tunnel connection failed: 4078 milliseconds", "Tunnel connection failed: 502 Bad Gateway",
                     "Tunnel connection failed: 502 Proxy Authentication Required"):
            self.assertNotEqual(ipc.classify_transport_error(text), "PROXY_AUTH_REQUIRED")


class TestAuditRound22Regressions(unittest.TestCase):
    def test_urllib_interrupted_body_preserves_http_evidence(self):
        from http.client import HTTPResponse
        from urllib.error import HTTPError

        class MemorySocket:
            def makefile(self, *args, **kwargs):
                return io.BytesIO(raw)

        probe = {"id": "openai_api", "kind": "api", "name": "Codex"}
        for status, body, expected in (
            (200, b'{}', ("warn", "PROBE_ERROR")),
            (401, b'{"error":{"code":"unsupported_country"}}', ("fail", "API_ACCESS_DENIED")),
            (401, b'{"error":', ("unknown", "PROBE_ERROR")),
            (429, b'', ("warn", "SERVICE_RATE_LIMITED")),
            (503, b'', ("warn", "SERVICE_UNAVAILABLE")),
        ):
            with self.subTest(status=status, body=body), patch("urllib.request.build_opener") as opener:
                raw = (b"HTTP/1.1 %d Test\r\nX-Test: yes\r\nContent-Length: %d\r\n\r\n"
                       % (status, len(body) + 1)) + body
                stream = HTTPResponse(MemorySocket())
                stream.begin()
                url = "https://example.invalid"
                if status >= 400:
                    opener.return_value.open.side_effect = HTTPError(url, status, "", stream.headers, stream)
                else:
                    opener.return_value.open.return_value = stream
                response = ipc._http_via_urllib(url, "", True, 1)
                self.assertFalse(response.ok)
                self.assertEqual((response.status, response.headers["x-test"], response.body),
                                 (status, "yes", body.decode()))
                check = ipc.evaluate_service_probe(probe, response)
                self.assertEqual((check.status, check.reason_code), expected)

    def _run(self, ipv4="192.0.2.1", daily="{}"):
        v4 = dict.fromkeys(("region", "city", "org", "asn", "timezone"), "")
        v4.update(ip=ipv4, country="US" if ipv4 else "", isp="ISP", hosting=False, proxy=False, mobile=False)

        def response(url, *args, **kwargs):
            return ipc.HttpResponse(True, 200, body=daily if "daily-" in url else "{}", latency_ms=80)

        with patch.object(ipc, "fetch_ipv4_info", return_value=v4), \
                patch.object(ipc, "fetch_ipv6_info", return_value=("", "")), \
                patch.object(ipc, "http_get", side_effect=response) as http:
            report = ipc.run_all_checks("", "direct", True, 1, ("antigravity",), schema_version=2)
            self.assertEqual(http.call_count, len(ipc.SERVICE_PROBES))
            self.assertEqual(ipc.recompute_report_from_dict(asdict(report)), report)
            return report

    @patch.dict(os.environ, {}, clear=True)
    def test_daily_budget_exhausted_warns_without_coverage(self):
        report = self._run(daily=json.dumps({"errors": [{}] * 1022 + [{"code": "unsupported_country"}]}))
        self.assertEqual(report.verdict, "WARN")
        self.assertEqual(report.dimensions["services"].evidence_level, "partial")
        self.assertEqual(next(s.status for s in report.services if s.target), "warn")
        self.assertIn("PROBE_ERROR", report.reason_codes)
        old = asdict(report)
        daily = next(c for c in old["checks"] if c["id"] == "antigravity_daily")
        daily.update(status="unknown", penalty=0)
        legacy = ipc.recompute_report_from_dict(old)
        self.assertEqual((legacy.verdict, legacy.score, legacy.services, legacy.dimensions),
                         (report.verdict, report.score, report.services, report.dimensions))
        self.assertEqual(next(c.status for c in legacy.checks if c.id == daily["id"]), "unknown")
        daily["layer"] = "supplemental"
        self.assertEqual(ipc.recompute_report_from_dict(old).verdict, "PASS")

    @patch.dict(os.environ, {}, clear=True)
    def test_auxiliary_parser_exception_is_warn(self):
        evaluate = ipc.evaluate_service_probe

        def simulate(probe, *args, **kwargs):
            if probe["id"] == "antigravity_daily":
                raise ValueError("parser")
            return evaluate(probe, *args, **kwargs)

        with patch.object(ipc, "evaluate_service_probe", side_effect=simulate):
            report = self._run()
        self.assertEqual(report.verdict, "WARN")
        self.assertIn("PROBE_ERROR", report.reason_codes)

    def test_ipv6_recompute_preserves_excluded_observations(self):
        for layer, reason in (("supplemental", "IPV6_COUNTRY_MISMATCH"), ("detector", "PROBE_CANCELLED")):
            check = dict(id="ipv6_leak", status="warn", layer=layer, reason_code=reason)
            report = ipc.recompute_report_from_dict(dict(
                ipv4="192.0.2.1", country="US", ipv6="2001:db8::1", ipv6_country="JP",
                checks=[dict(id="egress_ip", status="pass"), check,
                        dict(id="openai_api", status="pass", latency_ms=80), dict(id="openai_web", status="pass")]
            ), ("codex",))
            self.assertFalse(report.coverage.ipv6_verified)
            self.assertEqual((report.verdict, report.dimensions["consistency"].score), ("PASS", 100))
            self.assertEqual(report.checks[1].reason_code, reason)
            self.assertEqual(ipc.recompute_report_from_dict(asdict(report)), report)

    @patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "dummy"}, clear=True)
    def test_abuseipdb_strict_report_count(self):
        for raw in ('"bad"', 'true', 'null', '-1', '0.5', '1e400', '0', '5'):
            body = '{"data":{"abuseConfidenceScore":0,"totalReports":' + raw + '}}'
            with self.subTest(raw=raw), patch.object(ipc, "http_get", return_value=ipc.HttpResponse(True, 200, body=body)):
                result = ipc.check_abuseipdb("192.0.2.1", "", True, 1)
                if raw in ("0", "5"):
                    self.assertEqual(result.status, "pass" if raw == "0" else "warn")
                else:
                    self.assertEqual((result.status, result.reason_code), ("unknown", "DATA_QUALITY"))

    @patch.dict(os.environ, {"IPQS_API_KEY": "dummy"}, clear=True)
    def test_ipqs_flags_must_be_booleans(self):
        for flag in ("success", "recent_abuse", "proxy", "vpn", "tor"):
            for value in ("false", 1, None):
                body = json.dumps({"success": True, "fraud_score": 0, flag: value})
                with self.subTest(flag=flag, value=value), patch.object(
                    ipc, "http_get", return_value=ipc.HttpResponse(True, 200, body=body)
                ):
                    result = ipc.check_ipqs("192.0.2.1", "", True, 1)
                    self.assertEqual((result.reason_code, result.penalty), ("DATA_QUALITY", 0))
                    self.assertEqual(ipc.score_reputation("unknown", {"ipqs": result})[2].reputation_succeeded, 0)

    @patch.dict(os.environ, {"IPQS_API_KEY": "dummy", "ABUSEIPDB_API_KEY": "dummy"}, clear=True)
    def test_missing_ipv4_preserves_risk_configuration_without_requests(self):
        report = self._run(ipv4="")
        self.assertEqual((report.verdict, report.assessment_mode), ("UNKNOWN", "partial"))
        self.assertEqual((report.coverage.reputation_configured, report.coverage.reputation_succeeded), (2, 0))
        self.assertNotIn("REPUTATION_UNCONFIGURED", report.reason_codes)
        self.assertFalse(any("API Key" in r for r in report.recommendations))

    @patch.dict(os.environ, {"IPQS_API_KEY": "dummy"}, clear=True)
    def test_risk_parser_exception_is_isolated(self):
        with patch.object(ipc, "check_ipqs", side_effect=OverflowError("dummy")):
            report = self._run()
        self.assertEqual(report.assessment_mode, "partial")
        self.assertIn("REPUTATION_UNAVAILABLE", report.reason_codes)
        self.assertNotIn("dummy", str(report))


class TestAuditRound23Regressions(unittest.TestCase):
    def test_scamalytics_pair_never_crosses_configuration_sources(self):
        url, key = "SCAMALYTICS_API_URL", "SCAMALYTICS_API_KEY"
        values = {url: "https://example.invalid", key: "dummy"}
        for env in ({url: values[url]}, {key: values[key]}, {}, values):
            with self.subTest(fields=list(env)), patch.dict(os.environ, env, clear=True), \
                    patch.object(os.path, "isfile", return_value=True), \
                    patch("builtins.open", return_value=io.StringIO(f"{key}=file\n{url}=https://file.invalid\n")), \
                    patch.object(ipc, "http_get") as http:
                ipc.load_local_env()
                if len(env) == 1:
                    self.assertEqual(ipc.check_scamalytics("192.0.2.1", "", True, 1).status, "skip")
                    http.assert_not_called()
                else:
                    self.assertEqual((os.environ[url], os.environ[key]),
                                     (values[url], values[key]) if env else ("https://file.invalid", "file"))

    def test_https_sources_reject_downgrade(self):
        from urllib.error import HTTPError
        from urllib.response import addinfourl
        from urllib.request import Request
        url = "https://ipinfo.io/json"
        with patch("urllib.request.build_opener") as opener:
            for final in ("http://ipinfo.io/json", "https://ipinfo.io/json"):
                opener.return_value.open.return_value = addinfourl(
                    io.BytesIO(b'{"ip":"192.0.2.1","country":"CN"}'), {}, final, 200)
                response = ipc._http_via_urllib(url, "", True, 1)
                self.assertEqual(response.ok, final == url)
            handler = next(h for h in opener.call_args.args if hasattr(h, "redirect_request"))
            self.assertIsNone(handler.redirect_request(Request(url), None, 302, "", {}, "http://ipinfo.io/"))
            self.assertIsNotNone(handler.redirect_request(Request(url), None, 302, "", {}, url))
            opener.return_value.open.side_effect = HTTPError(
                url, 302, "", {"Location": "http://ipinfo.io/"}, io.BytesIO())
            blocked = ipc._http_via_urllib(url, "", True, 1)
            self.assertFalse(blocked.ok)
            self.assertEqual(blocked.status, 302)
            web = ipc.evaluate_service_probe(dict(id="claude_web", name="Claude", kind="web"), blocked)
            self.assertEqual((web.status, web.reason_code), ("warn", "PROBE_ERROR"))
        with patch.object(ipc.shutil, "which", return_value="curl"), patch.object(ipc.subprocess, "run") as run:
            run.return_value = ipc.subprocess.CompletedProcess([], 0, "", "")
            ipc._http_via_curl(url, "", True, 1)
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[cmd.index("--proto-redir") + 1], "=https")

    def test_ipwho_success_must_be_boolean_when_supplied(self):
        for fields, accepted in (({}, True), ({"success": True}, True), ({"success": False}, False),
                                 ({"success": "false"}, False), ({"success": 0}, False),
                                 ({"success": None}, False), ({"success": 1}, False)):
            body = json.dumps(dict(ip="192.0.2.1", country_code="CN", **fields))
            def response(url, *args, **kwargs):
                return ipc.HttpResponse(True, 200, body=body) if "ipwho.is" in url else ipc.HttpResponse(False)
            with self.subTest(fields=fields), patch.object(ipc, "http_get", side_effect=response):
                result = ipc.fetch_ipv4_info("", True, 1)
                self.assertEqual(result["country"], "CN" if accepted else "")
                self.assertEqual(result["ip"], "192.0.2.1" if accepted else "")

    @patch.dict(os.environ, {"SCAMALYTICS_API_URL": "https://example.invalid", "SCAMALYTICS_API_KEY": "dummy"})
    def test_scamalytics_envelope_and_risk_quality(self):
        for data in ({"status": "error", "scamalytics": {"score": 0}},
                     {"status": False, "scamalytics": {"score": 0}},
                     {"scamalytics": {"status": {}, "score": 0}},
                     {"status": "ok", "scamalytics": {"status": "error", "score": 0}},
                     {"score": 0, "risk": {"grade": "high"}}, {"score": 0, "risk": False},
                     {"scamalytics": {"score": 0, "scamalytics_risk": []}}):
            with self.subTest(data=data), patch.object(ipc, "http_get", return_value=ipc.HttpResponse(
                True, 200, body=json.dumps(data)
            )):
                item = ipc.check_scamalytics("192.0.2.1", "", True, 1)
                self.assertEqual((item.reason_code, item.penalty), ("DATA_QUALITY", 0))
                self.assertEqual(ipc.score_reputation("unknown", {item.id: item})[2].reputation_succeeded, 0)

    def test_dominant_warning_layer_and_detail(self):
        for eid, code, body, ms, layer, hint in (
            ("antigravity_api", 429, "", 70, "L2", "限流"),
            ("antigravity_api", 503, "", 70, "L2", "服务异常"),
            ("antigravity_daily", 200, "", 3000, "L1", "Daily 响应偏慢"),
            ("antigravity_daily", 200, '{"error":', 70, "detector", "Daily 检测异常"),
        ):
            with self.subTest(eid=eid, code=code, ms=ms):
                checks = {p["id"]: ipc.evaluate_service_probe(
                    p, ipc.HttpResponse(True, code, body=body, latency_ms=ms)
                    if p["id"] == eid else ipc.HttpResponse(True, 200, latency_ms=70))
                    for p in ipc.SERVICE_PROBES if p["id"].startswith("antigravity")}
                card = next(s for s in ipc.assess_services(checks, ("antigravity",)) if s.target)
                self.assertEqual((card.status, card.layer), ("warn", layer))
                self.assertIn(hint, card.detail)

    def test_weighted_half_points(self):
        # 35/30/25/10 权重下精确验证 90.5 -> 90 与 91.5 -> 92 的偶数舍入
        for scores, expected in (((90, 90, 92, 90), 90), ((90, 90, 96, 90), 92)):
            dims = {k: ipc.DimensionScore(v, "pass", "full") for k, v in zip(
                ("reputation", "services", "network", "consistency"), scores)}
            self.assertEqual(ipc.compute_weighted_overall_score(dims), expected)

    def test_region_denial_priority_on_busy_service(self):
        for status, fallback in ((429, "SERVICE_RATE_LIMITED"), (503, "SERVICE_UNAVAILABLE")):
            for eid, kind in (("openai_api", "api"), ("openai_web", "web")):
                for body, strong in (
                    ('{"error":{"code":"unsupported_country"}}', True),
                    ('{"example":{"code":"unsupported_country"}}', False),
                    ('{"error":{"code":"unsupported_country', False),
                    ("unsupported_country", False),
                    ('{"message":"not available in your country"}', False),
                ):
                    with self.subTest(status=status, kind=kind, body=body):
                        check = ipc.evaluate_service_probe(dict(id=eid, name=eid, kind=kind),
                                                           ipc.HttpResponse(True, status, body=body))
                        self.assertEqual(check.reason_code, kind.upper() + "_ACCESS_DENIED" if strong else fallback)
                        self.assertEqual(check.critical, strong and kind == "api")


class TestAuditRound24Regressions(unittest.TestCase):
    def test_x01_json_503_weak_keywords_not_cf_challenge(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        for body in (
            '{"message":"Just a moment, the service is restarting"}',
            '{"example":"challenge-platform"}',
        ):
            r = ipc.evaluate_service_probe(
                probe,
                ipc.HttpResponse(ok=True, status=503, headers={"content-type": "application/json"}, body=body, latency_ms=100),
            )
            self.assertEqual(r.status, "warn")
            self.assertEqual(r.reason_code, "SERVICE_UNAVAILABLE")

        r_geo = ipc.evaluate_service_probe(
            probe,
            ipc.HttpResponse(
                ok=True, status=503, headers={"content-type": "application/json"},
                body='{"error":{"code":"unsupported_country"},"example":"challenge-platform"}', latency_ms=100,
            ),
        )
        self.assertEqual(r_geo.status, "fail")
        self.assertEqual(r_geo.reason_code, "API_ACCESS_DENIED")

    def test_x03_recompute_ignores_invalid_utf8_dotenv(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            env_file = os.path.join(tmp, ".env")
            with open(env_file, "wb") as fh:
                fh.write(b"\xff\xfeINVALID_UTF8")
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                payload = json.dumps({"schema_version": 2, "checks": []})
                with patch("sys.stdin", io.StringIO(payload)), patch("sys.stdout", new_callable=io.StringIO) as out:
                    code = ipc.main(["--recompute"])
                self.assertEqual(code, 3)
                self.assertEqual(json.loads(out.getvalue())["verdict"], "UNKNOWN")
                ipc.load_local_env()
            finally:
                os.chdir(old_cwd)

    def test_x04_multi_warn_prioritizes_api_warning_and_keeps_aux_hint(self) -> None:
        from ip_purity_check.policy import assess_services
        for rcode, label in (("SERVICE_RATE_LIMITED", "API 限流"), ("SERVICE_UNAVAILABLE", "API 服务异常")):
            svcs = {s.id: s for s in assess_services({
                "openai_api": ipc.CheckResult("OpenAI API", "warn", rcode, penalty=4, id="openai_api", reason_code=rcode, latency_ms=70, layer="L2"),
                "openai_web": ipc.CheckResult("ChatGPT Web", "warn", "slow", penalty=3, id="openai_web", reason_code="SLOW_RESPONSE", latency_ms=3100, layer="L1"),
            }, target_services=("codex",))}
            self.assertEqual(svcs["codex"].layer, "L2")
            self.assertIn(label, svcs["codex"].detail)
            self.assertIn("Web 响应偏慢", svcs["codex"].detail)
            self.assertEqual(svcs["codex"].reason_codes, [rcode, "SLOW_RESPONSE"])

    def test_x07_recompute_regenerates_manual_links_for_current_ipv4(self) -> None:
        r = ipc.recompute_report_from_dict({
            "schema_version": 2,
            "ipv4": "192.0.2.2",
            "country": "US",
            "checks": [],
            "manual_links": [{"name": "ping0.cc", "url": "https://ping0.cc/ip/192.0.2.1"}],
        })
        self.assertTrue(any("192.0.2.2" in x["url"] for x in r.manual_links))
        self.assertFalse(any("192.0.2.1" in x["url"] for x in r.manual_links))

    @patch.dict(os.environ, {}, clear=True)
    def test_antigravity_shares_google_oauth_without_double_penalty(self) -> None:
        v4 = {
            "ip": "203.0.113.20", "country": "US", "region": "CA", "city": "San Jose",
            "asn": "AS12345", "isp": "Test ISP", "org": "Test Org", "timezone": "America/Los_Angeles",
            "hosting": False, "proxy": False, "mobile": False,
        }

        def fake_http(url, *args, **kwargs):
            if "accounts.google.com" in url:
                return ipc.HttpResponse(ok=True, status=403, body="Access denied", latency_ms=120)
            return ipc.HttpResponse(ok=True, status=200, body="ok", latency_ms=100)

        with patch.object(ipc, "fetch_ipv4_info", return_value=v4), \
                patch.object(ipc, "fetch_ipv6_info", return_value=("", "")), \
                patch.object(ipc, "http_get", side_effect=fake_http):
            ag_only = ipc.run_all_checks("", "direct", True, 1, ("antigravity",), schema_version=2)
            both = ipc.run_all_checks("", "direct", True, 1, ("gemini", "antigravity"), schema_version=2)

        # 仅选 antigravity 时，google_oauth 受阻必须反映在服务卡片与总评中
        ag_card = next(s for s in ag_only.services if s.id == "antigravity")
        self.assertEqual(ag_card.status, "fail")
        self.assertEqual(ag_card.detail, "OAuth 受阻")
        self.assertEqual(ag_only.verdict, "WARN")
        self.assertEqual(ag_only.dimensions["services"].score, 88)
        self.assertEqual(ipc.recompute_report_from_dict(asdict(ag_only)), ag_only)

        # 同时选 gemini 与 antigravity 时，共享端点 google_oauth 只扣一次分
        self.assertEqual(both.dimensions["services"].score, 88)
        both_by_id = {s.id: s for s in both.services}
        self.assertEqual(both_by_id["gemini"].status, "fail")
        self.assertEqual(both_by_id["antigravity"].status, "fail")
        self.assertEqual(ipc.recompute_report_from_dict(asdict(both)), both)

    def test_antigravity_shared_google_oauth_challenge_warns_and_recommends(self) -> None:
        base = {
            "schema_version": 2,
            "ipv4": "203.0.113.20",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "出口 IP 与地区", "status": "pass", "summary": "US", "layer": "egress"},
                {"id": "ip_type", "name": "IP 类型", "status": "pass", "summary": "ISP", "layer": "reputation"},
                {"id": "antigravity_api", "name": "服务: Antigravity API", "status": "pass", "summary": "ok", "latency_ms": 110, "layer": "L1"},
                {"id": "antigravity_daily", "name": "服务: Antigravity Daily", "status": "pass", "summary": "ok", "latency_ms": 120, "layer": "L1"},
                {
                    "id": "google_oauth", "name": "服务: Google OAuth", "status": "warn",
                    "summary": "Cloudflare 质询", "penalty": 4, "reason_code": "WEB_CHALLENGE",
                    "latency_ms": 150, "layer": "L2", "client_mode": "curl",
                },
            ],
        }
        report = ipc.recompute_report_from_dict(base, target_services=("antigravity",))
        ag_card = next(s for s in report.services if s.id == "antigravity")
        self.assertEqual(ag_card.status, "warn")
        self.assertIn("OAuth 需验证", ag_card.detail)
        self.assertTrue(any("Cloudflare" in rec for rec in report.recommendations))

    @patch("ip_purity_check.cli.shutil.which", return_value="/usr/bin/curl")
    @patch("ip_purity_check.cli.subprocess.run")
    def test_http_via_curl_parses_stage_timings_and_warm_reuse(self, mock_run, _mock_which) -> None:
        mock_run.return_value = type(
            "Proc", (), {
                "returncode": 0,
                "stdout": (
                    "HTTP/2 401\r\ncontent-type: application/json\r\n\r\n"
                    '{"error":"unauthorized"}'
                    "\n__CURL_META__:401:0.340:0.082:0.227:0.320:1:0"
                    "\n__CURL_WARM_META__:401:0.120:0.112:0:0"
                ),
                "stderr": "",
            }
        )()
        resp = ipc._http_via_curl(
            "https://api.openai.com/v1/models", "http://127.0.0.1:7890", False, 6.0,
            include_headers=True, warm_probe=True,
        )
        self.assertTrue(resp.ok)
        self.assertEqual(resp.status, 401)
        self.assertEqual(resp.latency_ms, 340)
        self.assertEqual(resp.connect_ms, 82)
        self.assertEqual(resp.tls_ms, 145)
        self.assertEqual(resp.ttfb_ms, 320)
        self.assertEqual(resp.warm_latency_ms, 120)
        self.assertEqual(resp.warm_ttfb_ms, 112)
        self.assertIs(resp.connection_reused, True)
        cmd = mock_run.call_args.args[0]
        stdin_cfg = mock_run.call_args.kwargs["input"]
        self.assertIn("--fail-early", cmd)
        self.assertIn("\nnext\n", stdin_cfg)
        self.assertIn('proxy = "http://127.0.0.1:7890"', stdin_cfg)

    @patch("ip_purity_check.cli.shutil.which", return_value="/usr/bin/curl")
    @patch("ip_purity_check.cli.subprocess.run")
    def test_http_via_curl_warm_timeout_preserves_successful_cold_probe(self, mock_run, _mock_which) -> None:
        # 冷探测 exitcode=0 成功，热探测超时导致整体 returncode=28 时，不得丢失冷探测结果
        mock_run.return_value = type(
            "Proc", (), {
                "returncode": 28,
                "stdout": (
                    "HTTP/2 401\r\n\r\n{}"
                    "\n__CURL_META__:401:0.410:0.090:0.240:0.390:1:0"
                    "\n__CURL_WARM_META__:000:4.000:0.000:0:28"
                ),
                "stderr": "curl: (28) Operation timed out",
            }
        )()
        resp = ipc._http_via_curl(
            "https://api.openai.com/v1/models", "", True, 6.0,
            include_headers=True, warm_probe=True,
        )
        self.assertTrue(resp.ok)
        self.assertEqual(resp.status, 401)
        self.assertEqual(resp.connect_ms, 90)
        self.assertEqual(resp.tls_ms, 150)
        self.assertIsNone(resp.warm_latency_ms)
        self.assertIsNone(resp.warm_ttfb_ms)
        self.assertIsNone(resp.connection_reused)

    def test_timing_roundtrip_recompute_validation_and_format(self) -> None:
        probe = {"id": "openai_api", "name": "OpenAI / Codex API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        resp = ipc.HttpResponse(
            ok=True, status=401, latency_ms=340,
            connect_ms=82, tls_ms=145, ttfb_ms=320,
            warm_latency_ms=120, warm_ttfb_ms=112, connection_reused=True,
            client_mode="curl",
        )
        chk = ipc.evaluate_service_probe(probe, resp)
        self.assertEqual(chk.timing, {
            "connect_ms": 82, "tls_ms": 145, "ttfb_ms": 320, "total_ms": 340,
            "warm_ttfb_ms": 112, "warm_ms": 120, "reused": True,
        })
        self.assertEqual(ipc._format_timing_line(chk.timing), "TCP 82ms · TLS 145ms · TTFB 320ms · 热连 112ms")
        self.assertEqual(
            ipc._format_timing_line({**chk.timing, "warm_ttfb_ms": None}),
            "TCP 82ms · TLS 145ms · TTFB 320ms · 热连 120ms",
        )
        self.assertEqual(
            ipc._format_timing_line({**chk.timing, "reused": False}),
            "TCP 82ms · TLS 145ms · TTFB 320ms",
        )

        # 重算完整保留 timing 并拒绝非法 timing
        report_dict = {
            "schema_version": 2,
            "ipv4": "203.0.113.20",
            "country": "US",
            "ip_type": "isp/residential",
            "checks": [
                {"id": "egress_ip", "name": "出口 IP 与地区", "status": "pass", "summary": "US", "layer": "egress"},
                asdict(chk),
                {"id": "openai_web", "name": "服务: ChatGPT Web", "status": "pass", "summary": "ok", "latency_ms": 200, "layer": "L1"},
            ],
        }
        recomputed = ipc.recompute_report_from_dict(report_dict, target_services=("codex",))
        re_api = next(c for c in recomputed.checks if c.id == "openai_api")
        self.assertEqual(re_api.timing, chk.timing)
        self.assertIn("耗时拆解: TCP 82ms · TLS 145ms · TTFB 320ms · 热连 112ms", ipc.format_report(recomputed, use_color=False))

        bad_dict = json.loads(json.dumps(report_dict))
        bad_dict["checks"][1]["timing"] = {"connect_ms": -5}
        with self.assertRaises(ValueError):
            ipc.recompute_report_from_dict(bad_dict, target_services=("codex",))

    @patch.dict(os.environ, {}, clear=True)
    def test_run_all_checks_enables_warm_probe_only_for_primary_apis(self) -> None:
        v4 = {
            "ip": "203.0.113.20", "country": "US", "region": "CA", "city": "San Jose",
            "asn": "AS12345", "isp": "Test ISP", "org": "Test Org", "timezone": "America/Los_Angeles",
            "hosting": False, "proxy": False, "mobile": False,
        }
        seen_warm: Dict[str, bool] = {}

        def fake_http(url, proxy="", direct=False, timeout=8.0, ip_version=None,
                      include_headers=False, prefer_browser_tls=False, headers=None, warm_probe=False):
            seen_warm[url] = warm_probe
            return ipc.HttpResponse(ok=True, status=200, body="ok", latency_ms=100)

        with patch.object(ipc, "fetch_ipv4_info", return_value=v4), \
                patch.object(ipc, "fetch_ipv6_info", return_value=("", "")), \
                patch.object(ipc, "http_get", side_effect=fake_http):
            ipc.run_all_checks("", "direct", True, 1)

        primary_urls = {p["url"] for p in ipc.SERVICE_PROBES if p["id"] in ipc.TARGET_PRIMARY_API_IDS}
        for p in ipc.SERVICE_PROBES:
            self.assertEqual(seen_warm[p["url"]], p["url"] in primary_urls)

    def test_v21_network_scoring_matches_real_node_profiles_and_soft_cap(self) -> None:
        from ip_purity_check.models import DimensionScore
        from ip_purity_check.scoring import (
            compute_weighted_overall_score,
            network_speed_tier,
            score_network,
        )

        def make_apis(specs):
            result = {}
            for eid, lat, warm, failed in specs:
                if failed:
                    result[eid] = ipc.CheckResult(
                        eid, "fail", "timeout", id=eid, reason_code="CONNECT_TIMEOUT",
                        latency_ms=lat, layer="L1",
                    )
                else:
                    result[eid] = ipc.CheckResult(
                        eid, "pass", "ok", id=eid, latency_ms=lat, layer="L1",
                        timing={"warm_ttfb_ms": warm, "warm_ms": warm, "reused": True},
                    )
            return result

        # 1. 丝滑快线 (Bage JP 样本) -> 100 极速
        fast = score_network(make_apis([
            ("openai_api", 402, 276, False), ("claude_api", 274, 114, False),
            ("google_gemini_api", 539, 264, False), ("antigravity_api", 498, 99, False),
        ]))
        self.assertEqual(fast.score, 100)
        self.assertEqual(fast.status, "pass")
        self.assertEqual(network_speed_tier(fast.score), "fast")
        self.assertEqual(network_speed_tier(80), "smooth")
        self.assertEqual(network_speed_tier(79), "slow")

        # 2. 建连丢包节点 (AWS Osaka 样本) -> ~52 卡顿，短板封顶压到 ~76 WARN（不再是 94）
        osaka = score_network(make_apis([
            ("openai_api", 1364, 344, False), ("claude_api", 1920, 187, False),
            ("google_gemini_api", 801, 218, False), ("antigravity_api", 1739, 448, False),
        ]))
        self.assertLess(osaka.score, 60)
        self.assertEqual(network_speed_tier(osaka.score), "sluggish")
        osaka_overall = compute_weighted_overall_score({
            "reputation": DimensionScore(92, "warn", "partial"),
            "services": DimensionScore(92, "pass", "full"),
            "network": osaka,
            "consistency": DimensionScore(100, "pass", "full"),
        })
        self.assertLessEqual(osaka_overall, 79)
        self.assertGreaterEqual(osaka_overall, 58)

        # 3. 1/4 核心 API 挂掉 + 慢响应 -> 网络分极低且低于 30
        one_down = score_network(make_apis([
            ("openai_api", 1242, 367, False), ("claude_api", 5006, 0, True),
            ("google_gemini_api", 2376, 209, False), ("antigravity_api", 1237, 191, False),
        ]))
        self.assertLess(one_down.score, 30)
        self.assertEqual(one_down.status, "fail")

        # 4. 4/4 核心 API 全挂 -> 归零
        all_down = score_network(make_apis([
            ("openai_api", 8000, 0, True), ("claude_api", 8000, 0, True),
            ("google_gemini_api", 8000, 0, True), ("antigravity_api", 8000, 0, True),
        ]))
        self.assertEqual(all_down.score, 0)
        self.assertEqual(all_down.status, "fail")

        # 5. 短板软封顶下限保护：单纯极慢（无关键失败）不会误压入 < 55 FAIL
        slow_only_overall = compute_weighted_overall_score({
            "reputation": DimensionScore(100, "pass", "full"),
            "services": DimensionScore(100, "pass", "full"),
            "network": DimensionScore(15, "fail", "full"),
            "consistency": DimensionScore(100, "pass", "full"),
        })
        self.assertEqual(slow_only_overall, 58)

    @patch("ip_purity_check.cli.http_get")
    def test_fetch_ipv6_observation_falls_back_on_http_406(self, mock_http) -> None:
        calls = []

        def fake_get(url, proxy, direct, timeout=8.0, ip_version=None,
                     include_headers=False, prefer_browser_tls=False, headers=None, warm_probe=False):
            calls.append((url, ip_version))
            if "api6.ipify.org" in url:
                return ipc.HttpResponse(ok=True, status=200, body=json.dumps({"ip": "2001:db8::1"}))
            return ipc.HttpResponse(ok=True, status=406, body="Not Acceptable")

        mock_http.side_effect = fake_get
        obs = ipc.fetch_ipv6_observation("", False, 5.0)
        self.assertEqual(obs["status"], "observed")
        self.assertEqual(obs["ip"], "2001:db8::1")
        self.assertEqual(obs["country"], "")
        self.assertEqual(len(calls), 2)
        self.assertIn("v6.ipinfo.io", calls[0][0])
        self.assertIn("api6.ipify.org", calls[1][0])

    def test_structured_meta_and_service_detail_codes(self) -> None:
        from ip_purity_check.models import CheckResult
        from ip_purity_check.policy import assess_services

        # 1. Service probes emit structured http_status / region_denied / error meta
        probe_api = {"id": "openai_api", "name": "OpenAI / Codex API", "url": "https://api.openai.com/v1/models", "kind": "api"}
        r_401 = ipc.evaluate_service_probe(probe_api, ipc.HttpResponse(ok=True, status=401, latency_ms=220))
        self.assertEqual(r_401.meta, {"http_status": 401})

        r_denied = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=True, status=403, body='{"error":{"code":"unsupported_country"}}', latency_ms=190),
        )
        self.assertEqual(r_denied.meta, {"http_status": 403, "region_denied": True})

        r_timeout = ipc.evaluate_service_probe(
            probe_api,
            ipc.HttpResponse(ok=False, status=0, error="Connection timed out", error_type="CONNECT_TIMEOUT", latency_ms=5000),
        )
        self.assertEqual(r_timeout.meta, {"error": "Connection timed out"})

        # 2. IPv6 emits structured ipv6_state
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "", "").meta, {"ipv6_state": "no_ipv6"})
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "2001:db8::1", "US").meta, {"ipv6_state": "match"})
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "2001:db8::1", "CN").meta, {"ipv6_state": "mismatch"})
        self.assertEqual(ipc.evaluate_ipv6_leak("US", "2001:db8::1", "").meta, {"ipv6_state": "unverified_no_country"})
        self.assertEqual(
            ipc.evaluate_ipv6_leak("US", "", "", ipv6_status="unverified").meta,
            {"ipv6_state": "unverified_probe"},
        )

        # 3. Reputation checks emit structured score/reports/risk/flags/unconfigured meta
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ipc.check_abuseipdb("1.1.1.1", "", True, 5.0).meta, {"unconfigured": True})
            self.assertEqual(ipc.check_scamalytics("1.1.1.1", "", True, 5.0).meta, {"unconfigured": True})
            self.assertEqual(ipc.check_ipqs("1.1.1.1", "", True, 5.0).meta, {"unconfigured": True})

        with patch.dict(os.environ, {
            "ABUSEIPDB_API_KEY": "k1",
            "SCAMALYTICS_API_URL": "https://api.scamalytics.com/test",
            "SCAMALYTICS_API_KEY": "k2",
            "IPQS_API_KEY": "k3",
        }, clear=True):
            with patch("ip_purity_check.cli.http_get") as mock_get:
                mock_get.return_value = ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({"data": {"abuseConfidenceScore": 5, "totalReports": 2}}),
                )
                self.assertEqual(ipc.check_abuseipdb("1.1.1.1", "", True, 5.0).meta, {"score": 5, "reports": 2})

                mock_get.return_value = ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({"status": "ok", "score": 12, "risk": "low"}),
                )
                self.assertEqual(ipc.check_scamalytics("1.1.1.1", "", True, 5.0).meta, {"score": 12, "risk": "low"})

                mock_get.return_value = ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({"success": True, "fraud_score": 72, "proxy": True, "vpn": False}),
                )
                self.assertEqual(ipc.check_ipqs("1.1.1.1", "", True, 5.0).meta, {"score": 72, "flags": ["proxy"]})

                mock_get.return_value = ipc.HttpResponse(
                    ok=True, status=200,
                    body=json.dumps({"success": False, "message": "Insufficient credits"}),
                )
                self.assertEqual(ipc.check_ipqs("1.1.1.1", "", True, 5.0).meta, {"api_message": "Insufficient credits"})

        # 4. assess_services emits structured detail_codes aligned with detail
        checks_by_id = {
            "openai_api": CheckResult("Codex API", "warn", "", id="openai_api", reason_code="SERVICE_RATE_LIMITED", latency_ms=200, layer="L2"),
            "openai_web": CheckResult("ChatGPT Web", "warn", "", id="openai_web", reason_code="WEB_CHALLENGE", latency_ms=300, layer="L2"),
            "claude_api": CheckResult("Claude API", "pass", "", id="claude_api", latency_ms=150, layer="L1"),
            "claude_web": CheckResult("Claude Web", "pass", "", id="claude_web", latency_ms=250, layer="L1"),
            "claude_web_safari": CheckResult("Safari", "warn", "", id="claude_web_safari", reason_code="WEB_CHALLENGE", layer="L2"),
            "google_gemini_api": CheckResult("Gemini API", "pass", "", id="google_gemini_api", latency_ms=180, layer="L1"),
            "google_oauth": CheckResult("Google OAuth", "pass", "", id="google_oauth", latency_ms=210, layer="L1"),
            "antigravity_api": CheckResult("AGY API", "pass", "", id="antigravity_api", latency_ms=240, layer="L1"),
            "antigravity_daily": CheckResult("AGY Daily", "pass", "", id="antigravity_daily", latency_ms=260, layer="L1"),
        }
        svcs = {s.id: s for s in assess_services(checks_by_id)}
        self.assertEqual(svcs["codex"].detail_codes, ["api:rate_limited", "web:challenge"])
        self.assertEqual(svcs["claude"].detail_codes, ["latency", "safari:challenge"])
        self.assertEqual(svcs["gemini"].detail_codes, ["latency"])
        self.assertEqual(svcs["antigravity"].detail_codes, ["latency", "gateway_ok"])

    def test_recompute_preserves_and_validates_check_meta(self) -> None:
        payload = {
            "schema_version": 2,
            "ipv4": "192.0.2.10",
            "country": "US",
            "city": "Los Angeles",
            "ip_type": "hosting",
            "checks": [
                {
                    "id": "egress_ip", "name": "出口 IP 与地区", "status": "pass",
                    "summary": "192.0.2.10 (US Los Angeles) — 主流支持地区", "layer": "egress",
                    "meta": {"egress_state": "preferred"},
                },
                {
                    "id": "abuseipdb", "name": "AbuseIPDB 滥用库", "status": "pass",
                    "summary": "干净 (置信分 0, 举报 0 次)", "layer": "reputation",
                    "meta": {"score": 0, "reports": 0},
                },
                {
                    "id": "openai_api", "name": "服务: OpenAI / Codex API", "status": "pass",
                    "summary": "可达 (HTTP 401，未带 Key 属正常, 210ms)", "latency_ms": 210, "layer": "L1",
                    "meta": {"http_status": 401},
                },
                {
                    "id": "claude_web_safari", "name": "服务: Claude Web (Safari 内核)", "status": "pass",
                    "summary": "可达，无验证阻断 (320ms) [Safari 内核]", "latency_ms": 320, "layer": "L2",
                    "reason_code": "WEB_OK", "client_mode": "webkit",
                    "meta": {"http_status": 200, "safari_state": "ok"},
                },
            ],
        }
        recomputed = ipc.recompute_report_from_dict(payload, target_services=("codex",))
        by_id = {c.id: c for c in recomputed.checks}
        self.assertEqual(by_id["egress_ip"].meta, {"egress_state": "preferred"})
        self.assertEqual(by_id["abuseipdb"].meta, {"score": 0, "reports": 0})
        self.assertEqual(by_id["openai_api"].meta, {"http_status": 401})
        self.assertEqual(by_id["claude_web_safari"].meta, {"http_status": 200, "safari_state": "ok"})

        # Invalid meta types must be rejected
        bad_payload = json.loads(json.dumps(payload))
        bad_payload["checks"][1]["meta"] = {"score": True}
        with self.assertRaises(ValueError):
            ipc.parse_recompute_input(bad_payload)

        bad_payload2 = json.loads(json.dumps(payload))
        bad_payload2["checks"][1]["meta"] = "not-a-dict"
        with self.assertRaises(ValueError):
            ipc.parse_recompute_input(bad_payload2)

        # Stale/contradictory egress_state & ipv6_state meta must be reconciled on recompute
        stale_payload = {
            "schema_version": 2,
            "ipv4": "192.0.2.10",
            "country": "US",
            "city": "Los Angeles",
            "ipv6": "",
            "ip_type": "hosting",
            "checks": [
                {
                    "id": "egress_ip", "name": "出口 IP 与地区", "status": "pass",
                    "summary": "192.0.2.10 (US Los Angeles) — 主流支持地区", "layer": "egress",
                    "meta": {"egress_state": "restricted"},
                },
                {
                    "id": "ipv6_leak", "name": "IPv6 泄漏检测", "status": "pass",
                    "summary": "未检测到 IPv6 出口", "layer": "egress",
                    "meta": {"ipv6_state": "match"},
                },
                {
                    "id": "openai_api", "name": "服务: OpenAI / Codex API", "status": "pass",
                    "summary": "可达 (HTTP 401, 210ms)", "latency_ms": 210, "layer": "L1",
                    "meta": {"http_status": 401},
                },
            ],
        }
        reconciled = ipc.recompute_report_from_dict(stale_payload, target_services=("codex",))
        rec_by_id = {c.id: c for c in reconciled.checks}
        self.assertEqual(rec_by_id["egress_ip"].meta, {"egress_state": "preferred"})
        self.assertEqual(rec_by_id["ipv6_leak"].meta, {"ipv6_state": "no_ipv6"})

        stale_payload["reason_codes"] = ["IP_SOURCE_MISMATCH"]
        stale_payload["checks"][1]["status"] = "unknown"
        stale_payload["checks"][1]["meta"] = {"ipv6_state": "unverified_no_country"}
        reconciled_conflict = ipc.recompute_report_from_dict(stale_payload, target_services=("codex",))
        rec_conflict_by_id = {c.id: c for c in reconciled_conflict.checks}
        self.assertEqual(rec_conflict_by_id["egress_ip"].meta, {"egress_state": "preferred_conflict"})
        self.assertEqual(rec_conflict_by_id["ipv6_leak"].meta, {"ipv6_state": "unverified_probe"})

        stale_payload["checks"][1]["status"] = "warn"
        stale_payload["checks"][1]["reason_code"] = "IPV6_UNVERIFIED"
        stale_payload["checks"][1]["meta"] = {"ipv6_state": "mismatch"}
        rec_warn = ipc.recompute_report_from_dict(stale_payload, target_services=("codex",))
        self.assertEqual({c.id: c for c in rec_warn.checks}["ipv6_leak"].meta, {"ipv6_state": "unverified_probe"})

        stale_payload["checks"][1]["status"] = "warn"
        stale_payload["checks"][1]["reason_code"] = ""
        stale_payload["checks"][1]["meta"] = {"ipv6_state": "unverified_missing_ipv6"}
        rec_warn_stale = ipc.recompute_report_from_dict(stale_payload, target_services=("codex",))
        self.assertEqual({c.id: c for c in rec_warn_stale.checks}["ipv6_leak"].meta, {"ipv6_state": "unverified_probe"})

        stale_payload["checks"][1]["status"] = "skip"
        stale_payload["checks"][1]["reason_code"] = ""
        stale_payload["checks"][1]["meta"] = {"ipv6_state": "match"}
        rec_skip = ipc.recompute_report_from_dict(stale_payload, target_services=("codex",))
        self.assertIsNone({c.id: c for c in rec_skip.checks}["ipv6_leak"].meta)


if __name__ == "__main__":
    unittest.main()
