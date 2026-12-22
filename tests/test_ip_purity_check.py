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
        self.assertEqual(missing_country.status, "warn")
        self.assertIn("无法确认", missing_country.summary)
        leak = ipc.evaluate_ipv6_leak("US", "240e::1", "CN")
        self.assertEqual(leak.status, "fail")
        self.assertTrue(leak.critical)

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
        report = ipc.Report(proxy_used="none", proxy_source="system/TUN", score=0, verdict="FAIL")
        recs = ipc.build_recommendations(report)
        self.assertTrue(any("未能获取 IPv4" in r for r in recs))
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
        mock_abuse.return_value = ipc.CheckResult("AbuseIPDB 滥用库", "pass", "干净")
        mock_ipqs.return_value = ipc.CheckResult("IPQualityScore 欺诈分", "skip", "未配置")
        mock_http.return_value = ipc.HttpResponse(ok=True, status=200, latency_ms=220)

        report = ipc.run_all_checks("http://127.0.0.1:7890", "cli (--proxy)", False, 5.0)
        self.assertEqual(report.verdict, "PASS")
        self.assertEqual(report.score, 100)
        self.assertTrue(any("scamalytics.com/ip/203.0.113.10" in x["url"] for x in report.manual_links))

        text = ipc.format_report(report, use_color=False)
        self.assertIn("203.0.113.10", text)
        self.assertIn("PASS", text)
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
            self.assertEqual(r_bad_num.status, "pass")

    @patch("ip_purity_check.cli.http_get")
    def test_check_ipqs_safe_int(self, mock_http) -> None:
        with patch.dict(os.environ, {"IPQS_API_KEY": "dummy"}, clear=False):
            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"success": True, "fraud_score": None, "proxy": False}),
            )
            res = ipc.check_ipqs("203.0.113.10", "", False, 5.0)
            self.assertEqual(res.status, "pass")
            self.assertIn("0/100", res.summary)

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
            checks=[ipc.CheckResult("服务: OpenAI API", "fail", "触发 Cloudflare 人机验证", details="目标站点在 API 探测中直接触发了 Cloudflare 质询")],
        )
        recs = ipc.build_recommendations(report)
        self.assertFalse(any("模拟浏览器 TLS 指纹" in r for r in recs))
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
            self.assertEqual(r_high.penalty, 20)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"score": "not-a-number", "risk": "low"}),
            )
            r_bad = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_bad.status, "warn")
            self.assertIn("非数字", r_bad.summary)

            mock_http.return_value = ipc.HttpResponse(
                ok=True, status=200,
                body=json.dumps({"score": 120, "risk": "low"}),
            )
            r_range = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_range.status, "warn")
            self.assertIn("超出范围", r_range.summary)

        with patch.dict(os.environ, {"SCAMALYTICS_API_URL": "http://insecure.example/v3/u", "SCAMALYTICS_API_KEY": "k"}, clear=False):
            r_http = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_http.status, "warn")
            self.assertIn("https://", r_http.summary)

        with patch.dict(os.environ, {"SCAMALYTICS_API_URL": "https://api11.scamalytics.com/v3/u?key=x", "SCAMALYTICS_API_KEY": "k"}, clear=False):
            r_qs = ipc.check_scamalytics("203.0.113.10", "", False, 5.0)
            self.assertEqual(r_qs.status, "warn")
            self.assertIn("查询参数", r_qs.summary)


if __name__ == "__main__":
    unittest.main()
