#!/usr/bin/env python3
"""单元测试：验证评分、IP 类型识别、IPv6 泄漏、Cloudflare 拦截与 CLI 输出。"""

from __future__ import annotations

import json
import pathlib
import sys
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
        resp = ipc.HttpResponse(ok=True, status=401, latency_ms=280)
        res = ipc.evaluate_service_probe(probe, resp)
        self.assertEqual(res.status, "pass")
        self.assertEqual(res.penalty, 0)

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
        leak = ipc.evaluate_ipv6_leak("US", "240e::1", "CN")
        self.assertEqual(leak.status, "fail")
        self.assertTrue(leak.critical)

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


if __name__ == "__main__":
    unittest.main()
