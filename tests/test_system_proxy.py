"""macOS 系统代理识别、绕过规则、历史隔离与端到端离线测试。"""

from __future__ import annotations

from dataclasses import asdict
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli, system_proxy
from test_v31 import history_sample, observe


FLCLASH_SCUTIL = """<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
    2 : *.local
    3 : 192.168.0.0/16
    4 : 169.254/16
  }
  ExcludeSimpleHostnames : 1
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 7890
  SOCKSProxy : 127.0.0.1
}
"""


class SystemProxyParsingTests(unittest.TestCase):
    def test_parse_flclash_scutil_and_protocol_selection(self):
        cfg = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        self.assertEqual(cfg.http_proxy, "http://127.0.0.1:7890")
        self.assertEqual(cfg.https_proxy, "http://127.0.0.1:7890")
        self.assertEqual(cfg.socks_proxy, "socks5h://127.0.0.1:7890")
        self.assertTrue(cfg.exclude_simple)
        self.assertFalse(cfg.pac_enabled)
        self.assertEqual(
            cfg.exceptions,
            ("127.0.0.1", "localhost", "*.local", "192.168.0.0/16", "169.254/16"),
        )
        self.assertEqual(system_proxy.select_system_proxy(cfg), ("http://127.0.0.1:7890", "system (macOS)"))

    def test_https_only_socks_only_ipv6_and_pac_modes(self):
        https_only = system_proxy._parse_scutil_proxy("""<dictionary> {
          HTTPEnable : 0
          HTTPSEnable : 1
          HTTPSProxy : ::1
          HTTPSPort : 7890
        }""")
        self.assertEqual(https_only.https_proxy, "http://[::1]:7890")
        self.assertEqual(https_only.http_proxy, "")
        self.assertEqual(
            system_proxy.resolve_url_proxy("https://api.openai.com/v1/models", "http://[::1]:7890", False, https_only),
            ("http://[::1]:7890", False),
        )
        self.assertEqual(
            system_proxy.resolve_url_proxy("http://ip-api.com/json/", "http://[::1]:7890", False, https_only),
            ("", True),
        )

        socks_only = system_proxy._parse_scutil_proxy("""<dictionary> {
          SOCKSEnable : 1
          SOCKSProxy : 127.0.0.1
          SOCKSPort : 1080
        }""")
        self.assertEqual(system_proxy.select_system_proxy(socks_only), ("socks5h://127.0.0.1:1080", "system (macOS)"))

        http_and_socks = system_proxy._parse_scutil_proxy("""<dictionary> {
          HTTPEnable : 1
          HTTPProxy : 127.0.0.1
          HTTPPort : 8080
          HTTPSEnable : 0
          SOCKSEnable : 1
          SOCKSProxy : 127.0.0.1
          SOCKSPort : 1080
        }""")
        self.assertEqual(system_proxy.select_system_proxy(http_and_socks), ("socks5h://127.0.0.1:1080", "system (macOS)"))
        self.assertEqual(
            system_proxy.resolve_url_proxy("https://api.openai.com/v1/models", "socks5h://127.0.0.1:1080", False, http_and_socks),
            ("socks5h://127.0.0.1:1080", False),
        )

        pac_only = system_proxy._parse_scutil_proxy("""<dictionary> {
          ProxyAutoConfigEnable : 1
          ProxyAutoConfigURLString : https://pac.example/secret-token.pac
        }""")
        self.assertEqual(system_proxy.select_system_proxy(pac_only), ("", "system (macOS PAC)"))

        invalid_port = system_proxy._parse_scutil_proxy("""<dictionary> {
          HTTPEnable : 1
          HTTPProxy : 127.0.0.1
          HTTPPort : 0
        }""")
        self.assertFalse(invalid_port.has_fixed_proxy)

        # 主机名大小写归一化，且拒绝 IPv6 scope ID（%）、双引号与控制字符
        self.assertEqual(system_proxy._format_proxy_url("http", "Proxy.LOCAL", 7890), "http://proxy.local:7890")
        self.assertEqual(system_proxy._format_proxy_url("http", "2001:DB8::1", 7890), "http://[2001:db8::1]:7890")
        for bad_host in ("fe80::1%en0", "[fe80::1%en0]", '127.0.0.1"bad', "127.0.0.1\x00", "bad\x7fhost"):
            self.assertEqual(system_proxy._format_proxy_url("http", bad_host, 7890), "", bad_host)

    def test_parse_scutil_ignores_nested_scoped_dictionaries_and_exceptions(self):
        scoped_disable = """<dictionary> {
          ExceptionsList : <array> {
            0 : *.local
            1 : 169.254/16
          }
          HTTPEnable : 1
          HTTPPort : 7890
          HTTPProxy : 127.0.0.1
          HTTPSEnable : 1
          HTTPSPort : 7890
          HTTPSProxy : 127.0.0.1
          __SCOPED__ : <dictionary> {
            utun4 : <dictionary> {
              ExceptionsList : <array> {
                0 : corp.internal
              }
              HTTPEnable : 0
              HTTPSEnable : 0
              ProxyAutoConfigEnable : 1
            }
          }
        }"""
        cfg = system_proxy._parse_scutil_proxy(scoped_disable)
        self.assertEqual(cfg.http_proxy, "http://127.0.0.1:7890")
        self.assertEqual(cfg.https_proxy, "http://127.0.0.1:7890")
        self.assertEqual(cfg.exceptions, ("*.local", "169.254/16"))
        self.assertFalse(cfg.pac_enabled)

        scoped_only = """<dictionary> {
          HTTPEnable : 0
          __SCOPED__ : <dictionary> {
            en0 : <dictionary> {
              HTTPEnable : 1
              HTTPProxy : 10.0.0.2
              HTTPPort : 8080
            }
          }
        }"""
        cfg_none = system_proxy._parse_scutil_proxy(scoped_only)
        self.assertFalse(cfg_none.has_fixed_proxy)
        self.assertEqual(system_proxy.select_system_proxy(cfg_none)[0], "")

    def test_scproxy_fallback_rewrites_socks_scheme(self):
        fake_scproxy = SimpleNamespace(
            _get_proxies=lambda: {"socks": "http://127.0.0.1:1080"},
            _get_proxy_settings=lambda: {"exclude_simple": True, "exceptions": ("*.local", "10.0.0.0/8")},
        )
        with patch.object(system_proxy.sys, "platform", "darwin"), \
                patch.object(system_proxy.subprocess, "run", side_effect=OSError("no scutil")), \
                patch.dict(sys.modules, {"_scproxy": fake_scproxy}):
            cfg = system_proxy.read_macos_system_proxy()
        self.assertEqual(cfg.socks_proxy, "socks5h://127.0.0.1:1080")
        self.assertEqual(cfg.exceptions, ("*.local", "10.0.0.0/8"))
        self.assertTrue(cfg.exclude_simple)

    def test_bypass_rules_match_domains_cidr_and_simple_hosts(self):
        cfg = system_proxy.SystemProxyConfig(
            https_proxy="http://127.0.0.1:7890",
            http_proxy="http://127.0.0.1:7890",
            exceptions=(".local", "192.168.0.0/16", "169.254/16", "api.openai.com", "fe80::/10", "[::1]"),
            exclude_simple=True,
        )
        for bypassed in (
            "http://intranet/status",
            "https://printer.local/",
            "https://api.openai.com./v1/models",
            "http://192.168.1.50/test",
            "http://169.254.10.20/",
            "https://api.openai.com/v1/models",
            "http://[fe80::1]/",
            "http://[::1]:8080/",
        ):
            with self.subTest(bypassed=bypassed):
                self.assertEqual(
                    system_proxy.resolve_url_proxy(bypassed, cfg.https_proxy, False, cfg),
                    ("", True),
                )
        # .local 仅匹配子域（与 macOS CFNetwork 一致），不匹配根标签，且 [::1] 不得误作 fnmatch 字符集
        no_simple = system_proxy.SystemProxyConfig(
            https_proxy="http://127.0.0.1:7890",
            exceptions=(".local", "[::1]"),
            exclude_simple=False,
        )
        self.assertEqual(
            system_proxy.resolve_url_proxy("https://local/", no_simple.https_proxy, False, no_simple),
            ("http://127.0.0.1:7890", False),
        )
        self.assertEqual(
            system_proxy.resolve_url_proxy("https://1/", no_simple.https_proxy, False, no_simple),
            ("http://127.0.0.1:7890", False),
        )
        self.assertEqual(
            system_proxy.resolve_url_proxy("https://api.anthropic.com/v1/messages", cfg.https_proxy, False, cfg),
            ("http://127.0.0.1:7890", False),
        )


class SystemProxyPriorityAndIntegrationTests(unittest.TestCase):
    def test_five_level_proxy_priority(self):
        flclash = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        with patch.object(cli, "read_macos_system_proxy", return_value=flclash), \
                patch.dict(os.environ, {"ALL_PROXY": "socks5h://127.0.0.1:1080"}, clear=True):
            self.assertEqual(cli.detect_proxy("http://127.0.0.1:9999", True), ("", "direct (--direct)"))
            self.assertEqual(cli.detect_proxy("http://127.0.0.1:9999", False), ("http://127.0.0.1:9999", "cli (--proxy)"))
            self.assertEqual(cli.detect_proxy(None, False), ("socks5h://127.0.0.1:1080", "env (ALL_PROXY)"))
        with patch.object(cli, "read_macos_system_proxy", return_value=flclash), \
                patch.dict(os.environ, {}, clear=True):
            proxy, source, cfg = cli.detect_proxy_config(None, False)
            self.assertEqual((proxy, source), ("http://127.0.0.1:7890", "system (macOS)"))
            self.assertEqual(cfg, flclash)
        with patch.object(cli, "read_macos_system_proxy", return_value=system_proxy.SystemProxyConfig()), \
                patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli.detect_proxy(None, False), ("", "system/TUN (未检测到代理环境变量)"))

    def test_live_cli_uses_macos_system_proxy_displays_label_and_isolates_history(self):
        flclash = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        seen_proxies = {}

        def respond(url, proxy, direct, *args, **kwargs):
            seen_proxies[url] = (proxy, direct)
            if "v6.ipinfo.io" in url:
                return cli.HttpResponse(False, error="TLS", error_type="TLS_FAILURE")
            if "ipinfo.io" in url:
                return cli.HttpResponse(True, 200, body='{"ip":"198.51.100.10","country":"JP","org":"AS64510 JP ISP"}')
            if "ip-api.com" in url:
                return cli.HttpResponse(True, 200, body='{"status":"success","query":"198.51.100.10","countryCode":"JP"}')
            code = 401 if "openai.com" in url else 405 if "anthropic.com" in url else 404 if "googleapis.com" in url else 200
            return cli.HttpResponse(
                True, code, latency_ms=220, ttfb_ms=180, client_mode="curl",
                warm_ttfb_ms=90, warm_latency_ms=100, warm_http_status=code, warm_exit_code=0, connection_reused=True,
            )

        with TemporaryDirectory() as root, \
                patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=flclash), \
                patch.object(cli, "has_browser_tls_client", return_value=False), \
                patch.object(cli, "http_get", side_effect=respond):
            with patch("sys.stdout", io.StringIO()) as out:
                self.assertEqual(cli.main(["--history", "--no-color", "--verbose"]), 0)
            rendered = out.getvalue()
            self.assertIn("代理配置  http://127.0.0.1:7890  [macOS 系统代理]", rendered)
            self.assertIn("终端未设置代理环境变量", rendered)
            self.assertIn("当前 IP 1 次", rendered)
            self.assertEqual(seen_proxies["https://api.openai.com/v1/models"], ("http://127.0.0.1:7890", False))
            self.assertEqual(seen_proxies["http://ip-api.com/json/?fields=status,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,timezone,query"],
                             ("http://127.0.0.1:7890", False))

            # 修改系统绕过规则后，历史路径必须隔离且数据库不得落盘明文绕过规则。
            alt = system_proxy.SystemProxyConfig(
                https_proxy=flclash.https_proxy,
                http_proxy=flclash.http_proxy,
                socks_proxy=flclash.socks_proxy,
                exceptions=(*flclash.exceptions, "private-bypass.invalid"),
                exclude_simple=flclash.exclude_simple,
            )
            with patch.object(cli, "read_macos_system_proxy", return_value=alt), \
                    patch("sys.stdout", io.StringIO()) as out_json:
                self.assertEqual(cli.main(["--history", "--json"]), 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["proxy_source"], "system (macOS)")
            self.assertEqual(payload["history"]["path_runs"], 1)
            db_bytes = (Path(root) / "ip-purity-check" / "history.sqlite3").read_bytes()
            self.assertNotIn(b"private-bypass.invalid", db_bytes)

        # --recompute 必须保持完全离线，不读取系统代理，且保留系统代理建议幂等性。
        with patch.object(cli, "read_macos_system_proxy", side_effect=AssertionError), \
                patch("sys.stdin", io.StringIO(json.dumps(payload))), \
                patch("sys.stdout", io.StringIO()) as recomputed_out:
            self.assertEqual(cli.main(["--recompute"]), 0)
        replayed = json.loads(recomputed_out.getvalue())
        self.assertEqual(replayed["proxy_source"], "system (macOS)")
        self.assertTrue(any("macOS 系统代理" in item for item in replayed["recommendations"]))

    def test_route_selected_per_endpoint_and_specific_proxy_connection_failure(self):
        from dataclasses import replace
        cfg = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        for bypass, failed_host, route, attributed in (
            (True, "api.openai.com", "system_bypass", False),
            (False, "api.openai.com", "system_proxy", False),
            (False, "127.0.0.1", "system_proxy", True),
        ):
            calls = {}
            def respond(url, proxy, direct, *args, **kwargs):
                calls[url] = (proxy, direct)
                if "api.openai.com" in url:
                    port = 7890 if failed_host == "127.0.0.1" else 443
                    return cli.HttpResponse(False, error=f"curl: (7) Failed to connect to {failed_host} port {port}: Connection refused",
                                            error_type="CONNECT_REFUSED", client_mode="curl")
                if "v6.ipinfo.io" in url:
                    return cli.HttpResponse(True, 200, body='{"ip":"2001:db8::8","country":"JP"}')
                if "ipinfo.io" in url:
                    return cli.HttpResponse(True, 200, body='{"ip":"198.51.100.10","country":"JP","org":"AS64510 JP ISP"}')
                if "ip-api.com" in url:
                    return cli.HttpResponse(True, 200, body='{"status":"success","query":"198.51.100.10","countryCode":"JP"}')
                return cli.HttpResponse(True, 200, latency_ms=200, client_mode="curl")

            rules = ("private-bypass.invalid",) + (("api.openai.com",) if bypass else ())
            with self.subTest(route=route, failure=failed_host), patch.dict(os.environ, {}, clear=True), \
                    patch.object(cli, "has_browser_tls_client", return_value=False), \
                    patch.object(cli, "http_get", side_effect=respond):
                r = cli.run_all_checks(cfg.https_proxy, "system (macOS)", False, 1, use_cache=False,
                                       system_proxy=replace(cfg, exceptions=rules))
                self.assertEqual(calls["https://api.openai.com/v1/models"],
                                 ("", True) if bypass else (cfg.https_proxy, False))
                self.assertEqual(calls["https://api.anthropic.com/v1/messages"], (cfg.https_proxy, False))
                by_id = {c.id: c for c in r.checks}
                self.assertEqual(by_id["openai_api"].meta.get("probe_route"), route)
                self.assertEqual(by_id["claude_api"].meta.get("probe_route"), "system_proxy")
                self.assertEqual(by_id["openai_api"].meta.get("proxy_connection_failed", False), attributed)
                self.assertEqual(r.verdict, "FAIL")
                self.assertEqual(any("代理端口连接失败" in t for t in r.recommendations), attributed)
                self.assertEqual("绕过系统代理" in cli.format_report(r, False, verbose=True), bypass)
                self.assertNotIn("private-bypass.invalid", json.dumps(asdict(r)))
                replay = cli.recompute_report_from_dict(asdict(r))
                self.assertEqual(replay.recommendations, r.recommendations)
                self.assertEqual([c.meta for c in replay.checks], [c.meta for c in r.checks])

    def test_bypass_prevents_region_and_account_inference_only_for_affected_targets(self):
        for route, endpoint, affected in (
            ("system_bypass", "openai_api", ["codex"]),
            ("no_proxy", "google_oauth", ["gemini", "antigravity"]),
        ):
            with self.subTest(route=route):
                base = asdict(history_sample(3, country="US", partial=False,
                                             challenge=False, ipqs={"shared_connection": False}))
                base.update(proxy_used="http://127.0.0.1:7890", proxy_source="system (macOS)")
                next(c for c in base["checks"] if c["id"] == endpoint)["meta"]["probe_route"] = route
                report = cli.recompute_report_from_dict(base)
                self.assertEqual([s.id for s in report.services if s.region_policy.status == "unknown"], affected)
                self.assertTrue(all(s.expected_response for s in report.services))
                self.assertEqual(report.usage["account"].code, "route")
                self.assertEqual(report.verdict, "WARN")
                self.assertIn("代理分流", report.verdict_label)
                clean = cli.recompute_report_from_dict(base, ("claude",))
                self.assertEqual(clean.verdict, "PASS")
                self.assertEqual(clean.usage["account"].code, "observe")
                self.assertEqual(clean.risk, report.risk)
                self.assertFalse(any("绕过" in r for r in clean.recommendations))

    def test_ip_lookup_only_bypass_keeps_reputation_but_never_assigns_its_region_to_services(self):
        from dataclasses import replace
        cfg = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        for lookup in ("ipinfo.io", "ipwho.is"):
            def respond(url, proxy, direct, *args, **kwargs):
                if "v6.ipinfo.io" in url:
                    return cli.HttpResponse(False, error_type="TLS_FAILURE")
                if "ipinfo.io" in url or "ipwho.is" in url:
                    if lookup not in url:
                        return cli.HttpResponse(True, 406)
                    self.assertEqual((proxy, direct), ("", True))
                    return cli.HttpResponse(True, 200, body='{"ip":"198.51.100.10","country":"CN","country_code":"CN"}')
                if "ip-api.com" in url or "ipify.org" in url:
                    return cli.HttpResponse(True, 403)
                self.assertEqual((proxy, direct), (cfg.https_proxy, False))
                return cli.HttpResponse(True, 200, latency_ms=120, body="{}", client_mode="curl")

            with self.subTest(lookup=lookup), patch.dict(os.environ, {}, clear=True), \
                    patch.object(cli, "has_browser_tls_client", return_value=False), \
                    patch.object(cli, "http_get", side_effect=respond):
                report = cli.run_all_checks(cfg.https_proxy, "system (macOS)", False, 1, use_cache=False,
                                            system_proxy=replace(cfg, exceptions=(lookup,)))
                self.assertEqual(report.country, "CN")
                self.assertTrue(all(s.expected_response for s in report.services))
                self.assertTrue(all(s.region_policy.status == "unknown" for s in report.services))
                self.assertEqual(report.usage["account"].code, "route")
                self.assertIn("PROXY_ROUTE_EXCEPTION", report.reason_codes)
                self.assertNotIn("EGRESS_UNVERIFIED", report.risk.reason_codes)
                source = next(c for c in report.checks if c.id == "egress_ip").meta["ip_sources"][0]
                self.assertEqual(source.get("probe_route"), "system_bypass")
                self.assertEqual(cli.recompute_report_from_dict(asdict(report)), report)
                self.assertIn("IP 查询绕过系统代理", cli.format_report(report, False))
                self.assertIn(lookup + " · 绕过系统代理", cli.format_report(report, False, verbose=True))

    def test_failed_at_proxy_matches_ipv4_and_ipv6_curl_errors(self):
        for proxy, error, expected in (
            ("http://127.0.0.1:7890", "curl: (7) Failed to connect to 127.0.0.1 port 7890 after 0 ms: Could not connect to server", True),
            ("http://127.0.0.1:7890", "curl: (7) Failed to connect to 127.0.0.1:7890; Connection refused", True),
            ("http://[::1]:7890", "curl: (7) Failed to connect to ::1 port 7890 after 0 ms: Could not connect to server", True),
            ("http://[::1]:7890", "curl: (7) Failed to connect to [::1] port 7890 after 0 ms: Could not connect to server", True),
            ("http://[::1]:7890", "curl: (7) Failed to connect to [::1]:7890; Connection refused", True),
            ("http://[0:0:0:0:0:0:0:1]:7890", "curl: (7) Failed to connect to ::1 port 7890 after 0 ms: Could not connect to server", True),
            ("http://[::1]:7890", "curl: (7) Failed to connect to ::1 port 7891 after 0 ms: Could not connect to server", False),
            ("http://[::1]:7890", "curl: (7) Failed to connect to ::2 port 7890 after 0 ms: Could not connect to server", False),
            ("http://[::1]:7890", "curl: (7) Failed to connect to api.openai.com port 443 after 10 ms: Could not connect to server", False),
            ("http://[::1]:7890", "curl: (7) Failed to connect to ::1:7890; Connection refused", False),
        ):
            with self.subTest(proxy=proxy, error=error):
                self.assertEqual(system_proxy.failed_at_proxy(proxy, error), expected)

    def test_reject_conflicting_proxy_failure_and_http_response(self):
        data = asdict(observe("US"))
        api = next(c for c in data["checks"] if c["id"] == "openai_api")
        api.update(status="fail", layer="L1", reason_code="CONNECT_REFUSED",
                   meta={"probe_route": "system_proxy", "proxy_connection_failed": True, "http_status": 407})
        with self.assertRaisesRegex(ValueError, "proxy_connection_failed"):
            cli.recompute_report_from_dict(data)

    def test_refused_system_proxy_and_pac_recommendations(self):
        base = asdict(observe("US"))
        base["proxy_used"] = "http://127.0.0.1:7890"
        base["proxy_source"] = "system (macOS)"
        api = next(c for c in base["checks"] if c["id"] == "openai_api")
        api.update(status="fail", reason_code="CONNECT_REFUSED", layer="L1", meta={"error": "CONNECT_REFUSED"})
        refused = cli.recompute_report_from_dict(base)
        self.assertFalse(any("代理端口" in r for r in refused.recommendations))
        self.assertTrue(any("拒绝连接的位置" in r for r in refused.recommendations))

        pac_data = asdict(observe("US"))
        pac_data["proxy_used"] = "none"
        pac_data["proxy_source"] = "system (macOS PAC)"
        pac_report = cli.recompute_report_from_dict(pac_data)
        self.assertTrue(any("PAC 自动代理" in r and "--proxy" in r for r in pac_report.recommendations))
        self.assertIn("macOS PAC 自动代理", cli.format_report(pac_report, False))

        # 出口/IPv6 不一致时不得吞掉 macOS 系统代理、CONNECT_REFUSED、--verify 或 PAC 提示。
        v6_refused = dict(base, ipv6="2001:db8::9", ipv6_country="GB",
                          client_checks={"codex": {"status": "verified", "elapsed_ms": 500}})
        v6_report = cli.recompute_report_from_dict(v6_refused)
        self.assertIn("IPV6_COUNTRY_MISMATCH", v6_report.reason_codes)
        self.assertTrue(any("拒绝连接的位置" in r for r in v6_report.recommendations))
        self.assertFalse(any("代理端口" in r for r in v6_report.recommendations))
        self.assertTrue(any("--verify 已临时注入" in r for r in v6_report.recommendations))
        pac_v6 = cli.recompute_report_from_dict(dict(pac_data, ipv6="2001:db8::9", ipv6_country="GB"))
        self.assertIn("IPV6_COUNTRY_MISMATCH", pac_v6.reason_codes)
        self.assertTrue(any("PAC 自动代理" in r for r in pac_v6.recommendations))

    def test_https_only_system_proxy_skips_direct_ip_api_and_preserves_history(self):
        https_only = system_proxy.SystemProxyConfig(https_proxy="http://127.0.0.1:7890")
        called_urls = []

        def respond(url, proxy, direct, *args, **kwargs):
            called_urls.append((url, proxy, direct))
            if "ip-api.com" in url:
                return cli.HttpResponse(True, 200, body='{"status":"success","query":"203.0.113.5","countryCode":"CN"}')
            if "v6.ipinfo.io" in url:
                return cli.HttpResponse(False, error="TLS", error_type="TLS_FAILURE")
            if "ipinfo.io" in url:
                return cli.HttpResponse(True, 200, body='{"ip":"198.51.100.10","country":"JP","org":"AS64510 JP ISP"}')
            code = 401 if "openai.com" in url else 405 if "anthropic.com" in url else 404 if "googleapis.com" in url else 200
            return cli.HttpResponse(
                True, code, latency_ms=200, ttfb_ms=160, client_mode="curl",
                warm_ttfb_ms=80, warm_latency_ms=90, warm_http_status=code, warm_exit_code=0, connection_reused=True,
            )

        with TemporaryDirectory() as root, \
                patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=https_only), \
                patch.object(cli, "has_browser_tls_client", return_value=False), \
                patch.object(cli, "http_get", side_effect=respond):
            with patch("sys.stdout", io.StringIO()) as out:
                self.assertEqual(cli.main(["--history", "--json"]), 0)
        payload = json.loads(out.getvalue())
        self.assertFalse(any("ip-api.com" in u for u, _, _ in called_urls))
        self.assertNotIn("IP_SOURCE_MISMATCH", payload["reason_codes"])
        self.assertTrue(all(s["region_policy"]["status"] == "supported" for s in payload["services"]))
        self.assertEqual(payload["history"]["runs"], 1)

    def test_cli_verify_forwards_macos_system_proxy_config(self):
        from ip_purity_check.models import ClientCheck
        flclash = system_proxy._parse_scutil_proxy(FLCLASH_SCUTIL)
        probe = observe("US")
        probe.proxy_used = "http://127.0.0.1:7890"
        probe.proxy_source = "system (macOS)"
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=flclash), \
                patch.object(cli, "run_all_checks", return_value=probe), \
                patch.object(cli, "verify_clients", return_value={"codex": ClientCheck("verified", 120)}) as vc, \
                patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--json", "--verify", "codex"]), 0)
        vc.assert_called_once_with(("codex",), "http://127.0.0.1:7890", False, system_proxy=flclash)
