import io
import json
import os
from pathlib import Path
import sys
from dataclasses import asdict
from unittest import TestCase
from unittest.mock import patch
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli
from test_v31 import observe


class TestSpur(TestCase):
    def test_optional_context_lookup_is_ip_bound_and_not_a_fourth_score(self):
        probe = observe("US")
        context = {"ip": probe.ipv4, "client": {"count": 82, "proxies": ["private vendor"]},
                   "infrastructure": "DATACENTER", "tunnels": [{"anonymous": True, "operator": "private vendor"}]}
        with patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=cli.SystemProxyConfig()), \
                patch.object(cli, "run_all_checks", return_value=probe), \
                patch.dict(os.environ, {"SPUR_TOKEN": "sensitive-marker"}, clear=True), \
                patch.object(cli, "http_get", return_value=cli.HttpResponse(True, 200, body=json.dumps(context))) as get:
            with patch("sys.stdout", io.StringIO()):
                cli.main(["--json"])
            get.assert_not_called()
            with patch("sys.stdout", io.StringIO()) as output:
                self.assertEqual(cli.main(["--json", "--spur"]), 0)
            self.assertNotIn("sensitive-marker", output.getvalue())
            self.assertNotIn("private vendor", output.getvalue())
            data = json.loads(output.getvalue())
            self.assertEqual(get.call_args.args[0], "https://api.spur.us/v2/context/192.0.2.8")
            self.assertEqual(get.call_args.kwargs["headers"]["Token"], "sensitive-marker")
            replay = cli.recompute_report_from_dict(data)
            self.assertEqual(asdict(replay), data)
            self.assertEqual(get.call_count, 1)
        self.assertEqual(replay.risk.providers_total, 3)
        self.assertEqual(replay.coverage.reputation_succeeded, 3)
        self.assertEqual(replay.risk.level, "elevated")
        self.assertIn("ANONYMOUS_TUNNEL", replay.reason_codes)
        self.assertIn("Spur 观测连接数 82", cli.format_report(replay, False))
        self.assertIn("不能换算为人数", cli.format_report(replay, False))
        data["spur"]["ipv4"] = "192.0.2.9"
        with self.assertRaises(ValueError):
            cli.recompute_report_from_dict(data)

    def test_invalid_or_wrong_address_cannot_supply_context(self):
        from ip_purity_check.network_context import parse_spur, read_spur
        for raw in ({"ip": "192.0.2.9", "client": {"count": 25}}, {"ip": "192.0.2.8", "client": {"count": True}},
                    {"ip": "192.0.2.8", "client": False, "infrastructure": "DATACENTER"},
                    {"ip": "192.0.2.8", "tunnels": ["corrupt"], "infrastructure": "DATACENTER"},
                    {"ip": "192.0.2.8", "tunnels": [{"anonymous": "false"}]}, {"ip": "192.0.2.8"}):
            with self.subTest(raw=raw), patch.dict(os.environ, {"SPUR_TOKEN": "dummy"}):
                value = read_spur("192.0.2.8", "", True, 1,
                                  lambda *a, **k: cli.HttpResponse(True, 200, body=json.dumps(raw)))
                self.assertEqual(value.status, "unavailable")
                self.assertIsNone(value.client_count)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(read_spur("192.0.2.8", "", True, 1, lambda *a, **k: None).status, "no_token")
        with patch.dict(os.environ, {"SPUR_TOKEN": "dummy"}, clear=True):
            self.assertEqual(read_spur("", "", True, 1, lambda *a, **k: None).status, "no_ip")
        with self.assertRaises(ValueError):
            parse_spur({"status": "unavailable", "client_count": 5}, "192.0.2.8")

    def test_token_headers_do_not_follow_redirects_or_read_curlrc(self):
        with patch.object(cli.shutil, "which", return_value="/test/curl"), patch.object(cli.subprocess, "run") as run:
            run.return_value = cli.subprocess.CompletedProcess([], 0, "", "")
            cli._http_via_curl("https://api.spur.us/", "", True, 1, headers={"Token": "sensitive"})
            args = run.call_args.args[0]
            self.assertEqual(args[1], "-q")
            self.assertNotIn("-L", args)
            self.assertNotIn("sensitive", str(args))
        handler = cli._HTTPSRedirectHandler()
        request = Request("https://api.spur.us/", headers={"Token": "sensitive"})
        self.assertIsNone(handler.redirect_request(request, None, 302, "", {}, "https://other.invalid/"))
