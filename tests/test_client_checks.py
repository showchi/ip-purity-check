"""用临时目录内的四个脱敏 CLI 替身走完整子进程路径，不接触本机已登录客户端。"""
from dataclasses import asdict
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli
from test_readiness import sample


class ClientChecksTests(TestCase):
    def test_do_not_run_client_from_cwd_or_its_symlinks(self):
        from ip_purity_check.client_checks import verify_clients
        with TemporaryDirectory() as root:
            old = os.getcwd()
            project = Path(root) / "workspace"
            tools = project / "bin"
            tools.mkdir(parents=True)
            (tools / "codex").write_text("#!/bin/sh\nexit 0\n")
            (tools / "codex").chmod(0o700)
            os.symlink(tools / "codex", Path(root) / "codex")
            try:
                os.chdir(project)
                with patch.dict(os.environ, {"PATH": os.pathsep.join([str(tools), root])}, clear=True), \
                        patch("subprocess.Popen", side_effect=AssertionError):
                    self.assertEqual(verify_clients(("codex",), "", True)["codex"].status, "missing")
                (Path(root) / ".git").mkdir()
                with patch("pathlib.Path.home", return_value=Path(root)), \
                        patch.dict(os.environ, {"PATH": str(tools)}, clear=True), \
                        patch("subprocess.Popen", side_effect=AssertionError):
                    self.assertEqual(verify_clients(("codex",), "", True)["codex"].status, "missing")
            finally:
                os.chdir(old)

    def test_home_and_root_cwd_allow_standard_bin_dirs_but_block_loose_cwd_files(self):
        from ip_purity_check.client_checks import _resolve_client
        with TemporaryDirectory() as root:
            old = os.getcwd()
            fake_home = Path(root).resolve()
            user_bin = fake_home / "bin"
            user_bin.mkdir()
            good = user_bin / "codex"
            good.write_text("#!/bin/sh\nexit 0\n")
            good.chmod(0o700)
            loose = fake_home / "claude"
            loose.write_text("#!/bin/sh\nexit 0\n")
            loose.chmod(0o700)
            os.symlink(loose, user_bin / "claude")
            try:
                os.chdir(fake_home)
                with patch("pathlib.Path.home", return_value=fake_home), \
                        patch.dict(os.environ, {"PATH": os.pathsep.join([str(fake_home), str(user_bin)])}, clear=True):
                    found, exec_path, temp_root = _resolve_client("codex")
                    self.assertEqual(Path(found).resolve(), good)
                    self.assertEqual(exec_path, str(user_bin))
                    self.assertTrue(os.path.isdir(temp_root))
                    blocked, _, _ = _resolve_client("claude")
                    self.assertEqual(blocked, "")
                os.chdir(os.path.sep)
                with patch.dict(os.environ, {"PATH": os.pathsep.join(["/", "/bin", "/usr/bin"])}, clear=True):
                    found_sh, root_path, root_temp = _resolve_client("sh")
                    self.assertTrue(found_sh.endswith("/sh"))
                    self.assertIn("/bin", root_path.split(os.pathsep))
                    self.assertNotIn("/", root_path.split(os.pathsep))
                    self.assertTrue(os.path.isdir(root_temp))
            finally:
                os.chdir(old)

    def test_no_client_no_false_success_and_no_probe_overrides(self):
        from ip_purity_check.client_checks import verify_clients
        with patch.dict(os.environ, {"PATH": ""}, clear=True):
            results = verify_clients(("codex",), "", True)
        self.assertEqual(results["codex"].status, "missing")
        data = sample("US")
        data["client_checks"] = {k: asdict(v) for k, v in results.items()}
        report = cli.recompute_report_from_dict(data, ("codex",))
        self.assertEqual((report.verdict, report.services[0].api_status), ("WARN", "pass"))
        self.assertIn("未找到客户端", cli.format_report(report, False))
        other = cli.recompute_report_from_dict(asdict(report), ("claude",))
        self.assertEqual(other.verdict, "PASS")
        self.assertNotIn("未找到客户端", cli.format_report(other, False))
        data["client_checks"]["codex"]["status"] = "verified"
        data["checks"][2]["meta"]["http_status"] = 403
        self.assertEqual(cli.recompute_report_from_dict(data, ("codex",)).verdict, "FAIL")
        data["client_checks"]["codex"]["exec"] = "not-a-command"
        with self.assertRaises(ValueError):
            cli.recompute_report_from_dict(data)

    def test_malformed_error_and_timeout_are_inconclusive(self):
        from ip_purity_check import client_checks
        import subprocess
        with patch.object(client_checks.shutil, "which", return_value="/synthetic/tool"), \
                patch.object(client_checks.secrets, "token_hex", return_value="abcd"), \
                patch.object(client_checks.subprocess, "Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.returncode = 0
            for service, raw in (("gemini", b'{"response":"IPPC-abcd","error":{"code":403}}'),
                                 ("claude", b'{"type":"result","subtype":"error","result":"IPPC-abcd"}'),
                                 ("antigravity", b'{"status":"ERROR","response":"IPPC-abcd"}'),
                                 ("codex", b'{"type":"item.completed","item":{"type":"agent_message","text":"IPPC-abcd"}}'),
                                 ("gemini", b'{"response":"reply IPPC-abcd"}')):
                proc.communicate.return_value = raw, None
                self.assertEqual(client_checks.verify_clients((service,), "", True)[service].status, "unexpected")
            for raw in (b'{"response":"IPPC-abcd","error":{}}', b'{"response":"IPPC-abcd","status":"FAILED"}'):
                proc.communicate.return_value = raw, None
                self.assertEqual(client_checks.verify_clients(("gemini",), "", True)["gemini"].status, "unexpected")
            codex_with_null_error_and_tail = (
                b'{"type":"turn.started","error":null}\n'
                b'{"type":"item.completed","error":null,"item":{"type":"agent_message","text":"IPPC-abcd"}}\n'
                b'{"type":"turn.completed","error":null}\n'
                b'{"type":"thread.completed"}\n'
            )
            proc.communicate.return_value = codex_with_null_error_and_tail, None
            self.assertEqual(client_checks.verify_clients(("codex",), "", True)["codex"].status, "verified")
            proc.communicate.return_value = b"x" * (client_checks._MAX_OUTPUT_BYTES + 1), None
            self.assertEqual(client_checks.verify_clients(("gemini",), "", True)["gemini"].status, "unexpected")
            proc.communicate.side_effect = subprocess.TimeoutExpired([], 1)
            with patch.object(os, "killpg", side_effect=PermissionError, create=True):
                proc.kill.reset_mock()
                self.assertEqual(client_checks.verify_clients(("codex",), "", True)["codex"].status, "timeout")
                if os.name == "posix":
                    proc.kill.assert_called_once()
            with patch.object(os, "killpg", create=True) as terminate:
                self.assertEqual(client_checks.verify_clients(("codex",), "", True)["codex"].status, "timeout")
                if os.name == "posix":
                    terminate.assert_called_once()
            proc.communicate.side_effect = KeyboardInterrupt
            with patch.object(os, "killpg", create=True) as terminate, self.assertRaises(KeyboardInterrupt):
                try:
                    client_checks.verify_clients(("claude",), "", True)
                finally:
                    if os.name == "posix":
                        terminate.assert_called_once()

    def test_explicit_clients_only_and_recompute_never_executes(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            calls = root / "calls"
            for name in ("codex", "claude", "gemini", "agy"):
                tool = root / name
                tool.write_text(f"""#!{sys.executable}
import sys, os, json, pathlib, re
name = pathlib.Path(sys.argv[0]).name
assert not list(pathlib.Path.cwd().iterdir())
assert 'ABUSEIPDB_API_KEY' not in os.environ
assert 'proxy-pass' not in repr(sys.argv)
with open({str(calls)!r}, 'a') as f:
    print(name, file=f)
reply = re.search(r'IPPC-[a-f0-9]+', ' '.join(sys.argv)).group()
if name == 'codex':
    print(json.dumps(dict(type='item.completed', item=dict(type='agent_message', text=reply))))
    print(json.dumps(dict(type='turn.completed')))
elif name == 'claude':
    print(json.dumps(dict(type='result', subtype='success', is_error=False, result=reply)))
elif name == 'gemini':
    print(json.dumps(dict(response=reply, stats={{}})))
else:
    print(json.dumps(dict(response=reply, status='SUCCESS')))
print('sensitive-message', file=sys.stderr)
""")
                tool.chmod(0o700)

            def run(args, stdin=""):
                with patch("sys.stdin", io.StringIO(stdin)), patch("sys.stdout", io.StringIO()) as output, \
                        patch("sys.stderr", io.StringIO()), \
                        patch.object(cli, "load_local_env"), \
                        patch.object(cli, "read_macos_system_proxy", return_value=cli.SystemProxyConfig()), \
                        patch.object(cli, "run_all_checks",
                                  side_effect=lambda **kw: cli.recompute_report_from_dict(sample("US"))), \
                        patch.dict(os.environ, {"PATH": path, "ABUSEIPDB_API_KEY": "private"}, clear=True):
                    self.assertEqual(cli.main(["--json", *args]), 0)
                self.assertNotIn("sensitive-message", output.getvalue())
                return json.loads(output.getvalue())

            self.assertFalse(run([]).get("client_checks"))
            self.assertFalse(calls.exists())
            result = run(["--verify", "codex,claude,gemini,antigravity", "--proxy", "http://user:proxy-pass@host"])
            self.assertEqual(sorted(calls.read_text().splitlines()), ["agy", "claude", "codex", "gemini"])
            self.assertEqual([c["status"] for c in result["client_checks"].values()], ["verified"] * 4)
            self.assertNotIn("IPPC-", json.dumps(result))
            self.assertEqual(result, run(["--recompute"], json.dumps(result)))
            self.assertEqual(len(calls.read_text().splitlines()), 4)
            text = cli.format_report(cli.recompute_report_from_dict(result), False)
            self.assertIn("客户端实测通过 4/4", text)
            self.assertNotIn("模型调用未验证", text)

    def test_ambiguous_or_offline_requests_cannot_run_clients(self):
        for args in (["--verify", ""], ["--verify", "other"], ["--verify", "codex", "--services", "claude"],
                     ["--recompute", "--verify", "gemini"], ["--schema-version", "2", "--verify", "claude"],
                     ["--verify", "invalid", "--verify", "claude"], ["--services", "", "--verify", "codex"],
                     ["--services", ""], ["--recompute", "--services", ""],
                     ["--veri", "codex"]):
            with self.subTest(args=args), patch.object(cli, "load_local_env", side_effect=AssertionError), \
                    patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                cli.main(args)

    def test_system_proxy_per_protocol_env_no_proxy_and_streaming_output_cap(self):
        from ip_purity_check import client_checks, system_proxy
        with TemporaryDirectory() as path:
            root = Path(path)
            captured = root / "env.json"
            codex = root / "codex"
            codex.write_text(f"""#!{sys.executable}
import json, os, re, sys
keys = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")
with open({str(captured)!r}, "w") as f:
    json.dump({{k: os.environ.get(k) for k in keys}}, f)
reply = re.search(r"IPPC-[a-f0-9]+", " ".join(sys.argv)).group()
print(json.dumps(dict(type="item.completed", item=dict(type="agent_message", text=reply))))
print(json.dumps(dict(type="turn.completed")))
""")
            codex.chmod(0o700)

            # 1) 分协议端口 + 系统 ExceptionsList 合并入 NO_PROXY
            split_sys = system_proxy.SystemProxyConfig(
                http_proxy="http://127.0.0.1:8080",
                https_proxy="http://127.0.0.1:8443",
                socks_proxy="socks5h://127.0.0.1:1080",
                exceptions=("127.0.0.1", "localhost", "*.local", "169.254/16", "[::1]", "<local>"),
            )
            with patch.dict(os.environ, {"PATH": path, "NO_PROXY": "corp.internal"}, clear=True):
                res = client_checks.verify_clients(("codex",), split_sys.https_proxy, False, system_proxy=split_sys)
            self.assertEqual(res["codex"].status, "verified")
            env_seen = json.loads(captured.read_text())
            self.assertEqual(env_seen["HTTP_PROXY"], "http://127.0.0.1:8080")
            self.assertEqual(env_seen["HTTPS_PROXY"], "http://127.0.0.1:8443")
            self.assertEqual(env_seen["ALL_PROXY"], "socks5h://127.0.0.1:1080")
            self.assertEqual(env_seen["NO_PROXY"], "corp.internal,127.0.0.1,localhost,.local,169.254.0.0/16,::1")
            self.assertEqual(env_seen["no_proxy"], env_seen["NO_PROXY"])

            # 2) 仅开 HTTPS 系统代理时不得错误设置 HTTP_PROXY 或 ALL_PROXY
            https_only = system_proxy.SystemProxyConfig(
                https_proxy="http://127.0.0.1:8443",
                exceptions=("127.0.0.1",),
            )
            with patch.dict(os.environ, {"PATH": path}, clear=True):
                res = client_checks.verify_clients(("codex",), https_only.https_proxy, False, system_proxy=https_only)
            self.assertEqual(res["codex"].status, "verified")
            env_https = json.loads(captured.read_text())
            self.assertIsNone(env_https["HTTP_PROXY"])
            self.assertIsNone(env_https["ALL_PROXY"])
            self.assertEqual(env_https["HTTPS_PROXY"], "http://127.0.0.1:8443")
            self.assertEqual(env_https["NO_PROXY"], "127.0.0.1")

            # 3) 流式输出超限时应提前终止子进程并返回 unexpected（无需等到超时）
            flood = root / "gemini"
            flood.write_text(f"""#!{sys.executable}
import sys, time
chunk = b"x" * 65536
for _ in range(40):
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
time.sleep(30)
""")
            flood.chmod(0o700)
            with patch.dict(os.environ, {"PATH": path}, clear=True):
                flood_res = client_checks.verify_clients(("gemini",), "", True)
            self.assertEqual(flood_res["gemini"].status, "unexpected")
            self.assertLess(flood_res["gemini"].elapsed_ms, 5000)
