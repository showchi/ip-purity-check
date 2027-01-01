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
                        patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]), \
                        patch("subprocess.Popen", side_effect=AssertionError):
                    self.assertEqual(verify_clients(("codex",), "", True)["codex"].status, "missing")
                (Path(root) / ".git").mkdir()
                with patch("pathlib.Path.home", return_value=Path(root)), \
                        patch.dict(os.environ, {"PATH": str(tools)}, clear=True), \
                        patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]), \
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
                        patch.dict(os.environ, {"PATH": os.pathsep.join([str(fake_home), str(user_bin)])}, clear=True), \
                        patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
                    found, exec_path, temp_root = _resolve_client("codex")
                    self.assertEqual(Path(found).resolve(), good)
                    self.assertEqual(exec_path, str(user_bin))
                    self.assertTrue(os.path.isdir(temp_root))
                    blocked, _, _ = _resolve_client("claude")
                    self.assertEqual(blocked, "")
                os.chdir(os.path.sep)
                with patch.dict(os.environ, {"PATH": os.pathsep.join(["/", "/bin", "/usr/bin"])}, clear=True), \
                        patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
                    found_sh, root_path, root_temp = _resolve_client("sh")
                    self.assertTrue(found_sh.endswith("/sh"))
                    self.assertIn("/bin", root_path.split(os.pathsep))
                    self.assertNotIn("/", root_path.split(os.pathsep))
                    self.assertTrue(os.path.isdir(root_temp))
            finally:
                os.chdir(old)

    def test_no_client_no_false_success_and_no_probe_overrides(self):
        from ip_purity_check.client_checks import verify_clients
        with patch.dict(os.environ, {"PATH": ""}, clear=True), \
                patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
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
                        patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]), \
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
            with patch.dict(os.environ, {"PATH": path, "NO_PROXY": "corp.internal"}, clear=True), \
                    patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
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
            with patch.dict(os.environ, {"PATH": path}, clear=True), \
                    patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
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
            with patch.dict(os.environ, {"PATH": path}, clear=True), \
                    patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
                flood_res = client_checks.verify_clients(("gemini",), "", True)
            self.assertEqual(flood_res["gemini"].status, "unexpected")
            self.assertLess(flood_res["gemini"].elapsed_ms, 5000)

    def test_detect_installed_clients_uses_standard_dirs_and_allowlisted_desktop_apps(self):
        from ip_purity_check import client_checks
        with TemporaryDirectory() as root:
            fake_home = Path(root).resolve()
            local_bin = fake_home / ".local" / "bin"
            nvm_bin = fake_home / ".nvm" / "versions" / "node" / "v22.0.0" / "bin"
            sys_apps = fake_home / "sys_apps"
            user_apps = fake_home / "Applications"
            for directory in (local_bin, nvm_bin, sys_apps / "ChatGPT.app", sys_apps / "Other.app", user_apps / "Claude.app"):
                directory.mkdir(parents=True)
            claude_bin = local_bin / "claude"
            claude_bin.write_text("#!/bin/sh\nexit 0\n")
            claude_bin.chmod(0o700)
            codex_bin = nvm_bin / "codex"
            codex_bin.write_text("#!/bin/sh\nexit 0\n")
            codex_bin.chmod(0o700)
            # PATH 优先于标准扩展目录
            path_dir = fake_home / "custom_path"
            path_dir.mkdir()
            path_codex = path_dir / "codex"
            path_codex.write_text("#!/bin/sh\nexit 0\n")
            path_codex.chmod(0o700)

            real_detect_apps = client_checks._detect_desktop_apps

            def fake_desktop_apps(service):
                names = client_checks._DESKTOP_APPS.get(service, ())
                return [n for n in names if (sys_apps / n).is_dir() or (user_apps / n).is_dir()]

            with patch("pathlib.Path.home", return_value=fake_home), \
                    patch.dict(os.environ, {"PATH": ""}, clear=True), \
                    patch.object(client_checks, "_standard_cli_dirs",
                                 return_value=[("local-bin", str(local_bin)), ("nvm", str(nvm_bin))]), \
                    patch.object(client_checks, "_detect_desktop_apps", side_effect=fake_desktop_apps), \
                    patch("subprocess.Popen", side_effect=AssertionError):
                found, exec_path, _, source = client_checks._resolve_client_with_source("codex")
                self.assertEqual(Path(found).resolve(), codex_bin)
                self.assertEqual(source, "nvm")
                self.assertIn(str(nvm_bin), exec_path.split(os.pathsep))
                inventory = client_checks.detect_installed_clients()

            self.assertEqual(set(inventory["clients"].keys()), {"codex", "claude", "gemini", "antigravity"})
            self.assertEqual(inventory["clients"]["codex"], {
                "cli_installed": True, "cli_command": "codex", "cli_source": "nvm",
                "desktop_apps": ["ChatGPT.app"], "verifiable": True,
            })
            self.assertEqual(inventory["clients"]["claude"], {
                "cli_installed": True, "cli_command": "claude", "cli_source": "local-bin",
                "desktop_apps": ["Claude.app"], "verifiable": True,
            })
            self.assertEqual(inventory["clients"]["gemini"], {
                "cli_installed": False, "cli_command": "gemini", "cli_source": None,
                "desktop_apps": [], "verifiable": False,
            })
            # 确认序列化输出不泄漏用户家目录绝对路径
            self.assertNotIn(str(fake_home), json.dumps(inventory))

            # PATH 中存在同名命令时优先使用 PATH
            with patch("pathlib.Path.home", return_value=fake_home), \
                    patch.dict(os.environ, {"PATH": str(path_dir)}, clear=True), \
                    patch.object(client_checks, "_standard_cli_dirs", return_value=[("nvm", str(nvm_bin))]):
                found, _, _, source = client_checks._resolve_client_with_source("codex")
                self.assertEqual(Path(found).resolve(), path_codex)
                self.assertEqual(source, "path")

            # 非 macOS 平台跳过桌面端扫描
            with patch.object(sys, "platform", "linux"):
                self.assertEqual(real_detect_apps("codex"), [])

    def test_detect_clients_cli_is_read_only_and_rejects_incompatible_flags(self):
        fake_inventory = {
            "clients": {
                "codex": {"cli_installed": False, "cli_command": "codex", "cli_source": None,
                          "desktop_apps": ["ChatGPT.app"], "verifiable": False},
                "claude": {"cli_installed": True, "cli_command": "claude", "cli_source": "local-bin",
                           "desktop_apps": [], "verifiable": True},
                "gemini": {"cli_installed": False, "cli_command": "gemini", "cli_source": None,
                           "desktop_apps": [], "verifiable": False},
                "antigravity": {"cli_installed": False, "cli_command": "agy", "cli_source": None,
                                "desktop_apps": [], "verifiable": False},
            }
        }
        with patch.object(cli, "detect_installed_clients", return_value=fake_inventory), \
                patch.object(cli, "load_local_env", side_effect=AssertionError), \
                patch.object(cli, "run_all_checks", side_effect=AssertionError), \
                patch.object(cli, "verify_clients", side_effect=AssertionError), \
                patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(cli.main(["--detect-clients", "--json"]), 0)
            self.assertEqual(json.loads(out.getvalue()), fake_inventory)
        with patch.object(cli, "detect_installed_clients", return_value=fake_inventory), \
                patch("sys.stdout", io.StringIO()) as text_out:
            self.assertEqual(cli.main(["--detect-clients"]), 0)
            rendered = text_out.getvalue()
            self.assertIn("Claude: CLI 已安装 (claude [local-bin])", rendered)
            self.assertIn("ChatGPT.app", rendered)
        for bad in (["--detect-clients", "--services", "codex"],
                    ["--detect-clients", "--services", ""],
                    ["--detect-clients", "--services", "invalid"],
                    ["--detect-clients", "--verify", "claude"],
                    ["--detect-clients", "--recompute"],
                    ["--detect-clients", "--history"],
                    ["--detect-clients", "--spur"],
                    ["--detect-clients", "--schema-version", "2"]):
            with self.subTest(bad=bad), patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                cli.main(bad)

    def test_nvm_versions_sort_numerically_and_symlink_loop_is_contained(self):
        from ip_purity_check import client_checks
        with TemporaryDirectory() as root:
            fake_home = Path(root).resolve()
            nvm_root = fake_home / ".nvm" / "versions" / "node"
            for name in ("v9.11.2", "v22.9.0", "v22.10.0", "custom"):
                (nvm_root / name / "bin").mkdir(parents=True)
            # 构造符号链接循环目录（Python 3.9 下 resolve() 抛 RuntimeError）
            loop_a = fake_home / "loop_a"
            loop_b = fake_home / "loop_b"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            with patch("pathlib.Path.home", return_value=fake_home), \
                    patch.dict(os.environ, {"PATH": str(loop_a)}, clear=True):
                nvm_dirs = [d for label, d in client_checks._standard_cli_dirs() if label == "nvm"]
                self.assertEqual(
                    [Path(d).parent.name for d in nvm_dirs],
                    ["v22.10.0", "v22.9.0", "v9.11.2", "custom"],
                )
            with patch("pathlib.Path.home", return_value=fake_home), \
                    patch.dict(os.environ, {"PATH": str(loop_a)}, clear=True), \
                    patch.object(client_checks, "_standard_cli_dirs", return_value=[]):
                found, _, _, source = client_checks._resolve_client_with_source("codex")
                self.assertEqual((found, source), ("", ""))
                inventory = client_checks.detect_installed_clients()
                self.assertFalse(inventory["clients"]["codex"]["verifiable"])
            with patch.object(client_checks, "_resolve_client_with_source", side_effect=RuntimeError("Symlink loop")), \
                    patch.object(client_checks, "_detect_desktop_apps", return_value=[]):
                inventory = client_checks.detect_installed_clients()
                self.assertFalse(any(info["verifiable"] for info in inventory["clients"].values()))

    def test_agy_flags_and_sanitized_failure_reason_classification(self):
        from ip_purity_check import client_checks
        agy_args = client_checks._CLIENTS["antigravity"]
        self.assertEqual(agy_args[0], "agy")
        self.assertNotIn("--mode", agy_args)
        self.assertNotIn("default", agy_args)

        cases = (
            (b'error: invalid value "default" for --mode; secret=xyz', "invalid_flag"),
            (b"Please log in first before running", "auth_required"),
            (b"insufficient credits remaining", "quota_exceeded"),
            (b"HTTP 429 Too Many Requests", "rate_limited"),
            (b"connection refused to upstream", "network_error"),
            (b"permission denied by sandbox", "permission_denied"),
            (b"completely unrecognized opaque output secret-token", None),
            (b"error: invalid value for api_key", None),
            (b"Request ID: req-401-xyz", None),
            (b"pid 403 exited", None),
            (b"elapsed: 429 ms", None),
            (b"See https://example.com/billing for docs", None),
            (b"billing account inactive", "quota_exceeded"),
            (b"status: 401", "auth_required"),
            (b"HTTP/1.1 403", "permission_denied"),
            (b"", None),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(client_checks._classify_failure_reason(raw), expected)

        parsed = client_checks.parse_client_checks({
            "codex": {"status": "verified", "elapsed_ms": 100},
            "antigravity": {"status": "failed", "elapsed_ms": 411, "reason": "invalid_flag"},
        })
        self.assertIsNone(parsed["codex"].reason)
        self.assertEqual(parsed["antigravity"].reason, "invalid_flag")
        for bad in (
            {"codex": {"status": "verified", "elapsed_ms": 10, "reason": "invalid_flag"}},
            {"codex": {"status": "failed", "elapsed_ms": 10, "reason": "raw stderr leaked"}},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                client_checks.parse_client_checks(bad)

        with TemporaryDirectory() as tmp:
            tool = Path(tmp) / "agy"
            tool.write_text(f"""#!{sys.executable}
import sys
sys.stderr.write("invalid value 'default' for --mode secret-should-never-leak\\n")
sys.stderr.write("x" * 70000)
sys.exit(2)
""")
            tool.chmod(0o700)
            with patch.dict(os.environ, {"PATH": tmp}, clear=True), \
                    patch("ip_purity_check.client_checks._standard_cli_dirs", return_value=[]):
                result = client_checks.verify_clients(("antigravity",), "", True)["antigravity"]
            self.assertEqual(result.status, "failed")
            self.assertEqual(result.reason, "invalid_flag")
            data = sample("JP")
            data["client_checks"] = {"antigravity": asdict(result)}
            rep = cli.recompute_report_from_dict(data, ("antigravity",))
            text = cli.format_report(rep, False)
            self.assertIn("参数不兼容", text)
            self.assertNotIn("secret-should-never-leak", json.dumps(asdict(rep)))
            self.assertNotIn("secret-should-never-leak", text)
