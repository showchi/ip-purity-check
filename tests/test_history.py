import io
import json
import os
import sys
import time
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ip_purity_check import cli
from test_v31 import history_sample, observe


class HistoryTests(TestCase):
    def test_recent_challenges_survive_one_clean_response_but_not_expiry_or_client_change(self):
        from ip_purity_check.history import record_history
        from ip_purity_check.guidance import web_challenge_advice
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch("ip_purity_check.history.time.time", return_value=1_798_602_980) as now:
            challenged, restored = history_sample(1), history_sample(1, challenge=False)
            for _ in range(19):
                record_history(challenged)
            original = deepcopy(restored.usage)
            restored.history = record_history(restored)
            self.assertEqual(restored.usage, original)
            self.assertIn("本次未触发", web_challenge_advice(restored))
            self.assertIn("19/20", web_challenge_advice(restored))
            self.assertIn("19/20", cli.format_report(restored, False).split("各服务探测")[0])
            self.assertEqual(restored.history["reputation_counts"], {"abuseipdb": 1, "scamalytics": 1})
            self.assertIn("信誉观测去重后", cli.format_report(restored, False, verbose=True))
            other = deepcopy(restored)
            next(c for c in other.checks if c.id == "claude_web").client_mode = "browser-tls"
            other.history = record_history(other)
            self.assertEqual(web_challenge_advice(other), "")
            now.return_value += 7 * 86400 + 1
            restored.history = record_history(restored)
            self.assertEqual(web_challenge_advice(restored), "")

    def test_recent_windows_compare_expected_responses_and_valid_timings_separately(self):
        from dataclasses import asdict
        from ip_purity_check.history import record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            first, second = history_sample(0), history_sample(3)
            for _ in range(20):
                record_history(first)
            for _ in range(19):
                record_history(second)
            data = asdict(second)
            next(c for c in data["checks"] if c["id"] == "openai_api")["meta"]["response_issue"] = "origin"
            current = cli.recompute_report_from_dict(data)
            current.history = record_history(current)
            by_id = {r["endpoint"]: r for r in current.history["endpoints"]}
            api = by_id["openai_api"]
            self.assertEqual((api["attempts"], api["responses"]), (40, 40))
            self.assertEqual(api["response_errors"], {"PROBE_ERROR": 1})
            self.assertEqual(api["recent"]["expected_responses"], 19)
            self.assertEqual(api["previous"]["expected_responses"], 20)
            self.assertEqual(api["recent"]["timings"]["ttfb"]["cold"], {"n": 19, "median": 812, "p95": None})
            self.assertEqual(by_id["google_gemini_api"]["recent"]["expected_responses"], 20)
            text = cli.format_report(current, False, verbose=True)
            for phrase in ("近 7 天", "预期响应 19/20", "较前期 -5 个百分点", "P50 785ms",
                           "P95 785ms", "较前期 P50 +42ms", "网关"):
                self.assertIn(phrase, text)

    def test_reputation_timestamps_must_be_valid_and_not_future_or_expired(self):
        from ip_purity_check.history import record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch("ip_purity_check.history.time.time", return_value=1_798_602_980):
            sample = history_sample(1)
            providers = {c.id: c for c in sample.checks}
            providers["ipqs"].meta = {"observed_at": 1_798_602_970}
            providers["abuseipdb"].meta["observed_at"] = 1_798_602_981
            providers["scamalytics"].meta["observed_at"] = 1_798_602_980 - 31 * 86400
            self.assertEqual(record_history(sample)["reputation_counts"], {})
            providers["abuseipdb"].meta["observed_at"] = 1_798_602_970
            self.assertEqual(record_history(sample)["reputation_counts"], {"abuseipdb": 1})

    def test_four_runs_explain_why_only_two_locations_are_comparable(self):
        import sqlite3
        from ip_purity_check.history import record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch("ip_purity_check.history.time.time") as now:
            for index, offset in enumerate((0, 14, 2263, 3666)):
                now.return_value = 1798602784 + offset
                report = history_sample(index)
                report.history = record_history(report)
                if index == 1:
                    # 临时库前两条模拟旧版本，迁移后候选地区为空值。
                    with closing(sqlite3.connect(Path(root) / "ip-purity-check" / "history.sqlite3")) as db, db:
                        db.execute("UPDATE probes SET geo_candidates=NULL")
            for verbose in (False, True):
                text = cli.format_report(report, False, verbose=verbose)
                for label in ("当前 IP 4 次", "观察跨度 1小时1分钟", "连续 2 次出现 US / CA 定位分歧",
                              "早期 2 次缺少可比定位", "未计入国家变化", "32/32 次收到响应", "4/4（样本不足）",
                              "平均冷连 840ms · 平均热连 259ms", "16 对", "Claude Web 连续 4 次 curl 探测触发质询"):
                    self.assertIn(label, text)
                self.assertNotIn("连续 4 次出现 US / CA", text)
            self.assertEqual(report.history["country_observations"], 0)
            self.assertEqual(report.history["geo_streak"], 2)
            self.assertEqual(report.history["geo_missing_runs"], 2)
            self.assertIn("始于 12-30 03:53 UTC", cli.format_report(report, False, verbose=True))

    def test_observation_span_uses_current_ip_first_and_latest_samples_only(self):
        from ip_purity_check.history import record_history
        report = history_sample()
        other = deepcopy(report)
        other.ipv4 = "192.0.2.17"
        start = 1_800_000_000
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch("ip_purity_check.history.time.time", return_value=start - 7200) as now:
            record_history(other)
            now.return_value = start
            report.history = record_history(report)
            self.assertNotIn("观察跨度", cli.format_report(report, False))
            for offset, expected in ((0, "不足1秒"), (14, "14秒"), (60, "1分钟"), (3600, "1小时"),
                                     (3666, "1小时1分钟"), (90060, "1天1小时1分钟")):
                with self.subTest(offset=offset):
                    now.return_value = start + offset
                    report.history = record_history(report)
                    for verbose in (False, True):
                        text = cli.format_report(report, False, verbose=verbose)
                        line = next(line for line in text.splitlines() if "观察跨度" in line)
                        self.assertIn(f"观察跨度 {expected} ·", line)
                        self.assertIn("样本积累中", line)
                        self.assertNotIn("持续在线", text)

    def test_compact_three_run_report_keeps_service_timings_and_expands_diagnostics_only_on_request(self):
        from ip_purity_check.history import record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            for index in range(3):
                report = history_sample(index)
                report.history = record_history(report)
        next(c for c in report.checks if c.id == "ipv6_leak").details = "curl: (35) TLS diagnostic"
        before = deepcopy(report)
        compact = cli.format_report(report, False)
        full = cli.format_report(report, False, verbose=True)
        self.assertEqual(report, before)
        self.assertIn(len(compact.splitlines()), range(25, 31))
        for label in ("日常 Agent", "浏览器使用", "主力账号长期使用", "Gemini 首次连接偏慢",
                      "账号关联地区", "未测模型", "平均冷连 853ms · 平均热连 260ms", "12 对", "24/24",
                      "3/3（样本不足）", "Claude Web 连续 3 次 curl 探测触发质询", "--verbose"):
            self.assertIn(label, compact)
        for name, status, access, cold, warm in (
            ("Codex", "PASS", "API 可达", 731, 313), ("Claude", "WARN", "Web 质询", 750, 240),
            ("Gemini", "GATE", "仅网关可达", 1166, 252), ("Antigravity", "GATE", "Daily", 829, 256)
        ):
            line = next(line for line in compact.splitlines() if line.startswith(f"[{status}] {name}"))
            for label in (access, f"冷连 {cold}ms", f"热连 {warm}ms"):
                self.assertIn(label, line)
        for label in ("curl: (35) TLS diagnostic", "AbuseIPDB 滥用库", "IPQualityScore 欺诈分",
                      "网页补检链接", "https://", "进一步排查", "openai_api", "中位 828ms", "TTFB 1166ms"):
            self.assertNotIn(label, compact)
            self.assertIn(label, full)
        self.assertNotIn("缺少可比定位", compact)
        plain = cli.format_report(history_sample(2), False)
        self.assertNotIn("本机探测历史", plain)
        self.assertNotIn("网页补检链接", plain)
        self.assertIn("--verbose", plain)
        self.assertIn("--history", plain)
        self.assertIn(len(plain.splitlines()), range(25, 31))

    def test_browser_recommendation_uses_only_the_current_matching_challenge_streak(self):
        from dataclasses import asdict
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=cli.SystemProxyConfig()):
            def invoke(report, *args):
                with patch.object(cli, "run_all_checks", return_value=report), patch("sys.stdout", io.StringIO()) as out:
                    self.assertEqual(cli.main(["--history", "--no-color", *args]), 0)
                return out.getvalue()

            first = invoke(history_sample())
            self.assertNotIn("连续", first)
            self.assertNotIn("反复要求验证", first)
            invoke(history_sample(1))
            third = history_sample(2)
            original = deepcopy(third)
            result = json.loads(invoke(third, "--json"))
            phrase = "Claude Web 连续 3 次 curl 探测触发质询"
            for text in (" ".join(result["recommendations"]), cli.format_report(third, False),
                         cli.format_report(third, False, verbose=True)):
                self.assertIn(phrase, text)
                self.assertIn("请优先确认日常浏览器是否也反复要求验证", text)
                self.assertNotIn("单次探测", text)
            self.assertIn(phrase, cli.format_report(third, False).split("各服务探测")[0])
            self.assertEqual(result["usage"], asdict(original)["usage"])
            self.assertEqual(cli.recompute_report_from_dict(result), original)
            other_client = history_sample()
            next(c for c in other_client.checks if c.id == "claude_web").client_mode = "browser-tls"
            other = invoke(other_client).split("各服务探测")[0]
            self.assertIn("browser-tls", other)
            self.assertNotIn("连续", other)
            self.assertNotIn("反复要求验证", other)
            clean = invoke(history_sample(challenge=False))
            self.assertNotIn("触发质询", clean.split("各服务探测")[0])
            self.assertNotIn("连续", invoke(history_sample()).split("各服务探测")[0])

    def test_received_issues_are_summarized_without_treating_gateway_404_as_failure(self):
        from ip_purity_check.history import record_history
        report = observe(responses_override={
            "openai_api": (429, 500, None, None), "claude_api": (503, 600, None, None),
            "claude_web": (404, 700, None, None), "openai_web": (451, 800, None, None),
        })
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            report.history = record_history(report)
            summary = cli.format_report(report, False).split("本机探测历史")[1].split("\n\n")[0]
            for label in ("8/8 次收到响应", "OpenAI API (curl)  限流 1 次", "Claude API (curl)  服务异常 1 次",
                          "Claude Web (curl)  非预期响应 1 次", "ChatGPT Web (curl)  访问被拒 1 次"):
                self.assertIn(label, summary)
            for label in ("Gemini", "Antigravity", "连接失败", "触发质询"):
                self.assertNotIn(label, summary)

    def test_complete_unexpected_http_counts_as_response_but_partial_does_not(self):
        from ip_purity_check.history import record_history
        challenge = history_sample()
        unexpected = observe(responses_override={"claude_web": (404, 750, None, None)})
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            for _ in range(19):
                challenge.history = record_history(challenge)
            self.assertIn("19/19（样本不足）", cli.format_report(challenge, False))
            unexpected.history = record_history(unexpected)
            text = cli.format_report(unexpected, False)
            self.assertIn("160/160 次收到响应", text)
            self.assertIn("19/20 (95%)", text)
            web = next(c for c in unexpected.checks if c.id == "claude_web")
            for patch_meta in ({"partial_response": True}, {"unexpected_status": False},
                               {"http_status": 0}, {"http_status": 407}, {"http_status": 600}):
                with self.subTest(meta=patch_meta), patch.dict(web.meta, patch_meta):
                    stats = record_history(unexpected)
                    row = next(r for r in stats["endpoints"] if r["endpoint"] == "claude_web")
                    self.assertEqual((row["attempts"], row["responses"], row["challenge_streak"]), (20, 20, 0))

    def test_delayed_writer_cannot_remove_the_record_committed_while_waiting(self):
        from ip_purity_check import history
        report = history_sample()
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True), \
                patch("ip_purity_check.history.time.time", return_value=1_800_000_000) as now:
            database = history._database

            def after_other_writer():
                now.return_value += 1
                with patch.object(history, "_database", database):
                    self.assertEqual(history.record_history(report)["runs"], 1)
                return database()

            with patch.object(history, "_database", after_other_writer):
                self.assertEqual(history.record_history(report)["runs"], 2)

    def test_two_quick_runs_show_anomalies_with_counts_and_verbose_keeps_full_history(self):
        reports = (history_sample(), history_sample(1))
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=cli.SystemProxyConfig()), \
                patch.object(cli, "run_all_checks") as run:
            def invoke(index, *args):
                run.return_value = deepcopy(reports[index])
                with patch("sys.stdout", io.StringIO()) as out:
                    self.assertEqual(cli.main([*args, "--no-color"]), 0)
                return out.getvalue()

            first = invoke(0, "--history")
            self.assertNotIn("100%", first)
            second = invoke(1, "--history")
            summary = second.split("本机探测历史")[1].split("\n\n")[0]
            for text in ("当前 IP 2 次", "样本积累中", "16/16", "IP 0", "ASN 0",
                         "连续 2 次", "US / CA", "定位分歧", "Claude Web", "curl", "2/2",
                         "样本不足", "--verbose"):
                self.assertIn(text, summary)
            self.assertIn("平均冷连 844ms · 平均热连 258ms", second)
            for text in ("claude_api", "openai_web", "(100%)", "(0%)", "国家 样本不足"):
                self.assertNotIn(text, summary)
            self.assertLessEqual(len(summary.splitlines()), 7)
            self.assertNotIn("本机探测历史", invoke(1, "--verbose"))
            details = invoke(1, "--history", "--verbose")
            for text in ("当前 IP 3 次", "openai_api", "claude_web", "3/3", "google_oauth", "中位 828ms"):
                self.assertIn(text, details)
            self.assertNotIn("100%", details)
            self.assertEqual(run.call_count, 4)

    def test_geo_disagreement_and_streaks_do_not_rewrite_legacy_unknowns(self):
        import sqlite3
        from ip_purity_check.history import _path_id, record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            first = history_sample()
            directory = Path(root) / "ip-purity-check"
            directory.mkdir(mode=0o700)
            dbfile = directory / "history.sqlite3"
            dbfile.touch(mode=0o600)
            # 旧版只有空国家列，无法区分缺失和定位分歧。保留记录但不推断原因。
            with closing(sqlite3.connect(dbfile)) as db, db:
                db.execute("CREATE TABLE probes (ts INTEGER, version TEXT, path TEXT, ip TEXT,"
                           " asn TEXT, country TEXT, samples TEXT)")
                original = [["openai_web", "curl", False, False, None, None, None, False]]
                db.execute("INSERT INTO probes VALUES(?,?,?,?,?,?,?)",
                           (int(time.time()) - 60, "3.1", _path_id(first), first.ipv4, first.asn, "", json.dumps(original)))
            one = record_history(first)
            self.assertEqual((one["path_runs"], one["geo_streak"]), (2, 1))
            self.assertEqual(one["geo_missing_runs"], 1)
            self.assertEqual(next(r["attempts"] for r in one["endpoints"] if r["endpoint"] == "openai_web"), 2)
            two = record_history(history_sample(1))
            self.assertEqual((two["geo_streak"], two["geo_candidates"]), (2, ["US", "CA"]))
            self.assertEqual((two["country_observations"], two["country_changes"]), (0, 0))
            self.assertEqual(two["timing_means"], [
                {"client": "curl", "metric": "ttfb", "pairs": 8, "cold_ms": 844, "warm_ms": 258}])
            def streak(stats):
                return next(r["challenge_streak"] for r in stats["endpoints"] if r["endpoint"] == "claude_web")
            self.assertEqual(streak(two), 2)
            ok = record_history(history_sample(challenge=False, country="US"))
            self.assertEqual((ok["geo_streak"], streak(ok)), (0, 0))
            again = record_history(history_sample(country="HK"))
            self.assertEqual((again["geo_streak"], streak(again)), (1, 1))
            self.assertEqual(record_history(first)["geo_streak"], 1)
            other = history_sample()
            next(c for c in other.checks if c.id == "claude_web").client_mode = "browser-tls"
            different = record_history(other)
            self.assertEqual({r["client"]: r["challenge_streak"] for r in different["endpoints"]
                              if r["endpoint"] == "claude_web"}, {"browser-tls": 1, "curl": 0})
            other.ipv4 = "192.0.2.17"
            self.assertEqual(record_history(other)["geo_missing_runs"], 1)
            resumed = record_history(first)
            self.assertEqual((resumed["geo_streak"], streak(resumed)), (1, 1))
            self.assertEqual(resumed["geo_missing_runs"], 1)
            # 增加一条旧版已确认国家的记录，不应把它计入缺少可比定位的次数。
            with closing(sqlite3.connect(dbfile)) as db, db:
                db.execute("INSERT INTO probes(ts,version,path,ip,asn,country,samples,geo_candidates) "
                           "SELECT ts-60,version,path,ip,asn,'US',samples,NULL "
                           "FROM probes WHERE geo_candidates IS NULL")
            known = record_history(first)
            self.assertEqual(known["geo_missing_runs"], 1)
            self.assertEqual(known["country_observations"], 2)

    def test_history_caps_runs_and_ages_out_old_samples_and_future_clock_skew(self):
        import sqlite3
        from ip_purity_check.history import record_history
        report = observe("US")
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True), \
                patch("ip_purity_check.history.time.time", return_value=1_800_000_000) as now:
            self.assertEqual(record_history(report)["runs"], 1)
            file = Path(path) / "ip-purity-check" / "history.sqlite3"
            with closing(sqlite3.connect(file)) as db, db:
                db.executemany("INSERT INTO probes SELECT * FROM probes LIMIT 1", [()] * 999)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM probes").fetchone()[0], 1000)
            self.assertEqual(record_history(report)["runs"], 1000)
            now.return_value += 30 * 86400 + 1
            self.assertEqual(record_history(report)["runs"], 1)
            now.return_value -= 100
            self.assertEqual(record_history(report)["runs"], 1)
            with closing(sqlite3.connect(file)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM probes").fetchone()[0], 1)

    def test_unsafe_history_path_and_address_conflict_do_not_write(self):
        from ip_purity_check.history import record_history
        report = observe("US")
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True):
            self.assertEqual(record_history(observe(address="192.0.2.7")), {"unavailable": "unverified_path"})
            directory = Path(path) / "ip-purity-check"
            self.assertFalse(directory.exists())
            directory.mkdir(mode=0o700)
            dest = Path(path) / "existing"
            dest.write_text("untouched")
            file = directory / "history.sqlite3"
            file.symlink_to(dest)
            self.assertEqual(record_history(report), {"unavailable": "storage"})
            self.assertEqual(dest.read_text(), "untouched")
            if os.name == "posix":
                file.unlink()
                file.touch()
                file.chmod(0o644)
                self.assertEqual(record_history(report), {"unavailable": "storage"})
                self.assertEqual(file.stat().st_size, 0)

    def test_recompute_drops_history_and_does_not_touch_storage(self):
        from dataclasses import asdict
        data = dict(asdict(observe("US")), history={"runs": 88})
        with patch("sys.stdin", io.StringIO(json.dumps(data))), patch("sys.stdout", io.StringIO()) as output, \
                patch.object(cli, "load_local_env", side_effect=AssertionError), \
                patch("ip_purity_check.history._database", side_effect=AssertionError):
            self.assertEqual(cli.main(["--recompute"]), 0)
            self.assertFalse(json.loads(output.getvalue()).get("history"))
            for option in ("--history", "--spur", "--verify=codex"):
                with self.subTest(option=option), patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                    cli.main(["--recompute", option])

    def test_bypass_configuration_missing_country_and_warm_warning(self):
        from ip_purity_check.history import record_history
        from dataclasses import asdict
        data = asdict(observe("US"))
        data["country"] = ""
        for source in data["checks"][0]["meta"]["ip_sources"]:
            source["country"] = ""
        api = next(c for c in data["checks"] if c["id"] == "openai_api")
        api["timing"]["warm_exit_code"] = 28
        report = cli.recompute_report_from_dict(data)
        report.proxy_source, report.proxy_used = "env (ALL_PROXY)", "http://proxy.invalid:7890"
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True):
            for bypass in ("", "api.openai.com", "*"):
                os.environ["NO_PROXY"] = bypass
                stats = record_history(report)
                self.assertEqual(stats["path_runs"], 1)
                self.assertEqual(stats["country_observations"], 0)
                row = next(s for s in stats["endpoints"] if s["endpoint"] == "openai_api")
                self.assertEqual(row["second_failures"], 1)
            report.history = stats
            text = cli.format_report(report, False)
            self.assertIn("国家 样本不足", text)
            self.assertIn("第二次异常 1", text)
            report.proxy_used = "http://***"
            self.assertEqual(record_history(report), {"unavailable": "unverified_path"})

    def test_statistics_only_use_matching_paths_and_endpoint_evidence(self):
        from ip_purity_check.history import record_history
        report = observe("US")
        web = next(c for c in report.checks if c.id == "claude_web")
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True):
            for index in range(1, 21):
                report.services[0].speed.cold_ms = index * 100
                if index == 2:
                    web.status, web.reason_code, web.meta = "fail", "TLS_FAILURE", None
                if index == 3:
                    web.layer = "supplemental"
                if index == 4:
                    web.layer = "detector"
                if index == 5:
                    web.layer, web.reason_code = "L1", "PROBE_CANCELLED"
                if index == 6:
                    web.reason_code = "PROXY_AUTH_REQUIRED"
                stats = record_history(report)
            api = next(r for r in stats["endpoints"] if r["endpoint"] == "openai_api")
            self.assertEqual(api["timings"]["ttfb"]["cold"], {"n": 20, "median": 1050, "p95": 1900})
            row = next(r for r in stats["endpoints"] if r["endpoint"] == "claude_web")
            self.assertEqual((row["attempts"], row["connection_failures"], row["responses"], row["challenges"]),
                             (2, 1, 1, 1))
            report.history = stats
            for verbose in (False, True):
                rendered = cli.format_report(report, False, verbose=verbose)
                for text in ("探测质询", "1/1", "连接失败 1/2"):
                    self.assertIn(text, rendered)
                self.assertEqual("中位 1050ms · P95 1900ms (n=20)" in rendered, verbose)
            report.ipv4, report.country, report.asn = "192.0.2.9", "CA", "AS64501"
            stats = record_history(report)
            self.assertEqual((stats["runs"], stats["path_runs"], stats["ip_changes"], stats["country_changes"]),
                             (1, 21, 1, 1))
            report.proxy_source = "direct (--direct)"
            self.assertEqual(record_history(report)["path_runs"], 1)
            report.scoring_version = "3.0"
            self.assertEqual(record_history(report)["runs"], 1)
            report.proxy_source, report.proxy_used = "cli (--proxy)", "***"
            self.assertEqual(record_history(report), {"unavailable": "unverified_path"})

    def test_opt_in_cli_counts_comparable_probes_once(self):
        with TemporaryDirectory() as path, patch.dict(os.environ, {"XDG_STATE_HOME": path}, clear=True), \
                patch.object(cli, "load_local_env"), \
                patch.object(cli, "read_macos_system_proxy", return_value=cli.SystemProxyConfig()), \
                patch.object(cli, "run_all_checks", return_value=observe()) as run:
            def invoke(*args):
                with patch("sys.stdout", io.StringIO()) as output:
                    self.assertEqual(cli.main(["--json", *args]), 0)
                    return json.loads(output.getvalue())

            self.assertFalse(invoke().get("history"))
            self.assertFalse(list(Path(path).iterdir()))
            first = invoke("--history")["history"]
            self.assertEqual(first["runs"], 1)
            report = run.return_value
            report.services[0].speed.cold_ms = 1188
            report.services[0].speed.warm_ms = None
            web = next(c for c in report.checks if c.id == "claude_web")
            web.client_mode = "browser-tls"
            web.summary = "must-never-be-persisted"
            second = invoke("--history")["history"]
            self.assertEqual(second["runs"], 2)
            self.assertEqual(second["country_changes"], 0)
            rows = second["endpoints"]
            oauth = [r for r in rows if r["endpoint"] == "google_oauth"]
            self.assertEqual([r["attempts"] for r in oauth], [2])
            self.assertEqual({r["client"]: r["challenges"] for r in rows if r["endpoint"] == "claude_web"},
                             {"curl": 1, "browser-tls": 1})
            api = next(r for r in rows if r["endpoint"] == "openai_api")
            self.assertEqual(api["timings"]["ttfb"]["cold"], {"n": 2, "median": 1187, "p95": None})
            self.assertEqual(api["timings"]["ttfb"]["warm"]["n"], 1)
            for item in Path(path).rglob("*"):
                if item.is_file():
                    self.assertNotIn(b"must-never-be-persisted", item.read_bytes())
                    if os.name == "posix":
                        self.assertEqual(item.stat().st_mode & 0o077, 0)

    def test_subset_services_does_not_break_streaks_and_proxy_accounts_stay_isolated(self):
        from dataclasses import asdict
        from ip_purity_check.history import record_history
        with TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_STATE_HOME": root}, clear=True):
            full_one = history_sample(0)
            record_history(full_one)
            codex_only = cli.recompute_report_from_dict(asdict(history_sample(1)), ("codex",))
            codex_stats = record_history(codex_only)
            self.assertEqual({r["endpoint"] for r in codex_stats["endpoints"]}, {"openai_api", "openai_web"})
            full_three = history_sample(2)
            full_stats = record_history(full_three)
            claude_web = next(r for r in full_stats["endpoints"] if r["endpoint"] == "claude_web")
            self.assertEqual(claude_web["challenge_streak"], 3)

            us = observe("US")
            us.proxy_source, us.proxy_used = "cli (--proxy)", "http://***@gate.invalid:7777"
            jp = deepcopy(us)
            jp.ipv4, jp.country = "192.0.2.99", "JP"
            us_stats = record_history(us, proxy="http://account-us:secret-1@gate.invalid:7777")
            jp_stats = record_history(jp, proxy="http://account-jp:secret-2@gate.invalid:7777")
            self.assertEqual((us_stats["path_runs"], jp_stats["path_runs"], jp_stats["country_changes"]), (1, 1, 0))
            db_bytes = (Path(root) / "ip-purity-check" / "history.sqlite3").read_bytes()
            for secret in (b"account-us", b"account-jp", b"secret-1", b"secret-2"):
                self.assertNotIn(secret, db_bytes)
