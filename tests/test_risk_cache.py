"""Offline risk provider cache tests. No real credentials or provider calls."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ip_purity_check.risk_cache import cached_risk_check, risk_result, valid_risk_meta


class RiskResultTests(unittest.TestCase):
    def test_provider_thresholds_and_localized_evidence(self) -> None:
        for provider, meta, status, penalty, summary in (
            ("abuseipdb", {"score": 0, "reports": 4}, "pass", 0, "干净 (置信分 0, 举报 4 次)"),
            ("abuseipdb", {"score": 0, "reports": 5}, "warn", 10, "轻中度历史举报 (置信分 0, 举报 5 次)"),
            ("abuseipdb", {"score": 50, "reports": 1}, "fail", 25, "高风险 (置信分 50, 举报 1 次)"),
            ("ipqs", {"score": 0, "flags": []}, "pass", 0, "低风险 (分值 0/100, 标记: 无)"),
            ("ipqs", {"score": 1, "flags": ["proxy", "vpn"]}, "warn", 6, "中度风险/代理特征 (分值 1/100, 标记: proxy, vpn)"),
            ("ipqs", {"score": 85, "flags": []}, "warn", 12, "偏高风险 (分值 85/100, 标记: 无)"),
            ("ipqs", {"score": 2, "flags": ["recent_abuse"]}, "fail", 25, "高风险 (分值 2/100, 标记: recent_abuse)"),
            ("scamalytics", {"score": 1}, "pass", 0, "低风险 (分值 1/100)"),
            ("scamalytics", {"score": 1, "risk": "medium"}, "warn", 5, "中度风险 (分值 1/100, 风险: medium)"),
            ("scamalytics", {"score": 40, "risk": "low"}, "warn", 12, "偏高风险 (分值 40/100, 风险: low)"),
            ("scamalytics", {"score": 0, "risk": "very high"}, "fail", 25, "高风险 (分值 0/100, 风险: very high)"),
        ):
            with self.subTest(provider=provider, meta=meta):
                self.assertTrue(valid_risk_meta(provider, meta))
                result = risk_result(provider, meta)
                self.assertEqual((result.id, result.layer, result.meta), (provider, "reputation", meta))
                self.assertEqual((result.status, result.penalty, result.summary), (status, penalty, summary))
                self.assertEqual(result.reason_code, "REPUTATION_HIGH_RISK" if status == "fail" else "")

    def test_recompute_rejects_invalid_or_mixed_provider_metadata(self) -> None:
        for provider, meta in (
            ("abuseipdb", {"score": 0, "reports": False}),
            ("ipqs", {"score": 12, "flags": ["not-a-flag"]}),
            ("ipqs", {"score": 12, "flags": ["proxy", "proxy"]}),
            ("ipqs", {"score": 12, "reports": 3}),
            ("scamalytics", {"score": 3, "risk": "untrusted-text"}),
            ("scamalytics", {"score": 3, "cached": True, "observed_at": 1}),
            ("scamalytics", {"score": True}),
            ("other", {"score": 0}),
        ):
            with self.subTest(provider=provider, meta=meta):
                self.assertFalse(valid_risk_meta(provider, meta))


class RiskCacheTests(unittest.TestCase):
    ip = "192.0.2.1"
    keys = {
        "ABUSEIPDB_API_KEY": "abuse-private",
        "SCAMALYTICS_API_URL": "https://example.invalid/synthetic-account",
        "SCAMALYTICS_API_KEY": "scam-private",
        "IPQS_API_KEY": "ipqs-private",
    }

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = patch.dict(os.environ, {"HOME": tmp.name, "XDG_CACHE_HOME": tmp.name, **self.keys}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_bypass_cache_when_disabled_or_identity_is_missing(self) -> None:
        for enabled, ip, overrides in (
            (False, self.ip, {}),
            (True, "", {}),
            (True, self.ip, {"SCAMALYTICS_API_KEY": " "}),
            (True, self.ip, {"SCAMALYTICS_API_URL": ""}),
        ):
            with self.subTest(enabled=enabled, ip=ip, overrides=overrides), patch.dict(os.environ, overrides):
                query = Mock(return_value=risk_result("scamalytics", {"score": 20}))
                for _ in range(2):
                    result = cached_risk_check("scamalytics", ip, query, enabled=enabled)
                    self.assertEqual(result.status, "warn")
                    self.assertFalse(result.meta.get("cached"))
                self.assertEqual(query.call_count, 2)
                self.assertFalse(list(self.home.iterdir()))

    def test_reuse_valid_observation_for_twelve_hours_without_sliding_expiry(self) -> None:
        now = 1_800_000_000
        for provider, meta in (
            ("abuseipdb", {"score": 50, "reports": 3}),
            ("ipqs", {"score": 3, "flags": ["vpn", "recent_abuse"]}),
            ("ipqs", {"score": 3, "flags": [], "network_type": "residential", "shared_connection": True}),
            ("abuseipdb", {"score": 0, "reports": 0, "network_type": "isp", "is_tor": False}),
            ("scamalytics", {"score": 42, "risk": "medium"}),
        ):
            with self.subTest(provider=provider), patch("time.time", return_value=now) as clock:
                live = risk_result(provider, meta)
                query = Mock(return_value=live)
                first = cached_risk_check(provider, self.ip, query)
                self.assertEqual(first, replace(live, meta=dict(meta, cached=False, observed_at=now)))
                clock.return_value = now + 43199
                hit = cached_risk_check(provider, self.ip, query)
                self.assertEqual(hit, replace(live, meta=dict(meta, cached=True, observed_at=now)))
                self.assertEqual(query.call_count, 1)
                clock.return_value = now + 43200
                fresh = cached_risk_check(provider, self.ip, query)
                self.assertEqual(fresh, replace(live, meta=dict(meta, cached=False, observed_at=now + 43200)))
                self.assertEqual(query.call_count, 2)
                self.assertEqual(live.meta, meta)

    def test_only_canonical_observations_are_cacheable(self) -> None:
        secret = "untrusted-raw-response"
        live = risk_result("scamalytics", {"score": 0, "risk": "low"})
        for invalid in (
            replace(live, status="warn", reason_code="DATA_QUALITY", meta={"api_message": secret}),
            replace(live, status="unknown", meta={"score": 0}),
            replace(live, status="skip", meta={"score": 0}),
            replace(live, status="warn", penalty=10),
            replace(live, layer="supplemental"),
            replace(live, meta={"score": False}),
            replace(live, meta={"score": -1}),
            replace(live, meta={"score": 101}),
            replace(live, meta={"score": 0, "error": secret}),
            replace(live, meta={"score": 0, "risk": secret}),
            replace(live, meta={"score": 0, "cached": True, "observed_at": 1}),
            risk_result("ipqs", {"score": 0, "flags": [secret]}),
            risk_result("abuseipdb", {"score": 0, "reports": True}),
        ):
            with self.subTest(invalid=invalid):
                query = Mock(return_value=invalid)
                cached_risk_check(invalid.id, self.ip, query)
                cached_risk_check(invalid.id, self.ip, query)
                self.assertEqual(query.call_count, 2)
                self.assertFalse(list(self.home.rglob("*")))

        origin = replace(live, summary=secret, details=self.ip, name=self.keys["SCAMALYTICS_API_KEY"])
        query = Mock(return_value=origin)
        cached_risk_check(live.id, self.ip, query)
        hit = cached_risk_check(live.id, self.ip, query)
        self.assertEqual(query.call_count, 1)
        self.assertEqual((hit.name, hit.summary, hit.details), (live.name, live.summary, ""))
        for item in self.home.rglob("*"):
            record = item.name.encode() + (item.read_bytes() if item.is_file() else b"")
            for sensitive in (self.ip, secret, *self.keys.values()):
                self.assertNotIn(sensitive.encode(), record)

    def test_cache_is_bound_to_exact_ip_provider_and_credential_pair(self) -> None:
        provider = "scamalytics"
        fresh = Mock(return_value=risk_result(provider, {"score": 1}))
        cached_risk_check(provider, self.ip, fresh)
        for ip, overrides in (
            ("192.0.2.2", {}),
            (self.ip, {"SCAMALYTICS_API_KEY": "other-key"}),
            (self.ip, {"SCAMALYTICS_API_URL": "https://example.invalid/other-account"}),
        ):
            with self.subTest(ip=ip, overrides=overrides), patch.dict(os.environ, overrides):
                other = Mock(return_value=risk_result(provider, {"score": 88}))
                for _ in range(2):
                    self.assertEqual(cached_risk_check(provider, ip, other).status, "fail")
                self.assertEqual(other.call_count, 1)
        self.assertEqual(cached_risk_check(provider, self.ip, fresh).status, "pass")
        self.assertEqual(fresh.call_count, 1)

        # A rotated credential must not populate the old credential's cache.
        def changing_config():
            os.environ["SCAMALYTICS_API_KEY"] = "new-key"
            return risk_result(provider, {"score": 100})

        with patch.dict(os.environ):
            self.assertEqual(cached_risk_check(provider, "192.0.2.3", changing_config).status, "fail")
        self.assertEqual(cached_risk_check(provider, "192.0.2.3", fresh).status, "pass")

    def test_no_cache_returns_fresh_observation_but_neither_reads_nor_replaces(self) -> None:
        first = risk_result("ipqs", {"score": 5, "flags": []})
        second = risk_result("ipqs", {"score": 99, "flags": []})
        query = Mock(side_effect=[first, second])
        cached_risk_check("ipqs", self.ip, query)
        direct = cached_risk_check("ipqs", self.ip, query, enabled=False)
        self.assertEqual(direct.status, "fail")
        self.assertFalse(direct.meta["cached"])
        self.assertIsInstance(direct.meta["observed_at"], int)
        self.assertEqual(cached_risk_check("ipqs", self.ip, query).status, "pass")
        self.assertEqual(query.call_count, 2)

    @unittest.skipUnless(os.name == "posix", "POSIX owner and permission checks")
    def test_private_directories_and_files_and_no_following_links(self) -> None:
        provider = "abuseipdb"
        query = Mock(return_value=risk_result(provider, {"score": 20, "reports": 9}))
        cached_risk_check(provider, self.ip, query)
        entry, = [p for p in self.home.rglob("*") if p.is_file()]
        self.assertEqual(entry.stat().st_mode & 0o777, 0o600)
        self.assertEqual(entry.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(entry.parent.parent.stat().st_mode & 0o777, 0o700)

        original = self.home / "original"
        entry.rename(original)
        entry.symlink_to(original)
        self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
        self.assertTrue(entry.is_symlink())
        entry.unlink()
        entry.parent.rmdir()
        linked_dir = self.home / "linked"
        linked_dir.mkdir(mode=0o700)
        entry.parent.symlink_to(linked_dir, target_is_directory=True)
        self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
        self.assertEqual(list(linked_dir.iterdir()), [])
        self.assertEqual(query.call_count, 3)

    def test_unavailable_cache_uses_live_result_once(self) -> None:
        provider = "ipqs"
        query = Mock(return_value=risk_result(provider, {"score": 5, "flags": []}))
        with patch.dict(os.environ, {"XDG_CACHE_HOME": ""}), patch.object(Path, "home", side_effect=RuntimeError):
            self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
        with patch("os.replace", side_effect=PermissionError("no write access")):
            self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
        self.assertFalse(any(p.is_file() for p in self.home.rglob("*")))
        broken = Mock(side_effect=RuntimeError("provider failure"))
        with self.assertRaisesRegex(RuntimeError, "provider failure"):
            cached_risk_check(provider, self.ip, broken)
        self.assertEqual(broken.call_count, 1)
        self.assertEqual(query.call_count, 2)

    def test_cache_refuses_corrupt_future_or_transplanted_observations(self) -> None:
        provider = "scamalytics"
        query = Mock(return_value=risk_result(provider, {"score": 3}))
        with patch("time.time", return_value=1_800_000_000) as clock:
            cached_risk_check(provider, self.ip, query)
            entry, = [p for p in self.home.rglob("*") if p.is_file()]
            other = Mock(return_value=risk_result(provider, {"score": 100}))
            cached_risk_check(provider, "192.0.2.2", other)
            other_entry, = [p for p in self.home.rglob("*") if p.is_file() and p != entry]
            for bad in (other_entry.read_bytes(), b"broken record", b"*" * 5000):
                entry.write_bytes(bad)
                self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
                self.assertTrue(cached_risk_check(provider, self.ip, query).meta["cached"])
            clock.return_value -= 1
            self.assertFalse(cached_risk_check(provider, self.ip, query).meta["cached"])
            self.assertEqual(query.call_count, 5)

    def test_cache_capacity_does_not_evict_unrelated_files(self) -> None:
        provider = "ipqs"
        query = Mock(return_value=risk_result(provider, {"score": 0, "flags": []}))
        cached_risk_check(provider, self.ip, query)
        entry, = [p for p in self.home.rglob("*") if p.is_file()]
        keep = entry.parent / "unrelated.cache"
        keep.write_bytes(b"keep")
        for number in range(256):
            cached_risk_check(provider, f"198.51.100.{number}", query)
        self.assertTrue(cached_risk_check(provider, "198.51.100.255", query).meta["cached"])
        self.assertEqual(keep.read_bytes(), b"keep")
        self.assertLessEqual(len(list(entry.parent.iterdir())), 257)
