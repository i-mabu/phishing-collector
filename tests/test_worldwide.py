# 🧪 全ドメイン版のオフラインテスト（ネットワーク不要）
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import collect_pages_dev_abuse as base
import collect_phishing_worldwide as worldwide


class SplitHostTest(unittest.TestCase):
    def test_platform(self):
        self.assertEqual(
            worldwide.split_host("evil-login.pages.dev"),
            ("evil-login.pages.dev", "dev", "Cloudflare Pages", "evil-login"))

    def test_preview_deployment(self):
        domain, _tld, _platform, site = worldwide.split_host(
            "a1b2c3d4.myproj.pages.dev")
        self.assertEqual((domain, site), ("myproj.pages.dev", "myproj"))

    def test_country_second_level(self):
        self.assertEqual(
            worldwide.split_host("login.example.co.jp"),
            ("example.co.jp", "jp", "", "login"))

    def test_plain_domain(self):
        self.assertEqual(
            worldwide.split_host("secure.paypal-verify.top"),
            ("paypal-verify.top", "top", "", "secure"))

    def test_ip_host(self):
        domain, tld, platform, _site = worldwide.split_host("203.0.113.9")
        self.assertEqual((domain, tld, platform), ("203.0.113.9", "(IPアドレス)", ""))


class RecordTest(unittest.TestCase):
    def setUp(self):
        self.options = worldwide.Options()

    def test_brand_false_positive_guard(self):
        self.assertEqual(base.detect_brand("online-shopping.example.com"), "")
        self.assertEqual(base.detect_brand("line-login.example.com"), "LINE")

    def test_high_risk_brand_credential(self):
        record = worldwide.make_record(
            "https://microsoft-verify-login.pages.dev/auth", "openphish", self.options)
        self.assertGreaterEqual(record.risk_score, 80)
        self.assertEqual(record.category, "credential_theft")
        self.assertEqual(record.platform, "Cloudflare Pages")

    def test_certstream_suspected(self):
        record = worldwide.make_record(
            "https://paypal-secure-verify.top/", "certstream", self.options)
        self.assertEqual(record.category, "suspected_credential_theft")
        self.assertGreaterEqual(record.risk_score, 35)

    def test_suffix_filter(self):
        options = worldwide.Options(suffix_filter="pages.dev")
        self.assertIsNone(worldwide.make_record(
            "https://example.com/login", "openphish", options))
        self.assertIsNotNone(worldwide.make_record(
            "https://x.pages.dev/login", "openphish", options))


class WebSocketFrameTest(unittest.TestCase):
    def test_masked_frame_roundtrip(self):
        buffer = io.BytesIO()
        worldwide.ws_send_frame(buffer, 0x1, b'{"hello": "world"}')
        buffer.seek(0)
        fin, opcode, payload = worldwide.ws_read_frame(buffer)
        self.assertTrue(fin)
        self.assertEqual(opcode, 0x1)
        self.assertEqual(payload, b'{"hello": "world"}')

    def test_long_frame_roundtrip(self):
        buffer = io.BytesIO()
        worldwide.ws_send_frame(buffer, 0x1, b"x" * 1000)
        buffer.seek(0)
        _fin, _opcode, payload = worldwide.ws_read_frame(buffer)
        self.assertEqual(len(payload), 1000)


class StoreTest(unittest.TestCase):
    def test_store_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            connection = worldwide.open_db(Path(tmp) / "test.sqlite3")
            options = worldwide.Options()
            record = worldwide.make_record(
                "https://paypal-verify.example.top/login", "openphish", options,
                feed_date="2026-12-29T00:00:00Z")
            self.assertEqual(worldwide.store_records(connection, [record]), 1)
            self.assertEqual(worldwide.store_records(connection, [record]), 0)
            summary = worldwide.write_reports(connection, Path(tmp), 0)
            self.assertEqual(summary["totals"]["unique_domains"], 1)
            self.assertIn("hxxps://", (Path(tmp) / "summary.md").read_text())
            connection.close()


if __name__ == "__main__":
    unittest.main()
