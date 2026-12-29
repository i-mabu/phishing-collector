# 🧪 オフラインテスト（ネットワーク不要）
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import collect_pages_dev_abuse as collector


class ParseTest(unittest.TestCase):
    def test_production_host(self):
        parsed = collector.parse_pages_dev_url("https://Example-Site.pages.dev/login?x=1#frag")
        self.assertEqual(parsed, ("https://example-site.pages.dev/login?x=1",
                                  "example-site.pages.dev", "example-site", ""))

    def test_preview_deployment_host(self):
        parsed = collector.parse_pages_dev_url("https://a1b2c3d4.my-project.pages.dev/")
        self.assertEqual(parsed[2:], ("my-project", "a1b2c3d4"))

    def test_rejects_other_hosts(self):
        for url in ("https://pages.dev/", "https://evilpages.dev/",
                    "https://example.com/pages.dev", "https://pages.dev.evil.com/"):
            self.assertIsNone(collector.parse_pages_dev_url(url), url)


class ClassifyTest(unittest.TestCase):
    def test_credential_theft_with_brand(self):
        record = collector.make_record(
            "https://microsoft-verify-login.pages.dev/auth", "openphish")
        self.assertEqual(record.category, "credential_theft")
        self.assertEqual(record.brand, "Microsoft")
        self.assertEqual(record.pattern, "brand_impersonation")

    def test_wallet_drainer(self):
        record = collector.make_record(
            "https://connect-wallet-claim.pages.dev/", "openphish")
        self.assertEqual(record.category, "crypto_wallet_drainer")

    def test_malware_download(self):
        record = collector.make_record(
            "https://update-player.pages.dev/setup.exe", "urlhaus")
        self.assertEqual(record.category, "malware_download")

    def test_random_looking(self):
        record = collector.make_record("https://xkzqwvbnmp.pages.dev/", "openphish")
        self.assertEqual(record.pattern, "random_looking")

    def test_defang(self):
        self.assertEqual(
            collector.defang("https://bad.pages.dev/login"),
            "hxxps://bad[.]pages[.]dev/login")


class StoreAndReportTest(unittest.TestCase):
    def test_dedupe_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            connection = collector.open_db(Path(tmp) / "test.sqlite3")
            first = collector.make_record(
                "https://paypal-secure.pages.dev/login", "openphish",
                feed_date="2026-12-28T00:00:00Z")
            second = collector.make_record(
                "https://paypal-secure.pages.dev/login", "phishtank",
                target="PayPal", feed_date="2026-12-29T00:00:00Z")
            self.assertEqual(collector.store_records(connection, [first]), 1)
            self.assertEqual(collector.store_records(connection, [second]), 0)
            summary = collector.write_reports(connection, Path(tmp), 0)
            self.assertEqual(summary["totals"]["unique_urls"], 1)
            self.assertEqual(summary["totals"]["urls_seen_by_multiple_sources"], 1)
            self.assertTrue((Path(tmp) / "summary.md").exists())
            self.assertIn("hxxps://", (Path(tmp) / "summary.md").read_text())
            connection.close()


if __name__ == "__main__":
    unittest.main()
