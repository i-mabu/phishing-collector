# 🧪 参考サイト生成のオフラインテスト
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_site


def make_db(path, worldwide=True):
    connection = sqlite3.connect(path)
    if worldwide:
        connection.execute(
            "CREATE TABLE records (url TEXT, host TEXT, domain TEXT, tld TEXT, "
            "platform TEXT, site TEXT, category TEXT, brand TEXT, pattern TEXT, "
            "risk_score INTEGER, risk_reasons TEXT, title TEXT, "
            "first_seen TEXT, last_seen TEXT)")
        connection.execute(
            "INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("https://paypal-verify.example.top/login",
             "paypal-verify.example.top", "example.top", "top", "", "",
             "credential_theft", "PayPal", "ブランド名を含む", 85,
             "openphish掲載、ブランド名（PayPal）を含む", "",
             "2026-12-29T00:00:00Z", "2026-12-29T01:00:00Z"))
    else:
        connection.execute(
            "CREATE TABLE records (url TEXT, host TEXT, project TEXT, "
            "deployment TEXT, category TEXT, brand TEXT, pattern TEXT, "
            "title TEXT, target TEXT, first_seen TEXT, last_seen TEXT)")
        connection.execute(
            "INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("https://evil.pages.dev/", "evil.pages.dev", "evil", "",
             "phishing", "", "通常の名前風", "", "",
             "2026-12-29T00:00:00Z", "2026-12-29T01:00:00Z"))
    connection.execute(
        "CREATE TABLE sightings (url TEXT, source TEXT, first_seen TEXT, "
        "last_seen TEXT, seen_count INTEGER)")
    connection.execute(
        "CREATE TABLE runs (id INTEGER PRIMARY KEY, started_at TEXT, "
        "finished_at TEXT, source TEXT, fetched INTEGER, matched INTEGER, "
        "error TEXT, note TEXT)")
    if worldwide:
        connection.execute(
            "INSERT INTO sightings VALUES (?,?,?,?,?)",
            ("https://paypal-verify.example.top/login", "openphish",
             "2026-12-29T00:00:00Z", "2026-12-29T01:00:00Z", 2))
    connection.commit()
    connection.close()


class BuildSiteTest(unittest.TestCase):
    def test_shard_and_render(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            make_db(tmp_path / "world.sqlite3")
            make_db(tmp_path / "pages.sqlite3", worldwide=False)
            data = build_site.collect_data(
                tmp_path / "world.sqlite3", tmp_path / "pages.sqlite3")
            page = build_site.render(data)
            for placeholder in ("__KPIS__", "__BY_REASON__", "__DATA_JSON__",
                                "__GENERATED_AT__"):
                self.assertNotIn(placeholder, page)
            self.assertIn("hxxps://paypal-verify[.]example[.]top/login", page)
            total = build_site.write_shards(
                tmp_path / "world.sqlite3", tmp_path / "site")
            self.assertEqual(total, 1)
            shard = tmp_path / "site" / "shards" / (
                f"shard-{build_site.shard_index('example.top'):03d}.json")
            records = json.loads(shard.read_text())
            self.assertEqual(records[0]["d"], "example.top")
            self.assertEqual(records[0]["src"][0][0], "openphish")
            self.assertTrue(records[0]["u"].startswith("hxxps://"))


if __name__ == "__main__":
    unittest.main()
