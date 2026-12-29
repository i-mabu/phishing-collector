# 🧪 詳細ページ・電話番号抽出のオフラインテスト
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_detail_pages as detail


class PhoneTest(unittest.TestCase):
    def test_extract_and_mask(self):
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE records (url TEXT, title TEXT)")
        connection.execute(
            "INSERT INTO records VALUES (?, ?)",
            ("https://wa.me/+17087404909", ""))
        connection.execute(
            "INSERT INTO records VALUES (?, ?)",
            ("https://example.com/login/123456789012", ""))
        found, examples = detail.extract_phones(connection)
        self.assertIn("17087404909", found)
        self.assertNotIn("17087404909", examples["17087404909"])
        self.assertTrue(detail.mask_phone("17087404909").endswith("*09"))


if __name__ == "__main__":
    unittest.main()
