# 🧪 インフラ情報付与のオフラインテスト
import gzip
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import enrich_infrastructure as enrich


class ClassifyTest(unittest.TestCase):
    def test_bulletproof(self):
        self.assertIn("bulletproof",
                      enrich.classify_asn("PROSPERO-AS", 200593, set()))

    def test_vpn(self):
        self.assertIn("vpn",
                      enrich.classify_asn("Mullvad VPN AB", 39351, set()))

    def test_datacenter_by_bad_asn(self):
        self.assertIn("datacenter",
                      enrich.classify_asn("Example Telecom", 64500, {64500}))

    def test_plain_isp(self):
        self.assertEqual(
            enrich.classify_asn("Example Broadband KK", 64501, set()), [])


class ParseTest(unittest.TestCase):
    def test_asn_database(self):
        tsv = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
        database = enrich.AsnDatabase(gzip.compress(tsv.encode()))
        self.assertEqual(database.lookup("1.0.0.10"),
                         (13335, "US", "CLOUDFLARENET"))
        self.assertIsNone(database.lookup("1.0.1.10"))

    def test_bad_asns_and_tor(self):
        self.assertEqual(enrich.parse_bad_asns("AS64500 Example\nfoo\n"),
                         {64500})
        self.assertEqual(enrich.parse_tor_exits("203.0.113.1\ninvalid\n"),
                         {"203.0.113.1"})


if __name__ == "__main__":
    unittest.main()
