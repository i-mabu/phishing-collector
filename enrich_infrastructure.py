#!/usr/bin/env python3
# 🛡️ 収集済みURLへインフラ情報（ASN・Tor・VPN・防弾・メール認証）を付与する
"""悪用URL自体へはアクセスせず、公開データとDNS照会だけで付与する。

- IP→ASN・国: iptoasn.com の公開DB（PDDL）をローカル照合
- Tor出口ノード: Tor Project の一括リストと照合
- VPN・防弾ホスティング等: 外部ASNリスト（MIT）と事業者名の判定
- メール認証: Cloudflare DoH で MX / SPF / DMARC を照会
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import gzip
import http.client
import threading
import ipaddress
import json
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
USER_AGENT = "phishing-collector/0.3 (+https://github.com/i-mabu/phishing-collector)"

SOURCES = {
    "ip2asn": ("https://iptoasn.com/data/ip2asn-v4.tsv.gz", 7 * 24 * 3600),
    "tor_exits": ("https://check.torproject.org/torbulkexitlist", 3600),
    "rdap_bootstrap": ("https://data.iana.org/rdap/dns.json", 7 * 24 * 3600),
    "bad_asn": (
        "https://raw.githubusercontent.com/bountyyfi/bad-asn-list/main/all.txt",
        7 * 24 * 3600),
}

# 📌 事業者名による分類（外部報告・一般名称に基づく推定。断定ではない）
BULLETPROOF_NAMES = (
    "proton66", "prospero", "chang way", "qwins", "nybula", "media land",
    "stark industries", "pq hosting", "mirhosting", "worktitans",
    "flokinet", "frantech", "ponynet", "pfcloud", "kaopu", "cheap-host",
    "cheapy-host", "vaiz", "fdn3", "e-rishennya", "eliteteam", "1337team",
    "crazyrdp", "delis llc", "limenet", "sovy cloud", "smarta pe",
    "smartape", "flyservers", "host baltic", "skynet network",
    "inside network", "ironhost", "routerhosting", "hostkey",
)
VPN_NAMES = (
    "mullvad", "nordvpn", "nord vpn", "expressvpn", "surfshark", "proton",
    "private internet", "ipvanish", "windscribe", "azirevpn", "vypr",
    "hotspot shield", "hide.me", "cyberghost", "tunnelbear", "ivpn",
    "airvpn", "perfect privacy", "ovpn", "m247", "datacamp", "packethub",
    "hydra communications", "vpn", "privatevpn", "freedome", "speedify",
    "browsec", "anchorfree", "torguard", "purevpn", "astrill", "vpnarea",
)
TOR_NAMES = ("torservers", "noisenet", "tor project", "artikel10")
SCANNER_NAMES = ("censys", "shodan", "onyphe", "binaryedge", "stretchoid")
DATACENTER_WORDS = (
    "hosting", "host", "cloud", "server", "datacenter", "data center",
    "vps", "dedicated", "colocation", "colo", "infrastructure",
)


def classify_asn(org: str, asn: int, bad_asns: set[int]) -> list[str]:
    """ASNと事業者名からインフラ分類を推定する。"""
    name = org.lower()
    categories = []
    if any(word in name for word in BULLETPROOF_NAMES):
        categories.append("bulletproof")
    if any(word in name for word in VPN_NAMES):
        categories.append("vpn")
    if any(word in name for word in TOR_NAMES):
        categories.append("tor_relay")
    if any(word in name for word in SCANNER_NAMES):
        categories.append("scanner")
    if asn in bad_asns or any(word in name for word in DATACENTER_WORDS):
        categories.append("datacenter")
    return categories


# 📌 外部データの取得とキャッシュ
def fetch_cached(cache_dir: Path, key: str, timeout: int = 60) -> bytes:
    url, max_age = SOURCES[key]
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / key
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        return path.read_bytes()
    data = None
    last_error: Exception | None = None
    for _attempt in range(3):
        request = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read()
            break
        except Exception as error:  # 💡 途中切断に備えて再試行する
            last_error = error
    if data is None:
        if path.exists():
            return path.read_bytes()
        raise last_error  # type: ignore[misc]
    path.write_bytes(data)
    return data


class AsnDatabase:
    """💡 ip2asn の範囲表を二分探索で引く"""

    def __init__(self, gz_bytes: bytes):
        self.starts: list[int] = []
        self.rows: list[tuple[int, int, str, str]] = []
        text = gzip.decompress(gz_bytes).decode("utf-8", "replace")
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            start, end, asn, country, org = parts[:5]
            try:
                start_int = int(ipaddress.IPv4Address(start))
                end_int = int(ipaddress.IPv4Address(end))
                asn_int = int(asn)
            except ValueError:
                continue
            if asn_int == 0:
                continue
            self.starts.append(start_int)
            self.rows.append((end_int, asn_int, country, org))

    def lookup(self, ip: str) -> tuple[int, str, str] | None:
        try:
            value = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        index = bisect.bisect_right(self.starts, value) - 1
        if index < 0:
            return None
        end, asn, country, org = self.rows[index]
        if value > end:
            return None
        return asn, country, org


def parse_bad_asns(text: str) -> set[int]:
    asns = set()
    for line in text.splitlines():
        match = re.match(r"AS(\d+)", line.strip())
        if match:
            asns.add(int(match.group(1)))
    return asns


def parse_tor_exits(text: str) -> set[str]:
    exits = set()
    for line in text.splitlines():
        line = line.strip()
        try:
            exits.add(str(ipaddress.IPv4Address(line)))
        except ValueError:
            continue
    return exits


# 📌 DNS over HTTPS 照会（悪用サイト自体へは接続しない）
_thread_local = threading.local()


def doh_query(name: str, record_type: str, timeout: int = 5) -> list[str]:
    """💡 スレッドごとに接続を使い回して照会を高速化する"""
    query = urllib.parse.urlencode({"name": name, "type": record_type})
    for _attempt in range(2):
        connection = getattr(_thread_local, "connection", None)
        if connection is None:
            connection = http.client.HTTPSConnection(
                "cloudflare-dns.com", timeout=timeout)
            _thread_local.connection = connection
        try:
            connection.request(
                "GET", f"/dns-query?{query}",
                headers={"Accept": "application/dns-json",
                         "User-Agent": USER_AGENT})
            response = connection.getresponse()
            payload = json.loads(response.read())
            return [answer.get("data", "")
                    for answer in payload.get("Answer", [])]
        except Exception:
            try:
                connection.close()
            except Exception:
                pass
            _thread_local.connection = None
    return []


def check_domain(domain: str) -> dict:
    """ドメインのAレコードとメール認証（MX/SPF/DMARC）を調べる。"""
    addresses = [value for value in doh_query(domain, "A")
                  if re.fullmatch(r"[0-9.]+", value or "")]
    mx = doh_query(domain, "MX")
    txt = doh_query(domain, "TXT")
    dmarc = doh_query(f"_dmarc.{domain}", "TXT")
    spf = next((value.strip('"') for value in txt
                if "v=spf1" in value.lower()), "")
    dmarc_value = next((value.strip('"') for value in dmarc
                        if "v=dmarc1" in value.lower()), "")
    return {
        "domain": domain,
        "ip": addresses[0] if addresses else "",
        "has_mx": 1 if mx else 0,
        "mx_hosts": ",".join(sorted({value.split()[-1].rstrip(".")
                                     for value in mx if value.split()})),
        "spf": spf,
        "dmarc": dmarc_value,
    }



# 📌 RDAP照会（登録事業者・作成日・有効期限・ステータス）
def rdap_servers(bootstrap_bytes: bytes) -> dict[str, str]:
    payload = json.loads(bootstrap_bytes)
    servers = {}
    for tlds, urls in payload.get("services", []):
        if not urls:
            continue
        for tld in tlds:
            servers[tld.lower()] = urls[0]
    return servers


def parse_rdap(payload: dict) -> dict:
    registrar = ""
    for entity in payload.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for item in entity.get("vcardArray", [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = str(item[3])
    events = {event.get("eventAction"): event.get("eventDate", "")
              for event in payload.get("events", [])}
    return {
        "registrar": registrar,
        "domain_created": events.get("registration", "")[:10],
        "domain_expires": events.get("expiration", "")[:10],
        "domain_status": ",".join(payload.get("status", [])),
    }


def rdap_lookup(domain: str, servers: dict[str, str]) -> dict:
    tld = domain.rsplit(".", 1)[-1].lower()
    base = servers.get(tld)
    empty = {"registrar": "", "domain_created": "",
             "domain_expires": "", "domain_status": ""}
    if not base:
        return empty
    url = base.rstrip("/") + "/domain/" + urllib.parse.quote(domain)
    request = urllib.request.Request(
        url, headers={"Accept": "application/rdap+json",
                      "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return parse_rdap(json.loads(response.read()))
    except Exception:
        return empty


# 📌 DBへの付与
SCHEMA = """
CREATE TABLE IF NOT EXISTS ip_intel (
    ip TEXT PRIMARY KEY, asn INTEGER, org TEXT, country TEXT,
    categories TEXT, tor_exit INTEGER, checked_at TEXT
);
CREATE TABLE IF NOT EXISTS domain_intel (
    domain TEXT PRIMARY KEY, ip TEXT, has_mx INTEGER, mx_hosts TEXT,
    spf TEXT, dmarc TEXT, checked_at TEXT
);
"""


def enrich_ip(connection, asn_db, tor_exits, bad_asns, ip, now):
    found = asn_db.lookup(ip)
    asn, country, org = found if found else (0, "", "")
    categories = classify_asn(org, asn, bad_asns)
    tor_exit = 1 if ip in tor_exits else 0
    if tor_exit and "tor_exit" not in categories:
        categories.insert(0, "tor_exit")
    connection.execute(
        "INSERT OR REPLACE INTO ip_intel "
        "(ip, asn, org, country, categories, tor_exit, checked_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (ip, asn, org, country, ",".join(categories), tor_exit, now))


def main() -> int:
    parser = argparse.ArgumentParser(description="インフラ情報を付与する")
    parser.add_argument("--db", type=Path,
                        default=BASE_DIR / "data/phishing_worldwide.sqlite3")
    parser.add_argument("--cache-dir", type=Path,
                        default=BASE_DIR / "data/cache")
    parser.add_argument("--domain-limit", type=int, default=3000,
                        help="DNS照会するドメイン数の上限（既定3000）")
    parser.add_argument("--rdap-limit", type=int, default=1000,
                        help="RDAP照会するドメイン数の上限（既定1000）")
    parser.add_argument("--skip-dns", action="store_true",
                        help="ドメインのDNS照会をしない")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    asn_db = AsnDatabase(fetch_cached(args.cache_dir, "ip2asn"))
    tor_exits = parse_tor_exits(
        fetch_cached(args.cache_dir, "tor_exits").decode("utf-8", "replace"))
    bad_asns = parse_bad_asns(
        fetch_cached(args.cache_dir, "bad_asn").decode("utf-8", "replace"))
    print(f"外部データ: ASN範囲{len(asn_db.rows):,}件 / "
          f"Tor出口{len(tor_exits):,}件 / 悪用ASN{len(bad_asns):,}件")

    connection = sqlite3.connect(args.db)
    connection.executescript(SCHEMA)
    existing = {row[1] for row in connection.execute(
        "PRAGMA table_info(domain_intel)")}
    for column in ("registrar", "domain_created", "domain_expires",
                   "domain_status"):
        if column not in existing:
            connection.execute(
                f"ALTER TABLE domain_intel ADD COLUMN {column} TEXT DEFAULT ''")
    connection.commit()

    # 💡 IP直指定のホストをすべて付与する
    ip_hosts = [host for (host,) in connection.execute(
        "SELECT DISTINCT host FROM records WHERE tld = '(IPアドレス)'")]
    for ip in ip_hosts:
        enrich_ip(connection, asn_db, tor_exits, bad_asns, ip, now)
    connection.commit()
    print(f"IP直指定ホスト: {len(ip_hosts):,}件を付与")

    if not args.skip_dns:
        # 💡 ブランドなりすまし・認証情報窃取を優先し、URL数の多い順に照会する
        domains = [domain for (domain,) in connection.execute(
            "SELECT domain FROM records "
            "WHERE domain NOT LIKE '%.pages.dev' AND tld <> '(IPアドレス)' "
            "AND domain NOT IN (SELECT domain FROM domain_intel) "
            "GROUP BY domain ORDER BY "
            "MAX(CASE WHEN brand <> '' THEN 1 ELSE 0 END) DESC, "
            "COUNT(*) DESC LIMIT ?", (args.domain_limit,))]
        print(f"DNS照会対象: {len(domains):,}ドメイン")
        results = []
        resolved_ips = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            futures = [pool.submit(check_domain, domain) for domain in domains]
            for index, future in enumerate(
                    concurrent.futures.as_completed(futures), 1):
                result = future.result()
                results.append(result)
                connection.execute(
                    "INSERT OR REPLACE INTO domain_intel "
                    "(domain, ip, has_mx, mx_hosts, spf, dmarc, checked_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (result["domain"], result["ip"], result["has_mx"],
                     result["mx_hosts"], result["spf"], result["dmarc"], now))
                if result["ip"]:
                    resolved_ips.add(result["ip"])
                if index % 200 == 0:
                    connection.commit()
                    print(f"DNS照会 {index:,}/{len(domains):,}", flush=True)
        for ip in resolved_ips:
            enrich_ip(connection, asn_db, tor_exits, bad_asns, ip, now)
        connection.commit()
        print(f"DNS照会完了: 解決{len(resolved_ips):,}IP / "
              f"MXあり{sum(r['has_mx'] for r in results):,}件")

    if args.rdap_limit > 0:
        servers = rdap_servers(fetch_cached(args.cache_dir, "rdap_bootstrap"))
        targets = [domain for (domain,) in connection.execute(
            "SELECT domain FROM domain_intel "
            "WHERE COALESCE(domain_created, '') = '' LIMIT ?",
            (args.rdap_limit,))]
        print(f"RDAP照会対象: {len(targets):,}ドメイン", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            futures = {pool.submit(rdap_lookup, domain, servers): domain
                       for domain in targets}
            done = 0
            for future in concurrent.futures.as_completed(futures):
                domain = futures[future]
                result = future.result()
                connection.execute(
                    "UPDATE domain_intel SET registrar=?, domain_created=?, "
                    "domain_expires=?, domain_status=? WHERE domain=?",
                    (result["registrar"], result["domain_created"],
                     result["domain_expires"], result["domain_status"], domain))
                done += 1
                if done % 200 == 0:
                    connection.commit()
                    print(f"RDAP照会 {done:,}/{len(targets):,}", flush=True)
        connection.commit()

    summary = connection.execute(
        "SELECT categories, COUNT(*) FROM ip_intel GROUP BY categories").fetchall()
    print("IP分類:", summary)
    connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
