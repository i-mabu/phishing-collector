# 🌐 情報源ごとの収集関数
# 💡 collect_phishing_worldwide.py から再公開される

from __future__ import annotations

import argparse
import base64
import csv
import html
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import sys
import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 💡 pages.dev版と共通の部品（フィード取得・ブランド判定・分類・defang）を再利用する
sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect_pages_dev_abuse import (  # noqa: E402
    CREDENTIAL_WORDS, DEPLOYMENT_HASH_RE, WALLET_WORDS, FeedError, classify,
    defang, detect_brand, fetch_json, fetch_text, normalize_date, now_iso,
    squash, urlscan_verdict,
)

from worldwide_core import (
    Options,
    Record,
    make_record,
)

# 📌 情報源ごとの収集関数（戻り値は (取得総数, レコード一覧, 補足メモ)）
def collect_openphish(options: Options) -> tuple[int, list[Record], str]:
    text = fetch_text("https://openphish.com/feed.txt", options.timeout)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    records = [r for r in (make_record(u, "openphish", options) for u in lines) if r]
    return len(lines), records, "community feed（個人・研究用途向け）"


def collect_phishing_database(options: Options) -> tuple[int, list[Record], str]:
    text = fetch_text("https://phish.co.za/latest/phishing-links-ACTIVE.txt",
                      options.timeout)
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.startswith("#")]
    records = [r for r in (make_record(u, "phishingdb", options) for u in lines) if r]
    return len(lines), records, "ACTIVE リンク一覧（世界規模）"


def collect_phishtank(options: Options) -> tuple[int, list[Record], str]:
    app_key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if app_key:
        url = f"https://data.phishtank.com/data/{urllib.parse.quote(app_key)}/online-valid.csv"
        note = "app key 使用・検証済みオンライン分"
    else:
        url = "https://data.phishtank.com/data/online-valid.csv"
        note = "鍵なしは取得回数制限が厳しいため既定では無効"
    text = fetch_text(url, options.timeout)
    rows = list(csv.DictReader(io.StringIO(text)))
    records = []
    for row in rows:
        record = make_record(
            row.get("url", ""), "phishtank", options,
            target=row.get("target", ""),
            feed_date=row.get("verification_time") or row.get("submission_time", ""))
        if record:
            records.append(record)
    return len(rows), records, note


def collect_urlhaus(options: Options) -> tuple[int, list[Record], str]:
    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        raise FeedError("ABUSECH_AUTH_KEY 未設定のため URLhaus はスキップ")
    data = fetch_json("https://urlhaus-api.abuse.ch/v1/urls/recent/", options.timeout,
                      headers={"Auth-Key": auth_key})
    urls = data.get("urls", []) if isinstance(data, dict) else []
    records = []
    for item in urls:
        threat = str(item.get("threat", ""))
        record = make_record(
            str(item.get("url", "")), "urlhaus", options,
            feed_date=str(item.get("date_added", "")),
            source_category="malware_download" if "malware" in threat else "",
            extra={"threat": threat, "tags": item.get("tags") or []})
        if record:
            records.append(record)
    return len(urls), records, "マルウェア配布URL直近3日・最大1000件"


def collect_phishstats(options: Options) -> tuple[int, list[Record], str]:
    api_key = os.environ.get("PHISHSTATS_API_KEY", "").strip()
    if not api_key:
        raise FeedError("PHISHSTATS_API_KEY 未設定のため PhishStats はスキップ")
    query = urllib.parse.urlencode({"_sort": "-date", "_size": "500"})
    data = fetch_json(f"https://api.phishstats.info/api/phishing?{query}",
                      options.timeout, headers={"X-API-Key": api_key})
    items = data if isinstance(data, list) else []
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        record = make_record(str(item.get("url", "")), "phishstats", options,
                             title=str(item.get("title", "") or ""),
                             feed_date=str(item.get("date", "") or ""))
        if record:
            records.append(record)
    return len(items), records, "最新500件"


def collect_urlscan(options: Options) -> tuple[int, list[Record], str]:
    headers = {}
    api_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    if api_key:
        headers["api-key"] = api_key
    if options.suffix_filter:
        queries = [f"page.domain:{options.suffix_filter} AND date:>now-{options.days}d"]
    else:
        # 💡 世界規模では判定済みタグと、疑わしい証明書由来スキャンの2系統を引く
        queries = [
            f"task.tags:phishing AND date:>now-{options.days}d",
            f"task.source:certstream-suspicious AND date:>now-{options.days}d",
            f"task.tags:smishing AND date:>now-{options.days}d",
            f"task.tags:tech-support-scam AND date:>now-{options.days}d",
            f"task.tags:facebook AND date:>now-{options.days}d",
            f"task.tags:telegram AND date:>now-{options.days}d",
            f"task.tags:youtube AND date:>now-{options.days}d",
            f"task.tags:discord AND date:>now-{options.days}d",
            f"task.tags:instagram AND date:>now-{options.days}d",
        ]
    fetched = 0
    records: list[Record] = []
    for query_text in queries:
        search_after = ""
        for _ in range(options.urlscan_pages):
            params = {"q": query_text, "size": "100"}
            if search_after:
                params["search_after"] = search_after
            url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(params)
            data = fetch_json(url, options.timeout, headers=headers or None)
            if not isinstance(data, dict):
                break
            results = data.get("results") or []
            if not results:
                break
            fetched += len(results)
            for item in results:
                if not isinstance(item, dict):
                    continue
                malicious, _score, categories, brands = urlscan_verdict(item)
                page = item.get("page") or {}
                task = item.get("task") or {}
                lowered = [str(c).lower() for c in categories]
                record = make_record(
                    str(page.get("url") or task.get("url") or ""), "urlscan", options,
                    title=str(page.get("title", "") or ""),
                    target=str(brands[0]) if brands else "",
                    feed_date=str(task.get("time", "") or ""),
                    source_category="malware_download"
                    if any("malware" in c for c in lowered)
                    else "phone_scam"
                    if any(c in ("smishing", "tech-support-scam",
                                 "callback-phishing") for c in lowered)
                    else "",
                    extra={"categories": categories, "scan_id": item.get("_id", ""),
                           "task_source": task.get("source", "")})
                if record is None:
                    continue
                # 💡 判定なしの疑わしい証明書由来は、兆候スコアが高いものだけ残す
                if malicious or record.risk_score >= 60:
                    records.append(record)
            sort_values = results[-1].get("sort") or []
            if len(results) < 100 or not sort_values:
                break
            search_after = ",".join(str(v) for v in sort_values)
            time.sleep(2.2)
    return fetched, records, f"直近{options.days}日・{len(queries)}系統の検索"


# 📌 CertStream（証明書透明性ログ）向け最小WebSocketクライアント
def ws_read_frame(stream) -> tuple[bool, int, bytes]:
    header = stream.read(2)
    if len(header) < 2:
        raise ConnectionError("websocket closed")
    fin = bool(header[0] & 0x80)
    opcode = header[0] & 0x0F
    masked = bool(header[1] & 0x80)
    length = header[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", stream.read(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", stream.read(8))[0]
    mask_key = stream.read(4) if masked else b""
    payload = b""
    while len(payload) < length:
        chunk = stream.read(length - len(payload))
        if not chunk:
            raise ConnectionError("websocket closed mid-frame")
        payload += chunk
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload


def ws_send_frame(stream, opcode: int, payload: bytes) -> None:
    mask_key = os.urandom(4)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    length = len(payload)
    if length < 126:
        header = struct.pack("BB", 0x80 | opcode, 0x80 | length)
    elif length < 65536:
        header = struct.pack(">BBH", 0x80 | opcode, 0x80 | 126, length)
    else:
        header = struct.pack(">BBQ", 0x80 | opcode, 0x80 | 127, length)
    stream.write(header + mask_key + masked)
    stream.flush()


def certstream_domains(seconds: float, url: str = "wss://certstream.calidog.io/"):
    """指定秒数だけ CertStream を購読し、証明書のドメイン名を順に返す。

    公開エンドポイント certstream.calidog.io は 2026-12-29 時点で接続できても
    配信が来ない状態を確認済み。自前で certstream-server-go 等を立てた場合は
    --certstream-url ws://localhost:8080/ のように差し替える。
    """
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or "certstream.calidog.io"
    use_tls = parts.scheme != "ws"
    port = parts.port or (443 if use_tls else 80)
    path = parts.path or "/"
    raw_socket = socket.create_connection((host, port), timeout=30)
    if use_tls:
        context = ssl.create_default_context()
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
    else:
        tls_socket = raw_socket
    stream = tls_socket.makefile("rwb")
    key = base64.b64encode(os.urandom(16)).decode()
    handshake = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\nUser-Agent: phishing-worldwide-collector/1.0\r\n\r\n")
    stream.write(handshake.encode())
    stream.flush()
    status_line = stream.readline().decode(errors="replace")
    while True:
        line = stream.readline()
        if line in (b"\r\n", b"\n", b""):
            break
    if "101" not in status_line:
        tls_socket.close()
        raise FeedError(f"CertStream 接続失敗: {status_line.strip()}")
    deadline = time.monotonic() + seconds
    fragments = b""
    try:
        while time.monotonic() < deadline:
            tls_socket.settimeout(max(1.0, deadline - time.monotonic()))
            try:
                fin, opcode, payload = ws_read_frame(stream)
            except (TimeoutError, socket.timeout):
                break
            if opcode == 0x9:  # 💡 ping には pong を返す
                ws_send_frame(stream, 0xA, payload)
                continue
            if opcode == 0x8:
                break
            if opcode in (0x1, 0x2, 0x0):
                fragments += payload
                if not fin:
                    continue
                message, fragments = fragments, b""
                try:
                    data = json.loads(message.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                if data.get("message_type") != "certificate_update":
                    continue
                leaf = (data.get("data") or {}).get("leaf_cert") or {}
                for domain in leaf.get("all_domains") or []:
                    yield str(domain)
    finally:
        try:
            ws_send_frame(stream, 0x8, b"")
        except OSError:
            pass
        tls_socket.close()


def collect_certstream(options: Options) -> tuple[int, list[Record], str]:
    seen_domains: set[str] = set()
    records: list[Record] = []
    total = 0
    for domain in certstream_domains(options.certstream_seconds,
                                     options.certstream_url):
        total += 1
        host = domain.lower().removeprefix("*.").rstrip(".")
        if not host or host in seen_domains:
            continue
        seen_domains.add(host)
        record = make_record(f"https://{host}/", "certstream", options,
                             feed_date=now_iso())
        if record is None:
            continue
        # 💡 全証明書を保存すると膨大なため、兆候の強いものだけ残す
        has_signal = bool(record.brand) or record.pattern in (
            "keyword_lure", "brand_impersonation", "punycode")
        if has_signal and record.risk_score >= options.certstream_min_score:
            records.append(record)
    note = (f"{options.certstream_seconds:.0f}秒購読・証明書ドメイン{total}件中、"
            f"スコア{options.certstream_min_score}以上を採用（誤検出含む）")
    if total == 0:
        note += "。配信なし（公開エンドポイント停止の可能性。自前サーバーを --certstream-url で指定可）"
    return total, records, note


# 💡 ドメイン一覧形式の公開フィードを汎用に取り込む
DOMAIN_FEEDS = {
    "phishingarmy": ("https://phishing.army/download/phishing_army_blocklist.txt",
                     "Phishing Army コミュニティ集約ドメイン一覧"),
    "certpl": ("https://hole.cert.pl/domains/domains.txt",
               "CERT Polska 危険ドメイン一覧"),
    "phishingdb_domains": ("https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
                           "Phishing.Database ACTIVEドメイン一覧"),
    "dandelion": ("https://raw.githubusercontent.com/DandelionSprout/adfilt/master/"
                  "Alternate%20versions%20Anti-Malware%20List/AntiMalwareDomains.txt",
                  "Dandelion Sprout Anti-Malwareドメイン一覧"),
    "hagezi_tif": ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
                   "wildcard/tif-onlydomains.txt",
                   "HaGeZi Threat Intelligence Feedsドメイン一覧"),
}


def make_domain_feed_collector(source: str, url: str, note: str):
    def collect(options: Options) -> tuple[int, list[Record], str]:
        text = fetch_text(url, options.timeout)
        lines = []
        for line in text.splitlines():
            value = line.strip().lstrip("\ufeff")
            if not value or value.startswith(("#", "!", ";")):
                continue
            value = value.split()[0].removeprefix("*.").rstrip(".")
            if "." in value and "/" not in value:
                lines.append(value)
        records = [r for r in (make_record(f"https://{d}/", source, options)
                               for d in lines) if r]
        return len(lines), records, note
    return collect


SOURCE_COLLECTORS = {
    "openphish": collect_openphish,
    "phishingdb": collect_phishing_database,
    "phishtank": collect_phishtank,
    "urlscan": collect_urlscan,
    "certstream": collect_certstream,
    "urlhaus": collect_urlhaus,
    "phishstats": collect_phishstats,
    **{name: make_domain_feed_collector(name, url, note)
       for name, (url, note) in DOMAIN_FEEDS.items()},
}
DEFAULT_SOURCES = ("openphish", "phishingdb", "urlscan")


