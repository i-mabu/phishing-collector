#!/usr/bin/env python3
# 🌐 世界中の全ドメインを対象に、フィッシングの可能性を自動収集して集計する
"""全ドメイン対象フィッシング・コレクター。

情報源は2系統ある。

1. 判定済みフィード（OpenPhish / Phishing.Database / PhishTank / URLhaus /
   PhishStats / urlscan.io の phishing タグ付きスキャン）
   … 既に悪用と判定された URL を世界規模で集める。
2. 早期検知（CertStream = 証明書透明性ログのリアルタイム配信、
   urlscan.io の certstream-suspicious スキャン）
   … 新しく証明書が発行されたドメイン名から、ブランドなりすまし等の
   兆候をスコアリングして「可能性」の段階で拾う。

どちらも悪用 URL 自体へはアクセスせず、フィードとドメイン名だけを読む。
レポート中の URL は defang 済み。スコアは兆候の強さであって有罪判定では
ないため、特に CertStream 由来のものは誤検出を含みうる前提で読むこと。

依存は Python 3.10+ の標準ライブラリのみ（CertStream の WebSocket も自前実装）。
"""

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

# 📌 無料ホスティング等のプラットフォーム接尾辞（悪用されやすい共有ドメイン）
PLATFORM_SUFFIXES: dict[str, str] = {
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "r2.dev": "Cloudflare R2",
    "vercel.app": "Vercel",
    "netlify.app": "Netlify",
    "github.io": "GitHub Pages",
    "gitlab.io": "GitLab Pages",
    "web.app": "Firebase Hosting",
    "firebaseapp.com": "Firebase Hosting",
    "blogspot.com": "Blogger",
    "weebly.com": "Weebly",
    "webflow.io": "Webflow",
    "wixsite.com": "Wix",
    "azurewebsites.net": "Azure App Service",
    "s3.amazonaws.com": "Amazon S3",
    "storage.googleapis.com": "Google Cloud Storage",
    "surge.sh": "Surge",
    "glitch.me": "Glitch",
    "replit.dev": "Replit",
    "repl.co": "Replit",
    "deno.dev": "Deno Deploy",
    "fly.dev": "Fly.io",
    "herokuapp.com": "Heroku",
    "onrender.com": "Render",
    "railway.app": "Railway",
    "streamlit.app": "Streamlit",
    "hf.space": "Hugging Face Spaces",
    "dweb.link": "IPFS gateway",
    "ipfs.io": "IPFS gateway",
    "fleek.co": "Fleek",
    "000webhostapp.com": "000webhost",
    "infinityfreeapp.com": "InfinityFree",
    "epizy.com": "InfinityFree",
    "rf.gd": "InfinityFree",
    "awardspace.com": "AwardSpace",
    "godaddysites.com": "GoDaddy Sites",
    "square.site": "Square",
    "carrd.co": "Carrd",
    "notion.site": "Notion",
    "gitbook.io": "GitBook",
    "readthedocs.io": "Read the Docs",
    "pythonanywhere.com": "PythonAnywhere",
    "appspot.com": "Google App Engine",
    "cloudfront.net": "Amazon CloudFront",
    "akamaized.net": "Akamai",
    "b-cdn.net": "BunnyCDN",
    "trycloudflare.com": "Cloudflare Tunnel",
    "ngrok-free.app": "ngrok",
    "ngrok.io": "ngrok",
}
# 💡 悪用比率が高いと報告されがちなTLD（スコアの弱い加点にだけ使う）
SUSPICIOUS_TLDS = {"top", "xyz", "click", "link", "online", "site", "icu", "buzz",
                   "work", "live", "shop", "store", "vip", "pro", "info", "sbs",
                   "cfd", "rest", "quest", "bond", "cyou", "lol", "monster"}
SECOND_LEVEL_LABELS = {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or",
                       "go", "lg", "sch", "mil", "gob", "govt"}
SOURCE_BASE_SCORE = {
    "openphish": 45, "phishingdb": 40, "phishtank": 50, "urlhaus": 45,
    "phishstats": 45, "urlscan": 45, "certstream": 0,
}


@dataclass
class Options:
    timeout: float = 60.0
    days: int = 7
    urlscan_pages: int = 3
    certstream_seconds: float = 60.0
    certstream_min_score: int = 35
    certstream_url: str = "wss://certstream.calidog.io/"
    suffix_filter: str = ""


@dataclass
class Record:
    url: str
    host: str
    domain: str
    tld: str
    platform: str
    site: str
    source: str
    category: str
    brand: str
    pattern: str
    risk_score: int
    risk_reasons: str
    title: str = ""
    target: str = ""
    feed_date: str = ""
    extra: dict = field(default_factory=dict)


# 💡 ホスト名から登録ドメイン・TLD・プラットフォーム・サイト名を取り出す
def split_host(host: str) -> tuple[str, str, str, str]:
    """(登録ドメイン, TLD, プラットフォーム名, サイト名) を返す。"""
    try:
        ipaddress.ip_address(host)
        return host, "(IPアドレス)", "", host
    except ValueError:
        pass
    labels = host.split(".")
    for suffix, platform in PLATFORM_SUFFIXES.items():
        if host == suffix:
            return host, labels[-1], platform, ""
        if host.endswith("." + suffix):
            site_labels = host[: -(len(suffix) + 1)].split(".")
            if suffix == "pages.dev" and len(site_labels) >= 2 \
                    and DEPLOYMENT_HASH_RE.match(site_labels[0]):
                site = site_labels[1]
            else:
                site = site_labels[-1]
            # 💡 照会・集計の単位はプラットフォーム全体ではなくサイト単位にする
            return f"{site}.{suffix}", labels[-1], platform, site
    if len(labels) >= 3 and len(labels[-1]) == 2 \
            and labels[-2] in SECOND_LEVEL_LABELS:
        domain = ".".join(labels[-3:])
        site = ".".join(labels[:-3])
    elif len(labels) >= 2:
        domain = ".".join(labels[-2:])
        site = ".".join(labels[:-2])
    else:
        domain, site = host, ""
    return domain, labels[-1], "", site


# 💡 任意のURLを正規化する（対象外・不正なら None）
def parse_any_url(raw: str, suffix_filter: str = "") -> tuple[str, str] | None:
    raw = raw.strip().strip(",;\"'")
    if not raw or " " in raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urllib.parse.urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or "." not in host and host != "localhost":
        return None
    if suffix_filter and host != suffix_filter \
            and not host.endswith("." + suffix_filter):
        return None
    scheme = parts.scheme.lower() if parts.scheme.lower() in ("http", "https") else "https"
    netloc = f"[{host}]" if ":" in host else host
    if port and port not in (80, 443):
        netloc = f"{netloc}:{port}"
    normalized = urllib.parse.urlunsplit(
        (scheme, netloc, parts.path or "/", parts.query, ""))
    return normalized, host


# 💡 兆候からフィッシングらしさ（0〜100）と理由を出す
def risk_assessment(url: str, host: str, domain: str, tld: str, platform: str,
                    brand: str, pattern: str, source: str,
                    title: str = "") -> tuple[int, str]:
    score = SOURCE_BASE_SCORE.get(source, 30)
    reasons: list[str] = []
    if score:
        reasons.append(f"{source}掲載")
    parts = urllib.parse.urlsplit(url)
    squashed_host = squash(host)
    squashed_all = squashed_host + squash(parts.path) + squash(title)
    if brand:
        score += 20
        reasons.append(f"ブランド名（{brand}）を含む")
    if any(squash(word) in squashed_all for word in CREDENTIAL_WORDS):
        score += 12
        reasons.append("認証誘導語を含む")
    if any(squash(word) in squashed_all for word in WALLET_WORDS):
        score += 12
        reasons.append("ウォレット関連語を含む")
    if platform:
        score += 8
        reasons.append(f"共有プラットフォーム（{platform}）")
    if pattern == "random_looking":
        score += 10
        reasons.append("ランダム文字列風の名前")
    if "xn--" in host:
        score += 10
        reasons.append("punycode（同形異字の可能性）")
    if tld == "(IPアドレス)":
        score += 10
        reasons.append("IPアドレス直指定")
    if tld in SUSPICIOUS_TLDS:
        score += 5
        reasons.append(f"悪用比率の高いTLD（.{tld}）")
    if host.count("-") >= 3:
        score += 5
        reasons.append("ハイフンが多い")
    if sum(c.isdigit() for c in host) >= 5:
        score += 5
        reasons.append("数字が多い")
    if len(url) >= 120:
        score += 5
        reasons.append("URLが長い")
    if parts.username:
        score += 10
        reasons.append("URLにユーザー情報を含む")
    return min(score, 100), "、".join(reasons)


# 💡 名前の付け方パターンを分類する
def name_pattern(host: str, site: str, brand: str) -> str:
    if "xn--" in host:
        return "punycode"
    try:
        ipaddress.ip_address(host)
        return "ip_host"
    except ValueError:
        pass
    if brand:
        return "brand_impersonation"
    squashed = squash(host)
    if any(squash(word) in squashed for word in CREDENTIAL_WORDS + WALLET_WORDS):
        return "keyword_lure"
    label = site.split(".")[-1] if site else host.split(".")[0]
    letters = [c for c in label if c.isalpha()]
    digits = [c for c in label if c.isdigit()]
    vowels = [c for c in letters if c in "aeiou"]
    if len(label) >= 10 and letters and len(vowels) / len(letters) < 0.22:
        return "random_looking"
    if len(digits) >= 4 and len(label) >= 10:
        return "random_looking"
    return "ordinary_name"


def make_record(raw_url: str, source: str, options: Options, title: str = "",
                target: str = "", feed_date: str = "",
                source_category: str = "", extra: dict | None = None) -> Record | None:
    parsed = parse_any_url(raw_url, options.suffix_filter)
    if parsed is None:
        return None
    url, host = parsed
    domain, tld, platform, site = split_host(host)
    brand = detect_brand(f"{host} {urllib.parse.urlsplit(url).path} {title} {target}")
    if not brand and target and target.strip().lower() not in ("other", "unknown"):
        brand = html.unescape(target.strip())
    pattern = name_pattern(host, site, brand)
    score, reasons = risk_assessment(url, host, domain, tld, platform, brand,
                                     pattern, source, title)
    category = source_category or classify(url, title, target)
    if source == "certstream" and not category.startswith("suspected_"):
        # 💡 早期検知は未判定なので、種類を保ったまま「疑い」と明示する
        category = "suspected_" + category
    return Record(url=url, host=host, domain=domain, tld=tld, platform=platform,
                  site=site, source=source, category=category, brand=brand,
                  pattern=pattern, risk_score=score, risk_reasons=reasons,
                  title=title.strip()[:300], target=target.strip()[:200],
                  feed_date=normalize_date(feed_date), extra=extra or {})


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
    stopped = ""
    for query_text in queries:
        search_after = ""
        for _ in range(options.urlscan_pages):
            params = {"q": query_text, "size": "100"}
            if search_after:
                params["search_after"] = search_after
            url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(params)
            try:
                data = fetch_json(url, options.timeout, headers=headers or None)
            except FeedError as error:
                # 💡 429等では取得済み分を活かして打ち切り、全体を失敗にしない
                stopped = str(error)
                break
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
        if stopped:
            break
    if stopped and fetched == 0:
        raise FeedError(stopped)
    note = f"直近{options.days}日・{len(queries)}系統の検索"
    if stopped:
        note += f"（途中で打ち切り: {stopped}）"
    return fetched, records, note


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


# 📌 SQLite への蓄積
SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    url TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    domain TEXT NOT NULL,
    tld TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL,
    brand TEXT NOT NULL DEFAULT '',
    pattern TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_reasons TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sightings (
    url TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (url, source)
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    source TEXT NOT NULL,
    fetched INTEGER NOT NULL DEFAULT 0,
    matched INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_records_domain ON records(domain);
CREATE INDEX IF NOT EXISTS idx_records_first_seen ON records(first_seen);
"""


def open_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def store_records(connection: sqlite3.Connection, records: list[Record]) -> int:
    new_count = 0
    stamp = now_iso()
    for record in records:
        seen_at = record.feed_date or stamp
        cursor = connection.execute(
            "INSERT OR IGNORE INTO records"
            " (url, host, domain, tld, platform, site, category, brand, pattern,"
            "  risk_score, risk_reasons, title, first_seen, last_seen)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (record.url, record.host, record.domain, record.tld, record.platform,
             record.site, record.category, record.brand, record.pattern,
             record.risk_score, record.risk_reasons, record.title, seen_at, stamp))
        if cursor.rowcount:
            new_count += 1
        else:
            # 💡 後から強い判定が来たらスコアと分類を更新する
            connection.execute(
                "UPDATE records SET last_seen = MAX(last_seen, ?),"
                " first_seen = MIN(first_seen, ?),"
                " risk_score = MAX(risk_score, ?),"
                " category = CASE WHEN ? > risk_score THEN ? ELSE category END,"
                " title = CASE WHEN title = '' THEN ? ELSE title END,"
                " brand = CASE WHEN brand = '' THEN ? ELSE brand END"
                " WHERE url = ?",
                (stamp, seen_at, record.risk_score, record.risk_score,
                 record.category, record.title, record.brand, record.url))
        connection.execute(
            "INSERT INTO sightings (url, source, first_seen, last_seen, seen_count)"
            " VALUES (?,?,?,?,1)"
            " ON CONFLICT(url, source) DO UPDATE SET"
            " last_seen = excluded.last_seen, seen_count = seen_count + 1",
            (record.url, record.source, seen_at, stamp))
    connection.commit()
    return new_count


# 📌 集計レポート
CATEGORY_LABELS = {
    "credential_theft": "認証情報窃取（乗っ取りの入口）",
    "crypto_wallet_drainer": "暗号資産ウォレット詐欺",
    "malware_download": "マルウェア配布",
    "scam_or_fake_shop": "詐欺・偽ショップ等",
    "phone_scam": "電話・SMS詐欺（コールバック/サポート詐欺）",
    "delivery_scam": "配送・荷物詐欺",
    "investment_scam": "投資・暗号資産勧誘詐欺",
    "job_scam": "求人・副業詐欺",
    "adult_scam": "出会い・アダルト詐欺",
    "redirector": "リダイレクト・中継型",
    "brand_impersonation": "ブランドなりすまし型",
    "shared_platform_abuse": "共有プラットフォーム悪用型",
    "ip_host_phishing": "IP直指定型",
    "disposable_domain": "使い捨てドメイン型",
    "generic_phishing": "汎用フィッシング型",
    "phishing": "フィッシング（種別未特定）",
}


def category_label(category: str) -> str:
    if category.startswith("suspected_"):
        base = CATEGORY_LABELS.get(category.removeprefix("suspected_"), category)
        return base + "の疑い（早期検知・未判定）"
    return CATEGORY_LABELS.get(category, category)
PATTERN_LABELS = {
    "brand_impersonation": "ブランド名を含む",
    "keyword_lure": "login/verify等の誘導語を含む",
    "random_looking": "ランダム文字列風",
    "punycode": "punycode",
    "ip_host": "IPアドレス直指定",
    "ordinary_name": "通常の名前風",
}


def risk_band(score: int) -> str:
    if score >= 80:
        return "80-100（非常に強い兆候）"
    if score >= 60:
        return "60-79（強い兆候）"
    if score >= 40:
        return "40-59（中程度）"
    return "0-39（弱い兆候）"


def build_summary(connection: sqlite3.Connection, since_days: int) -> dict:
    since = (datetime.now(timezone.utc) - timedelta(days=since_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ") if since_days > 0 else ""
    where = "WHERE first_seen >= ?" if since else ""
    params: tuple = (since,) if since else ()
    rows = connection.execute(
        f"SELECT * FROM records {where} ORDER BY first_seen DESC", params).fetchall()
    sightings = connection.execute(
        "SELECT s.source AS source, COUNT(*) AS n FROM sightings s"
        " JOIN records r ON r.url = s.url"
        + (" WHERE r.first_seen >= ?" if since else "")
        + " GROUP BY s.source ORDER BY n DESC", params).fetchall()
    runs = connection.execute(
        "SELECT * FROM runs ORDER BY id DESC LIMIT 20").fetchall()

    def counter_of(key: str, limit: int = 20) -> list[dict]:
        counter = Counter(str(row[key]) for row in rows if str(row[key]))
        return [{"name": name, "count": count}
                for name, count in counter.most_common(limit)]

    daily = Counter(str(row["first_seen"])[:10] for row in rows)
    bands = Counter(risk_band(int(row["risk_score"])) for row in rows)
    multi_source = connection.execute(
        "SELECT COUNT(*) AS n FROM (SELECT url FROM sightings"
        " GROUP BY url HAVING COUNT(DISTINCT source) >= 2)").fetchone()["n"]
    high_risk_newest = sorted(rows, key=lambda r: (r["first_seen"], r["risk_score"]),
                              reverse=True)[:20]
    return {
        "generated_at": now_iso(),
        "since_days": since_days,
        "totals": {
            "unique_urls": len(rows),
            "unique_hosts": len({row["host"] for row in rows}),
            "unique_domains": len({row["domain"] for row in rows}),
            "platform_hosted_urls": sum(1 for row in rows if row["platform"]),
            "urls_seen_by_multiple_sources": int(multi_source),
        },
        "by_source": [{"name": row["source"], "count": row["n"]} for row in sightings],
        "by_category": counter_of("category"),
        "by_risk_band": [{"name": name, "count": bands[name]} for name in
                         sorted(bands, reverse=True)],
        "by_brand": counter_of("brand"),
        "by_platform": counter_of("platform"),
        "by_tld": counter_of("tld"),
        "by_pattern": counter_of("pattern"),
        "daily_first_seen": [{"date": date, "count": daily[date]}
                             for date in sorted(daily)],
        "top_domains": counter_of("domain"),
        "newest": [
            {"url_defanged": defang(row["url"]), "category": row["category"],
             "brand": row["brand"], "risk_score": int(row["risk_score"]),
             "risk_reasons": row["risk_reasons"], "first_seen": row["first_seen"]}
            for row in high_risk_newest
        ],
        "recent_runs": [dict(row) for row in runs],
        "_rows": rows,
    }


def render_markdown(summary: dict) -> str:
    totals = summary["totals"]
    lines = [
        "# 世界規模フィッシング 集計レポート",
        "",
        f"- 生成時刻: {summary['generated_at']}（UTC）",
        "- 集計範囲: " + (f"直近{summary['since_days']}日に初確認したもの"
                           if summary["since_days"] else "蓄積済みの全件"),
        f"- ユニークURL: **{totals['unique_urls']}件** / ホスト: {totals['unique_hosts']}件"
        f" / 登録ドメイン: {totals['unique_domains']}件",
        f"- 共有プラットフォーム上のURL: {totals['platform_hosted_urls']}件",
        f"- 複数情報源で確認されたURL: {totals['urls_seen_by_multiple_sources']}件",
        "",
        "> スコアは兆候の強さで、有罪判定ではありません。CertStream由来の",
        "> 「疑い」は誤検出を含みます。URLは defang 済みで、直接開かないでください。",
        "",
    ]

    def section(title: str, items: list[dict], labels: dict | None = None) -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not items:
            lines.append("- （なし）")
        for item in items:
            name = (labels or {}).get(item["name"], item["name"])
            lines.append(f"- {name}: {item['count']}件")
        lines.append("")

    section("情報源別（延べ）", summary["by_source"])
    section("悪用の種類別",
            [{"name": category_label(item["name"]), "count": item["count"]}
             for item in summary["by_category"]])
    section("リスクスコア帯別", summary["by_risk_band"])
    section("標的ブランド別（推定・上位20）", summary["by_brand"])
    section("共有プラットフォーム別（上位20）", summary["by_platform"])
    section("TLD別（上位20）", summary["by_tld"])
    section("名前のパターン別", summary["by_pattern"], PATTERN_LABELS)
    section("URL数が多い登録ドメイン（上位20）", summary["top_domains"])

    lines.append("## 日別（初確認日）")
    lines.append("")
    if summary["daily_first_seen"]:
        for item in summary["daily_first_seen"][-31:]:
            lines.append(f"- {item['date']}: {item['count']}件")
    else:
        lines.append("- （なし）")
    lines.append("")

    lines.append("## 最新20件（defang済み）")
    lines.append("")
    if summary["newest"]:
        for item in summary["newest"]:
            brand = f" / 標的:{item['brand']}" if item["brand"] else ""
            category = category_label(item["category"])
            lines.append(f"- `{item['url_defanged']}`（{category}{brand}、"
                         f"スコア{item['risk_score']}、初確認 {item['first_seen']}）")
    else:
        lines.append("- （なし）")
    lines.append("")
    return "\n".join(lines)


def write_reports(connection: sqlite3.Connection, out_dir: Path,
                  since_days: int) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = build_summary(connection, since_days)
    rows = summary.pop("_rows")
    (out_dir / "summary.md").write_text(render_markdown(summary), encoding="utf-8")
    (out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    with (out_dir / "records.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url_defanged", "host", "domain", "tld", "platform",
                         "category", "brand", "pattern", "risk_score",
                         "risk_reasons", "title", "first_seen", "last_seen"])
        for row in rows:
            writer.writerow([defang(row["url"]), row["host"], row["domain"],
                             row["tld"], row["platform"], row["category"],
                             row["brand"], row["pattern"], row["risk_score"],
                             row["risk_reasons"], row["title"], row["first_seen"],
                             row["last_seen"]])
    return summary


# 📌 収集の実行と CLI
def run_collect(connection: sqlite3.Connection, sources: list[str],
                options: Options) -> tuple[int, int]:
    succeeded = 0
    new_total = 0
    for source in sources:
        started = now_iso()
        fetched = matched = 0
        error_text = ""
        note = ""
        try:
            fetched, records, note = SOURCE_COLLECTORS[source](options)
            matched = len(records)
            new_total += store_records(connection, records)
            succeeded += 1
            print(f"[{source}] 取得{fetched}件 / 採用{matched}件 {note}")
        except Exception as error:  # 💡 1情報源の失敗で全体を止めない
            error_text = str(error)
            print(f"[{source}] 失敗: {error_text}", file=sys.stderr)
        connection.execute(
            "INSERT INTO runs (started_at, finished_at, source, fetched, matched,"
            " error, note) VALUES (?,?,?,?,?,?,?)",
            (started, now_iso(), source, fetched, matched, error_text, note))
        connection.commit()
    return succeeded, new_total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="世界中の全ドメインを対象にフィッシングの可能性を収集して集計する")
    parser.add_argument("command", nargs="?", default="collect",
                        choices=("collect", "report"))
    parser.add_argument("--sources", default=",".join(DEFAULT_SOURCES),
                        help=f"使う情報源（カンマ区切り）: {', '.join(SOURCE_COLLECTORS)}")
    parser.add_argument("--db", default="data/phishing_worldwide.sqlite3")
    parser.add_argument("--out", default="data/worldwide")
    parser.add_argument("--days", type=int, default=7,
                        help="urlscan で遡る日数（既定7日）")
    parser.add_argument("--urlscan-pages", type=int, default=3,
                        help="urlscan の検索系統ごとの最大ページ数（1ページ100件）")
    parser.add_argument("--certstream-seconds", type=float, default=60.0,
                        help="CertStream を購読する秒数（既定60秒）")
    parser.add_argument("--certstream-min-score", type=int, default=35,
                        help="CertStream 由来を残す最低スコア（既定35）")
    parser.add_argument("--certstream-url", default="wss://certstream.calidog.io/",
                        help="CertStream の接続先（自前サーバーなら ws://localhost:8080/ 等）")
    parser.add_argument("--suffix", default="",
                        help="対象をこの接尾辞配下に絞る（例: pages.dev。既定は全ドメイン）")
    parser.add_argument("--since-days", type=int, default=0,
                        help="レポート対象を直近N日に初確認したものへ絞る（0=全件）")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--interval-minutes", type=float, default=0,
                        help="指定するとその間隔で収集を繰り返す（Ctrl+Cで停止）")
    args = parser.parse_args(argv)

    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = [s for s in sources if s not in SOURCE_COLLECTORS]
    if unknown:
        parser.error(f"不明な情報源: {', '.join(unknown)}")
    options = Options(timeout=args.timeout, days=args.days,
                      urlscan_pages=args.urlscan_pages,
                      certstream_seconds=args.certstream_seconds,
                      certstream_min_score=args.certstream_min_score,
                      certstream_url=args.certstream_url,
                      suffix_filter=args.suffix.strip().lower().lstrip("."))

    connection = open_db(Path(args.db))
    try:
        while True:
            if args.command == "collect":
                succeeded, new_count = run_collect(connection, sources, options)
                print(f"新規URL: {new_count}件")
                if succeeded == 0:
                    print("全ての情報源で失敗しました", file=sys.stderr)
                    return 1
            summary = write_reports(connection, Path(args.out), args.since_days)
            totals = summary["totals"]
            print(f"集計: ユニークURL {totals['unique_urls']}件 / "
                  f"登録ドメイン {totals['unique_domains']}件"
                  f" → {Path(args.out) / 'summary.md'}")
            if args.interval_minutes <= 0 or args.command != "collect":
                return 0
            print(f"{args.interval_minutes}分後に再収集します（Ctrl+Cで停止）")
            time.sleep(args.interval_minutes * 60)
    except KeyboardInterrupt:
        print("停止しました")
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
