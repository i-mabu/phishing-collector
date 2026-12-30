#!/usr/bin/env python3
# 🔐 pages.dev の悪用事例（フィッシング等）を公開フィードから自動収集して集計する
"""pages.dev 悪用事例コレクター。

公開されている脅威インテリジェンス・フィードだけを読み、``*.pages.dev`` に
一致する URL を SQLite へ蓄積して集計レポート（Markdown / JSON / CSV）を出す。

安全上の前提:
- 悪用 URL 自体へは一切アクセスしない。取得するのはフィード提供元の
  エンドポイントだけである。
- レポート中の URL は defang（hxxps 化・ドット置換）して誤クリックを防ぐ。
- フィードに載っていることは「その情報源が悪用と判定した」ことを意味し、
  正規プロジェクトの乗っ取りなのか攻撃者が新規作成したものなのかは
  フィードだけでは判別できない。分類はその前提で読むこと。

依存は Python 3.10+ の標準ライブラリのみ。
"""

from __future__ import annotations

import argparse
import csv
import html
import gzip
import io
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

USER_AGENT = "pages-dev-abuse-collector/1.0 (+defensive research; feeds only, never fetches listed URLs)"
TARGET_SUFFIX = ".pages.dev"

# 📌 分類に使うキーワード群（ホスト名・パス・タイトル・標的名に対して照合する）
BRAND_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Microsoft": ("microsoft", "office365", "outlook", "onedrive", "sharepoint", "azure"),
    "Google": ("google", "gmail", "googledrive", "youtube"),
    "Apple": ("apple", "icloud", "appleid"),
    "Amazon": ("amazon",),
    "PayPal": ("paypal",),
    "Netflix": ("netflix",),
    "Meta": ("facebook", "instagram", "whatsapp", "meta"),
    "Telegram": ("telegram",),
    "Discord": ("discord",),
    "Steam": ("steam",),
    "Roblox": ("roblox",),
    "Binance": ("binance",),
    "Coinbase": ("coinbase",),
    "MetaMask": ("metamask",),
    "Ledger": ("ledger",),
    "楽天": ("rakuten",),
    "LINE": ("line",),
    "メルカリ": ("mercari",),
    "Yahoo! JAPAN": ("yahoo",),
    "三井住友銀行": ("smbc",),
    "三菱UFJ銀行": ("mufg",),
    "みずほ銀行": ("mizuho",),
    "ゆうちょ銀行": ("yucho", "japanpost"),
    "docomo": ("docomo",),
    "SoftBank": ("softbank",),
    "au": ("auone", "kddi"),
}
WALLET_WORDS = ("wallet", "metamask", "seedphrase", "recoveryphrase", "connectwallet",
                "drainer", "web3", "airdrop", "mint", "claimtoken", "ledgerlive")
CREDENTIAL_WORDS = ("login", "signin", "sign-in", "verify", "verification", "password",
                    "2fa", "otp", "authenticator", "accountrecovery", "securelogin",
                    "confirmaccount", "validate", "suspended", "unlockaccount")
PHONE_WORDS = ("callnow", "callus", "phonenumber", "customersupport",
               "techsupport", "helpdesk", "whatsapp", "smishing", "smsverify",
               "callback", "tollfree", "helpline", "contactnumber")
SCAM_WORDS = ("prize", "winner", "giftcard", "refund", "invoice", "paymentfailed",
              "discount", "sale", "shop", "store", "checkout", "deliveryfailed",
              "parcel", "customsfee", "giveaway", "freegift", "lottery", "reward",
              "bonus", "cashback", "coupon", "voucher", "promo")
# 💡 追加の種別語彙（未分類を潰すための拡張）
DELIVERY_WORDS = ("delivery", "parcel", "shipment", "tracking", "courier", "postal",
                  "customs", "redelivery", "package", "dhl", "fedex", "ups", "usps",
                  "royalmail", "cdek", "pochta")
INVESTMENT_WORDS = ("invest", "trading", "forex", "crypto", "bitcoin", "profit",
                    "earnmoney", "passiveincome", "stock", "broker", "dividend")
JOB_WORDS = ("joboffer", "recruitment", "hiring", "workfromhome", "parttimejob",
             "taskearn", "salary")
ADULT_WORDS = ("adult", "dating", "meetgirls", "sexchat", "onlyfans", "escort")
REDIRECT_WORDS = ("redirect", "goto", "outlink", "clickhere", "shorturl", "linkinbio")
BANK_WORDS = ("bank", "banking", "accountlogin", "onlinebanking", "cardverify",
              "creditcard", "debitcard", "paymentverify", "billingupdate")
GOV_WORDS = ("taxrefund", "irs", "hmrc", "government", "benefit", "pension",
             "socialsecurity", "visaapplication", "passportrenewal")
MALWARE_EXTENSIONS = (".exe", ".apk", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs",
                      ".jar", ".dmg", ".pkg", ".iso", ".img", ".zip", ".rar", ".7z")
DEPLOYMENT_HASH_RE = re.compile(r"^[0-9a-f]{8}$")


# 📌 1件分の収集レコード
@dataclass
class Record:
    url: str
    host: str
    project: str
    deployment: str
    source: str
    category: str
    brand: str
    pattern: str
    title: str = ""
    target: str = ""
    feed_date: str = ""
    score: float | None = None
    extra: dict = field(default_factory=dict)


# 💡 現在時刻を UTC の ISO8601 文字列で返す
def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# 💡 URL を正規化し、pages.dev 配下でなければ None を返す
def parse_pages_dev_url(raw: str) -> tuple[str, str, str, str] | None:
    """(正規化URL, ホスト, プロジェクト名, デプロイメントハッシュ) を返す。"""
    raw = raw.strip().strip(",;\"'")
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if host == "pages.dev" or not host.endswith(TARGET_SUFFIX):
        return None
    labels = host[: -len(TARGET_SUFFIX)].split(".")
    deployment = ""
    if len(labels) >= 2 and DEPLOYMENT_HASH_RE.match(labels[0]):
        # 💡 プレビュー配信は <8桁ハッシュ>.<プロジェクト>.pages.dev 形式になる
        deployment = labels[0]
        project = labels[1]
    else:
        project = labels[-1]
    scheme = parts.scheme.lower() if parts.scheme.lower() in ("http", "https") else "https"
    netloc = host
    if parts.port and parts.port not in (80, 443):
        netloc = f"{host}:{parts.port}"
    normalized = urllib.parse.urlunsplit(
        (scheme, netloc, parts.path or "/", parts.query, ""))
    return normalized, host, project, deployment


# 💡 照合用に英数字だけへ落とす（区切り文字の違いを吸収する）
def squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


# 💡 標的ブランドを推定する（短い語は単語単位で照合し online→LINE のような誤検出を避ける）
def detect_brand(haystack: str) -> str:
    squashed = squash(haystack)
    tokens = set(re.split(r"[^a-z0-9]+", haystack.lower()))
    for brand, words in BRAND_KEYWORDS.items():
        for word in words:
            cleaned = squash(word)
            if cleaned in tokens or (len(cleaned) >= 5 and cleaned in squashed):
                return brand
    return ""


# 💡 悪用の種類を分類する
def classify(url: str, title: str = "", target: str = "",
             source_category: str = "") -> str:
    if source_category:
        return source_category
    parts = urllib.parse.urlsplit(url)
    squashed = squash(parts.hostname or "") + squash(parts.path) + squash(title)
    path_lower = parts.path.lower()
    if any(word in squashed for word in WALLET_WORDS):
        return "crypto_wallet_drainer"
    if path_lower.endswith(MALWARE_EXTENSIONS):
        return "malware_download"
    if any(squash(word) in squashed for word in PHONE_WORDS):
        # 💡 電話・SMS・メッセージアプリへ誘導する型
        return "phone_scam"
    if any(squash(word) in squashed for word in CREDENTIAL_WORDS):
        # 💡 ログイン情報・認証コードを盗む型で、アカウント乗っ取りの入口になる
        return "credential_theft"
    if any(squash(word) in squashed for word in DELIVERY_WORDS):
        return "delivery_scam"
    if any(squash(word) in squashed for word in BANK_WORDS + GOV_WORDS):
        return "credential_theft"
    if any(squash(word) in squashed for word in INVESTMENT_WORDS):
        return "investment_scam"
    if any(squash(word) in squashed for word in JOB_WORDS):
        return "job_scam"
    if any(squash(word) in squashed for word in ADULT_WORDS):
        return "adult_scam"
    if any(squash(word) in squashed for word in SCAM_WORDS):
        return "scam_or_fake_shop"
    if any(squash(word) in squashed for word in REDIRECT_WORDS):
        return "redirector"
    if detect_brand(f"{parts.hostname} {parts.path} {title} {target}"):
        # 💡 ブランド名を含むものはなりすましログイン型として分類する
        return "brand_impersonation"
    return "generic_phishing"


# 💡 サブドメイン名の付け方パターンを分類する
def subdomain_pattern(project: str, deployment: str, brand: str) -> str:
    if deployment:
        return "preview_deployment"
    squashed = squash(project)
    if brand:
        return "brand_impersonation"
    if any(squash(word) in squashed for word in CREDENTIAL_WORDS + WALLET_WORDS):
        return "keyword_lure"
    letters = [c for c in project if c.isalpha()]
    digits = [c for c in project if c.isdigit()]
    vowels = [c for c in letters if c in "aeiou"]
    if len(project) >= 10 and letters and len(vowels) / len(letters) < 0.22:
        return "random_looking"
    if len(digits) >= 4 and len(project) >= 10:
        return "random_looking"
    return "ordinary_name"


# 💡 生URLからレコードを組み立てる（対象外なら None）
def make_record(raw_url: str, source: str, title: str = "", target: str = "",
                feed_date: str = "", score: float | None = None,
                source_category: str = "", extra: dict | None = None) -> Record | None:
    parsed = parse_pages_dev_url(raw_url)
    if parsed is None:
        return None
    url, host, project, deployment = parsed
    brand = detect_brand(f"{host} {urllib.parse.urlsplit(url).path} {title} {target}")
    if not brand and target and target.strip().lower() not in ("other", "unknown"):
        brand = html.unescape(target.strip())
    return Record(
        url=url, host=host, project=project, deployment=deployment, source=source,
        category=classify(url, title, target, source_category), brand=brand,
        pattern=subdomain_pattern(project, deployment, brand),
        title=title.strip()[:300], target=target.strip()[:200],
        feed_date=normalize_date(feed_date), score=score, extra=extra or {},
    )


# 💡 フィード側の日付表記を ISO8601 UTC へ寄せる（読めなければ空文字）
def normalize_date(value: str) -> str:
    if not value:
        return ""
    text = value.strip().replace(" UTC", "").replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ""


# 📌 フィード取得（レート制限を尊重し、失敗は例外として呼び出し側へ返す）
class FeedError(RuntimeError):
    pass


def fetch_bytes(url: str, timeout: float, headers: dict | None = None) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        request_headers.update(headers)
    last_error: Exception | None = None
    for attempt in range(3):
        request = urllib.request.Request(url, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read()
                if response.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return body
        except urllib.error.HTTPError as error:
            last_error = error
            # 💡 429は再試行せず即座に諦める（長いRetry-After待ちで全体が止まるため）
            if error.code >= 500:
                retry_after = error.headers.get("Retry-After", "")
                wait = min(float(retry_after), 15) if retry_after.isdigit() else 5 * (attempt + 1)
                if attempt < 2:
                    time.sleep(wait)
                    continue
            raise FeedError(f"HTTP {error.code} from {urllib.parse.urlsplit(url).hostname}") from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last_error = error
            if attempt < 2:
                time.sleep(3 * (attempt + 1))
                continue
            raise FeedError(f"fetch failed: {error}") from error
    raise FeedError(f"fetch failed: {last_error}")


def fetch_text(url: str, timeout: float, headers: dict | None = None) -> str:
    return fetch_bytes(url, timeout, headers).decode("utf-8", errors="replace")


def fetch_json(url: str, timeout: float, headers: dict | None = None) -> object:
    return json.loads(fetch_text(url, timeout, headers))


# 📌 情報源ごとの収集関数（戻り値は (取得総数, 対象レコード一覧, 補足メモ)）
def collect_openphish(timeout: float) -> tuple[int, list[Record], str]:
    text = fetch_text("https://openphish.com/feed.txt", timeout)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    records = [r for r in (make_record(u, "openphish") for u in lines) if r]
    return len(lines), records, "community feed（個人・研究用途向け。商用利用は要契約）"


def collect_phishing_database(timeout: float) -> tuple[int, list[Record], str]:
    text = fetch_text("https://phish.co.za/latest/phishing-links-ACTIVE.txt", timeout)
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.startswith("#")]
    records = [r for r in (make_record(u, "phishing_database") for u in lines) if r]
    return len(lines), records, "ACTIVE リンク一覧"


def collect_phishtank(timeout: float) -> tuple[int, list[Record], str]:
    app_key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if app_key:
        url = f"https://data.phishtank.com/data/{urllib.parse.quote(app_key)}/online-valid.csv"
        note = "app key 使用"
    else:
        url = "https://data.phishtank.com/data/online-valid.csv"
        note = "鍵なしは取得回数制限が厳しいため既定では無効"
    text = fetch_text(url, timeout)
    rows = list(csv.DictReader(io.StringIO(text)))
    records = []
    for row in rows:
        record = make_record(
            row.get("url", ""), "phishtank",
            target=row.get("target", ""),
            feed_date=row.get("verification_time") or row.get("submission_time", ""))
        if record:
            records.append(record)
    return len(rows), records, note


def collect_urlhaus(timeout: float) -> tuple[int, list[Record], str]:
    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        raise FeedError("ABUSECH_AUTH_KEY 未設定のため URLhaus はスキップ")
    data = fetch_json("https://urlhaus-api.abuse.ch/v1/urls/recent/", timeout,
                      headers={"Auth-Key": auth_key})
    urls = data.get("urls", []) if isinstance(data, dict) else []
    records = []
    for item in urls:
        threat = str(item.get("threat", ""))
        category = "malware_download" if "malware" in threat else ""
        record = make_record(
            str(item.get("url", "")), "urlhaus",
            feed_date=str(item.get("date_added", "")),
            source_category=category,
            extra={"threat": threat, "url_status": item.get("url_status", ""),
                   "tags": item.get("tags") or []})
        if record:
            records.append(record)
    return len(urls), records, "直近3日・最大1000件"


def collect_phishstats(timeout: float) -> tuple[int, list[Record], str]:
    api_key = os.environ.get("PHISHSTATS_API_KEY", "").strip()
    if not api_key:
        raise FeedError("PHISHSTATS_API_KEY 未設定のため PhishStats はスキップ")
    query = urllib.parse.urlencode({
        "_where": "(host,like,pages.dev)", "_sort": "-date", "_size": "500"})
    data = fetch_json(f"https://api.phishstats.info/api/phishing?{query}", timeout,
                      headers={"X-API-Key": api_key})
    items = data if isinstance(data, list) else []
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        record = make_record(
            str(item.get("url", "")), "phishstats",
            title=str(item.get("title", "") or ""),
            feed_date=str(item.get("date", "") or ""),
            score=float(score) if isinstance(score, (int, float)) else None,
            extra={"tags": item.get("tags") or []})
        if record:
            records.append(record)
    return len(items), records, "host に pages.dev を含む最新500件"


# 💡 urlscan の検索結果1件が悪用判定かどうかを見る
def urlscan_verdict(item: dict) -> tuple[bool, float | None, list, list]:
    verdicts = item.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    score = overall.get("score")
    categories = overall.get("categories") or []
    brands = overall.get("brands") or []
    malicious = bool(overall.get("malicious"))
    if not malicious:
        for key in ("urlscan", "community", "engines"):
            sub = verdicts.get(key) or {}
            if sub.get("malicious"):
                malicious = True
            if score is None and isinstance(sub.get("score"), (int, float)):
                score = sub["score"]
    if isinstance(score, (int, float)) and score > 0:
        malicious = True
    tags = item.get("tags") or (item.get("task") or {}).get("tags") or []
    if any(str(tag).lower() in ("phishing", "malicious", "scam") for tag in tags):
        malicious = True
    return malicious, (float(score) if isinstance(score, (int, float)) else None), categories, brands


def collect_urlscan(timeout: float, days: int, max_pages: int) -> tuple[int, list[Record], str]:
    headers = {}
    api_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    if api_key:
        headers["api-key"] = api_key
    query_text = f"page.domain:pages.dev AND date:>now-{days}d"
    fetched = 0
    judged = 0
    records: list[Record] = []
    search_after = ""
    for page_index in range(max_pages):
        params = {"q": query_text, "size": "100"}
        if search_after:
            params["search_after"] = search_after
        url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(params)
        data = fetch_json(url, timeout, headers=headers or None)
        if not isinstance(data, dict):
            break
        results = data.get("results") or []
        if not results:
            break
        fetched += len(results)
        for item in results:
            if not isinstance(item, dict):
                continue
            malicious, score, categories, brands = urlscan_verdict(item)
            if item.get("verdicts"):
                judged += 1
            if not malicious:
                continue
            page = item.get("page") or {}
            task = item.get("task") or {}
            category = ""
            lowered = [str(c).lower() for c in categories]
            if any("malware" in c for c in lowered):
                category = "malware_download"
            record = make_record(
                str(page.get("url") or task.get("url") or ""), "urlscan",
                title=str(page.get("title", "") or ""),
                target=str(brands[0]) if brands else "",
                feed_date=str(task.get("time", "") or ""),
                score=score, source_category=category,
                extra={"categories": categories, "scan_id": item.get("_id", "")})
            if record:
                records.append(record)
        sort_values = results[-1].get("sort") or []
        if len(results) < 100 or not sort_values:
            break
        search_after = ",".join(str(v) for v in sort_values)
        # 💡 匿名検索の上限（毎分30件目安）を踏まないよう間隔を空ける
        time.sleep(2.2)
    note = (f"直近{days}日の公開スキャン{fetched}件中、verdict情報あり{judged}件・"
            f"悪用判定またはphishingタグ付き{len(records)}件を採用")
    if fetched and judged == 0:
        note += "（verdictは返らないためタグ判定に依存。URLSCAN_API_KEY 設定で改善する場合あり）"
    return fetched, records, note


SOURCE_COLLECTORS = {
    "openphish": lambda timeout, days, pages: collect_openphish(timeout),
    "phishingdb": lambda timeout, days, pages: collect_phishing_database(timeout),
    "phishtank": lambda timeout, days, pages: collect_phishtank(timeout),
    "urlscan": lambda timeout, days, pages: collect_urlscan(timeout, days, pages),
    "urlhaus": lambda timeout, days, pages: collect_urlhaus(timeout),
    "phishstats": lambda timeout, days, pages: collect_phishstats(timeout),
}
DEFAULT_SOURCES = ("openphish", "phishingdb", "urlscan")


# 📌 SQLite への蓄積（同じURLを繰り返し見ても first_seen は保持する）
SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    url TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    project TEXT NOT NULL,
    deployment TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL,
    brand TEXT NOT NULL DEFAULT '',
    pattern TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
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
"""


def open_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def store_records(connection: sqlite3.Connection, records: list[Record]) -> int:
    """新規URLの件数を返す。"""
    new_count = 0
    stamp = now_iso()
    for record in records:
        seen_at = record.feed_date or stamp
        cursor = connection.execute(
            "INSERT OR IGNORE INTO records"
            " (url, host, project, deployment, category, brand, pattern, title,"
            "  target, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (record.url, record.host, record.project, record.deployment,
             record.category, record.brand, record.pattern, record.title,
             record.target, seen_at, stamp))
        if cursor.rowcount:
            new_count += 1
        else:
            connection.execute(
                "UPDATE records SET last_seen = MAX(last_seen, ?),"
                " first_seen = MIN(first_seen, ?),"
                " title = CASE WHEN title = '' THEN ? ELSE title END,"
                " brand = CASE WHEN brand = '' THEN ? ELSE brand END"
                " WHERE url = ?",
                (stamp, seen_at, record.title, record.brand, record.url))
        connection.execute(
            "INSERT INTO sightings (url, source, first_seen, last_seen, seen_count)"
            " VALUES (?,?,?,?,1)"
            " ON CONFLICT(url, source) DO UPDATE SET"
            " last_seen = excluded.last_seen, seen_count = seen_count + 1",
            (record.url, record.source, seen_at, stamp))
    connection.commit()
    return new_count


# 📌 集計レポート生成
CATEGORY_LABELS = {
    "credential_theft": "認証情報窃取（乗っ取りの入口）",
    "crypto_wallet_drainer": "暗号資産ウォレット詐欺",
    "malware_download": "マルウェア配布",
    "scam_or_fake_shop": "詐欺・偽ショップ等",
    "phone_scam": "電話・SMS詐欺（コールバック/サポート詐欺）",
    "phishing": "フィッシング（種別未特定）",
}
PATTERN_LABELS = {
    "brand_impersonation": "ブランド名を含む",
    "keyword_lure": "login/verify等の誘導語を含む",
    "random_looking": "ランダム文字列風",
    "preview_deployment": "プレビュー配信URL",
    "ordinary_name": "通常の名前風",
}


def defang(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").replace(".", "[.]")
    scheme = "hxxps" if parts.scheme == "https" else "hxxp"
    suffix = parts.path or "/"
    if parts.query:
        suffix += "?" + parts.query
    return f"{scheme}://{host}{suffix}"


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

    def counter_of(key: str) -> list[dict]:
        counter = Counter(str(row[key]) for row in rows if str(row[key]))
        return [{"name": name, "count": count}
                for name, count in counter.most_common()]

    daily = Counter(str(row["first_seen"])[:10] for row in rows)
    projects = Counter(str(row["project"]) for row in rows)
    multi_source = connection.execute(
        "SELECT COUNT(*) AS n FROM (SELECT url FROM sightings"
        " GROUP BY url HAVING COUNT(DISTINCT source) >= 2)").fetchone()["n"]
    return {
        "generated_at": now_iso(),
        "since_days": since_days,
        "totals": {
            "unique_urls": len(rows),
            "unique_hosts": len({row["host"] for row in rows}),
            "unique_projects": len({row["project"] for row in rows}),
            "preview_deployment_urls": sum(1 for row in rows if row["deployment"]),
            "urls_seen_by_multiple_sources": int(multi_source),
        },
        "by_source": [{"name": row["source"], "count": row["n"]} for row in sightings],
        "by_category": counter_of("category"),
        "by_brand": counter_of("brand")[:20],
        "by_pattern": counter_of("pattern"),
        "daily_first_seen": [{"date": date, "count": daily[date]}
                             for date in sorted(daily)],
        "top_projects": [{"name": name, "count": count}
                         for name, count in projects.most_common(20)],
        "newest": [
            {"url_defanged": defang(row["url"]), "host": row["host"],
             "category": row["category"], "brand": row["brand"],
             "first_seen": row["first_seen"]}
            for row in rows[:20]
        ],
        "recent_runs": [dict(row) for row in runs],
        "_rows": rows,
    }


def render_markdown(summary: dict) -> str:
    totals = summary["totals"]
    lines = [
        "# pages.dev 悪用事例 集計レポート",
        "",
        f"- 生成時刻: {summary['generated_at']}（UTC）",
        f"- 集計範囲: " + (f"直近{summary['since_days']}日に初確認したもの"
                           if summary["since_days"] else "蓄積済みの全件"),
        f"- ユニークURL: **{totals['unique_urls']}件** / ホスト: {totals['unique_hosts']}件"
        f" / プロジェクト: {totals['unique_projects']}件",
        f"- プレビュー配信URL: {totals['preview_deployment_urls']}件",
        f"- 複数情報源で確認されたURL: {totals['urls_seen_by_multiple_sources']}件",
        "",
        "> フィード掲載＝その情報源が悪用と判定した事例です。正規プロジェクトの",
        "> 乗っ取りか、攻撃者の新規作成かはフィードだけでは判別できません。",
        "> URLは誤クリック防止のため defang 済みです。直接開かないでください。",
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
    section("悪用の種類別", summary["by_category"], CATEGORY_LABELS)
    section("標的ブランド別（推定・上位20）", summary["by_brand"])
    section("サブドメイン名のパターン別", summary["by_pattern"], PATTERN_LABELS)

    lines.append("## 日別（初確認日）")
    lines.append("")
    if summary["daily_first_seen"]:
        for item in summary["daily_first_seen"][-31:]:
            lines.append(f"- {item['date']}: {item['count']}件")
    else:
        lines.append("- （なし）")
    lines.append("")

    section("URL数が多いプロジェクト（上位20）", summary["top_projects"])

    lines.append("## 最新20件（defang済み）")
    lines.append("")
    if summary["newest"]:
        for item in summary["newest"]:
            brand = f" / 標的:{item['brand']}" if item["brand"] else ""
            category = CATEGORY_LABELS.get(item["category"], item["category"])
            lines.append(f"- `{item['url_defanged']}`（{category}{brand}、"
                         f"初確認 {item['first_seen']}）")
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
        writer.writerow(["url_defanged", "host", "project", "deployment", "category",
                         "brand", "pattern", "title", "first_seen", "last_seen"])
        for row in rows:
            writer.writerow([defang(row["url"]), row["host"], row["project"],
                             row["deployment"], row["category"], row["brand"],
                             row["pattern"], row["title"], row["first_seen"],
                             row["last_seen"]])
    return summary


# 📌 収集の実行と CLI
def run_collect(connection: sqlite3.Connection, sources: list[str], timeout: float,
                days: int, urlscan_pages: int) -> tuple[int, int]:
    """(成功した情報源数, 新規URL件数) を返す。"""
    succeeded = 0
    new_total = 0
    for source in sources:
        started = now_iso()
        fetched = matched = 0
        error_text = ""
        note = ""
        try:
            fetched, records, note = SOURCE_COLLECTORS[source](timeout, days, urlscan_pages)
            matched = len(records)
            new_total += store_records(connection, records)
            succeeded += 1
            print(f"[{source}] 取得{fetched}件 / pages.dev該当{matched}件 {note}")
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
        description="pages.dev の悪用事例を公開フィードから収集して集計する")
    parser.add_argument("command", nargs="?", default="collect",
                        choices=("collect", "report"),
                        help="collect=収集して集計 / report=蓄積済みデータの集計のみ")
    parser.add_argument("--sources", default=",".join(DEFAULT_SOURCES),
                        help=f"使う情報源（カンマ区切り）: {', '.join(SOURCE_COLLECTORS)}")
    parser.add_argument("--db", default="data/pages_dev_abuse.sqlite3",
                        help="SQLiteファイルの場所")
    parser.add_argument("--out", default="data",
                        help="summary.md / summary.json / records.csv の出力先")
    parser.add_argument("--days", type=int, default=7,
                        help="urlscan で遡る日数（既定7日）")
    parser.add_argument("--urlscan-pages", type=int, default=5,
                        help="urlscan の最大取得ページ数（1ページ100件、既定5）")
    parser.add_argument("--since-days", type=int, default=0,
                        help="レポート対象を直近N日に初確認したものへ絞る（0=全件）")
    parser.add_argument("--timeout", type=float, default=60.0,
                        help="フィード取得のタイムアウト秒")
    parser.add_argument("--interval-minutes", type=float, default=0,
                        help="指定するとその間隔で収集を繰り返す（Ctrl+Cで停止）")
    args = parser.parse_args(argv)

    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = [s for s in sources if s not in SOURCE_COLLECTORS]
    if unknown:
        parser.error(f"不明な情報源: {', '.join(unknown)}")

    connection = open_db(Path(args.db))
    try:
        while True:
            if args.command == "collect":
                succeeded, new_count = run_collect(
                    connection, sources, args.timeout, args.days, args.urlscan_pages)
                print(f"新規URL: {new_count}件")
                if succeeded == 0:
                    print("全ての情報源で失敗しました", file=sys.stderr)
                    return 1
            summary = write_reports(connection, Path(args.out), args.since_days)
            totals = summary["totals"]
            print(f"集計: ユニークURL {totals['unique_urls']}件 / "
                  f"プロジェクト {totals['unique_projects']}件"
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
