# 🌐 収集の中核（正規化・スコアリング・レコード生成）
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


