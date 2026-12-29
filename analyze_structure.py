#!/usr/bin/env python3
# 🧱 urlscan.ioの実スキャン構造メタデータを集計する
"""悪用サイトへ直接アクセスせず、urlscan.ioが実際に取得したスキャン結果の
構造情報（サーバー・TLS・リダイレクト・ドメイン年齢・リクエスト数等）を
集計して data/structure.json へ保存する。
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
QUERIES = {
    "phishing": "task.tags:phishing",
    "smishing": "task.tags:smishing",
    "tech-support-scam": "task.tags:tech-support-scam",
    "certstream-suspicious": "task.source:certstream-suspicious",
}


def fetch_search(query: str, days: int, size: int = 100) -> list[dict]:
    params = {"q": f"{query} AND date:>now-{days}d", "size": str(size)}
    url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(params)
    headers = {"User-Agent": "phishing-collector/0.4 (+https://github.com/i-mabu/phishing-collector)"}
    api_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    if api_key:
        headers["api-key"] = api_key
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.loads(response.read())
    return payload.get("results", [])


def counter_items(counter: Counter, limit: int = 15):
    return [{"name": name, "count": count}
            for name, count in counter.most_common(limit)]


def summarize(results: list[dict]) -> dict:
    servers: Counter = Counter()
    redirected: Counter = Counter()
    languages: Counter = Counter()
    mime_types: Counter = Counter()
    tls_issuers: Counter = Counter()
    statuses: Counter = Counter()
    asns: Counter = Counter()
    tags: Counter = Counter()
    domain_ages, tls_ages, requests, data_lengths = [], [], [], []
    for item in results:
        page = item.get("page") or {}
        stats = item.get("stats") or {}
        task = item.get("task") or {}
        if page.get("server"):
            servers[str(page["server"])] += 1
        redirected[str(page.get("redirected") or "なし")] += 1
        if page.get("language"):
            languages[str(page["language"])] += 1
        if page.get("mimeType"):
            mime_types[str(page["mimeType"])] += 1
        if page.get("tlsIssuer"):
            tls_issuers[str(page["tlsIssuer"])] += 1
        if page.get("status"):
            statuses[str(page["status"])] += 1
        if page.get("asnname"):
            asns[str(page["asnname"])] += 1
        for tag in task.get("tags") or []:
            tags[str(tag)] += 1
        for key, bucket in (("domainAgeDays", domain_ages),
                            ("tlsAgeDays", tls_ages)):
            if isinstance(page.get(key), (int, float)):
                bucket.append(page[key])
        if isinstance(stats.get("requests"), (int, float)):
            requests.append(stats["requests"])
        if isinstance(stats.get("dataLength"), (int, float)):
            data_lengths.append(stats["dataLength"])

    def median(values):
        return round(statistics.median(values), 1) if values else None

    return {
        "sample": len(results),
        "servers": counter_items(servers),
        "redirected": counter_items(redirected),
        "languages": counter_items(languages),
        "mime_types": counter_items(mime_types),
        "tls_issuers": counter_items(tls_issuers),
        "statuses": counter_items(statuses),
        "asns": counter_items(asns),
        "tags": counter_items(tags),
        "domain_age_median_days": median(domain_ages),
        "domain_age_under_30d": sum(1 for age in domain_ages if age < 30),
        "tls_age_median_days": median(tls_ages),
        "requests_median": median(requests),
        "data_length_median": median(data_lengths),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="サイト構造を分析する")
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--out", type=Path,
                        default=BASE_DIR / "data/structure.json")
    args = parser.parse_args()
    data = {
        "generated_at": datetime.now(
            timezone(timedelta(hours=9))).strftime("%Y-%m-%d %H:%M JST"),
        "days": args.days,
        "groups": {},
    }
    for name, query in QUERIES.items():
        try:
            results = fetch_search(query, args.days)
            data["groups"][name] = summarize(results)
            print(f"{name}: {len(results)}件")
        except Exception as error:
            print(f"{name}: 取得失敗 {error}")
            data["groups"][name] = {"sample": 0}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                        encoding="utf-8")
    print(f"保存: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
