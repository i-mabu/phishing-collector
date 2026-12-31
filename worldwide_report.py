# 📌 集計レポート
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


