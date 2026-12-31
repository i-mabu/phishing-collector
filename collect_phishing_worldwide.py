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

from worldwide_core import (
    Options,
    PLATFORM_SUFFIXES,
    Record,
    SECOND_LEVEL_LABELS,
    SOURCE_BASE_SCORE,
    SUSPICIOUS_TLDS,
    make_record,
    name_pattern,
    parse_any_url,
    risk_assessment,
    split_host,
)
from worldwide_feeds import (
    DEFAULT_SOURCES,
    DOMAIN_FEEDS,
    SOURCE_COLLECTORS,
    certstream_domains,
    collect_certstream,
    collect_openphish,
    collect_phishing_database,
    collect_phishstats,
    collect_phishtank,
    collect_urlhaus,
    collect_urlscan,
    make_domain_feed_collector,
    ws_read_frame,
    ws_send_frame,
)
from worldwide_store import (
    SCHEMA,
    open_db,
    store_records,
)
from worldwide_report import (
    CATEGORY_LABELS,
    PATTERN_LABELS,
    build_summary,
    category_label,
    render_markdown,
    risk_band,
    write_reports,
)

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
