# 📌 SQLiteへの蓄積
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
    Record,
)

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


