#!/usr/bin/env python3
# 🧪 フィッシングサイトのコードを静的取得して無害化分析する
"""悪用サイトのHTMLを、JavaScriptを実行しない静的取得のみで取り込み、
フォーム・スクリプト・送信先・難読化等の構造指標だけを抽出する。

安全対策:
- ブラウザで開かず、JSを実行しない（urllibの静的取得のみ）
- サイズ上限・タイムアウト・HTML系Content-Typeのみ
- 認証情報を送らない、Cookieを保持しない
- 生コードは保存・公開せず、ハッシュと指標だけを残す
- 送信先URLはdefangし、Webhookトークン等は伏せる
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import sqlite3
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collect_pages_dev_abuse import defang

BASE_DIR = Path(__file__).resolve().parent
MAX_BYTES = 512 * 1024
OFFICIAL_HOSTS = {
    "accounts.google.com", "login.microsoftonline.com", "www.google.com",
    "google.com", "login.live.com", "appleid.apple.com",
}
INDICATORS = {
    "パスワード入力欄": re.compile(r"type\s*=\s*['\"]?password", re.I),
    "メール入力欄": re.compile(r"type\s*=\s*['\"]?email|name\s*=\s*['\"][^'\"]*mail", re.I),
    "電話番号入力欄": re.compile(r"type\s*=\s*['\"]?tel|name\s*=\s*['\"][^'\"]*phone", re.I),
    "認証コード入力欄": re.compile(r"otp|one[- ]?time|verification code|認証コード", re.I),
    "フォーム": re.compile(r"<form\b", re.I),
    "外部送信fetch": re.compile(r"\bfetch\s*\(", re.I),
    "XMLHttpRequest": re.compile(r"XMLHttpRequest", re.I),
    "sendBeacon": re.compile(r"sendBeacon", re.I),
    "Telegram送信": re.compile(r"api\.telegram\.org", re.I),
    "Discord Webhook": re.compile(r"discord(?:app)?\.com/api/webhooks/", re.I),
    "eval難読化": re.compile(r"\beval\s*\(", re.I),
    "atob難読化": re.compile(r"\batob\s*\(", re.I),
    "長いBase64文字列": re.compile(r"[A-Za-z0-9+/=]{200,}"),
    "iframe埋め込み": re.compile(r"<iframe\b", re.I),
    "metaリフレッシュ転送": re.compile(r"http-equiv\s*=\s*['\"]?refresh", re.I),
    "JSリダイレクト": re.compile(r"location\.(?:href|replace|assign)", re.I),
    "reCAPTCHA": re.compile(r"recaptcha", re.I),
    "hCaptcha": re.compile(r"hcaptcha", re.I),
    "Turnstile": re.compile(r"turnstile", re.I),
    "ウォレット接続": re.compile(r"window\.ethereum|solana|web3|walletconnect", re.I),
    "右クリック禁止": re.compile(r"contextmenu|oncontextmenu", re.I),
    "開発者ツール対策": re.compile(r"debugger|devtools|F12", re.I),
    "コピー禁止": re.compile(r"oncopy|user-select\s*:\s*none", re.I),
    "ブランド名タイトル": re.compile(
        r"<title>[^<]*(meta|facebook|google|microsoft|apple|amazon|"
        r"paypal|netflix|instagram|discord|steam|ledger|binance)",
        re.I),
    "外部スクリプト読み込み": re.compile(r"<script[^>]+src\s*=", re.I),
    "ボタン誘導": re.compile(r"<button\b|type\s*=\s*['\"]submit", re.I),
    "入力欄": re.compile(r"<input\b", re.I),
}
SCRIPT_SRC_RE = re.compile(r"<script[^>]+src\s*=\s*['\"]([^'\"]+)['\"]", re.I)
FORM_ACTION_RE = re.compile(r"<form[^>]+action\s*=\s*['\"]([^'\"]*)['\"]", re.I)
TITLE_RE = re.compile(r"<title[^>]*>([^<]{0,200})</title>", re.I)


def fetch_static(url: str) -> dict:
    """💡 JSを実行せず、サイズ上限付きで静的取得する"""
    request = urllib.request.Request(url, headers={
        "User-Agent": "phishing-collector static-analysis (no JS execution)",
        "Accept": "text/html,text/plain;q=0.5",
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        content_type = response.headers.get_content_type()
        body = response.read(MAX_BYTES + 1)
        return {
            "status": response.status,
            "final_url": response.geturl(),
            "content_type": content_type,
            "body": body[:MAX_BYTES],
            "truncated": len(body) > MAX_BYTES,
        }


def analyze_html(url: str, fetched: dict) -> dict:
    body = fetched["body"]
    text = body.decode("utf-8", "replace")
    indicators = [name for name, pattern in INDICATORS.items()
                  if pattern.search(text)]
    script_hosts = Counter()
    for src in SCRIPT_SRC_RE.findall(text):
        host = urllib.parse.urlsplit(
            urllib.parse.urljoin(url, src)).hostname or ""
        if host:
            script_hosts[host] += 1
    form_actions = []
    for action in FORM_ACTION_RE.findall(text):
        if action:
            form_actions.append(defang(urllib.parse.urljoin(url, action)))
    title_match = TITLE_RE.search(text)
    return {
        "url": defang(url),
        "final_url": defang(fetched["final_url"]),
        "status": fetched["status"],
        "content_type": fetched["content_type"],
        "bytes": len(body),
        "truncated": fetched["truncated"],
        "sha256": hashlib.sha256(body).hexdigest(),
        "title": (title_match.group(1).strip() if title_match else "")[:120],
        "indicators": indicators,
        "script_hosts": [host.replace(".", "[.]")
                         for host, _ in script_hosts.most_common(10)],
        "form_actions": form_actions[:5],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="キット構造を静的分析する")
    parser.add_argument("--db", type=Path,
                        default=BASE_DIR / "data/phishing_worldwide.sqlite3")
    parser.add_argument("--limit", type=int, default=150)
    parser.add_argument("--out", type=Path,
                        default=BASE_DIR / "data/kits.json")
    args = parser.parse_args()
    # 💡 既存のサイト別分析を蓄積する（番号ページへ紐づけるため）
    previous = {}
    if args.out.exists():
        try:
            previous = json.loads(
                args.out.read_text(encoding="utf-8")).get("by_url", {})
        except (ValueError, OSError):
            previous = {}
    connection = sqlite3.connect(args.db)
    candidates = [
        url for url, host in connection.execute(
            "SELECT url, host FROM records WHERE risk_score >= 40 "
            "ORDER BY first_seen DESC LIMIT ?", (args.limit * 5,))
        if host not in OFFICIAL_HOSTS
        and defang(url) not in previous][:args.limit]
    connection.close()
    samples, failures = [], Counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch_static, url): url
                   for url in candidates}
        for future in concurrent.futures.as_completed(futures):
            url = futures[future]
            try:
                fetched = future.result()
                if not fetched["content_type"].startswith("text/"):
                    failures[f"対象外Content-Type: {fetched['content_type']}"] += 1
                    continue
                samples.append(analyze_html(url, fetched))
            except Exception as error:
                failures[type(error).__name__] += 1
    indicator_counts: Counter = Counter()
    script_host_counts: Counter = Counter()
    for sample in samples:
        indicator_counts.update(sample["indicators"])
        script_host_counts.update(sample["script_hosts"])
    data = {
        "generated_at": datetime.now(
            timezone(timedelta(hours=9))).strftime("%Y-%m-%d %H:%M JST"),
        "attempted": len(candidates),
        "fetched": len(samples),
        "failures": [{"name": name, "count": count}
                     for name, count in failures.most_common()],
        "indicators": [{"name": name, "count": count}
                       for name, count in indicator_counts.most_common()],
        "script_hosts": [{"name": name, "count": count}
                         for name, count in script_host_counts.most_common(20)],
        "samples": sorted(samples, key=lambda s: -len(s["indicators"]))[:50],
        "by_url": {**previous,
                   **{sample["url"]: sample for sample in samples}},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                        encoding="utf-8")
    print(f"静的取得: 試行{len(candidates)}件 / 成功{len(samples)}件 / "
          f"失敗{sum(failures.values())}件")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
