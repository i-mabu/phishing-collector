#!/usr/bin/env python3
# 🛡️ 疑わしいサイトを静的取得だけで安全にチェックする対策ツール
"""URLを開かず（JS実行なし）に静的取得し、独自分析で得た構造指標から
フィッシングらしさを採点する。認証情報は送らない。"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse

from analyze_kits import analyze_html, fetch_static
from collect_pages_dev_abuse import defang

# 💡 独自分析の出現傾向から決めた重み（合計100点目安）
WEIGHTS = {
    "認証コード入力欄": 25,
    "パスワード入力欄": 20,
    "Telegram送信": 30,
    "Discord Webhook": 30,
    "外部送信fetch": 10,
    "sendBeacon": 10,
    "eval難読化": 10,
    "atob難読化": 8,
    "長いBase64文字列": 8,
    "開発者ツール対策": 8,
    "右クリック禁止": 5,
    "コピー禁止": 5,
    "JSリダイレクト": 5,
    "metaリフレッシュ転送": 5,
    "ウォレット接続": 10,
    "電話番号入力欄": 8,
    "メール入力欄": 5,
    "フォーム": 3,
}
BRAND_WORDS = ("google", "microsoft", "apple", "amazon", "paypal",
               "netflix", "facebook", "instagram", "discord", "steam",
               "ledger", "metamask", "binance", "line", "yahoo")


def score_url(url: str, indicators: list[str]) -> tuple[int, list[str]]:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    score = sum(WEIGHTS.get(name, 0) for name in indicators)
    reasons = [f"{name}（+{WEIGHTS[name]}）" for name in indicators
               if name in WEIGHTS]
    for brand in BRAND_WORDS:
        if brand in host and not host.endswith(f"{brand}.com"):
            score += 15
            reasons.append(f"ホスト名にブランド名「{brand}」を含む（+15）")
            break
    if host.replace(".", "").isdigit():
        score += 15
        reasons.append("IPアドレス直指定（+15）")
    return min(score, 100), reasons


def verdict(score: int) -> str:
    if score >= 60:
        return "危険: フィッシングの可能性が高い。入力しないでください"
    if score >= 35:
        return "注意: 疑わしい兆候があります。公式サイトを自分で検索して確認を"
    if score >= 15:
        return "やや注意: 兆候は弱いものの、入力前にドメイン確認を"
    return "兆候は検出されませんでした（安全の保証ではありません）"


def main() -> int:
    parser = argparse.ArgumentParser(description="静的取得で安全にチェック")
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    url = args.url.replace("[.]", ".").replace("hxxps://", "https://")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        fetched = fetch_static(url)
    except Exception as error:
        print(f"取得できませんでした: {type(error).__name__}")
        print("取得不能自体が短命な悪用サイトの兆候の場合があります。")
        return 1
    analysis = analyze_html(url, fetched)
    score, reasons = score_url(url, analysis["indicators"])
    result = {
        "url": defang(url), "score": score, "verdict": verdict(score),
        "reasons": reasons, "indicators": analysis["indicators"],
        "sha256": analysis["sha256"],
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=1))
    else:
        print(f"対象: {result['url']}")
        print(f"スコア: {score}/100")
        print(f"判定: {result['verdict']}")
        for reason in reasons:
            print(f"- {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
