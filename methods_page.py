# 📚 全手法の解説と実取得構造分析ページの本文
from __future__ import annotations

import html
import json
import sqlite3
from pathlib import Path

from build_site import bar_list

# 📌 手法カタログ（仕組み・兆候・対策・データ内の数え方）
TECHNIQUES = [
    ("認証情報窃取（クレデンシャルハーベスティング）",
     "正規サービスのログイン画面を模倣し、ID・パスワード・認証コードを入力させる。",
     "ブランド名＋login/verify等の誘導語、新規ドメイン、共有プラットフォーム。",
     "パスワードマネージャー（URL一致で自動入力）、パスキー、ブックマークから開く。",
     "category='credential_theft'"),
    ("暗号資産ウォレット詐欺（ドレイナー）",
     "偽のエアドロップ・ミント画面でウォレット接続と署名を促し、資産を抜き取る。",
     "wallet/connect/claim等の語、Ledger・MetaMask等のブランド名。",
     "署名内容の確認、普段使わないウォレットの分離、公式リンクの照合。",
     "category='crypto_wallet_drainer'"),
    ("電話・SMS詐欺（スミッシング/コールバック）",
     "SMSや偽サポート画面から電話・WhatsApp等へ誘導し、遠隔操作や送金をさせる。",
     "support/call/phone/sms等の語、電話番号の露出、フリーダイヤル風表記。",
     "表示された番号へかけ直さず公式窓口へ自分で連絡する。",
     "category='phone_scam'"),
    ("ブランドなりすまし",
     "有名ブランド名をドメイン・サブドメイン・パスに含めて正規に見せかける。",
     "ブランド名を含むホスト、公式と異なるTLD・プラットフォーム。",
     "ドメインの綴りと登録ドメイン部分を確認する。",
     "brand<>''"),
    ("ホモグラフ・punycode偽装",
     "似た文字や国際化ドメイン（xn--）で正規ドメインに酷似させる。",
     "punycode表記、数字置換（0とo、1とl等）。",
     "ブラウザのアドレスバー表示と証明書のドメインを確認する。",
     "pattern='punycode'"),
    ("共有プラットフォーム悪用",
     "pages.dev・Vercel・Firebase等の無料ホスティングに偽サイトを置き、信頼とTLSを借りる。",
     "プラットフォームのサブドメイン、短命なプロジェクト名。",
     "サブドメインの所有者が公式かを確認する。プラットフォームへabuse報告。",
     "platform<>''"),
    ("プレビュー配信URL悪用",
     "デプロイごとのプレビューURL（ハッシュ付きサブドメイン）を使い捨てる。",
     "8桁ハッシュ＋プロジェクト名のpages.dev等。",
     "プレビューURLは公式公開URLではないと認識する。",
     "pattern='preview_deployment'"),
    ("ランダム文字列サブドメイン",
     "大量生成した無意味な名前でブロックリスト回避と使い捨てを図る。",
     "母音比率の低い長い名前、数字混じり。",
     "名前の意味のなさ自体を警戒兆候にする。",
     "pattern='random_looking'"),
    ("IPアドレス直指定",
     "ドメインを取らずIP直指定で公開し、登録情報からの追跡を避ける。",
     "ホストがIPアドレス、証明書なし・自己署名のことが多い。",
     "IP直指定のログイン画面には入力しない。",
     "tld='(IPアドレス)'"),
    ("オープンリダイレクト・共有サービス経由",
     "正規サービスの転送・共有・AMP等の機能を踏み台にして信頼を借りる。",
     "google.com等の大手ドメイン配下の長いURL、外部URLを含むクエリ。",
     "最終到達先のドメインを確認する。",
     "domain IN ('google.com','dropbox.com','adobe.com','bit.ly')"),
    ("偽ショップ・返金/配送詐欺",
     "格安商品・返金・配送手数料を装ってカード情報や支払いをさせる。",
     "shop/refund/invoice/delivery等の語、極端な値引き。",
     "事業者情報・特商法表記・決済手段を確認する。",
     "category='scam_or_fake_shop'"),
    ("マルウェア配布",
     "偽アップデート・請求書・アプリとして実行ファイルをダウンロードさせる。",
     ".exe/.apk/.msi等の拡張子、偽の警告画面。",
     "公式ストア・公式サイト以外から実行ファイルを受け取らない。",
     "category='malware_download'"),
    ("メールなりすまし（SPF/DKIM/DMARC不足の悪用）",
     "送信ドメイン認証が弱いブランドを装い、フィッシングメールを送る。",
     "MX/SPF/DMARCの欠落、ブランド名を含む送信ドメイン。",
     "DMARCのp=reject運用、受信側の認証結果表示確認。",
     "domain IN (SELECT domain FROM domain_intel WHERE has_mx=1 AND dmarc='')"),
    ("防弾ホスティング・匿名インフラ",
     "abuse対応の鈍い事業者やVPN・Tor等を使い、停止と特定を遅らせる。",
     "防弾として報告のあるASN、VPN事業者ASN、Tor出口。",
     "ASN単位の監視と事業者へのabuse報告。",
     "host IN (SELECT ip FROM ip_intel WHERE categories LIKE '%bulletproof%')"),
    ("新規ドメイン・証明書の使い捨て",
     "取得直後のドメインと無料証明書で短期間だけ運用し、摘発前に移る。",
     "ドメイン年齢・TLS証明書年齢が数日以内。",
     "新規ドメインへのアクセスを慎重に扱うフィルタ。",
     "domain IN (SELECT domain FROM domain_intel WHERE domain_created >= date('now','-30 days'))"),
    ("QRコード・メッセージアプリ誘導",
     "QRコードやWhatsApp/Telegramリンクで、URL確認が難しい経路へ誘導する。",
     "wa.me/t.meリンク、QR画像、メッセージアプリ名。",
     "遷移先URLをプレビューで確認してから開く。",
     "lower(url) LIKE '%wa.me%' OR lower(url) LIKE '%t.me/%'"),
]


def methods_body(connection: sqlite3.Connection, structure_path: Path,
                 generated_at: str) -> str:
    cards = []
    for name, mechanism, signs, countermeasure, where in TECHNIQUES:
        try:
            count = connection.execute(
                f"SELECT COUNT(*) FROM records WHERE {where}").fetchone()[0]
        except sqlite3.Error:
            count = 0
        cards.append(f"""
<div class="card"><h3>{html.escape(name)}</h3>
<p><b>仕組み:</b> {html.escape(mechanism)}</p>
<p><b>兆候:</b> {html.escape(signs)}</p>
<p><b>対策:</b> {html.escape(countermeasure)}</p>
<p class="muted">蓄積データ内の該当: {count:,}件</p></div>""")
    structure_html = ""
    if structure_path.exists():
        data = json.loads(structure_path.read_text(encoding="utf-8"))
        group_labels = {"phishing": "フィッシング", "smishing": "スミッシング",
                        "tech-support-scam": "テクニカルサポート詐欺",
                        "certstream-suspicious": "疑わしい証明書由来"}
        sections = []
        for name, group in data.get("groups", {}).items():
            if not group.get("sample"):
                continue
            sections.append(f"""
<div class="card"><h3>{group_labels.get(name, name)}（実スキャン{group['sample']}件）</h3>
<p>ドメイン年齢中央値: {group.get('domain_age_median_days')}日
（30日未満 {group.get('domain_age_under_30d')}件） /
TLS証明書年齢中央値: {group.get('tls_age_median_days')}日 /
リクエスト数中央値: {group.get('requests_median')}</p>
<h4>サーバー</h4>{bar_list(group.get('servers', []))}
<h4>リダイレクト</h4>{bar_list(group.get('redirected', []))}
<h4>TLS発行者</h4>{bar_list(group.get('tls_issuers', []))}
<h4>ASN</h4>{bar_list(group.get('asns', []))}
<h4>タグ</h4>{bar_list(group.get('tags', []))}</div>""")
        structure_html = f"""
<h2>実取得によるサイト構造分析</h2>
<p class="muted">urlscan.ioが実際に取得したスキャン結果の構造メタデータ
（直近{data.get('days')}日、{data.get('generated_at')}集計）を分析したものです。
悪用サイトへ直接アクセスはしていません。</p>
<div class="grid">{''.join(sections)}</div>"""
    return f"""
<h1>全手法の解説と実取得構造分析</h1>
<p class="muted">フィッシングの主要手法を、仕組み・兆候・対策と蓄積データ内の該当件数で解説します。</p>
<div class="grid">{''.join(cards)}</div>
{structure_html}"""
