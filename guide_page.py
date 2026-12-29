# 📖 ガイドページ（用語集・通報先・対策・データ仕様・FAQ）の本文
from __future__ import annotations

GLOSSARY = [
    ("フィッシング", "正規サービスを装って認証情報・金銭・個人情報を盗む詐欺の総称。"),
    ("スミッシング", "SMSを使ったフィッシング。宅配・銀行・税務等を装うものが多い。"),
    ("コールバックフィッシング", "偽の警告や請求から電話をかけさせ、遠隔操作や送金へ誘導する手口。"),
    ("ドレイナー", "暗号資産ウォレットの署名を悪用して資産を抜き取るスクリプトやサイト。"),
    ("defang", "悪用URLを hxxps://bad[.]example[.]com のように無効化して表記すること。"),
    ("登録ドメイン", "example.co.jp のような、登録単位のドメイン。サブドメインの所有者判定の基準。"),
    ("ASN", "Autonomous System Number。IPアドレスを運用する事業者の識別番号。"),
    ("防弾ホスティング", "abuse報告への対応が鈍く、悪用サイトの温床になりやすいと報告される事業者。"),
    ("Tor出口ノード", "Torネットワークから通常のインターネットへ出る中継点。"),
    ("SPF / DKIM / DMARC", "送信ドメイン認証の仕組み。なりすましメールの判定に使う。"),
    ("RDAP", "ドメイン登録情報（登録事業者・作成日等）を引くための標準プロトコル。"),
    ("証明書透明性ログ", "TLS証明書の発行を公開記録する仕組み。新規ドメインの早期検知に使える。"),
    ("IOC", "Indicator of Compromise。悪用URL・ドメイン・IP等の痕跡情報。"),
    ("リスクスコア", "本サイトの自動推定値。兆候の強さであり、有罪判定ではない。"),
]

REPORT_LINKS = [
    ("Google Safe Browsing", "https://safebrowsing.google.com/safebrowsing/report_phish/"),
    ("PhishTank", "https://phishtank.org/"),
    ("APWG（フィッシング通報）", "https://apwg.org/reportphishing/"),
    ("Cloudflare abuse", "https://abuse.cloudflare.com/"),
    ("Microsoft（フィッシング通報）", "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site"),
    ("Netcraft", "https://report.netcraft.com/report"),
    ("urlscan.io", "https://urlscan.io/"),
    ("フィッシング対策協議会（日本）", "https://www.antiphishing.jp/"),
]


def guide_body() -> str:
    glossary = "\n".join(
        f"<tr><th>{term}</th><td>{definition}</td></tr>"
        for term, definition in GLOSSARY)
    reports = "\n".join(
        f'<li><a href="{url}" rel="noopener">{name}</a></li>'
        for name, url in REPORT_LINKS)
    return f"""
<h1>ガイド</h1>

<h2>用語集</h2>
<div class="table-wrap"><table><tbody>{glossary}</tbody></table></div>

<h2>通報先一覧</h2>
<p class="muted">フィッシングを見つけたら、アクセスせずにURLをdefangした形で通報してください。
ホスティング事業者・登録事業者のabuse窓口への通報も有効です。</p>
<ul>{reports}</ul>

<h2>対策チェックリスト</h2>
<div class="grid">
<div class="card"><h3>利用者向け</h3><ul>
<li>ログインはブックマーク・公式アプリから開く</li>
<li>パスワードマネージャーを使い、URLが一致しない画面では自動入力されないことを確認する</li>
<li>パスキー・二要素認証を有効化する</li>
<li>SMS・メールのリンクは開かず、公式サイトを自分で検索する</li>
<li>表示された電話番号へかけ直さない</li>
<li>ウォレット署名の内容を確認し、用途別に分離する</li>
</ul></div>
<div class="card"><h3>サイト運営者向け</h3><ul>
<li>DMARCをp=rejectまで引き上げ、SPF/DKIMを整備する</li>
<li>ブランド名を含む新規ドメイン・証明書を監視する</li>
<li>abuse窓口を公開し、通報へ迅速に対応する</li>
<li>オープンリダイレクトを作らない</li>
<li>利用者へ公式ドメイン一覧を明示する</li>
</ul></div>
<div class="card"><h3>プラットフォーム向け</h3><ul>
<li>新規プロジェクト・プレビューURLの悪用検知を自動化する</li>
<li>ブランド名・認証誘導語を含むサブドメインを審査する</li>
<li>abuse報告の受付と停止までの時間を短縮する</li>
<li>繰り返し悪用するアカウント・ASNを監視する</li>
</ul></div>
</div>

<h2>データ仕様・API</h2>
<div class="card">
<p><b>data.json</b>: 集計・ランキング・最新1,000件・インフラ/メール分析を含む機械可読データ。</p>
<p><b>shards/shard-000.json 〜 shard-255.json</b>: 全件照会インデックス。
登録ドメインのFNV-1a 32bitハッシュを256で割った余りがシャード番号です。
各レコードは defang済みURL・ホスト・ドメイン・種類・標的ブランド・
プラットフォーム・パターン・リスクスコアと根拠・初確認/最終確認・
情報源の目撃履歴・インフラ/メール情報を持ちます。</p>
<p><b>詳細ページ</b>: detail/ 配下に項目ごとの静的ページ、
analysis.html に自己分析レポート、methods.html に全手法解説と構造分析があります。</p>
<p class="muted">データは公開フィード由来で、各情報源の利用条件に従ってください。
OpenPhish community feedは個人・研究用途向けです。</p>
</div>

<h2>FAQ</h2>
<div class="card">
<p><b>Q. 未収録なら安全ですか？</b><br>
A. いいえ。未収録は「このデータベースに無い」だけです。Google Safe Browsing等も併せて確認してください。</p>
<p><b>Q. 正規サイトが載っているように見えます。</b><br>
A. 共有サービスやリダイレクト経由の悪用が、登録ドメイン単位では大手ドメイン名で集計されることがあります。
照会ではホスト単位で区別して表示します。</p>
<p><b>Q. 乗っ取りかどうか分かりますか？</b><br>
A. フィード掲載だけでは判別できません。正規プロジェクトの乗っ取りと攻撃者の新規作成の両方を含みます。</p>
<p><b>Q. 電話番号はなぜ伏せ字ですか？</b><br>
A. なりすまし・第三者の番号の可能性があるため、末尾以外を伏せています。かけ直さないでください。</p>
<p><b>Q. 更新頻度は？</b><br>
A. 毎時自動収集し、サイトを再生成して公開します。PhishTankは毎日取得します。</p>
</div>

<h2>出典・ライセンス</h2>
<div class="card"><ul>
<li>OpenPhish / Phishing.Database / urlscan.io / PhishTank（フィード・スキャン）</li>
<li>iptoasn.com（IP→ASN・国、PDDL）</li>
<li>Tor Project 一括出口リスト</li>
<li>bountyyfi/bad-asn-list（VPN・ホスティングASN、MIT）</li>
<li>Cloudflare DoH（A/MX/SPF/DMARC）、IANA RDAPブートストラップ経由のRDAP</li>
<li>本プロジェクト: MIT License（https://github.com/i-mabu/phishing-collector）</li>
</ul></div>"""
