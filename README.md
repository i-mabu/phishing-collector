# フィッシング自動収集・集計スクリプト

[English](README.en.md) | [日本語](README.md)

世界中の全ドメインを対象に、フィッシング（とその可能性）を公開情報源から
自動収集し、SQLite へ蓄積して集計レポートを出す Python スクリプトです。
依存は Python 3.10+ の標準ライブラリのみです。

悪用 URL 自体へは一切アクセスしません。取得するのはフィード提供元の
エンドポイントと、証明書に載ったドメイン名だけです。レポートと CSV の
URL は誤クリック防止のため defang（`hxxps://bad[.]example[.]com/` 形式）
してあります。直接開かないでください。

## 2つのスクリプト

| スクリプト | 対象 | 既定の保存先 |
|---|---|---|
| `collect_phishing_worldwide.py` | 世界中の全ドメイン | `data/phishing_worldwide.sqlite3`、`data/worldwide/` |
| `collect_pages_dev_abuse.py` | `*.pages.dev` のみ | `data/pages_dev_abuse.sqlite3`、`data/` |

全ドメイン版は `--suffix pages.dev` のように接尾辞で絞ることもできます。

## 使い方

```bash
# 全ドメイン・既定の情報源で1回収集して集計
python3 collect_phishing_worldwide.py collect

# PhishTank も含める（鍵なしは取得回数制限が厳しいので1日数回まで推奨）
python3 collect_phishing_worldwide.py collect --sources openphish,phishingdb,phishtank,urlscan

# 1時間ごとに繰り返し収集（Ctrl+Cで停止）
python3 collect_phishing_worldwide.py collect --interval-minutes 60

# 蓄積済みデータから直近7日分だけ再集計
python3 collect_phishing_worldwide.py report --since-days 7

# pages.dev だけ
python3 collect_pages_dev_abuse.py collect
```

出力は `summary.md`（集計レポート）、`summary.json`（機械可読）、
`records.csv`（全件・defang済み）です。同じ URL を繰り返し見ても
重複せず、初確認日（first_seen）を保持するので、定期実行するほど
日別の推移が正確になります。

cron で回す場合の例（毎時0分、PhishTank は1日1回だけ別途）:

```cron
0 * * * * cd /path/to/pages-dev-abuse-collector && python3 collect_phishing_worldwide.py collect >> data/collect.log 2>&1
30 6 * * * cd /path/to/pages-dev-abuse-collector && python3 collect_phishing_worldwide.py collect --sources phishtank >> data/collect.log 2>&1
```

## 情報源

| 情報源 | 内容 | 鍵 | 既定 |
|---|---|---|---|
| OpenPhish | 現在活動中のフィッシングURL（community feed、約300件） | 不要 | 有効 |
| Phishing.Database | ACTIVE なフィッシングリンク一覧（約6万件） | 不要 | 有効 |
| urlscan.io | `task.tags:phishing` と `task.source:certstream-suspicious` の公開スキャン | 不要（`URLSCAN_API_KEY` で上限緩和） | 有効 |
| PhishTank | 検証済み・オンライン中のフィッシング（約4万件、標的ブランド付き） | 不要だが回数制限あり（`PHISHTANK_APP_KEY` 可） | 無効 |
| CertStream | 証明書透明性ログのリアルタイム配信から、なりすまし兆候のある新規ドメインを早期検知 | 不要 | 無効 |
| URLhaus | マルウェア配布URL（直近3日） | `ABUSECH_AUTH_KEY` 必須（無料） | 無効 |
| PhishStats | 最新フィッシング500件 | `PHISHSTATS_API_KEY` 必須 | 無効 |

注意:

- OpenPhish community feed は個人・研究用途向けで、商用利用は契約が要ります。
- 公開 CertStream（`wss://certstream.calidog.io/`）は 2026-12-29 時点で
  接続できても配信が来ない状態を確認しました。使う場合は
  certstream-server-go 等を自前で立てて
  `--certstream-url ws://localhost:8080/` で差し替えてください。
  早期検知の主軸は、実際に取得できている urlscan.io の
  certstream-suspicious 系統です。
- 鍵は環境変数で渡してください。スクリプトや DB には保存されません。

## 分類とスコア

- 種類: 認証情報窃取（乗っ取りの入口）／暗号資産ウォレット詐欺／
  マルウェア配布／詐欺・偽ショップ等／フィッシング（種別未特定）。
  CertStream 由来は未判定なので「〜の疑い」と区別します。
- リスクスコア 0〜100: 情報源の判定の強さに、ブランド名・認証誘導語・
  ウォレット関連語・共有プラットフォーム・ランダム文字列風の名前・
  punycode・IP直指定・悪用比率の高いTLD等の兆候を加点したものです。
  兆候の強さであって有罪判定ではありません。
- 集計軸: 情報源／種類／スコア帯／標的ブランド（推定）／共有
  プラットフォーム（pages.dev、vercel.app、github.io 等）／TLD／
  名前のパターン／登録ドメイン／日別（初確認日）。

フィード掲載は「その情報源が悪用と判定した」ことを意味します。
正規サイトの乗っ取りなのか、攻撃者が新規に作ったものなのかは
フィードだけでは判別できません。

## 実測（2026-12-29）

- 全ドメイン版: OpenPhish 300件＋Phishing.Database 60,661件＋
  urlscan 341件＋PhishTank 40,141件から、ユニークURL 101,234件／
  ホスト 53,762件／登録ドメイン 28,306件を集計。
  共有プラットフォーム上は 13,681件で、最多は Firebase Hosting、
  次いで Cloudflare Pages（1,465件）。
- pages.dev版: ユニークURL 1,188件／プロジェクト 993件
  （うちプレビュー配信URL 68件、ランダム文字列風の名前 392件）。
- DB は全ドメイン版で約64MB（10万件時点）。定期実行で増えます。

## 参考サイト

収集データから生成する公開参考サイトを https://phishing-collector.pages.dev/
で公開しています。Google Safe Browsing風のURL・ドメイン照会（判定・リスクスコアと
根拠・情報源の証拠・関連URL）に、分類・詳細分析・ランキング・検索可能リストを
加えたものです。再生成は次のとおりです。

```bash
python3 build_site.py   # site_dist/（index.html、data.json、shards/）を出力
```

照会インデックスはドメインのハッシュで256分割し、ブラウザは必要な分だけ
読み込みます。サイト上のURLはすべてdefang済みです。

## インフラ・メール情報の付与

```bash
python3 enrich_infrastructure.py --domain-limit 3000
```

ASN・事業者・国（iptoasn.com、PDDL）、Tor出口ノード照合（Tor Project一括リスト）、
VPN・防弾ホスティング・データセンター分類（外部ASNリストMIT＋事業者名判定）、
MX/SPF/DMARC照会（Cloudflare DoH）を付与し、`ip_intel` / `domain_intel` へ保存します。
参考サイトのインフラ・メール分析と照会詳細に表示されます。分類は推定で断定ではありません。

## 詳細ページ・自己分析・全手法解説

```bash
python3 analyze_structure.py   # urlscan.io実スキャンの構造メタデータ
python3 build_detail_pages.py  # 個別詳細ページ＋自己分析＋全手法解説
```

ブランド・プラットフォーム・TLD・種類・パターン・ドメイン・情報源・ASN・国・
インフラ分類・登録事業者・電話/SMS詐欺の個別詳細ページ（初回559件）、
自己分析レポート（analysis.html）、全手法の解説と実取得構造分析（methods.html。
サーバー・TLS発行者/年齢・リダイレクト・ドメイン年齢・リクエスト数・ASN）を生成します。
URL・タイトル内の電話番号は伏せ字で表示します。RDAPで登録事業者・作成日・有効期限も付与します。

## ナンバリング

各対象（ブランド・プラットフォーム・TLD・種類・パターン・ドメイン・情報源・
ASN・国・インフラ分類・登録事業者・電話）へ `BR-0001` のような安定した番号を
永続レジストリで一度だけ振り、再利用しません。各番号に自己分析情報ページ
`detail/no/<番号>.html` を作成し、検索可能な一覧を `detail/numbers.html` に置きます。

## ソーシャルメディア悪用識別子の集計

`social.html` で、Discord・Twitter/X・Telegram・Instagram・Facebook・YouTube・
Steam・WhatsApp・TikTok・Reddit等の主要ソーシャルメディアについて、悪用URL内に
現れた識別子を集計します。原則として変更不可の一律ID（Discord Snowflake、
数値ユーザーID、SteamID64、チャンネルID等）を使用し、ハンドル・招待コード等の
変更可能な識別子は明示します。各識別子へ安定した `SOC-` 番号と自己分析ページを
作成します。識別子の出現は所有者本人の不正行為の証明ではありません。

## リスト内全項目のナンバリング

サイト内のリストに表示される全項目を同様にナンバリングします。最新URL
（`URL-`）、不正IP（`IP-`）、/24サブネット（`NET-`）、pages.devプロジェクト
（`PD-`）、抽出した電話番号（`TEL-`、伏せ字）が対象で、各番号に分析結果ページ
`detail/no/<番号>.html` を作成し、リストと番号一覧からリンクします。

## 独自コード分析

`analyze_kits.py` が悪用サイトのコードを静的取得のみ（JS実行なし、サイズ上限、
認証情報・Cookieなし、生コードは保存・公開しない）で取り込み、入力欄・送信経路・
難読化・解析妨害・CAPTCHA流用・転送等の構造指標を抽出します。
`kits.html` に完全独自の分析結果を掲載します。

## 対策

`check_site.py` で疑わしいURLを開かず（JS実行なし）に静的取得して採点できます。
`countermeasures.html` に手法ごとの具体的な対策、`detection-rules.json` に
検知ルールの重み付けを公開しています。

## テスト

```bash
python3 -m unittest discover -s tests -v
```
