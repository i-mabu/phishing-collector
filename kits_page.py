# 🧪 静的取得コードの独自分析結果ページ本文
from __future__ import annotations

import html
import json
from pathlib import Path

from build_site import bar_list


def kits_body(kits_path: Path) -> str:
    if not kits_path.exists():
        return ("<h1>独自コード分析</h1>"
                "<p class='empty'>分析データはまだありません。</p>")
    data = json.loads(kits_path.read_text(encoding="utf-8"))
    fetched = data["fetched"] or 1
    indicators = {item["name"]: item["count"]
                  for item in data["indicators"]}

    def pct(name):
        return indicators.get(name, 0) / fetched * 100

    findings = [
        ("入力欄は「認証コード」中心へ移っている",
         f"静的取得できた{data['fetched']}件中、認証コード入力欄の兆候は"
         f"{indicators.get('認証コード入力欄', 0)}件（{pct('認証コード入力欄'):.1f}%）で、"
         f"パスワード入力欄{indicators.get('パスワード入力欄', 0)}件"
         f"（{pct('パスワード入力欄'):.1f}%）を上回りました。"
         "二要素認証の普及により、パスワード単体ではなく"
         "ワンタイムコードまで同時に奪う設計が主流化していることを示します。"
         "パスキーのようにコード入力自体が無い方式が対抗策になります。"),
        ("送信はフォームよりJS経由が多い",
         f"フォーム要素は{indicators.get('フォーム', 0)}件"
         f"（{pct('フォーム'):.1f}%）に対し、fetch送信の兆候は"
         f"{indicators.get('外部送信fetch', 0)}件、XMLHttpRequestは"
         f"{indicators.get('XMLHttpRequest', 0)}件、sendBeaconは"
         f"{indicators.get('sendBeacon', 0)}件でした。"
         "form actionだけを見る従来の検知では送信先を捉えきれず、"
         "JS内の送信処理まで見る必要があります。"),
        ("難読化と解析妨害が常態化",
         f"長いBase64文字列は{indicators.get('長いBase64文字列', 0)}件"
         f"（{pct('長いBase64文字列'):.1f}%）、開発者ツール対策の兆候は"
         f"{indicators.get('開発者ツール対策', 0)}件、コピー禁止は"
         f"{indicators.get('コピー禁止', 0)}件でした。"
         "コードを読みにくくし、調査者の解析を遅らせる工夫が"
         "キット標準装備になっています。"),
        ("Bot対策を悪用側が流用",
         f"reCAPTCHA {indicators.get('reCAPTCHA', 0)}件、"
         f"hCaptcha {indicators.get('hCaptcha', 0)}件、"
         f"Turnstile {indicators.get('Turnstile', 0)}件の兆候がありました。"
         "自動スキャナやabuse調査を弾き、人間の被害者だけを通すために"
         "正規のBot対策が転用されています。CAPTCHAがあることは安全の証拠になりません。"),
        ("転送で痕跡を分散",
         f"JSリダイレクトの兆候は{indicators.get('JSリダイレクト', 0)}件"
         f"（{pct('JSリダイレクト'):.1f}%）でした。"
         "入口ページと窃取ページを分け、URL単位のブロックを回避する構造です。"),
        ("短命で取得不能なものが多い",
         f"試行{data['attempted']}件中、静的取得できたのは{data['fetched']}件でした。"
         "残りはHTTPエラー・切断・タイムアウト等で、掲載から短時間で消える"
         "使い捨て運用を裏付けます。早期検知と迅速なabuse対応が重要です。"),
    ]
    findings_html = "\n".join(
        f'<div class="finding"><h3>{html.escape(title)}</h3>'
        f'<p>{html.escape(body)}</p></div>'
        for title, body in findings)
    sample_rows = "\n".join(
        f'<tr><td class="mono">{html.escape(sample["url"])}</td>'
        f'<td>{sample["status"]}</td><td>{sample["bytes"]:,}</td>'
        f'<td>{html.escape("、".join(sample["indicators"]))}</td>'
        f'<td class="mono">{sample["sha256"][:16]}…</td></tr>'
        for sample in data["samples"][:30])
    return f"""
<h1>独自コード分析結果</h1>
<p class="muted">悪用サイトのコードを、JavaScriptを実行しない静的取得のみで
取り込み（サイズ上限512KB、認証情報・Cookieなし、生コードは保存・公開せず
ハッシュと構造指標だけを抽出）、当サイトが独自に分析した結果です。
{data['generated_at']}集計、試行{data['attempted']}件・取得成功{data['fetched']}件。</p>
{findings_html}
<div class="grid">
<div class="card"><h3>構造指標の出現数</h3>
{bar_list(data['indicators'], fetched)}</div>
<div class="card"><h3>外部スクリプトのホスト</h3>
{bar_list(data['script_hosts'])}</div>
<div class="card"><h3>取得失敗の内訳</h3>
{bar_list(data['failures'])}</div>
</div>
<h2>分析サンプル（指標の多い順、URLはdefang済み）</h2>
<div class="table-wrap"><table><thead><tr><th>URL</th><th>状態</th>
<th>バイト数</th><th>指標</th><th>SHA256（先頭）</th></tr></thead>
<tbody>{sample_rows}</tbody></table></div>
<p class="muted">分析は静的コードの構造指標に基づく推定です。JS実行時の挙動や
サーバー側処理は含みません。生コードは再利用防止のため公開しません。</p>"""
