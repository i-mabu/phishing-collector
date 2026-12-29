# 📋 リスト項目（URL・IP・pages.dev・電話番号）の番号別分析ページ本文
from __future__ import annotations

import html
import json
import sqlite3
from pathlib import Path

from build_site import PATTERN_LABELS, bar_list
from collect_pages_dev_abuse import defang
from collect_phishing_worldwide import category_label
from explanations import explanation_html


_KITS_CACHE: dict = {}


def kit_for(url: str) -> dict | None:
    """💡 サイト別コード分析結果（静的取得のみ）を引く"""
    if not _KITS_CACHE:
        path = Path(__file__).resolve().parent / "data/kits.json"
        try:
            _KITS_CACHE.update(json.loads(
                path.read_text(encoding="utf-8")).get("by_url", {}))
        except (ValueError, OSError):
            _KITS_CACHE["__empty__"] = {}
    return _KITS_CACHE.get(defang(url))


def kit_section(url: str) -> str:
    kit = kit_for(url)
    if not kit:
        return ('<div class="card"><h3>コード分析情報</h3>'
                '<p>このサイトはまだ静的コード分析の対象になっていません'
                '（毎時の分析で順次追加されます。取得不能な短命サイトも'
                'あります）。</p></div>')
    indicators = "、".join(kit.get("indicators") or ["兆候なし"])
    scripts = "、".join(kit.get("script_hosts") or ["なし"])
    actions = "、".join(kit.get("form_actions") or ["なし"])
    return f"""<div class="card"><h3>コード分析情報（このサイト）</h3><ul>
<li>取得方法: JavaScriptを実行しない静的取得のみ（生コードは保存・公開しません）</li>
<li>HTTPステータス: {kit.get('status')} / Content-Type: {html.escape(str(kit.get('content_type')))} / サイズ: {kit.get('bytes', 0):,}バイト{'（上限で切り捨て）' if kit.get('truncated') else ''}</li>
<li>最終URL: <span class="mono">{html.escape(str(kit.get('final_url')))}</span></li>
<li>ページタイトル: {html.escape(str(kit.get('title') or '（なし）'))}</li>
<li>構造指標: {html.escape(indicators)}</li>
<li>外部スクリプトホスト: <span class="mono">{html.escape(scripts)}</span></li>
<li>フォーム送信先: <span class="mono">{html.escape(actions)}</span></li>
<li>SHA-256: <span class="mono">{html.escape(str(kit.get('sha256'))[:32])}…</span></li>
</ul><p class="muted">指標は静的構造からの推定で、JS実行時の挙動やサーバー側処理は含みません。</p></div>"""


def url_record_body(connection: sqlite3.Connection, url: str, number: str):
    row = connection.execute(
        "SELECT host, domain, category, brand, platform, pattern, tld, "
        "risk_score, risk_reasons, first_seen, last_seen, title "
        "FROM records WHERE url = ?", (url,)).fetchone()
    if not row:
        return f"<h1>[{number}]</h1><p class='empty'>レコードがありません。</p>"
    (host, domain, category, brand, platform, pattern, tld, score,
     reasons, first_seen, last_seen, title) = row
    sightings = connection.execute(
        "SELECT source, first_seen, last_seen, seen_count FROM sightings "
        "WHERE url = ? ORDER BY source", (url,)).fetchall()
    same_domain = connection.execute(
        "SELECT COUNT(*) FROM records WHERE domain = ?", (domain,)).fetchone()[0]
    same_host = connection.execute(
        "SELECT COUNT(*) FROM records WHERE host = ?", (host,)).fetchone()[0]
    sighting_rows = "\n".join(
        f"<tr><td>{html.escape(source)}</td><td>{first[:10]}</td>"
        f"<td>{last[:10]}</td><td>{count}</td></tr>"
        for source, first, last, count in sightings)
    verdict = ("悪用が確認されています" if score >= 80
               else "フィッシングの疑いがあります" if score >= 40
               else "兆候は弱いものの情報源に掲載されています")
    return f"""
<h1>[{number}] URL分析</h1>
<p class="muted">対象番号: <b class="mono">{number}</b></p>
<p class="mono">{html.escape(defang(url))}</p>
<div class="kpis">
<div class="kpi"><div class="kpi-value">{score}</div>
<div class="kpi-label">リスクスコア / 100</div></div>
<div class="kpi"><div class="kpi-value">{same_domain:,}</div>
<div class="kpi-label">同一登録ドメインのURL</div></div>
<div class="kpi"><div class="kpi-value">{same_host:,}</div>
<div class="kpi-label">同一ホストのURL</div></div>
<div class="kpi"><div class="kpi-value">{len(sightings)}</div>
<div class="kpi-label">目撃した情報源</div></div></div>
<div class="card"><h3>自己分析情報</h3><ul>
<li>判定: {verdict}。</li>
<li>種類は「{html.escape(category_label(category))}」、
標的ブランド推定は {html.escape(brand or '不明')}、
プラットフォームは {html.escape(platform or 'なし')} です。</li>
<li>判定の根拠: {html.escape(reasons or '情報源の掲載')}</li>
<li>同一ドメインに{same_domain:,}件あり、{'基盤の使い回しが見られます' if same_domain >= 5 else '単発に近い掲載です'}。</li>
</ul></div>
<div class="card"><h3>属性</h3><ul>
<li>ホスト: <span class="mono">{html.escape(host.replace('.', '[.]'))}</span></li>
<li>登録ドメイン: <span class="mono">{html.escape(domain.replace('.', '[.]'))}</span></li>
<li>パターン: {html.escape(PATTERN_LABELS.get(pattern, pattern))} / TLD: {html.escape(tld)}</li>
<li>初確認: {first_seen[:10]} / 最終確認: {last_seen[:10]}</li>
{f'<li>タイトル: {html.escape(title)}</li>' if title else ''}
</ul></div>
<h2>情報源の目撃履歴</h2>
<div class="table-wrap"><table><thead><tr><th>情報源</th><th>初確認</th>
<th>最終確認</th><th>回数</th></tr></thead><tbody>{sighting_rows}</tbody></table></div>
<p class="muted">アクセスせず、公式サイトを自分で検索して確認してください。</p>
{kit_section(url)}
{explanation_html("url")}"""


def pages_project_body(connection: sqlite3.Connection, project: str,
                       number: str):
    rows = connection.execute(
        "SELECT url, category, brand, pattern, first_seen FROM records "
        "WHERE project = ? ORDER BY first_seen DESC", (project,)).fetchall()
    if not rows:
        return f"<h1>[{number}]</h1><p class='empty'>レコードがありません。</p>"
    from collections import Counter
    categories = Counter(category_label(r[1]) for r in rows)
    brands = Counter(r[2] for r in rows if r[2])
    recent = "\n".join(
        f'<tr><td class="mono">{html.escape(defang(url))}</td>'
        f'<td>{html.escape(category_label(category))}</td>'
        f'<td>{html.escape(brand)}</td><td>{first[:10]}</td></tr>'
        for url, category, brand, _pattern, first in rows[:30])
    return f"""
<h1>[{number}] pages.devプロジェクト分析</h1>
<p class="muted">対象番号: <b class="mono">{number}</b> /
プロジェクト: <b class="mono">{html.escape(project.replace('.', '[.]'))}</b></p>
<p class="muted">フィード掲載だけでは、正規プロジェクトの乗っ取りか
攻撃者の新規作成かは判別できません。</p>
<div class="kpis">
<div class="kpi"><div class="kpi-value">{len(rows):,}</div>
<div class="kpi-label">URL件数</div></div>
<div class="kpi"><div class="kpi-value">{min(r[4] for r in rows)[:10]}</div>
<div class="kpi-label">初確認</div></div>
<div class="kpi"><div class="kpi-value">{max(r[4] for r in rows)[:10]}</div>
<div class="kpi-label">最終確認</div></div></div>
<div class="card"><h3>自己分析情報</h3><ul>
<li>最多の種類は「{html.escape(categories.most_common(1)[0][0])}」です。</li>
<li>標的ブランド推定は {html.escape(brands.most_common(1)[0][0]) if brands else '不明'} です。</li>
</ul></div>
<div class="grid">
<div class="card"><h3>種類別</h3>
{bar_list([{"name": n, "count": c} for n, c in categories.most_common()])}</div>
<div class="card"><h3>標的ブランド別</h3>
{bar_list([{"name": n, "count": c} for n, c in brands.most_common()])}</div>
</div>
<h2>URL（最大30件、defang済み）</h2>
<div class="table-wrap"><table><thead><tr><th>URL</th><th>種類</th>
<th>標的</th><th>初確認</th></tr></thead><tbody>{recent}</tbody></table></div>
{explanation_html("pages_project")}"""


def telephone_body(digits: str, count: int, example: str, number: str):
    masked = "+" + digits[:4] + "…*" + digits[-2:] if len(digits) > 6 else digits
    return f"""
<h1>[{number}] 電話番号分析</h1>
<p class="muted">対象番号: <b class="mono">{number}</b> /
電話番号: <b class="mono">{html.escape(masked)}</b>（伏せ字）</p>
<p class="muted">なりすまし・第三者の番号の可能性があるため、かけ直さないでください。</p>
<div class="kpis">
<div class="kpi"><div class="kpi-value">{count:,}</div>
<div class="kpi-label">悪用URL内での出現回数</div></div></div>
<div class="card"><h3>自己分析情報</h3><ul>
<li>悪用URL・タイトル内に{count:,}回現れた電話番号です。</li>
<li>電話・SMS・メッセージアプリへ誘導する手口の一部である可能性があります。</li>
<li>例: <span class="mono">{html.escape(example)}</span></li>
</ul></div>
{explanation_html('telephone')}"""
