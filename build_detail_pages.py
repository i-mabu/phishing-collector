#!/usr/bin/env python3
# 🔎 全項目の個別詳細ページと自己分析レポートを生成する
"""ブランド・プラットフォーム・TLD・ASN・国・種類・情報源・インフラ・
電話番号・ドメインごとに、集計・推移・関連項目・最近のURL・自動分析を
まとめた静的ページを生成する。URLはすべてdefang済み。
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from build_site import CATEGORY_LABELS_INFRA, PATTERN_LABELS, bar_list, slugify
from collect_pages_dev_abuse import defang
from collect_phishing_worldwide import category_label
from guide_page import guide_body
from check_site import WEIGHTS
from countermeasures_page import countermeasures_body
from explanations import explanation_html, page_explanation_html
from kits_page import kits_body
from methods_page import methods_body
from list_pages import pages_project_body, telephone_body, url_record_body
from numbering import Numbering
from social_page import extract_identifiers, identifier_body, social_body

BASE_DIR = Path(__file__).resolve().parent
JST = timezone(timedelta(hours=9))

CSS = """
:root{--bg:#0b1226;--panel:#121c38;--panel2:#0f1830;--text:#e8edf7;--muted:#9fb0cc;
--accent:#38bdf8;--danger:#f87171;--amber:#fbbf24;--border:#24335c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font-family:"Hiragino Kaku Gothic ProN","Noto Sans JP",system-ui,sans-serif;line-height:1.65}
a{color:var(--accent)}main{max-width:1080px;margin:auto;padding:1rem}
header{border-bottom:1px solid var(--border);padding:.7rem 1rem}
header a{color:var(--muted);text-decoration:none;margin-right:1rem}
h2{border-left:4px solid var(--accent);padding-left:.6rem}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem;margin:1rem 0}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:.7rem;padding:1rem}
.kpi-value{font-size:1.5rem;font-weight:700;color:var(--accent)}
.kpi-label{color:var(--muted);font-size:.85rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem}
.card{background:var(--panel);border:1px solid var(--border);border-radius:.7rem;padding:1rem}
.bar-row{display:grid;grid-template-columns:minmax(110px,1.2fr) 2fr auto;gap:.6rem;align-items:center;margin:.35rem 0;font-size:.9rem}
.bar-name{overflow-wrap:anywhere}.bar-track{background:var(--panel2);border-radius:99px;height:.65rem;overflow:hidden}
.bar-fill{display:block;height:100%;background:linear-gradient(90deg,var(--accent),#818cf8)}
.bar-count{font-variant-numeric:tabular-nums;white-space:nowrap}.share{color:var(--muted);font-size:.8rem}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:.7rem}
table{border-collapse:collapse;width:100%;font-size:.88rem;background:var(--panel)}
th,td{padding:.5rem .6rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{background:var(--panel2);color:var(--muted)}
.mono{font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.muted,.empty{color:var(--muted)}footer{color:var(--muted);padding:1.5rem 1rem;max-width:1080px;margin:auto}
.finding{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--amber);
border-radius:.6rem;padding:1rem;margin:.8rem 0}
"""

PHONE_PATTERNS = (
    re.compile(r"\+\d{1,3}[\s\-.]?\(?\d{2,4}\)?(?:[\s\-.]?\d{3,4}){2,3}"),
    re.compile(r"\b1[-.]\(?\d{3}\)?[-.]\d{3}[-.]\d{4}\b"),
    re.compile(r"\b0[789]0[-.]?\d{4}[-.]?\d{4}\b"),
    re.compile(r"wa\.me/\+?(\d{9,15})"),
)
PHONE_KEYWORDS = ("support", "call", "phone", "sms", "whatsapp", "telegram",
                  "helpdesk", "callback")


def page(title: str, body: str, generated_at: str, depth: int = 2) -> str:
    prefix = "../" * depth
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} — 🎣 Phishing Collector</title>
<style>{CSS}/* ui-v2 */
body{{background:radial-gradient(1000px 500px at 85% -10%,#1e3a5f 0,transparent 60%),#0b1220}}
header{{position:sticky;top:0;z-index:50;backdrop-filter:blur(12px);background:rgba(11,18,32,.85)}}
section,.card,.kpi{{border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.35)}}
.kpi:hover{{transform:translateY(-3px);border-color:#38bdf8}}
h1{{background:linear-gradient(90deg,#e0f2fe,#38bdf8,#818cf8);-webkit-background-clip:text;background-clip:text;color:transparent}}
tbody tr:hover{{background:rgba(56,189,248,.08)}}
a{{color:#7dd3fc}}
</style></head><body>
<header><a href="{prefix}index.html">🎣 Phishing Collector</a>
<a href="{prefix}detail/index.html">詳細ページ一覧</a>
<a href="{prefix}analysis.html">自己分析レポート</a>
<a href="{prefix}methods.html">全手法の解説・構造分析</a>
<a href="{prefix}guide.html">ガイド</a>
<a href="{prefix}social.html">ソーシャル悪用集計</a>
<a href="{prefix}kits.html">独自コード分析</a>
<a href="{prefix}countermeasures.html">対策</a></header>
<main>{body}</main>
<footer>掲載URLはすべてdefang済みです。分類・スコアは自動推定で誤検出を含みます。
生成: {generated_at}</footer></body></html>"""


def counter(connection, sql, params=(), limit=15):
    return [{"name": name or "（不明）", "count": count}
            for name, count in connection.execute(sql, (*params, limit))]


def detail_body(connection, title, where, params, total_all, note=""):
    """💡 条件に合うレコード集合の詳細ページ本文を作る"""
    row = connection.execute(
        f"SELECT COUNT(*), COUNT(DISTINCT host), COUNT(DISTINCT domain), "
        f"AVG(risk_score), SUM(risk_score>=80), MIN(first_seen), MAX(first_seen) "
        f"FROM records r WHERE {where}", params).fetchone()
    count, hosts, domains, avg, high, first, last = row
    if not count:
        return (f"<h1>{html.escape(title)}</h1>"
                "<p class='empty'>該当データがありません。現時点ではこの対象に"
                "分類されるURLが収集されていないという意味で、"
                "今後現れる可能性はあります。</p>" + explanation_html())
    share = count / total_all * 100 if total_all else 0
    kpis = "".join(
        f'<div class="kpi"><div class="kpi-value">{value}</div>'
        f'<div class="kpi-label">{label}</div></div>'
        for value, label in (
            (f"{count:,}", "URL件数"), (f"{share:.2f}%", "全体に占める割合"),
            (f"{hosts:,}", "ホスト"), (f"{domains:,}", "登録ドメイン"),
            (f"{avg:.0f}", "平均リスクスコア"), (f"{high or 0:,}", "高リスク（80+）"),
        ))
    by_category = [{"name": category_label(i["name"]), "count": i["count"]}
                   for i in counter(connection,
                       f"SELECT category, COUNT(*) c FROM records r WHERE {where} "
                       "GROUP BY category ORDER BY c DESC LIMIT ?", params)]
    by_brand = counter(connection,
        f"SELECT brand, COUNT(*) c FROM records r WHERE {where} AND brand<>'' "
        "GROUP BY brand ORDER BY c DESC LIMIT ?", params)
    by_platform = counter(connection,
        f"SELECT platform, COUNT(*) c FROM records r WHERE {where} AND platform<>'' "
        "GROUP BY platform ORDER BY c DESC LIMIT ?", params)
    by_tld = counter(connection,
        f"SELECT tld, COUNT(*) c FROM records r WHERE {where} "
        "GROUP BY tld ORDER BY c DESC LIMIT ?", params)
    top_domains = [{"name": d.replace(".", "[.]"), "count": c}
                   for d, c in connection.execute(
                       f"SELECT domain, COUNT(*) c FROM records r WHERE {where} "
                       "GROUP BY domain ORDER BY c DESC LIMIT 15", params)]
    daily = [{"name": d, "count": c} for d, c in connection.execute(
        f"SELECT substr(first_seen,1,10), COUNT(*) c FROM records r WHERE {where} "
        "GROUP BY 1 ORDER BY 1 DESC LIMIT 14", params)][::-1]
    recent = connection.execute(
        f"SELECT url, category, brand, risk_score, first_seen FROM records r "
        f"WHERE {where} ORDER BY first_seen DESC, risk_score DESC LIMIT 50",
        params).fetchall()
    recent_rows = "\n".join(
        f'<tr><td class="mono">{html.escape(defang(url))}</td>'
        f'<td>{html.escape(category_label(category))}</td>'
        f'<td>{html.escape(brand)}</td><td>{score}</td><td>{first_seen[:10]}</td></tr>'
        for url, category, brand, score, first_seen in recent)
    # 💡 自動分析: 集中度とリスク傾向を文章化する
    insights = []
    if by_category:
        top = by_category[0]
        insights.append(
            f"最多の種類は「{top['name']}」で {top['count'] / count * 100:.1f}% を占めます。")
    if top_domains and count >= 20:
        insights.append(
            f"上位ドメイン {top_domains[0]['name']} に {top_domains[0]['count']:,}件"
            f"（{top_domains[0]['count'] / count * 100:.1f}%）が集中しています。")
    if avg >= 70:
        insights.append("平均リスクスコアが高く、ブランド名・認証誘導語などの兆候が強い集合です。")
    elif avg < 50:
        insights.append("平均リスクスコアは低めで、情報源の判定に依存する割合が大きい集合です。")
    if domains and count / domains >= 5:
        insights.append(
            f"1ドメインあたり平均{count / domains:.1f}URLと、同一基盤の使い回しが見られます。")
    insight_html = "".join(f"<li>{html.escape(text)}</li>" for text in insights)
    return f"""
<h1>{html.escape(title)}</h1>
<p class="muted">初確認 {first[:10]} 〜 {last[:10]}。{html.escape(note)}</p>
<div class="kpis">{kpis}</div>
<div class="card"><h3>自己分析情報</h3><ul>{insight_html}</ul></div>
<div class="grid">
<div class="card"><h3>種類別</h3>{bar_list(by_category, count)}</div>
<div class="card"><h3>標的ブランド別</h3>{bar_list(by_brand)}</div>
<div class="card"><h3>プラットフォーム別</h3>{bar_list(by_platform)}</div>
<div class="card"><h3>TLD別</h3>{bar_list(by_tld)}</div>
<div class="card"><h3>上位ドメイン</h3>{bar_list(top_domains)}</div>
<div class="card"><h3>日別・初確認（直近14日）</h3>{bar_list(daily)}</div>
</div>
<h2>最近のURL（最大50件、defang済み）</h2>
<div class="table-wrap"><table><thead><tr><th>URL</th><th>種類</th><th>標的</th>
<th>スコア</th><th>初確認</th></tr></thead><tbody>{recent_rows}</tbody></table></div>
{explanation_html()}"""


def extract_phones(connection):
    """💡 URL・タイトルから電話番号らしい文字列を厳密に抽出する"""
    found: Counter = Counter()
    examples: dict[str, str] = {}
    for url, title in connection.execute("SELECT url, title FROM records"):
        text = url + " " + (title or "")
        for pattern in PHONE_PATTERNS:
            for match in pattern.findall(text):
                digits = re.sub(r"\D", "", match)
                if 9 <= len(digits) <= 15:
                    found[digits] += 1
                    masked = defang(url).replace(digits, mask_phone(digits))
                    examples.setdefault(digits, masked)
    return found, examples


def mask_phone(digits: str) -> str:
    return "+" + digits[:4] + "…*" + digits[-2:] if len(digits) > 6 else digits


def phone_body(connection, total_all):
    found, examples = extract_phones(connection)
    keyword_counts = [
        {"name": keyword, "count": connection.execute(
            "SELECT COUNT(*) FROM records WHERE lower(url) LIKE ?",
            (f"%{keyword}%",)).fetchone()[0]}
        for keyword in PHONE_KEYWORDS]
    rows = "\n".join(
        f'<tr><td class="mono">{mask_phone(digits)}</td><td>{count:,}</td>'
        f'<td class="mono">{html.escape(examples[digits])}</td></tr>'
        for digits, count in found.most_common(50))
    phone_scam = connection.execute(
        "SELECT COUNT(*) FROM records WHERE category='phone_scam'").fetchone()[0]
    return f"""
<h1>電話番号・SMS詐欺</h1>
<p class="muted">URL・タイトル内に現れた電話番号（末尾以外を伏せ字）と、
電話・SMS・メッセージアプリへ誘導するキーワードの集計です。
番号はなりすましの可能性があるため、かけ直さないでください。</p>
<div class="kpis">
<div class="kpi"><div class="kpi-value">{phone_scam:,}</div>
<div class="kpi-label">電話・SMS詐欺カテゴリ</div></div>
<div class="kpi"><div class="kpi-value">{len(found):,}</div>
<div class="kpi-label">抽出した番号（種類）</div></div>
<div class="kpi"><div class="kpi-value">{sum(found.values()):,}</div>
<div class="kpi-label">番号の出現回数</div></div></div>
<div class="card"><h3>誘導キーワード別（URL内）</h3>{bar_list(keyword_counts)}</div>
<h2>抽出した電話番号（出現順、伏せ字）</h2>
<div class="table-wrap"><table><thead><tr><th>番号</th><th>出現</th>
<th>例（defang済み）</th></tr></thead><tbody>{rows}</tbody></table></div>
{detail_body(connection, "電話・SMS詐欺の詳細", "category='phone_scam'", (), total_all)}"""


def analysis_body(connection, total_all, generated_at):
    """💡 蓄積データ全体から自己分析レポートを組み立てる"""
    def scalar(sql, params=()):
        row = connection.execute(sql, params).fetchone()
        return row[0] if row else 0

    findings = []

    def add(title, body):
        findings.append(
            f'<div class="finding"><h3>{html.escape(title)}</h3>'
            f'<p>{body}</p></div>')

    top_brand = connection.execute(
        "SELECT brand, COUNT(*) c FROM records WHERE brand<>'' "
        "GROUP BY brand ORDER BY c DESC LIMIT 1").fetchone()
    top_platform = connection.execute(
        "SELECT platform, COUNT(*) c FROM records WHERE platform<>'' "
        "GROUP BY platform ORDER BY c DESC LIMIT 1").fetchone()
    platform_total = scalar(
        "SELECT COUNT(*) FROM records WHERE platform<>''")
    add("標的と基盤の集中",
        f"最多の標的ブランドは {html.escape(top_brand[0])}（{top_brand[1]:,}件）、"
        f"最多の共有プラットフォームは {html.escape(top_platform[0])}"
        f"（{top_platform[1]:,}件）です。共有プラットフォーム上の悪用は全体の"
        f"{platform_total / total_all * 100:.1f}%（{platform_total:,}件）で、"
        "プラットフォーム側のabuse対応が最も効く領域です。")
    credential = scalar(
        "SELECT COUNT(*) FROM records WHERE category='credential_theft'")
    wallet = scalar(
        "SELECT COUNT(*) FROM records WHERE category='crypto_wallet_drainer'")
    phone = scalar("SELECT COUNT(*) FROM records WHERE category='phone_scam'")
    add("悪用の型",
        f"認証情報窃取が{credential:,}件、暗号資産ウォレット詐欺が{wallet:,}件、"
        f"電話・SMS詐欺が{phone:,}件です。認証情報窃取はアカウント乗っ取りの入口であり、"
        "パスワードマネージャーとパスキーの普及が直接の対抗策になります。")
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "ip_intel" in tables:
        infra_counts: Counter = Counter()
        for categories, count in connection.execute(
                "SELECT categories, COUNT(*) FROM ip_intel GROUP BY categories"):
            for category in filter(None, categories.split(",")):
                infra_counts[category] += count
        add("インフラの傾向",
            f"調査したIP {scalar('SELECT COUNT(*) FROM ip_intel'):,}件のうち、"
            f"データセンター/ホスティングが{infra_counts.get('datacenter', 0):,}件、"
            f"防弾ホスティングとして報告のある事業者が{infra_counts.get('bulletproof', 0):,}件、"
            f"VPN事業者が{infra_counts.get('vpn', 0):,}件、"
            f"Tor出口ノード一致が{scalar('SELECT COUNT(*) FROM ip_intel WHERE tor_exit=1'):,}件です。"
            "Tor出口経由のホスティングはほぼ見られず、通常のクラウド・VPS基盤が主戦場です。")
    if "domain_intel" in tables:
        checked, mx, spf, dmarc = connection.execute(
            "SELECT COUNT(*), SUM(has_mx), SUM(spf<>''), SUM(dmarc<>'') "
            "FROM domain_intel").fetchone()
        if checked:
            add("メール認証の実態",
                f"調査した{checked:,}ドメイン中、MXありが{mx or 0:,}件"
                f"（{(mx or 0) / checked * 100:.1f}%）、SPFありが{spf or 0:,}件、"
                f"DMARCありが{dmarc or 0:,}件です。MXと認証がそろうドメインは"
                "なりすましメールの送信基盤として使われる疑いが強まります。")
        young = scalar(
            "SELECT COUNT(*) FROM domain_intel WHERE domain_created >= "
            "date('now', '-30 days')")
        created_known = scalar(
            "SELECT COUNT(*) FROM domain_intel WHERE domain_created <> ''")
        if created_known:
            add("ドメインの新しさ",
                f"RDAPで作成日が分かった{created_known:,}ドメイン中、"
                f"直近30日以内に作成されたものが{young:,}件"
                f"（{young / created_known * 100:.1f}%）です。"
                "新規ドメインへの警戒は有効な兆候です。")
        registrar = connection.execute(
            "SELECT registrar, COUNT(*) c FROM domain_intel "
            "WHERE registrar<>'' GROUP BY registrar ORDER BY c DESC LIMIT 1"
        ).fetchone()
        if registrar:
            add("登録事業者の集中",
                f"最多の登録事業者は {html.escape(registrar[0])}（{registrar[1]:,}件）です。"
                "事業者側の不正登録対策とabuse窓口の迅速さが被害規模を左右します。")
    ip_hosts = scalar(
        "SELECT COUNT(*) FROM records WHERE tld='(IPアドレス)'")
    add("IP直指定の割合",
        f"IPアドレス直指定のURLが{ip_hosts:,}件（{ip_hosts / total_all * 100:.1f}%）あります。"
        "ドメイン名を持たないURLは正規サービスでは稀で、それ自体が強い警戒兆候です。")
    multi = scalar(
        "SELECT COUNT(*) FROM (SELECT url FROM sightings "
        "GROUP BY url HAVING COUNT(DISTINCT source) >= 2)")
    add("情報源の重なり",
        f"複数情報源で確認されたURLは{multi:,}件です。情報源ごとに守備範囲が異なるため、"
        "単一フィードだけでは取りこぼしが大きく、複数併用が前提になります。")
    add("限界と注意",
        "本レポートは公開フィードの蓄積に基づく自動分析です。フィード掲載は情報源の判定であり、"
        "正規サイトの乗っ取りか攻撃者の新規作成かは判別できません。分類・スコア・インフラ判定は"
        "推定を含み、未収録は安全の保証ではありません。")
    return (f"<h1>自己分析レポート</h1><p class='muted'>蓄積データ"
            f"{total_all:,}URLから自動生成した分析です（{generated_at}）。</p>"
            + "\n".join(findings))


def main() -> int:
    parser = argparse.ArgumentParser(description="詳細ページを生成する")
    parser.add_argument("--db", type=Path,
                        default=BASE_DIR / "data/phishing_worldwide.sqlite3")
    parser.add_argument("--out", type=Path, default=BASE_DIR / "site_dist")
    args = parser.parse_args()
    generated_at = datetime.now(JST).strftime("%Y-%m-%d %H:%M JST")
    connection = sqlite3.connect(args.db)
    for column in ("brand", "platform", "tld", "category", "pattern",
                   "domain", "host"):
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS idx_records_{column} "
            f"ON records({column})")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_sightings_source ON sightings(source)")
    connection.commit()
    total_all = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    detail_dir = args.out / "detail"
    # 💡 古い詳細ページを残さない（番号レジストリは保持）
    if detail_dir.exists():
        shutil.rmtree(detail_dir)
    index_links: dict[str, list[tuple[str, str, int]]] = {}

    numbering = Numbering(BASE_DIR / "data/numbering.json")
    numbered: list[tuple[str, str, str, int]] = []

    def write(kind, name, title, where, params, note=""):
        slug = slugify(name)
        number = numbering.assign(kind, str(name))
        directory = detail_dir / kind
        directory.mkdir(parents=True, exist_ok=True)
        body = detail_body(connection, title, where, params, total_all, note)
        banner = (f'<p class="muted">対象番号: <b class="mono">{number}</b>'
                  f'（番号ページ: <a href="../no/{number}.html">'
                  f'detail/no/{number}.html</a>）</p>')
        body = body.replace("</h1>", "</h1>" + banner, 1)
        rendered = page(f"[{number}] {title}", body, generated_at)
        (directory / f"{slug}.html").write_text(rendered, encoding="utf-8")
        number_dir = detail_dir / "no"
        number_dir.mkdir(parents=True, exist_ok=True)
        (number_dir / f"{number}.html").write_text(rendered, encoding="utf-8")
        count = connection.execute(
            f"SELECT COUNT(*) FROM records r WHERE {where}", params).fetchone()[0]
        index_links.setdefault(kind, []).append(
            (f"[{number}] {title}", f"{kind}/{slug}.html", count))
        numbered.append((number, title, f"no/{number}.html", count))

    dimensions = [
        ("brand", "標的ブランド", "brand", 60),
        ("platform", "プラットフォーム", "platform", 60),
        ("tld", "TLD", "tld", 60),
        ("category", "種類", "category", 20),
        ("pattern", "名前のパターン", "pattern", 20),
        ("domain", "ドメイン", "domain", 200),
    ]
    for kind, label, column, limit in dimensions:
        values = connection.execute(
            f"SELECT {column}, COUNT(*) c FROM records WHERE {column}<>'' "
            f"GROUP BY {column} ORDER BY c DESC LIMIT ?", (limit,)).fetchall()
        for value, _count in values:
            title = (category_label(value) if kind == "category"
                     else PATTERN_LABELS.get(value, value) if kind == "pattern"
                     else value.replace(".", "[.]") if kind == "domain"
                     else value)
            write(kind, value, f"{label}: {title}", f"{column}=?", (value,))
    # 💡 情報源別
    for source, _count in connection.execute(
            "SELECT source, COUNT(*) c FROM sightings GROUP BY source "
            "ORDER BY c DESC"):
        write("source", source, f"情報源: {source}",
              "url IN (SELECT url FROM sightings WHERE source=?)", (source,))
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "ip_intel" in tables:
        for asn, org, _count in connection.execute(
                "SELECT i.asn, i.org, COUNT(*) c FROM records r "
                "JOIN ip_intel i ON i.ip=r.host WHERE i.asn<>0 "
                "GROUP BY i.asn, i.org ORDER BY c DESC LIMIT 60"):
            write("asn", f"AS{asn}", f"ASN: AS{asn} {org}",
                  "host IN (SELECT ip FROM ip_intel WHERE asn=?)", (asn,))
        for country, _count in connection.execute(
                "SELECT i.country, COUNT(*) c FROM records r "
                "JOIN ip_intel i ON i.ip=r.host WHERE i.country<>'' "
                "GROUP BY i.country ORDER BY c DESC LIMIT 60"):
            write("country", country, f"国: {country}",
                  "host IN (SELECT ip FROM ip_intel WHERE country=?)",
                  (country,))
        for category, label in CATEGORY_LABELS_INFRA.items():
            write("infra", category, f"インフラ分類: {label}",
                  "host IN (SELECT ip FROM ip_intel "
                  "WHERE ','||categories||',' LIKE ?)",
                  (f"%,{category},%",),
                  "分類は外部リストと事業者名に基づく推定です。")
    if "domain_intel" in tables:
        columns = {row[1] for row in connection.execute(
            "PRAGMA table_info(domain_intel)")}
        if "registrar" in columns:
            for registrar, _count in connection.execute(
                    "SELECT registrar, COUNT(*) c FROM domain_intel "
                    "WHERE registrar<>'' GROUP BY registrar "
                    "ORDER BY c DESC LIMIT 60"):
                write("registrar", registrar, f"登録事業者: {registrar}",
                      "domain IN (SELECT domain FROM domain_intel "
                      "WHERE registrar=?)", (registrar,))
    # 💡 電話番号ページ
    detail_dir.mkdir(parents=True, exist_ok=True)
    phone_number = numbering.assign("phone", "phone_scam")
    phone_rendered = page(
        f"[{phone_number}] 電話番号・SMS詐欺",
        phone_body(connection, total_all) + explanation_html('phone'), generated_at, depth=1)
    (detail_dir / "phone.html").write_text(phone_rendered, encoding="utf-8")
    (detail_dir / "no").mkdir(parents=True, exist_ok=True)
    (detail_dir / "no" / f"{phone_number}.html").write_text(
        page(f"[{phone_number}] 電話番号・SMS詐欺",
             phone_body(connection, total_all) + explanation_html('phone'), generated_at, depth=2),
        encoding="utf-8")
    index_links.setdefault("phone", []).append(
        (f"[{phone_number}] 電話番号・SMS詐欺", "phone.html", 0))
    numbered.append((phone_number, "電話番号・SMS詐欺",
                     f"no/{phone_number}.html", 0))
    identifiers = extract_identifiers(connection)
    ranked = sorted(identifiers.items(), key=lambda item: -len(item[1]))[:200]
    numbered_links = []
    for (platform, kind, immutable, value), records in ranked:
        number = numbering.assign(
            "social", f"{platform}:{kind}:{value}")
        body = identifier_body(platform, kind, immutable, value, records,
                               number)
        rendered = page(f"[{number}] {platform} {kind}", body, generated_at)
        (detail_dir / "no" / f"{number}.html").write_text(
            rendered, encoding="utf-8")
        numbered_links.append((number, platform, kind, immutable, value,
                               len(records), f"detail/no/{number}.html"))
        numbered.append((number, f"{platform} {kind}: {value}",
                         f"no/{number}.html", len(records)))
    (args.out / "social.html").write_text(
        page("ソーシャルメディア悪用識別子の集計",
             social_body(connection, identifiers, numbered_links),
             generated_at, depth=0), encoding="utf-8")
    # 💡 リスト内の全項目へ番号を振り、番号ごとの分析ページを作る
    def write_numbered(kind, name, title, body, count):
        number = numbering.assign(kind, str(name))
        rendered = page(f"[{number}] {title}", body(number), generated_at)
        (detail_dir / "no" / f"{number}.html").write_text(
            rendered, encoding="utf-8")
        numbered.append((number, title, f"no/{number}.html", count))
        return number

    for (url,) in connection.execute(
            "SELECT url FROM records ORDER BY first_seen DESC, "
            "risk_score DESC LIMIT 1000"):
        write_numbered(
            "url", url, f"URL: {url[:80]}",
            lambda number, url=url: url_record_body(connection, url, number),
            1)
    tables_now = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "ip_intel" in tables_now:
        for ip, count in connection.execute(
                "SELECT r.host, COUNT(*) c FROM records r "
                "JOIN ip_intel i ON i.ip = r.host "
                "GROUP BY r.host ORDER BY c DESC LIMIT 20"):
            write_numbered(
                "ip", ip, f"不正IP: {ip.replace('.', '[.]')}",
                lambda number, ip=ip: detail_body(
                    connection, f"不正IP: {ip.replace('.', '[.]')}",
                    "host=?", (ip,), total_all).replace(
                        "</h1>", f"</h1><p class='muted'>対象番号: "
                        f"<b class='mono'>{number}</b></p>", 1),
                count)
    from collections import Counter as _Counter
    subnet_counts = _Counter()
    for (host,) in connection.execute(
            "SELECT host FROM records WHERE tld = '(IPアドレス)'"):
        parts = host.split(".")
        if len(parts) == 4:
            subnet_counts[".".join(parts[:3])] += 1
    for subnet, count in subnet_counts.most_common(15):
        write_numbered(
            "subnet", subnet,
            f"サブネット: {subnet.replace('.', '[.]')}.0/24",
            lambda number, subnet=subnet: detail_body(
                connection,
                f"サブネット: {subnet.replace('.', '[.]')}.0/24",
                "host LIKE ?", (subnet + ".%",), total_all).replace(
                    "</h1>", f"</h1><p class='muted'>対象番号: "
                    f"<b class='mono'>{number}</b></p>", 1),
            count)
    pages_db = BASE_DIR / "data/pages_dev_abuse.sqlite3"
    if pages_db.exists():
        pages_connection = sqlite3.connect(pages_db)
        for project, count in pages_connection.execute(
                "SELECT project, COUNT(*) c FROM records GROUP BY project "
                "ORDER BY MAX(first_seen) DESC LIMIT 200"):
            write_numbered(
                "pages_project", project,
                f"pages.dev: {project.replace('.', '[.]')}",
                lambda number, project=project: pages_project_body(
                    pages_connection, project, number),
                count)
        pages_connection.close()
    found_phones, phone_examples = extract_phones(connection)
    for digits, count in found_phones.most_common():
        write_numbered(
            "telephone", digits, f"電話番号: {mask_phone(digits)}",
            lambda number, digits=digits, count=count: telephone_body(
                digits, count, phone_examples[digits], number),
            count)
    numbering.save()

    main_explanation = page_explanation_html("丁寧な解説", [
        ("このページの位置づけ",
         "このページは収集データ全体を俯瞰するための入口です。"
         "個別の対象を深掘りしたい場合は、詳細ページ一覧や番号一覧から"
         "対象ごとのページへ進んでください。"),
        ("数値の読み方",
         "件数はフィード掲載のユニークURL数で被害件数ではありません。"
         "割合は全体に占める集中度、平均スコアは兆候の強さを示します。"
         "初回一括取り込みの影響で、初期の初確認日には大きな山ができます。"),
        ("注意点",
         "分類・ブランド推定・インフラ分類は自動推定で誤りを含みます。"
         "掲載が無いことは安全の保証ではなく、掲載があることも"
         "所有者本人の不正の証明ではありません。"),
        ("次の一手",
         "疑わしいURLは開かず公式サイトを自分で検索し、"
         "必要ならabuse通報とcheck_site.pyの静的チェックを使ってください。"),
    ])
    # 💡 自己分析レポート
    (args.out / "analysis.html").write_text(
        page("自己分析レポート",
             analysis_body(connection, total_all, generated_at) + main_explanation,
             generated_at, depth=0), encoding="utf-8")
    # 💡 全手法の解説・実取得構造分析
    (args.out / "methods.html").write_text(
        page("全手法の解説と実取得構造分析",
             methods_body(connection, BASE_DIR / "data/structure.json",
                          generated_at) + main_explanation,
             generated_at, depth=0), encoding="utf-8")
    (args.out / "kits.html").write_text(
        page("独自コード分析結果",
             kits_body(BASE_DIR / "data/kits.json") + main_explanation,
             generated_at, depth=0), encoding="utf-8")
    (args.out / "countermeasures.html").write_text(
        page("対策", countermeasures_body() + main_explanation, generated_at, depth=0),
        encoding="utf-8")
    (args.out / "detection-rules.json").write_text(json.dumps(
        {"weights": WEIGHTS,
         "note": "静的構造指標の重み付け。合計60以上で危険、35以上で注意。"},
        ensure_ascii=False, indent=1), encoding="utf-8")
    (args.out / "guide.html").write_text(
        page("ガイド", guide_body() + main_explanation, generated_at, depth=0), encoding="utf-8")
    # 💡 番号一覧ページ
    number_rows = "\n".join(
        f'<tr><td class="mono"><a href="{href}">{number}</a></td>'
        f'<td>{html.escape(title)}</td><td>{count:,}</td></tr>'
        for number, title, href, count in sorted(numbered))
    numbers_body = f"""
<h1>対象番号一覧</h1>
<p class="muted">各対象へ安定した番号を振り、番号ごとに自己分析情報ページを作成しています。
番号は一度振ったら変更・再利用しません（全{len(numbered):,}件）。</p>
<p><input id="number-search" type="search" placeholder="番号・名前で検索（例: BR-0001）"
style="width:100%;padding:.7rem;border-radius:.5rem;border:1px solid var(--border);
background:var(--panel);color:var(--text)"></p>
<div class="table-wrap"><table id="number-table"><thead><tr><th>番号</th>
<th>対象</th><th>URL件数</th></tr></thead><tbody>{number_rows}</tbody></table></div>
<script>
document.getElementById('number-search').addEventListener('input', function () {{
  var query = this.value.toLowerCase();
  document.querySelectorAll('#number-table tbody tr').forEach(function (row) {{
    row.style.display = row.textContent.toLowerCase().includes(query) ? '' : 'none';
  }});
}});
</script>"""
    (detail_dir / "numbers.html").write_text(
        page("対象番号一覧", numbers_body + main_explanation, generated_at, depth=1),
        encoding="utf-8")
    # 💡 詳細ページ一覧
    sections = []
    kind_labels = {"brand": "標的ブランド", "platform": "プラットフォーム",
                   "tld": "TLD", "category": "種類", "pattern": "名前のパターン",
                   "domain": "ドメイン", "source": "情報源", "asn": "ASN",
                   "country": "国", "infra": "インフラ分類",
                   "registrar": "登録事業者", "phone": "電話番号"}
    for kind, links in index_links.items():
        items = "\n".join(
            f'<li><a href="{href}">{html.escape(title)}</a>'
            f'{"（" + format(count, ",") + "件）" if count else ""}</li>'
            for title, href, count in links)
        sections.append(
            f'<div class="card"><h3>{kind_labels.get(kind, kind)}</h3>'
            f"<ul>{items}</ul></div>")
    (detail_dir / "index.html").write_text(
        page("詳細ページ一覧",
             "<h1>詳細ページ一覧</h1><p><a href=\"numbers.html\">対象番号一覧・検索</a></p><div class='grid'>"
             + "\n".join(sections) + "</div>" + main_explanation,
             generated_at, depth=1), encoding="utf-8")
    total_pages = sum(len(links) for links in index_links.values())
    print(f"詳細ページ生成: {total_pages}件 + 自己分析レポート")
    connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
