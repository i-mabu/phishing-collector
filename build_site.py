#!/usr/bin/env python3
# 🎣 収集DBから外部参考サイト（静的HTML）を生成する
"""蓄積済みのフィッシング収集DBを、分類・ランキング・検索可能リスト付きの
静的サイトへ変換する。URLはすべて defang して出力し、悪用URLへの
リンクは一切作らない。
"""
from __future__ import annotations

import argparse
import html
import json
import re
import unicodedata
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collect_pages_dev_abuse import defang
from collect_phishing_worldwide import category_label
from numbering import Numbering

JST = timezone(timedelta(hours=9))
PATTERN_LABELS = {
    "brand_impersonation": "ブランド名を含む",
    "keyword_lure": "認証誘導語を含む",
    "random_looking": "ランダム文字列風",
    "ordinary_name": "通常の名前風",
    "preview_deployment": "プレビュー配信URL",
    "ip_host": "IPアドレス直指定",
    "punycode": "punycode（国際化ドメイン偽装）",
}
BASE_DIR = Path(__file__).resolve().parent


# 📌 集計クエリ
def counter(connection: sqlite3.Connection, sql: str, limit: int = 20):
    rows = connection.execute(sql, (limit,)).fetchall()
    return [{"name": name or "（不明）", "count": count} for name, count in rows]


def scalar(connection: sqlite3.Connection, sql: str, params=()):
    row = connection.execute(sql, params).fetchone()
    return row[0] if row else 0


def reason_counter(connection: sqlite3.Connection):
    """💡 リスク理由の出現頻度（括弧内の具体名は除いて数える）"""
    counts: Counter = Counter()
    for (reasons,) in connection.execute(
            "SELECT risk_reasons FROM records WHERE risk_reasons <> ''"):
        for reason in reasons.split("、"):
            counts[re.sub(r"（.*?）", "", reason).strip()] += 1
    return [{"name": name, "count": count}
            for name, count in counts.most_common(15)]


# 📌 照会用シャード（ドメインのハッシュで256分割し、必要な分だけ読む）
SHARD_COUNT = 256


def shard_index(domain: str) -> int:
    """FNV-1a 32bit。サイト側JavaScriptと同じ計算にする。"""
    value = 0x811C9DC5
    for byte in domain.encode("utf-8"):
        value ^= byte
        value = (value * 0x01000193) & 0xFFFFFFFF
    return value % SHARD_COUNT


def intel_for(host, domain, ip_intel, domain_intel):
    """💡 照会詳細用のインフラ・メール情報を組み立てる"""
    intel = {}
    domain_row = domain_intel.get(domain)
    ip = host if host in ip_intel else (domain_row[0] if domain_row else "")
    if ip and ip in ip_intel:
        asn, org, country, categories, tor_exit = ip_intel[ip]
        intel.update({
            "ip": ip.replace(".", "[.]"), "asn": asn, "org": org,
            "country": country,
            "infra": "、".join(
                CATEGORY_LABELS_INFRA.get(c, c)
                for c in filter(None, categories.split(","))),
            "tor_exit": bool(tor_exit),
        })
    if domain_row:
        _ip, has_mx, mx_hosts, spf, dmarc = domain_row
        intel["mail"] = {
            "has_mx": bool(has_mx), "mx": mx_hosts.replace(".", "[.]"),
            "spf": bool(spf), "dmarc": bool(dmarc),
        }
    return intel


def write_shards(worldwide_db: Path, out_dir: Path) -> int:
    connection = sqlite3.connect(worldwide_db)
    sightings: dict[str, list] = defaultdict(list)
    for url, source, first, last, count in connection.execute(
            "SELECT url, source, first_seen, last_seen, seen_count FROM sightings"):
        sightings[url].append([source, first[:10], last[:10], count])
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    ip_intel = {}
    domain_intel = {}
    if "ip_intel" in tables:
        ip_intel = {row[0]: row[1:] for row in connection.execute(
            "SELECT ip, asn, org, country, categories, tor_exit FROM ip_intel")}
    if "domain_intel" in tables:
        domain_intel = {row[0]: row[1:] for row in connection.execute(
            "SELECT domain, ip, has_mx, mx_hosts, spf, dmarc "
            "FROM domain_intel")}
    shards: dict[int, list] = defaultdict(list)
    total = 0
    for row in connection.execute(
            "SELECT url, host, domain, category, brand, platform, pattern, "
            "risk_score, risk_reasons, first_seen, last_seen FROM records"):
        url, host, domain, category, brand, platform, pattern, score, \
            reasons, first, last = row
        shards[shard_index(domain)].append({
            "u": defang(url), "h": host, "d": domain,
            "c": category_label(category), "b": brand, "p": platform,
            "pat": pattern, "s": score, "r": reasons,
            "f": first[:10], "l": last[:10],
            "src": sightings.get(url, []),
            "intel": intel_for(host, domain, ip_intel, domain_intel),
        })
        total += 1
    connection.close()
    shard_dir = out_dir / "shards"
    shard_dir.mkdir(parents=True, exist_ok=True)
    for index in range(SHARD_COUNT):
        records = shards.get(index, [])
        (shard_dir / f"shard-{index:03d}.json").write_text(
            json.dumps(records, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8")
    return total


CATEGORY_LABELS_INFRA = {
    "tor_exit": "Tor出口ノード",
    "tor_relay": "Torリレー系事業者",
    "vpn": "VPN事業者",
    "bulletproof": "防弾ホスティングとして報告のある事業者",
    "datacenter": "データセンター/ホスティング",
    "scanner": "スキャナー事業者",
}


def mx_provider_counter(world: sqlite3.Connection):
    """💡 MXホスト名からメール事業者を推定して数える"""
    providers = (
        ("google", "Google Workspace"), ("outlook", "Microsoft 365"),
        ("protection.outlook", "Microsoft 365"), ("hostinger", "Hostinger"),
        ("amazonaws", "Amazon SES/WorkMail"), ("zoho", "Zoho Mail"),
        ("proton", "Proton Mail"), ("yandex", "Yandex"), ("qq.com", "Tencent"),
        ("163.com", "NetEase"), ("mail.ru", "Mail.ru"),
        ("godaddy", "GoDaddy"), ("secureserver", "GoDaddy"),
        ("ovh", "OVH"), ("ionos", "IONOS"), ("1and1", "IONOS"),
    )
    counts: Counter = Counter()
    for (mx_hosts,) in world.execute(
            "SELECT mx_hosts FROM domain_intel WHERE mx_hosts <> ''"):
        lowered = mx_hosts.lower()
        label = next((name for key, name in providers if key in lowered),
                     "その他/自前")
        counts[label] += 1
    return [{"name": name, "count": count}
            for name, count in counts.most_common(15)]


def infra_data(world: sqlite3.Connection, numbering: Numbering) -> dict:
    """💡 ip_intel / domain_intel があればインフラ・メール分析を集計する"""
    tables = {row[0] for row in world.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "ip_intel" not in tables:
        return {}
    category_counts: Counter = Counter()
    for categories, count in world.execute(
            "SELECT categories, COUNT(*) FROM ip_intel GROUP BY categories"):
        for category in filter(None, categories.split(",")):
            category_counts[CATEGORY_LABELS_INFRA.get(category, category)] += count
    data = {
        "ip_total": scalar(world, "SELECT COUNT(*) FROM ip_intel"),
        "by_infra_category": [
            {"name": name, "count": count}
            for name, count in category_counts.most_common()],
        "by_asn": [
            {"name": f"AS{asn} {org}", "count": count}
            for asn, org, count in world.execute(
                "SELECT i.asn, i.org, COUNT(*) c FROM records r "
                "JOIN ip_intel i ON i.ip = r.host WHERE i.asn <> 0 "
                "GROUP BY i.asn, i.org ORDER BY c DESC LIMIT 15")],
        "by_country": counter(
            world,
            "SELECT i.country, COUNT(*) c FROM records r "
            "JOIN ip_intel i ON i.ip = r.host WHERE i.country <> '' "
            "GROUP BY i.country ORDER BY c DESC LIMIT ?"),
        "top_ips": [
            {"number": numbering.assign("ip", ip),
             "ip": ip.replace(".", "[.]"), "count": count, "asn": asn,
             "org": org, "country": country,
             "categories": "、".join(
                 CATEGORY_LABELS_INFRA.get(c, c)
                 for c in filter(None, categories.split(",")))}
            for ip, count, asn, org, country, categories in world.execute(
                "SELECT r.host, COUNT(*) c, i.asn, i.org, i.country, "
                "i.categories FROM records r JOIN ip_intel i ON i.ip = r.host "
                "GROUP BY r.host ORDER BY c DESC LIMIT 20")],
    }
    # 💡 /24集計はPython側で正確に行う
    subnet_counts: Counter = Counter()
    for (host,) in world.execute(
            "SELECT host FROM records WHERE tld = '(IPアドレス)'"):
        parts = host.split(".")
        if len(parts) == 4:
            subnet_counts[".".join(parts[:3])] += 1
    data["top_subnets"] = [
        {"name": f"[{numbering.assign('subnet', subnet)}] "
                 + subnet.replace(".", "[.]") + ".0/24", "count": count}
        for subnet, count in subnet_counts.most_common(15)]
    if "domain_intel" in tables:
        checked = scalar(world, "SELECT COUNT(*) FROM domain_intel")
        if checked:
            data["mail"] = {
                "checked": checked,
                "has_mx": scalar(world,
                                 "SELECT COUNT(*) FROM domain_intel WHERE has_mx=1"),
                "has_spf": scalar(world,
                                  "SELECT COUNT(*) FROM domain_intel WHERE spf<>''"),
                "has_dmarc": scalar(
                    world, "SELECT COUNT(*) FROM domain_intel WHERE dmarc<>''"),
                "resolved": scalar(
                    world, "SELECT COUNT(*) FROM domain_intel WHERE ip<>''"),
                "mx_providers": mx_provider_counter(world),
            }
    return data


def collect_data(worldwide_db: Path, pages_db: Path) -> dict:
    numbering = Numbering(BASE_DIR / "data/numbering.json")
    world = sqlite3.connect(worldwide_db)
    pages = sqlite3.connect(pages_db)
    now = datetime.now(timezone.utc)
    day_ago = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {
        "generated_at": now.astimezone(JST).strftime("%Y-%m-%d %H:%M JST"),
        "kpi": {
            "urls": scalar(world, "SELECT COUNT(*) FROM records"),
            "hosts": scalar(world, "SELECT COUNT(DISTINCT host) FROM records"),
            "domains": scalar(world, "SELECT COUNT(DISTINCT domain) FROM records"),
            "platform_urls": scalar(
                world, "SELECT COUNT(*) FROM records WHERE platform <> ''"),
            "high_risk": scalar(
                world, "SELECT COUNT(*) FROM records WHERE risk_score >= 80"),
            "new_24h": scalar(
                world, "SELECT COUNT(*) FROM records WHERE first_seen >= ?",
                (day_ago,)),
            "pages_dev_urls": scalar(pages, "SELECT COUNT(*) FROM records"),
            "pages_dev_projects": scalar(
                pages, "SELECT COUNT(DISTINCT project) FROM records"),
        },
        "by_category": [
            {"name": category_label(item["name"]), "count": item["count"]}
            for item in counter(
                world,
                "SELECT category, COUNT(*) c FROM records "
                "GROUP BY category ORDER BY c DESC LIMIT ?")],
        "by_score": counter(
            world,
            "SELECT CASE WHEN risk_score >= 80 THEN '80-100（非常に強い兆候）' "
            "WHEN risk_score >= 60 THEN '60-79（強い兆候）' "
            "WHEN risk_score >= 40 THEN '40-59（中程度）' "
            "ELSE '0-39（弱い兆候・疑い）' END, COUNT(*) c FROM records "
            "GROUP BY 1 ORDER BY MIN(risk_score) DESC LIMIT ?"),
        "by_source": counter(
            world,
            "SELECT source, COUNT(*) c FROM sightings "
            "GROUP BY source ORDER BY c DESC LIMIT ?"),
        "by_brand": counter(
            world,
            "SELECT brand, COUNT(*) c FROM records WHERE brand <> '' "
            "GROUP BY brand ORDER BY c DESC LIMIT ?"),
        "by_platform": counter(
            world,
            "SELECT platform, COUNT(*) c FROM records WHERE platform <> '' "
            "GROUP BY platform ORDER BY c DESC LIMIT ?"),
        "by_tld": counter(
            world,
            "SELECT tld, COUNT(*) c FROM records "
            "GROUP BY tld ORDER BY c DESC LIMIT ?"),
        "by_pattern": [
            {"name": PATTERN_LABELS.get(item["name"], item["name"]),
             "count": item["count"]}
            for item in counter(
                world,
                "SELECT pattern, COUNT(*) c FROM records "
                "GROUP BY pattern ORDER BY c DESC LIMIT ?")],
        "top_domains": [
            {"name": defang("https://" + item["name"] + "/").removeprefix("hxxps://").rstrip("/"),
             "count": item["count"]}
            for item in counter(
                world,
                "SELECT domain, COUNT(*) c FROM records "
                "GROUP BY domain ORDER BY c DESC LIMIT ?")],
        "daily": counter(
            world,
            "SELECT substr(first_seen, 1, 10), COUNT(*) c FROM records "
            "GROUP BY 1 ORDER BY 1 DESC LIMIT ?",
            limit=14)[::-1],
        "recent": [
            {"number": numbering.assign("url", url),
             "url": defang(url), "category": category_label(category),
             "brand": brand, "platform": platform, "score": score,
             "first_seen": first_seen[:10]}
            for url, category, brand, platform, score, first_seen in world.execute(
                "SELECT url, category, brand, platform, risk_score, first_seen "
                "FROM records ORDER BY first_seen DESC, risk_score DESC LIMIT 1000")],
        "pages_patterns": [
            {"name": PATTERN_LABELS.get(item["name"], item["name"]),
             "count": item["count"]}
            for item in counter(
                pages,
                "SELECT pattern, COUNT(*) c FROM records "
                "GROUP BY pattern ORDER BY c DESC LIMIT ?")],
        "pages_categories": [
            {"name": category_label(item["name"]), "count": item["count"]}
            for item in counter(
                pages,
                "SELECT category, COUNT(*) c FROM records "
                "GROUP BY category ORDER BY c DESC LIMIT ?")],
        "pages_recent": [
            {"number": numbering.assign("pages_project", project),
             "host": defang("https://" + host + "/").removeprefix("hxxps://").rstrip("/"),
             "project": project, "category": category_label(category),
             "brand": brand, "first_seen": first_seen[:10]}
            for host, project, category, brand, first_seen in pages.execute(
                "SELECT host, project, category, brand, MAX(first_seen) "
                "FROM records GROUP BY project ORDER BY MAX(first_seen) DESC LIMIT 200")],
        "by_reason": reason_counter(world),
        "cross_platform_category": [
            {"name": f"{platform} × {category_label(category)}", "count": count}
            for platform, category, count in world.execute(
                "SELECT platform, category, COUNT(*) c FROM records "
                "WHERE platform <> '' GROUP BY platform, category "
                "ORDER BY c DESC LIMIT 15")],
        "platform_avg_score": [
            {"name": platform, "count": round(avg)}
            for platform, avg in world.execute(
                "SELECT platform, AVG(risk_score) a FROM records "
                "WHERE platform <> '' GROUP BY platform "
                "HAVING COUNT(*) >= 50 ORDER BY a DESC LIMIT 15")],
        "infra": infra_data(world, numbering),
        "runs": [
            {"source": source, "finished_at": finished_at, "fetched": fetched,
             "matched": matched, "error": error or ""}
            for source, finished_at, fetched, matched, error in world.execute(
                "SELECT source, finished_at, fetched, matched, error FROM runs "
                "WHERE id IN (SELECT MAX(id) FROM runs GROUP BY source) "
                "ORDER BY source")],
    }
    numbering.save()
    world.close()
    pages.close()
    return data


# 📌 HTML描画
def slugify(name: str) -> str:
    """💡 詳細ページ用のURLスラッグを作る"""
    normalized = unicodedata.normalize("NFKD", str(name)).lower()
    slug = re.sub(r"[^a-z0-9]+", "-", normalized).strip("-")
    return slug or "item"


def bar_list(items, total=None, link_prefix=""):
    if not items:
        return '<p class="empty">データがまだありません。</p>'
    maximum = max(item["count"] for item in items) or 1
    rows = []
    for item in items:
        width = max(2, round(item["count"] / maximum * 100))
        share = f' <span class="share">{item["count"] / total * 100:.1f}%</span>' if total else ""
        rows.append(
            f'<div class="bar-row"><span class="bar-name">{html.escape(str(item["name"]))}</span>'
            f'<span class="bar-track"><span class="bar-fill" style="width:{width}%"></span></span>'
            f'<span class="bar-count">{item["count"]:,}{share}</span></div>')
    return "\n".join(rows)


def kpi_cards(kpi):
    cards = [
        ("収集URL", kpi["urls"]), ("登録ドメイン", kpi["domains"]),
        ("ホスト", kpi["hosts"]), ("共有基盤上", kpi["platform_urls"]),
        ("高リスク（80+）", kpi["high_risk"]), ("24時間新規※", kpi["new_24h"]),
        ("pages.dev URL", kpi["pages_dev_urls"]),
        ("pages.dev プロジェクト", kpi["pages_dev_projects"]),
    ]
    return "\n".join(
        f'<div class="kpi"><div class="kpi-value">{value:,}</div>'
        f'<div class="kpi-label">{label}</div></div>' for label, value in cards)


TEMPLATE = """<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>🎣 Phishing Collector — 世界のフィッシング自動収集・分類リスト</title>
<meta name="description" content="公開フィードから世界中のフィッシングとpages.dev悪用を毎時自動収集し、分類・ランキング・検索可能リストとして公開する参考サイト。URLはdefang済み。">
<style>
:root{--bg:#0b1226;--panel:#121c38;--panel2:#0f1830;--text:#e8edf7;--muted:#9fb0cc;
--accent:#38bdf8;--danger:#f87171;--amber:#fbbf24;--ok:#34d399;--border:#24335c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font-family:"Hiragino Kaku Gothic ProN","Noto Sans JP",system-ui,sans-serif;line-height:1.65}
a{color:var(--accent)}header{position:sticky;top:0;background:rgba(11,18,38,.94);
border-bottom:1px solid var(--border);z-index:10}
.nav{max-width:1180px;margin:auto;padding:.6rem 1rem;display:flex;gap:1rem;flex-wrap:wrap;align-items:center}
.nav b{font-size:1.05rem}.nav a{color:var(--muted);text-decoration:none;font-size:.9rem}
.nav a:hover{color:var(--accent)}main{max-width:1180px;margin:auto;padding:1rem}
.hero{padding:2rem 0 1rem}.hero h1{margin:.2rem 0;font-size:clamp(1.5rem,4vw,2.4rem)}
.hero p{color:var(--muted);max-width:52rem}
.warn{background:#3a1620;border:1px solid #7f1d2d;border-radius:.6rem;padding:.8rem 1rem;margin:1rem 0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem;margin:1rem 0}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:.7rem;padding:1rem}
.kpi-value{font-size:1.6rem;font-weight:700;color:var(--accent)}
.kpi-label{color:var(--muted);font-size:.85rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem}
section{margin:2rem 0}h2{border-left:4px solid var(--accent);padding-left:.6rem}
.card{background:var(--panel);border:1px solid var(--border);border-radius:.7rem;padding:1rem}
.card h3{margin-top:0}
.bar-row{display:grid;grid-template-columns:minmax(110px,1.2fr) 2fr auto;gap:.6rem;align-items:center;margin:.35rem 0;font-size:.9rem}
.bar-name{overflow-wrap:anywhere}.bar-track{background:var(--panel2);border-radius:99px;height:.65rem;overflow:hidden}
.bar-fill{display:block;height:100%;background:linear-gradient(90deg,var(--accent),#818cf8)}
.bar-count{font-variant-numeric:tabular-nums;white-space:nowrap}.share{color:var(--muted);font-size:.8rem}
.controls{display:flex;gap:.6rem;flex-wrap:wrap;margin:.8rem 0}
.controls input,.controls select{background:var(--panel2);color:var(--text);
border:1px solid var(--border);border-radius:.5rem;padding:.55rem .7rem;font-size:.95rem}
.controls input{flex:1;min-width:200px}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:.7rem}
table{border-collapse:collapse;width:100%;font-size:.88rem;background:var(--panel)}
th,td{padding:.5rem .6rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{background:var(--panel2);color:var(--muted);white-space:nowrap}
.mono{font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.badge{display:inline-block;border-radius:99px;padding:.05rem .55rem;font-weight:700;font-size:.8rem}
.b-high{background:#7f1d2d;color:#fecaca}.b-mid{background:#713f12;color:#fde68a}
.b-low{background:#164e63;color:#a5f3fc}
.controls button{background:var(--accent);color:#06202f;border:0;border-radius:.5rem;
padding:.55rem 1.2rem;font-weight:700;cursor:pointer;font-size:.95rem}
.verdict{border-radius:.6rem;padding:1rem;margin-top:1rem;border:1px solid var(--border)}
.verdict-danger{background:#3a1620;border-color:#7f1d2d}
.verdict-warn{background:#3a2c10;border-color:#92400e}
.verdict-none{background:#12352a;border-color:#065f46}
.verdict h3{margin:.2rem 0}.gauge{background:var(--panel2);border-radius:99px;height:.8rem;overflow:hidden}
.gauge-fill{height:100%;background:linear-gradient(90deg,var(--amber),var(--danger))}
.detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.8rem;margin:.8rem 0}
.empty,.muted{color:var(--muted)}footer{border-top:1px solid var(--border);color:var(--muted);
padding:1.5rem 1rem;max-width:1180px;margin:auto;font-size:.9rem}
@media(max-width:640px){.bar-row{grid-template-columns:minmax(90px,1fr) 1.4fr auto}}
/* ui-v2 */
:root{{--accent:#38bdf8;--accent2:#818cf8}}
body{{background:radial-gradient(1200px 600px at 80% -10%,#1e3a5f 0,transparent 60%),radial-gradient(900px 500px at -10% 20%,#312e5f 0,transparent 55%),#0b1220}}
header{{position:sticky;top:0;z-index:50;backdrop-filter:blur(12px);background:rgba(11,18,32,.82)}}
nav a{{padding:6px 10px;border-radius:999px;transition:.15s}}
nav a:hover{{background:rgba(56,189,248,.16);color:#e0f2fe}}
section,.card,.kpi{{border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.35)}}
.kpi{{transition:transform .15s,border-color .15s}}
.kpi:hover{{transform:translateY(-3px);border-color:var(--accent)}}
h1{{background:linear-gradient(90deg,#e0f2fe,#38bdf8,#818cf8);-webkit-background-clip:text;background-clip:text;color:transparent}}
h2{{border-left:4px solid var(--accent);padding-left:10px}}
table{{border-radius:12px;overflow:hidden}}
tbody tr{{transition:background .12s}}
tbody tr:hover{{background:rgba(56,189,248,.08)}}
input,select,button{{border-radius:10px}}
button{{background:linear-gradient(90deg,#0284c7,#6366f1);border:0;color:#fff;font-weight:700;cursor:pointer}}
button:hover{{filter:brightness(1.15)}}
a{{color:#7dd3fc}}
@media(max-width:640px){{.kpi{{padding:12px}}h1{{font-size:1.6rem}}table{{font-size:.82rem}}}}
@media(max-width:640px){{header nav{{display:flex;flex-wrap:nowrap;overflow-x:auto;white-space:nowrap}}header nav a{{flex:0 0 auto}}}}
</style>
</head>
<body>
<header><nav class="nav"><b>🎣 Phishing Collector</b>
<a href="#lookup">照会</a><a href="#overview">概要</a><a href="countermeasures.html">対策</a><a href="#classification">分類</a>
<a href="#analysis">詳細分析</a><a href="#rankings">ランキング</a>
<a href="#list">リスト</a><a href="#infra">インフラ・メール</a><a href="detail/index.html">詳細ページ一覧</a>
<a href="analysis.html">自己分析レポート</a><a href="methods.html">全手法の解説・構造分析</a><a href="guide.html">ガイド</a><a href="social.html">ソーシャル悪用集計</a><a href="kits.html">独自コード分析</a>
<a href="#pagesdev">pages.dev</a><a href="#method">手法・出典</a>
<a href="https://github.com/i-mabu/phishing-collector">GitHub</a></nav></header>
<main>
<div class="hero">
<h1>世界のフィッシング自動収集・分類リスト</h1>
<p>公開脅威インテリジェンスフィードから、世界中の全ドメインを対象にフィッシング
（とその可能性）を<b>毎時自動収集</b>し、種類・標的ブランド・共有プラットフォーム・
TLDなどで分類して公開する参考サイトです。最終更新: <b>__GENERATED_AT__</b></p>
<div class="warn">⚠️ 掲載URLはすべて <b>defang済み</b>（<span class="mono">hxxps://bad[.]example[.]com/</span> 形式）です。
元のURLへアクセスしないでください。フィード掲載は「情報源が悪用と判定した」ことを意味し、
正規サイトの乗っ取りか攻撃者の新規作成かは判別できません。</div>
</div>

<section id="lookup"><h2>URL・ドメイン照会</h2>
<div class="card">
<p>調べたいURLまたはドメインを入力してください。収集データベース（全件）から、
判定・種類・リスクスコアとその根拠・情報源の証拠・同一ドメインの関連URLを表示します。
入力したURLへはアクセスしません。</p>
<div class="controls">
<input id="lookup-input" type="text" placeholder="例: example.com / https://login.example.pages.dev/"
 aria-label="照会するURLまたはドメイン">
<button id="lookup-button" type="button">照会する</button>
</div>
<div id="lookup-result" aria-live="polite"></div>
</div></section>

<section id="overview"><h2>概要</h2><div class="kpis">__KPIS__</div>
<p class="muted">※「24時間新規」は初確認日基準で、一括取り込み分を含みます。収集開始直後は既存フィードの
全件取り込み分を含むため大きく表示されます。google.com 等の共有サービス配下の悪用は、
登録ドメイン単位ではそのドメイン名で集計されます（照会ではホスト単位で区別します）。</p>
<div class="grid">
<div class="card"><h3>日別・初確認件数（直近14日）</h3>__DAILY__
<p class="muted">初回収集日は既存フィードの全件取り込みのため突出します。</p></div>
<div class="card"><h3>情報源別（延べ）</h3>__BY_SOURCE__</div>
</div></section>

<section id="classification"><h2>分類</h2><div class="grid">
<div class="card"><h3>悪用の種類別</h3>__BY_CATEGORY__</div>
<div class="card"><h3>リスクスコア帯別</h3>__BY_SCORE__
<p class="muted">スコアは情報源の判定にブランド名・認証誘導語・共有プラットフォーム等の
兆候を加点したもので、兆候の強さであって有罪判定ではありません。</p></div>
<div class="card"><h3>名前のパターン別</h3>__BY_PATTERN__</div>
</div></section>

<section id="analysis"><h2>詳細分析</h2><div class="grid">
<div class="card"><h3>リスク理由の出現頻度</h3>__BY_REASON__</div>
<div class="card"><h3>プラットフォーム × 種類（上位）</h3>__CROSS__</div>
<div class="card"><h3>プラットフォーム別・平均リスクスコア</h3>__PLATFORM_AVG__
<p class="muted">50件以上あるプラットフォームのみ。スコアは兆候の強さです。</p></div>
</div></section>

<section id="rankings"><h2>ランキング</h2><div class="grid">
<div class="card"><h3>標的ブランド別（推定）</h3>__BY_BRAND__</div>
<div class="card"><h3>共有プラットフォーム別</h3>__BY_PLATFORM__</div>
<div class="card"><h3>TLD別</h3>__BY_TLD__</div>
<div class="card"><h3>URL数の多い登録ドメイン</h3>__TOP_DOMAINS__</div>
</div></section>

<section id="list"><h2>リスト（新しい順・最大1,000件）</h2>
<div class="controls">
<input id="q" type="search" placeholder="URL・ブランド・プラットフォームで検索" aria-label="検索">
<select id="cat" aria-label="種類で絞り込み"><option value="">種類: すべて</option></select>
<select id="minscore" aria-label="最低スコア">
<option value="0">スコア: すべて</option><option value="60">60以上</option>
<option value="80">80以上</option></select>
</div>
<p class="muted" id="count"></p>
<div class="table-wrap"><table><thead><tr>
<th>番号</th><th>URL（defang済み）</th><th>種類</th><th>標的</th><th>プラットフォーム</th>
<th>スコア</th><th>初確認</th></tr></thead><tbody id="rows"></tbody></table></div>
<p class="muted">機械可読データ: <a href="data.json">data.json</a>（集計と本リスト）</p>
</section>

<section id="infra"><h2>インフラ・メール分析</h2>
<p class="muted">IP直指定ホストと、DNS解決できたドメインについて、ASN・事業者・国・
Tor出口ノード・VPN・防弾ホスティングとして報告のある事業者・データセンターを分類しています。
分類は外部リストと事業者名に基づく推定で、断定ではありません。</p>
__INFRA__
</section>

<section id="pagesdev"><h2>pages.dev 悪用</h2>
<p class="muted">Cloudflare Pages の <span class="mono">*.pages.dev</span> 上の悪用事例だけを切り出した集計です。</p>
<div class="grid">
<div class="card"><h3>種類別</h3>__PAGES_CATEGORIES__</div>
<div class="card"><h3>サブドメイン名のパターン別</h3>__PAGES_PATTERNS__</div>
</div>
<h3>最近確認されたプロジェクト（最大200件）</h3>
<div class="table-wrap"><table><thead><tr><th>番号</th><th>ホスト（defang済み）</th><th>種類</th>
<th>標的</th><th>初確認</th></tr></thead><tbody>__PAGES_RECENT__</tbody></table></div>
</section>

<section id="explain"><h2>丁寧な解説</h2><div class="card">
<h3>このサイトの読み方</h3><p>まず照会で気になるURL・ドメインを調べ、次に概要と分類で全体像を把握し、詳細分析・ランキングから対象ごとの詳細ページや番号ページへ進むのがおすすめです。各ページ末尾にも読み方・数値の意味・注意点・次の一手を丁寧に解説しています。</p>
<h3>数値の意味</h3><p>件数はフィード掲載のユニークURL数で被害件数ではありません。リスクスコアは兆候の強さで、80以上は強い兆候です。初確認日は当サイトが初めて見た日です。</p>
<h3>注意点</h3><p>掲載は情報源の判定で、乗っ取りか新規作成かは判別できません。分類・推定は誤りを含み、掲載が無いことは安全の保証ではありません。URLはすべてdefang済みです。</p>
<h3>次の一手</h3><p>疑わしいURLは開かず公式サイトを自分で検索し、必要ならabuse通報とcheck_site.pyの静的チェックを使ってください。</p>
</div></section>
<section id="method"><h2>手法・出典</h2>
<div class="card">
<p>収集スクリプトは悪用URL自体へ一切アクセスせず、公開フィードと証明書ログの
ドメイン名だけを読みます。毎時収集してSQLiteへ蓄積・重複排除し、このページを再生成します。
PhishTankは回数制限のため1日1回だけ取得します。</p>
__RUNS__
<ul>
<li>OpenPhish（community feed。個人・研究用途向け、商用利用は要契約）</li>
<li>Phishing.Database（ACTIVEリンク一覧）</li>
<li>urlscan.io（phishingタグ付き・疑わしい証明書由来の公開スキャン）</li>
<li>PhishTank（検証済みフィッシング、標的ブランド付き）</li>
<li>任意: CertStream（証明書透明性ログからの早期検知）、URLhaus、PhishStats</li>
<li>インフラ付与: iptoasn.com（IP→ASN・国、PDDL）、Tor Project 一括出口リスト、
bountyyfi/bad-asn-list（VPN・ホスティングASN、MIT）、Cloudflare DoH（A/MX/SPF/DMARC照会）</li>
</ul>
<p>疑わしいサイトを見つけたら、アクセスせずに
<a href="https://safebrowsing.google.com/safebrowsing/report_phish/">Google Safe Browsing</a> や
各プラットフォームのabuse窓口へ報告してください。</p>
</div></section>
</main>
<footer>🎣 Phishing Collector — データは各フィード提供元の規約に従います。
スコアと分類は自動推定で、誤検出を含みます。生成: __GENERATED_AT__</footer>
<script>
const DATA = __DATA_JSON__;
const rowsEl = document.getElementById('rows');
const countEl = document.getElementById('count');
const catEl = document.getElementById('cat');
[...new Set(DATA.recent.map(r => r.category))].sort().forEach(c => {
  const o = document.createElement('option'); o.value = c; o.textContent = c; catEl.appendChild(o);
});
function badge(score){
  const cls = score >= 80 ? 'b-high' : score >= 60 ? 'b-mid' : 'b-low';
  return '<span class="badge ' + cls + '">' + score + '</span>';
}
function esc(s){ const d = document.createElement('div'); d.textContent = s ?? ''; return d.innerHTML; }
function render(){
  const q = document.getElementById('q').value.toLowerCase();
  const cat = catEl.value;
  const min = Number(document.getElementById('minscore').value);
  const filtered = DATA.recent.filter(r =>
    r.score >= min && (!cat || r.category === cat) &&
    (!q || (r.url + ' ' + r.brand + ' ' + r.platform).toLowerCase().includes(q)));
  countEl.textContent = filtered.length.toLocaleString() + ' 件を表示中';
  rowsEl.innerHTML = filtered.slice(0, 300).map(r =>
    '<tr><td class="mono"><a href="detail/no/' + esc(r.number) + '.html">' + esc(r.number) +
    '</a></td><td class="mono">' + esc(r.url) + '</td><td>' + esc(r.category) + '</td><td>' +
    esc(r.brand) + '</td><td>' + esc(r.platform) + '</td><td>' + badge(r.score) +
    '</td><td>' + esc(r.first_seen) + '</td></tr>').join('') ||
    '<tr><td colspan="7" class="empty">条件に合う項目がありません。</td></tr>';
}
['q','cat','minscore'].forEach(id => document.getElementById(id).addEventListener('input', render));
render();

// 📌 URL・ドメイン照会（Safe Browsing風ステータス＋詳細分析）
const PLATFORM_SUFFIXES = ['pages.dev','workers.dev','r2.dev','vercel.app','netlify.app',
'github.io','gitlab.io','web.app','firebaseapp.com','blogspot.com','weebly.com','webflow.io',
'azurewebsites.net','s3.amazonaws.com','storage.googleapis.com','surge.sh','glitch.me',
'replit.dev','deno.dev','fly.dev','herokuapp.com','onrender.com','hf.space','appspot.com',
'000webhostapp.com','square.site','gitbook.io','wixsite.com','ngrok.io','ngrok-free.app'];
const SECOND_LEVEL = new Set(['co','com','org','net','ac','gov','edu','ne','or','go','lg','ed','gr','mil','sch','k12']);
function registrableDomain(host){
  host = host.toLowerCase().replace(/\\.$/, '');
  if (/^[0-9.]+$/.test(host)) return host;
  for (const suffix of PLATFORM_SUFFIXES){
    if (host === suffix) return host;
    if (host.endsWith('.' + suffix)){
      const rest = host.slice(0, -(suffix.length + 1)).split('.');
      return rest[rest.length - 1] + '.' + suffix;
    }
  }
  const parts = host.split('.');
  if (parts.length >= 3 && parts[parts.length - 1].length === 2 &&
      SECOND_LEVEL.has(parts[parts.length - 2])){
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}
function shardIndex(domain){
  let value = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(domain)){
    value ^= byte;
    value = Math.imul(value, 0x01000193) >>> 0;
  }
  return value % 256;
}
function parseHost(input){
  let text = input.trim().replace(/\\[\\.\\]/g, '.').replace(/^hxxps?:/i, 'https:');
  if (!text) return '';
  try { return new URL(text.includes('://') ? text : 'https://' + text).hostname; }
  catch { return ''; }
}
async function lookup(){
  const resultEl = document.getElementById('lookup-result');
  const host = parseHost(document.getElementById('lookup-input').value);
  if (!host){
    resultEl.innerHTML = '<div class="verdict verdict-warn"><h3>入力を確認してください</h3>' +
      '<p>URLまたはドメインとして読み取れませんでした。</p></div>';
    return;
  }
  const domain = registrableDomain(host);
  resultEl.innerHTML = '<p class="muted">照会中…</p>';
  let records;
  try {
    const response = await fetch('shards/shard-' + String(shardIndex(domain)).padStart(3, '0') + '.json');
    records = await response.json();
  } catch {
    resultEl.innerHTML = '<div class="verdict verdict-warn"><h3>照会できませんでした</h3>' +
      '<p>検索インデックスの読み込みに失敗しました。時間をおいて再度お試しください。</p></div>';
    return;
  }
  const matches = records.filter(r => r.d === domain);
  const defangedDomain = domain.replace(/\\./g, '[.]');
  if (!matches.length){
    resultEl.innerHTML = '<div class="verdict verdict-none"><h3>未収録</h3>' +
      '<p><span class="mono">' + esc(defangedDomain) + '</span> は、このデータベースに収録されていません。' +
      'ただし、これは安全であることの保証ではありません。疑わしい場合はアクセスせず、' +
      'Google Safe Browsing等でも確認してください。</p></div>';
    return;
  }
  const exact = matches.filter(r => r.h === host);
  const shown = (exact.length ? exact : matches).slice()
    .sort((a, b) => b.s - a.s || b.f.localeCompare(a.f));
  const top = shown[0];
  const maxScore = Math.max(...matches.map(r => r.s));
  const categories = [...new Set(matches.map(r => r.c))];
  const brands = [...new Set(matches.map(r => r.b).filter(Boolean))];
  const sources = [...new Set(matches.flatMap(r => r.src.map(s => s[0])))];
  const firstSeen = matches.map(r => r.f).sort()[0];
  const lastSeen = matches.map(r => r.l).sort().slice(-1)[0];
  const verdictClass = exact.length && maxScore >= 80 ? 'verdict-danger' : 'verdict-warn';
  const verdictTitle = !exact.length
    ? '⚠️ 同一登録ドメイン配下で悪用が確認されています（入力ホスト自体は未収録）'
    : maxScore >= 80 ? '⚠️ 悪用が確認されています' : '⚠️ フィッシングの疑いがあります';
  const evidence = shown.slice(0, 20).map(r =>
    '<tr><td class="mono">' + esc(r.u) + '</td><td>' + esc(r.c) + '</td><td>' + badge(r.s) +
    '</td><td>' + esc(r.src.map(s => s[0] + '（' + s[1] + '〜' + s[2] + '、' + s[3] + '回）').join('、')) +
    '</td></tr>').join('');
  resultEl.innerHTML =
    '<div class="verdict ' + verdictClass + '"><h3>' + verdictTitle + '</h3>' +
    '<p><span class="mono">' + esc(defangedDomain) + '</span> について ' +
    matches.length.toLocaleString() + ' 件のURLが収録されています' +
    (exact.length ? '（うちホスト一致 ' + exact.length.toLocaleString() + ' 件）' : '') + '。</p>' +
    '<div class="detail-grid">' +
    '<div><b>最大リスクスコア: ' + maxScore + ' / 100</b>' +
    '<div class="gauge"><div class="gauge-fill" style="width:' + maxScore + '%"></div></div></div>' +
    '<div><b>種類</b><br>' + esc(categories.join('、')) + '</div>' +
    '<div><b>標的ブランド（推定）</b><br>' + esc(brands.join('、') || '不明') + '</div>' +
    '<div><b>プラットフォーム</b><br>' + esc(top.p || '独自ドメイン等') + '</div>' +
    '<div><b>初確認 / 最終確認</b><br>' + esc(firstSeen) + ' / ' + esc(lastSeen) + '</div>' +
    '<div><b>情報源</b><br>' + esc(sources.join('、')) + '</div>' +
    (top.intel && top.intel.ip
      ? '<div><b>IP / ASN</b><br><span class="mono">' + esc(top.intel.ip) + '</span>' +
        (top.intel.asn ? ' AS' + top.intel.asn + ' ' + esc(top.intel.org) : '') +
        (top.intel.country ? '（' + esc(top.intel.country) + '）' : '') + '</div>' +
        '<div><b>インフラ分類</b><br>' +
        esc(top.intel.infra || '特記なし') + '</div>'
      : '') +
    (top.intel && top.intel.mail
      ? '<div><b>メール認証</b><br>MX: ' + (top.intel.mail.has_mx ? 'あり' : 'なし') +
        ' / SPF: ' + (top.intel.mail.spf ? 'あり' : 'なし') +
        ' / DMARC: ' + (top.intel.mail.dmarc ? 'あり' : 'なし') +
        (top.intel.mail.mx ? '<br><span class="mono">' + esc(top.intel.mail.mx) + '</span>' : '') +
        '</div>'
      : '') +
    '</div>' +
    '<p><b>判定の根拠（代表例）:</b> ' + esc(top.r || '情報源の掲載判定') + '</p>' +
    (matches.length > 1000
      ? '<p class="muted">件数が多い場合、共有サービスやリダイレクト経由の悪用を含みます。' +
        '証拠URLのホストとパスを確認してください。</p>' : '') +
    '<p>このドメインへアクセスしたり、認証情報やウォレットを接続したりしないでください。' +
    '心当たりがある場合は、公式サイトを自分で検索して開き直してください。</p>' +
    '<h4>証拠・関連URL（defang済み、最大20件）</h4>' +
    '<div class="table-wrap"><table><thead><tr><th>URL</th><th>種類</th><th>スコア</th>' +
    '<th>情報源（初確認〜最終確認、確認回数）</th></tr></thead><tbody>' + evidence +
    '</tbody></table></div></div>';
}
document.getElementById('lookup-button').addEventListener('click', lookup);
document.getElementById('lookup-input').addEventListener('keydown', event => {
  if (event.key === 'Enter') lookup();
});
</script>
</body>
</html>
"""


def render_infra(infra: dict) -> str:
    if not infra:
        return '<p class="empty">インフラ情報はまだ付与されていません。</p>'
    top_ips = "\n".join(
        f'<tr><td class="mono">{html.escape(item["ip"])}</td>'
        f'<td>{item["count"]:,}</td><td>AS{item["asn"]} '
        f'{html.escape(item["org"])}</td><td>{html.escape(item["country"])}</td>'
        f'<td>{html.escape(item["categories"])}</td></tr>'
        for item in infra.get("top_ips", []))
    mail = infra.get("mail") or {}
    mail_html = ""
    if mail:
        checked = mail["checked"] or 1
        mail_html = f"""
<div class="card"><h3>メール認証（調査{mail['checked']:,}ドメイン）</h3>
{bar_list([
    {"name": "MXあり（メール受信設定）", "count": mail["has_mx"]},
    {"name": "SPFあり", "count": mail["has_spf"]},
    {"name": "DMARCあり", "count": mail["has_dmarc"]},
    {"name": "Aレコード解決", "count": mail["resolved"]},
], checked)}
<p class="muted">ブランドなりすましドメインにMX/SPF/DMARCがそろう場合、
なりすましメールの送信基盤として使われる疑いが強まります。</p>
<h4>MXホスト別</h4>{bar_list(mail.get("mx_providers", []))}</div>"""
    return f"""
<div class="grid">
<div class="card"><h3>インフラ分類（IP {infra.get('ip_total', 0):,}件）</h3>
{bar_list(infra.get("by_infra_category", []))}</div>
<div class="card"><h3>ASN別（IP直指定URL数）</h3>{bar_list(infra.get("by_asn", []))}</div>
<div class="card"><h3>国別（IP直指定URL数）</h3>{bar_list(infra.get("by_country", []))}</div>
<div class="card"><h3>/24サブネット別（IP直指定URL数）</h3>
{bar_list(infra.get("top_subnets", []))}</div>
{mail_html}
</div>
<h3>不正IPリスト（URL数の多い順、defang済み）</h3>
<div class="table-wrap"><table><thead><tr><th>番号</th><th>IP</th><th>URL数</th><th>ASN・事業者</th>
<th>国</th><th>分類</th></tr></thead><tbody>{top_ips}</tbody></table></div>"""


def render(data: dict) -> str:
    total = data["kpi"]["urls"]
    pages_recent = "\n".join(
        f'<tr><td class="mono">{html.escape(item["host"])}</td>'
        f'<td>{html.escape(item["category"])}</td>'
        f'<td>{html.escape(item["brand"])}</td>'
        f'<td>{html.escape(item["first_seen"])}</td></tr>'
        for item in data["pages_recent"]) or \
        '<tr><td colspan="5" class="empty">データがまだありません。</td></tr>'
    def jst(iso):
        # 💡 UTCのISO文字列を日本時間表示へ変換する
        try:
            dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
            return dt.astimezone(JST).strftime("%Y-%m-%d %H:%M JST")
        except Exception:
            return iso or "-"
    runs = "\n".join(
        f'<li>{html.escape(run["source"])}: 最終取得 {html.escape(jst(run["finished_at"]))}、'
        f'取得{run["fetched"]:,}件・採用{run["matched"]:,}件'
        f'{"、エラー: " + html.escape(run["error"]) if run["error"] else ""}</li>'
        for run in data["runs"])
    replacements = {
        "__GENERATED_AT__": data["generated_at"],
        "__KPIS__": kpi_cards(data["kpi"]),
        "__DAILY__": bar_list(data["daily"]),
        "__BY_SOURCE__": bar_list(data["by_source"]),
        "__BY_CATEGORY__": bar_list(data["by_category"], total),
        "__BY_SCORE__": bar_list(data["by_score"], total),
        "__BY_PATTERN__": bar_list(data["by_pattern"], total),
        "__BY_REASON__": bar_list(data["by_reason"]),
        "__CROSS__": bar_list(data["cross_platform_category"]),
        "__PLATFORM_AVG__": bar_list(data["platform_avg_score"]),
        "__BY_BRAND__": bar_list(data["by_brand"], link_prefix="detail/brand/"),
        "__BY_PLATFORM__": bar_list(data["by_platform"], link_prefix="detail/platform/"),
        "__BY_TLD__": bar_list(data["by_tld"], link_prefix="detail/tld/"),
        "__TOP_DOMAINS__": bar_list(data["top_domains"]),
        "__PAGES_CATEGORIES__": bar_list(data["pages_categories"],
                                         data["kpi"]["pages_dev_urls"]),
        "__PAGES_PATTERNS__": bar_list(data["pages_patterns"],
                                       data["kpi"]["pages_dev_urls"]),
        "__INFRA__": render_infra(data.get("infra") or {}),
        "__PAGES_RECENT__": pages_recent,
        "__RUNS__": f"<ul>{runs}</ul>" if runs else "",
        "__DATA_JSON__": json.dumps(
            {"recent": data["recent"]}, ensure_ascii=False).replace("</", "<\\/"),
    }
    page = TEMPLATE
    for key, value in replacements.items():
        page = page.replace(key, value)
    return page


def main() -> int:
    parser = argparse.ArgumentParser(description="参考サイトを生成する")
    parser.add_argument("--worldwide-db", type=Path,
                        default=BASE_DIR / "data/phishing_worldwide.sqlite3")
    parser.add_argument("--pages-db", type=Path,
                        default=BASE_DIR / "data/pages_dev_abuse.sqlite3")
    parser.add_argument("--out", type=Path, default=BASE_DIR / "site_dist")
    args = parser.parse_args()
    data = collect_data(args.worldwide_db, args.pages_db)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "index.html").write_text(render(data), encoding="utf-8")
    (args.out / "data.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    shard_total = write_shards(args.worldwide_db, args.out)
    print(f"照会インデックス: {SHARD_COUNT}シャード・{shard_total:,}件")
    print(f"生成: {args.out}/index.html（URL {data['kpi']['urls']:,}件、"
          f"pages.dev {data['kpi']['pages_dev_urls']:,}件、{data['generated_at']}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
