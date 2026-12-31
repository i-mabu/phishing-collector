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
from build_site_template import TEMPLATE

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
