# 👥 ソーシャルメディア悪用識別子の抽出・集計
"""悪用URL内に現れたソーシャルメディア識別子を集計する。

原則として変更不可の一律ID（Discord Snowflake、Twitter数値ID、
SteamID64、YouTubeチャンネルID等）を優先し、ハンドル・招待コード等の
変更可能な識別子はその旨を明示する。識別子の出現は、そのアカウントの
所有者が不正行為を行ったことの証明ではない（なりすまし・踏み台を含む）。
"""
from __future__ import annotations

import html
import re
import sqlite3
from collections import Counter, defaultdict

from build_site import bar_list
from collect_pages_dev_abuse import defang
from explanations import explanation_html
from collect_phishing_worldwide import category_label

# 📌 識別子パターン（プラットフォーム、種別、変更不可か、正規表現）
PATTERNS = [
    ("Discord", "ユーザーID（Snowflake）", True,
     re.compile(r"discord(?:app)?\.com/users/(\d{17,19})")),
    ("Discord", "Webhook ID", True,
     re.compile(r"discord(?:app)?\.com/api/webhooks/(\d{17,19})")),
    ("Discord", "サーバー/チャンネルID", True,
     re.compile(r"discord(?:app)?\.com/channels/(\d{17,19})")),
    ("Discord", "招待コード（変更可能）", False,
     re.compile(r"discord(?:\.gg|\.com/invite|app\.com/invite)/([A-Za-z0-9-]{2,32})")),
    ("Twitter/X", "ユーザー数値ID", True,
     re.compile(r"(?:twitter\.com|x\.com)/i/user/(\d{1,20})")),
    ("Twitter/X", "ハンドル（変更可能）", False,
     re.compile(r"(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,15})(?:[/?#]|$)")),
    ("Telegram", "チャットID", True,
     re.compile(r"t\.me/c/(\d{5,15})")),
    ("Telegram", "ユーザー名（変更可能）", False,
     re.compile(r"t\.me/([A-Za-z0-9_]{3,32})")),
    ("Instagram", "ユーザー名（変更可能）", False,
     re.compile(r"instagram\.com/([A-Za-z0-9_.]{2,30})")),
    ("Facebook", "ユーザー数値ID", True,
     re.compile(r"facebook\.com/profile\.php\?id=(\d{5,20})")),
    ("YouTube", "チャンネルID", True,
     re.compile(r"youtube\.com/channel/(UC[A-Za-z0-9_-]{20,24})")),
    ("Steam", "SteamID64", True,
     re.compile(r"(7656119\d{10})")),
    ("WhatsApp", "電話番号（伏せ字）", True,
     re.compile(r"wa\.me/\+?(\d{9,15})")),
    ("TikTok", "ハンドル（変更可能）", False,
     re.compile(r"tiktok\.com/@([A-Za-z0-9_.]{2,24})")),
    ("Reddit", "ユーザー名（変更可能）", False,
     re.compile(r"reddit\.com/u(?:ser)?/([A-Za-z0-9_-]{3,21})")),
]
RESERVED_HANDLES = {
    "login", "logout", "home", "search", "explore", "i", "intent", "share",
    "scl", "l", "c", "p", "reel", "stories", "accounts", "folder",
    "joinchat", "addstickers", "proxy", "s", "copyright", "report_abuse",
    "captcha", "msg", "request", "blog", "https", "http", "www", "api",
}
SOCIAL_BRANDS = ("Discord", "Twitter", "Meta", "Instagram", "Facebook",
                 "Telegram", "WhatsApp", "YouTube", "TikTok", "Steam",
                 "Reddit", "Twitch")


def extract_identifiers(connection: sqlite3.Connection):
    """💡 識別子ごとに出現レコードを集める"""
    identifiers: dict[tuple, list] = defaultdict(list)
    for url, category, brand, score, first_seen in connection.execute(
            "SELECT url, category, brand, risk_score, first_seen FROM records"):
        for platform, kind, immutable, pattern in PATTERNS:
            for value in pattern.findall(url):
                if value.lower() in RESERVED_HANDLES:
                    continue
                identifiers[(platform, kind, immutable, value)].append(
                    (url, category, brand, score, first_seen))
    return identifiers


def mask_value(platform: str, value: str) -> str:
    if platform == "WhatsApp" and len(value) > 6:
        return "+" + value[:4] + "…*" + value[-2:]
    return value


def identifier_body(platform, kind, immutable, value, records, number):
    categories = Counter(category_label(r[1]) for r in records)
    brands = Counter(r[2] for r in records if r[2])
    scores = [r[3] for r in records]
    recent = sorted(records, key=lambda r: r[4], reverse=True)[:30]
    rows = "\n".join(
        f'<tr><td class="mono">{html.escape(defang(url))}</td>'
        f'<td>{html.escape(category_label(category))}</td>'
        f'<td>{html.escape(brand)}</td><td>{score}</td><td>{first[:10]}</td></tr>'
        for url, category, brand, score, first in recent)
    return f"""
<h1>[{number}] {html.escape(platform)} {html.escape(kind)}</h1>
<p class="muted">対象番号: <b class="mono">{number}</b> /
識別子: <b class="mono">{html.escape(mask_value(platform, value))}</b> /
{'変更不可の一律ID' if immutable else '変更可能な識別子（注意）'}</p>
<p class="muted">この識別子が悪用URL内に現れた集計です。アカウント所有者本人の
不正行為を証明するものではなく、なりすまし・踏み台・正規リンクの転用を含みます。</p>
<div class="kpis">
<div class="kpi"><div class="kpi-value">{len(records):,}</div>
<div class="kpi-label">出現URL件数</div></div>
<div class="kpi"><div class="kpi-value">{sum(scores) / len(scores):.0f}</div>
<div class="kpi-label">平均リスクスコア</div></div>
<div class="kpi"><div class="kpi-value">{min(r[4] for r in records)[:10]}</div>
<div class="kpi-label">初確認</div></div>
<div class="kpi"><div class="kpi-value">{max(r[4] for r in records)[:10]}</div>
<div class="kpi-label">最終確認</div></div></div>
<div class="card"><h3>自己分析情報</h3><ul>
<li>{html.escape(platform)}の{html.escape(kind)}として{len(records):,}件の悪用URLに現れています。</li>
<li>最多の種類は「{html.escape(categories.most_common(1)[0][0])}」です。</li>
<li>{'変更不可IDのため、改名されても同一対象として追跡できます。' if immutable else '変更可能な識別子のため、改名・再取得で別人が使う可能性があります。'}</li>
</ul></div>
<div class="grid">
<div class="card"><h3>種類別</h3>{bar_list([{"name": n, "count": c} for n, c in categories.most_common()])}</div>
<div class="card"><h3>標的ブランド別</h3>{bar_list([{"name": n, "count": c} for n, c in brands.most_common()])}</div>
</div>
<h2>出現URL（最大30件、defang済み）</h2>
<div class="table-wrap"><table><thead><tr><th>URL</th><th>種類</th><th>標的</th>
<th>スコア</th><th>初確認</th></tr></thead><tbody>{rows}</tbody></table></div>
{explanation_html("social")}"""


def social_body(connection: sqlite3.Connection, identifiers, numbered_links):
    platform_counts: Counter = Counter()
    kind_counts: Counter = Counter()
    for (platform, kind, _immutable, _value), records in identifiers.items():
        platform_counts[platform] += len(records)
        kind_counts[f"{platform} {kind}"] += len(records)
    brand_counts = [
        {"name": brand, "count": count}
        for brand, count in connection.execute(
            "SELECT brand, COUNT(*) c FROM records WHERE brand IN (%s) "
            "GROUP BY brand ORDER BY c DESC" % ",".join("?" * len(SOCIAL_BRANDS)),
            SOCIAL_BRANDS)]
    rows = "\n".join(
        f'<tr><td class="mono"><a href="{href}">{number}</a></td>'
        f'<td>{html.escape(platform)}</td><td>{html.escape(kind)}</td>'
        f'<td class="mono">{html.escape(mask_value(platform, value))}</td>'
        f'<td>{"変更不可" if immutable else "変更可能"}</td><td>{count:,}</td></tr>'
        for number, platform, kind, immutable, value, count, href
        in numbered_links)
    return f"""
<h1>ソーシャルメディア悪用識別子の集計</h1>
<p class="muted">Discord・Twitter/X等の主要ソーシャルメディアについて、悪用URL内に
現れた識別子を集計しています。原則として変更不可の一律IDを使用し、
ハンドル・招待コード等の変更可能な識別子は明示します。
識別子の出現は所有者本人の不正行為の証明ではありません
（なりすまし・踏み台・正規リンク転用を含む）。</p>
<div class="grid">
<div class="card"><h3>プラットフォーム別（識別子出現）</h3>
{bar_list([{"name": n, "count": c} for n, c in platform_counts.most_common()])}</div>
<div class="card"><h3>識別子種別</h3>
{bar_list([{"name": n, "count": c} for n, c in kind_counts.most_common()])}</div>
<div class="card"><h3>標的ブランドとしての出現</h3>{bar_list(brand_counts)}</div>
</div>
<h2>識別子一覧（番号付き、出現順）</h2>
<div class="table-wrap"><table><thead><tr><th>番号</th><th>プラットフォーム</th>
<th>種別</th><th>識別子</th><th>ID区分</th><th>出現</th></tr></thead>
<tbody>{rows}</tbody></table></div>
{explanation_html("social")}"""
