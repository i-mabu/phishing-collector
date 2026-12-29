#!/usr/bin/env python3
# 💡 既存DBの未分類レコードを新しい分類器で再分類する
import sqlite3
import sys
from pathlib import Path

from collect_pages_dev_abuse import classify

BASE = Path(__file__).resolve().parent


def main() -> int:
    for name in ("phishing_worldwide", "pages_dev_abuse"):
        path = BASE / "data" / f"{name}.sqlite3"
        if not path.exists():
            continue
        conn = sqlite3.connect(path)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(records)")}
        title_col = "title" if "title" in cols else "''"
        rows = conn.execute(
            f"SELECT url, {title_col} FROM records"
            " WHERE category IN ('phishing', 'suspected_phishing')").fetchall()
        changed = 0
        for url, title in rows:
            new = classify(url, title or "")
            if new != "phishing":
                conn.execute(
                    "UPDATE records SET category = ? WHERE url = ?",
                    (new, url))
                changed += 1
        conn.commit()
        rest = conn.execute(
            "SELECT count(*) FROM records WHERE category LIKE '%phishing'"
            " AND category NOT LIKE '%impersonation%'").fetchone()[0]
        print(f"{name}: 対象{len(rows)}件 再分類{changed}件 残り未分類{rest}件")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
