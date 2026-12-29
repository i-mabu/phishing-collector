# 🔢 対象・リスト項目への安定ナンバリング（永続レジストリ）
from __future__ import annotations

import json
from pathlib import Path

NUMBER_PREFIXES = {
    "brand": "BR", "platform": "PL", "tld": "TLD", "category": "CAT",
    "pattern": "PAT", "domain": "DOM", "source": "SRC", "asn": "ASN",
    "country": "CTY", "infra": "INF", "registrar": "REG", "phone": "PH",
    "social": "SOC", "url": "URL", "ip": "IP", "pages_project": "PD",
    "telephone": "TEL", "subnet": "NET",
}


class Numbering:
    """💡 一度振った番号は変更・再利用しない"""

    def __init__(self, path: Path):
        self.path = path
        self.entries: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            self.entries = data.get("entries", {})
            self.counters = data.get("counters", {})

    def assign(self, kind: str, name: str) -> str:
        key = f"{kind}:{name}"
        if key not in self.entries:
            prefix = NUMBER_PREFIXES.get(kind, "PC")
            self.counters[prefix] = self.counters.get(prefix, 0) + 1
            self.entries[key] = f"{prefix}-{self.counters[prefix]:04d}"
        return self.entries[key]

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(
            {"entries": self.entries, "counters": self.counters},
            ensure_ascii=False, indent=1), encoding="utf-8")
