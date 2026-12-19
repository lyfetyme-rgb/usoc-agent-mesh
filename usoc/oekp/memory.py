"""Cross-model project memory backed by the evidence ledger."""
from __future__ import annotations

import re


class ProjectMemory:
    def __init__(self, ledger):
        self.ledger = ledger

    def add(self, author: str, note: str, tags=()):
        return self.ledger.append("memory", {"author": author, "note": note, "tags": list(tags)})

    def _notes(self):
        return [r["data"] for r in self.ledger.records() if r["kind"] == "memory"]

    def recent(self, n=10):
        return self._notes()[-n:]

    def search(self, query: str, n=5):
        q = set(re.findall(r"\w+", query.lower()))
        scored = [
            (len(q & set(re.findall(r"\w+", m["note"].lower()))), i, m) for i, m in enumerate(self._notes())
        ]
        return [m for s, _, m in sorted(scored, key=lambda x: (-x[0], -x[1])) if s][:n]

    def as_context(self, query: str = "") -> str:
        notes = self.search(query) if query else self.recent()
        return "\n".join(f"- [{m['author']}] {m['note']}" for m in notes)
