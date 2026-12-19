"""Find-Skills: discovery, ranking, controlled invocation (risk-gated by HITL, every call evidenced)."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Callable


@dataclass
class Skill:
    name: str
    description: str
    subsystem: str
    handler: Callable
    tags: tuple = ()
    risk: str = "low"  # low | high | critical


def _tok(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", s.lower())


class SkillRegistry:
    def __init__(self, approvals=None, ledger=None):
        self.skills: dict[str, Skill] = {}
        self.approvals, self.ledger = approvals, ledger

    def register(self, s: Skill) -> None:
        self.skills[s.name] = s

    def find(self, query: str, k=5):
        q, n = _tok(query), len(self.skills) or 1
        docs = {
            name: _tok(f"{s.name} {s.description} {' '.join(s.tags)} {s.subsystem}") for name, s in self.skills.items()
        }
        df = {t: sum(t in d for d in docs.values()) for t in set(q)}

        def score(d):
            return sum((d.count(t) / (len(d) or 1)) * math.log(1 + n / (1 + df[t])) for t in q)

        ranked = sorted(((score(d), name) for name, d in docs.items()), reverse=True)
        return [(self.skills[name], sc) for sc, name in ranked if sc > 0][:k]

    def invoke(self, name, args: dict, caller: str, grant_id: str | None = None):
        s = self.skills.get(name)
        if not s:
            raise KeyError(name)
        if s.risk != "low":
            if not (self.approvals and grant_id):
                raise PermissionError(f"skill '{name}' (risk={s.risk}) needs an approved HITL grant")
            self.approvals.consume(grant_id, f"skill.{name}", args.get("scope", ""), consumer=caller)
        result = s.handler(**args)
        if self.ledger:
            self.ledger.append("skill.invoke", {"skill": name, "caller": caller, "args": args, "grant": grant_id})
        return result
