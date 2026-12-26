"""Minimal thread-safe metrics with Prometheus text exposition (swap for prometheus_client/OTel in prod)."""
from __future__ import annotations

import threading
from collections import Counter


class Metrics:
    def __init__(self) -> None:
        self._c: Counter[tuple[str, tuple[tuple[str, str], ...]]] = Counter()
        self._l = threading.Lock()

    def inc(self, name: str, n: int = 1, **labels) -> None:
        with self._l:
            self._c[(name, tuple(sorted(labels.items())))] += n

    def get(self, name: str, **labels) -> int:
        with self._l:
            return int(self._c[(name, tuple(sorted(labels.items())))])

    def render(self) -> str:
        with self._l:
            lines: list[str] = []
            for (name, lb), value in sorted(self._c.items()):
                if lb:
                    labels = ",".join(f'{k}="{v}"' for k, v in lb)
                    lines.append(f"{name}{{{labels}}} {value}")
                else:
                    lines.append(f"{name} {value}")
            return "\n".join(lines) + ("\n" if lines else "")


METRICS = Metrics()
