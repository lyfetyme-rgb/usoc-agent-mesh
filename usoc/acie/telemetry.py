"""ACIE real-telemetry pipeline: robust per-metric baselines + threshold calibrated to a target false-positive rate."""
from __future__ import annotations

import statistics
from collections import defaultdict, deque


class RobustBaseline:
    def __init__(self, window=500):
        self.w: deque[float] = deque(maxlen=window)

    def score(self, x: float) -> float:
        if len(self.w) < 30:
            return 0.0  # warm-up: never alert on thin data
        med = statistics.median(self.w)
        mad = statistics.median(abs(v - med) for v in self.w) or 1e-9
        return abs(x - med) / (1.4826 * mad)

    def update(self, x: float) -> None:
        self.w.append(x)


def calibrate_threshold(benign_scores, target_fpr=0.01) -> float:
    s = sorted(benign_scores)
    if not s:
        return 3.0
    idx = min(len(s) - 1, int(len(s) * (1 - target_fpr)))
    return float(s[idx])


class TelemetryPipeline:
    def __init__(self, threshold=6.0):
        self.base = defaultdict(RobustBaseline)
        self.threshold = threshold

    def calibrate(self, benign: dict[str, list[float]], target_fpr=0.01):
        scores: list[float] = []
        for m, vals in benign.items():
            b = RobustBaseline()
            for v in vals:
                scores.append(b.score(v))
                b.update(v)
        self.threshold = max(calibrate_threshold(scores, target_fpr), 3.0)
        return self.threshold

    def ingest(self, metric: str, value: float):
        b = self.base[metric]
        sc = b.score(value)
        b.update(value)
        if sc > self.threshold:
            return {"metric": metric, "value": value, "score": round(sc, 2), "threshold": self.threshold}
        return None
