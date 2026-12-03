"""Behavioral anomaly scoring: Isolation Forest, with an honestly labelled heuristic when untrained."""
from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from app.engines.rules import is_privileged

FEATURES = ["hour", "off_hours", "new_device", "new_ip", "fails_10m", "distinct_ips_1h", "privileged", "sensitive"]
HEURISTIC_W = np.array([0, 15, 20, 20, 4, 5, 20, 15], dtype=float)
MIN_TRAIN = 200


def features(ev, hist, ctx) -> np.ndarray:
    t10, t60 = ev.timestamp - timedelta(minutes=10), ev.timestamp - timedelta(minutes=60)
    mine = [h for h in hist if h.actor == ev.actor]
    fails = sum(1 for h in mine if h.timestamp >= t10 and h.status == "failure") + (ev.status == "failure")
    ips = {h.source_ip for h in mine if h.timestamp >= t60 and h.source_ip} | ({ev.source_ip} if ev.source_ip else set())
    return np.array([ev.timestamp.hour, not 8 <= ev.timestamp.hour < 20, ctx.new_device, ctx.new_ip,
                     fails, len(ips), is_privileged(ev), bool((ev.metadata_json or {}).get("sensitive"))], dtype=float)


class AnomalyEngine:
    def __init__(self, seed: int = 42):
        self.seed = seed
        self.trained = False
        self.lo = self.hi = 0.0
        self.model = None

    def fit(self, X: np.ndarray) -> bool:
        if len(X) < MIN_TRAIN:
            return False
        self.model = IsolationForest(n_estimators=200, contamination="auto", random_state=self.seed).fit(X)
        s = self.model.score_samples(X)
        self.lo, self.hi = float(s.min()), float(s.max())
        self.trained = True
        return True

    def score(self, x: np.ndarray) -> tuple[float, str, list[str]]:
        """Return (0-100 score, method, names of active unusual features)."""
        top = [FEATURES[i] for i in (1, 2, 3, 6, 7) if x[i]] + (["repeated failures"] if x[4] >= 3 else [])
        if not self.trained:
            return float(np.clip(HEURISTIC_W @ x, 0, 100)), "heuristic", top
        s = float(self.model.score_samples(x.reshape(1, -1))[0])
        val = 100 * (self.hi - s) / ((self.hi - self.lo) or 1.0)      # lower sklearn score = more anomalous
        return float(np.clip(val, 0, 100)), "isolation_forest", top


engine = AnomalyEngine()   # process-wide model used by the live pipeline
