"""
Pure-Python Isolation Forest behavioral anomaly detector for API security telemetry.
Implements Liu et al. (2008) Isolation Forest path-length anomaly scoring:
    s(x, n) = 2^(-E(h(x)) / c(n))
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Sequence


def _harmonic_number(n: int) -> float:
    return math.log(n) + 0.5772156649 if n > 0 else 0.0


def average_path_length(n: int) -> float:
    """Expected path length c(n) of an unsuccessful search in a BST of size n."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * _harmonic_number(n - 1) - (2.0 * (n - 1) / n)


@dataclass(frozen=True)
class RequestFeatures:
    requests_last_minute: float
    failed_auth_rate: float
    payload_bytes: float
    path_entropy: float
    is_new_ip: float
    off_hours_admin: float

    def to_vector(self) -> list[float]:
        return [
            self.requests_last_minute,
            self.failed_auth_rate,
            math.log1p(max(0.0, self.payload_bytes)),
            self.path_entropy,
            self.is_new_ip,
            self.off_hours_admin,
        ]


class _IsolationNode:
    __slots__ = ("split_attr", "split_value", "left", "right", "size")

    def __init__(
        self,
        size: int,
        split_attr: int | None = None,
        split_value: float | None = None,
        left: _IsolationNode | None = None,
        right: _IsolationNode | None = None,
    ) -> None:
        self.size = size
        self.split_attr = split_attr
        self.split_value = split_value
        self.left = left
        self.right = right


class IsolationForestDetector:
    """Unsupervised Isolation Forest trained on baseline normal API traffic."""

    def __init__(self, n_trees: int = 64, sample_size: int = 128, seed: int = 42) -> None:
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.seed = seed
        self._trees: list[_IsolationNode] = []
        self._c_n: float = 1.0

    def fit(self, vectors: Sequence[Sequence[float]]) -> None:
        if not vectors:
            raise ValueError("Training vectors cannot be empty.")

        rng = random.Random(self.seed)
        n = len(vectors)
        sub_size = min(self.sample_size, n)
        max_depth = math.ceil(math.log2(max(2, sub_size)))
        self._c_n = max(1e-6, average_path_length(sub_size))
        self._trees = []

        for _ in range(self.n_trees):
            sample = rng.sample(list(vectors), sub_size)
            self._trees.append(self._build_tree(sample, 0, max_depth, rng))

    def _build_tree(
        self,
        data: list[Sequence[float]],
        depth: int,
        max_depth: int,
        rng: random.Random,
    ) -> _IsolationNode:
        n = len(data)
        if depth >= max_depth or n <= 1:
            return _IsolationNode(size=n)

        dims = len(data[0])
        attrs = list(range(dims))
        rng.shuffle(attrs)

        for attr in attrs:
            col = [row[attr] for row in data]
            lo, hi = min(col), max(col)
            if hi > lo:
                split_val = rng.uniform(lo, hi)
                left_data = [row for row in data if row[attr] < split_val]
                right_data = [row for row in data if row[attr] >= split_val]
                if left_data and right_data:
                    return _IsolationNode(
                        size=n,
                        split_attr=attr,
                        split_value=split_val,
                        left=self._build_tree(left_data, depth + 1, max_depth, rng),
                        right=self._build_tree(right_data, depth + 1, max_depth, rng),
                    )

        return _IsolationNode(size=n)

    def _path_length(self, vec: Sequence[float], node: _IsolationNode, depth: int) -> float:
        if node.split_attr is None or node.split_value is None or node.left is None or node.right is None:
            return depth + average_path_length(node.size)
        if vec[node.split_attr] < node.split_value:
            return self._path_length(vec, node.left, depth + 1)
        return self._path_length(vec, node.right, depth + 1)

    def score(self, features: RequestFeatures) -> float:
        if not self._trees:
            raise RuntimeError("Model must be fit before calling score().")

        vec = features.to_vector()
        avg_depth = sum(self._path_length(vec, tree, 0) for tree in self._trees) / len(self._trees)
        raw_score = 2.0 ** (-avg_depth / self._c_n)
        return round(max(0.0, min(1.0, raw_score)), 4)


RAW_SCORE_FLOOR = 0.50  # measured: median raw score of normal traffic is ~0.48
RAW_SCORE_CEILING = 0.75  # measured: median raw score of brute-force / fuzzing is ~0.70-0.73


def calibrate_risk(raw_score: float) -> float:
    """
    Map a raw Isolation Forest score (~0.4 normal ... ~0.77 clear outlier) onto a 0..1 risk score.

    Raw Isolation Forest scores are not probabilities and concentrate in a narrow band, so the
    gateway's policy thresholds (which assume 0 = benign, 1 = critical) need a calibrated value.
    The floor/ceiling were chosen from measured score distributions on the synthetic evaluation
    set (see evaluate.py) and should be re-fit against real traffic before production use.
    """
    scaled = (raw_score - RAW_SCORE_FLOOR) / (RAW_SCORE_CEILING - RAW_SCORE_FLOOR)
    return round(max(0.0, min(1.0, scaled)), 4)

# --- Baseline traffic model -------------------------------------------------------------------
# The baseline is built from the SAME feature definitions the gateway computes at serving time
# (real route templates, the same Shannon-entropy function, zero-byte GET bodies). An earlier
# version used hand-picked ranges that did not match the gateway, so ordinary requests looked like
# outliers (training/serving skew). tests assert that realistic gateway requests score as Low.

GET_ROUTES = [
    "/api/protected/records",
    "/api/protected/records/REC-101",
    "/api/protected/records/REC-102",
    "/api/protected/admin/status",
]
POST_ROUTES = ["/api/protected/records", "/api/protected/admin/rotate-keys"]


def path_entropy(path: str) -> float:
    """Shannon entropy (bits/char) of the request path. Mirrors StatisticalBehavioralRiskScorer.ComputeShannonEntropy."""
    if not path:
        return 0.0
    counts: dict[str, int] = {}
    for ch in path:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(path)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def sample_normal_features(rng: random.Random) -> RequestFeatures:
    """One benign request as the gateway would describe it (includes benign hard negatives)."""
    is_post = rng.random() < 0.25
    path = rng.choice(POST_ROUTES if is_post else GET_ROUTES)

    payload = 0.0
    if is_post:
        payload = max(64.0, rng.gauss(700.0, 300.0))
        if rng.random() < 0.03:  # occasional legitimately large upload
            payload *= 12.0

    # Fresh rate-limit windows make very low counts common; steady clients sit around 12 req/min.
    requests_last_minute = rng.uniform(1.0, 6.0) if rng.random() < 0.3 else max(1.0, rng.gauss(12.0, 4.0))

    return RequestFeatures(
        requests_last_minute=requests_last_minute,
        failed_auth_rate=min(0.10, abs(rng.gauss(0.01, 0.02))),
        payload_bytes=payload,
        path_entropy=path_entropy(path),
        is_new_ip=1.0 if rng.random() < 0.05 else 0.0,
        off_hours_admin=0.0,
    )


def generate_baseline_training_data(count: int = 400, seed: int = 42) -> list[list[float]]:
    """Synthetic benign baseline used to fit the forest (deterministic for a given seed)."""
    rng = random.Random(seed)
    return [sample_normal_features(rng).to_vector() for _ in range(count)]