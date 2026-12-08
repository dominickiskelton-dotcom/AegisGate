"""
Held-out evaluation of the Isolation Forest detector.

IMPORTANT: all data here is SYNTHETIC (generated from hand-chosen distributions). Results show
how the model behaves on these scenarios, NOT on real-world production traffic. Stealthy
scenarios (only one anomalous feature) are included deliberately to expose weaknesses.

Run:  python evaluate.py
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from isolation_forest import (
    IsolationForestDetector,
    RequestFeatures,
    calibrate_risk,
    generate_baseline_training_data,
)

TRAIN_SEED = 42
EVAL_SEED = 7
RISK_THRESHOLD = 0.50  # calibrated risk score at/above which a request is flagged


@dataclass(frozen=True)
class CategoryResult:
    name: str
    flagged: int
    total: int

    @property
    def rate(self) -> float:
        return self.flagged / self.total if self.total else 0.0


def _normal(rng: random.Random) -> RequestFeatures:
    # Includes benign "hard negatives": occasional large uploads and new IPs.
    return RequestFeatures(
        requests_last_minute=max(1.0, rng.gauss(12.0, 4.0)),
        failed_auth_rate=max(0.0, min(0.10, abs(rng.gauss(0.01, 0.02)))),
        payload_bytes=max(128.0, rng.gauss(1800.0, 700.0)) * (12.0 if rng.random() < 0.03 else 1.0),
        path_entropy=max(1.8, min(3.5, rng.gauss(2.7, 0.3))),
        is_new_ip=1.0 if rng.random() < 0.05 else 0.0,
        off_hours_admin=0.0,
    )


def _brute_force(rng: random.Random) -> RequestFeatures:
    return RequestFeatures(
        requests_last_minute=rng.uniform(40.0, 150.0),
        failed_auth_rate=rng.uniform(0.4, 0.9),
        payload_bytes=max(128.0, rng.gauss(900.0, 300.0)),
        path_entropy=max(1.8, rng.gauss(2.7, 0.3)),
        is_new_ip=1.0 if rng.random() < 0.7 else 0.0,
        off_hours_admin=0.0,
    )


def _path_fuzzing(rng: random.Random) -> RequestFeatures:
    return RequestFeatures(
        requests_last_minute=rng.uniform(30.0, 100.0),
        failed_auth_rate=rng.uniform(0.0, 0.2),
        payload_bytes=max(128.0, rng.gauss(600.0, 200.0)),
        path_entropy=rng.uniform(3.8, 4.8),
        is_new_ip=1.0 if rng.random() < 0.5 else 0.0,
        off_hours_admin=0.0,
    )


def _stealth_exfiltration(rng: random.Random) -> RequestFeatures:
    # Only the payload size is abnormal; everything else looks like a normal client.
    base = _normal(rng)
    return RequestFeatures(
        requests_last_minute=base.requests_last_minute,
        failed_auth_rate=0.0,
        payload_bytes=rng.uniform(150_000.0, 400_000.0),
        path_entropy=base.path_entropy,
        is_new_ip=0.0,
        off_hours_admin=0.0,
    )


def _stealth_offhours_admin(rng: random.Random) -> RequestFeatures:
    # Only off-hours privileged access + a new IP; traffic volume looks normal.
    base = _normal(rng)
    return RequestFeatures(
        requests_last_minute=base.requests_last_minute,
        failed_auth_rate=0.0,
        payload_bytes=base.payload_bytes,
        path_entropy=base.path_entropy,
        is_new_ip=1.0,
        off_hours_admin=1.0,
    )


ATTACKS = {
    "brute_force": _brute_force,
    "path_fuzzing": _path_fuzzing,
    "stealth_exfiltration": _stealth_exfiltration,
    "stealth_offhours_admin": _stealth_offhours_admin,
}


def build_detector() -> IsolationForestDetector:
    detector = IsolationForestDetector(n_trees=64, sample_size=128, seed=TRAIN_SEED)
    detector.fit(generate_baseline_training_data(count=400, seed=TRAIN_SEED))
    return detector


def evaluate(n_per_class: int = 300) -> tuple[CategoryResult, list[CategoryResult]]:
    detector = build_detector()
    rng = random.Random(EVAL_SEED)

    def flagged(features: RequestFeatures) -> bool:
        return calibrate_risk(detector.score(features)) >= RISK_THRESHOLD

    normal_flagged = sum(flagged(_normal(rng)) for _ in range(n_per_class))
    normal = CategoryResult("normal (false positives)", normal_flagged, n_per_class)

    attack_results = [
        CategoryResult(name, sum(flagged(gen(rng)) for _ in range(n_per_class)), n_per_class)
        for name, gen in ATTACKS.items()
    ]
    return normal, attack_results


def main() -> None:
    normal, attacks = evaluate()
    print(f"Synthetic held-out evaluation | risk threshold = {RISK_THRESHOLD}")
    print(f"{'category':<28}{'flagged':>9}{'total':>8}{'rate':>9}")
    print("-" * 54)
    print(f"{normal.name:<28}{normal.flagged:>9}{normal.total:>8}{normal.rate:>9.1%}")
    for a in attacks:
        print(f"{a.name:<28}{a.flagged:>9}{a.total:>8}{a.rate:>9.1%}")


if __name__ == "__main__":
    main()
