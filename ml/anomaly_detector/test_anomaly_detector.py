import random
import unittest

from isolation_forest import (
    IsolationForestDetector,
    RequestFeatures,
    generate_baseline_training_data,
)


class IsolationForestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = IsolationForestDetector(n_trees=64, sample_size=128, seed=42)
        self.detector.fit(generate_baseline_training_data(count=400, seed=42))

    def test_separates_normal_traffic_from_credential_stuffing_attacks(self) -> None:
        normal = RequestFeatures(
            requests_last_minute=11.0,
            failed_auth_rate=0.0,
            payload_bytes=1600.0,
            path_entropy=2.7,
            is_new_ip=0.0,
            off_hours_admin=0.0,
        )
        attack = RequestFeatures(
            requests_last_minute=110.0,
            failed_auth_rate=0.72,
            payload_bytes=180_000.0,
            path_entropy=4.4,
            is_new_ip=1.0,
            off_hours_admin=1.0,
        )

        normal_score = self.detector.score(normal)
        attack_score = self.detector.score(attack)

        self.assertLess(normal_score, 0.55)
        self.assertGreater(attack_score, 0.65)
        self.assertGreater(attack_score - normal_score, 0.15)

    def test_evaluation_benchmark_achieves_high_f1(self) -> None:
        rng = random.Random(99)
        tp = fp = fn = tn = 0
        threshold = 0.58

        for _ in range(50):
            normal = RequestFeatures(
                requests_last_minute=max(1.0, rng.gauss(12.0, 3.0)),
                failed_auth_rate=0.01,
                payload_bytes=1700.0,
                path_entropy=2.65,
                is_new_ip=0.0,
                off_hours_admin=0.0,
            )
            if self.detector.score(normal) >= threshold:
                fp += 1
            else:
                tn += 1

        for _ in range(50):
            attack = RequestFeatures(
                requests_last_minute=rng.uniform(70.0, 150.0),
                failed_auth_rate=rng.uniform(0.4, 0.9),
                payload_bytes=rng.uniform(90_000.0, 250_000.0),
                path_entropy=rng.uniform(3.9, 4.8),
                is_new_ip=1.0,
                off_hours_admin=1.0,
            )
            if self.detector.score(attack) >= threshold:
                tp += 1
            else:
                fn += 1

        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        f1 = 2 * precision * recall / max(1e-9, precision + recall)
        self.assertGreaterEqual(f1, 0.90)


if __name__ == "__main__":
    unittest.main()
