import unittest

import evaluate
from isolation_forest import (
    IsolationForestDetector,
    RequestFeatures,
    average_path_length,
    calibrate_risk,
    generate_baseline_training_data,
)
from isolation_forest import path_entropy
from server import parse_features, score_payload


class IsolationForestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = IsolationForestDetector(n_trees=64, sample_size=128, seed=42)
        self.detector.fit(generate_baseline_training_data(count=400, seed=42))

    def test_scores_are_deterministic_for_a_fixed_seed(self) -> None:
        features = RequestFeatures(11.0, 0.0, 1600.0, 2.7, 0.0, 0.0)
        other = IsolationForestDetector(n_trees=64, sample_size=128, seed=42)
        other.fit(generate_baseline_training_data(count=400, seed=42))
        self.assertEqual(self.detector.score(features), other.score(features))

    def test_attack_scores_higher_than_normal_traffic(self) -> None:
        normal = RequestFeatures(11.0, 0.0, 1600.0, 2.7, 0.0, 0.0)
        attack = RequestFeatures(110.0, 0.72, 180_000.0, 4.4, 1.0, 1.0)
        self.assertGreater(self.detector.score(attack) - self.detector.score(normal), 0.15)

    def test_unfitted_model_refuses_to_score(self) -> None:
        with self.assertRaises(RuntimeError):
            IsolationForestDetector().score(RequestFeatures(1, 0, 1, 1, 0, 0))

    def test_average_path_length_known_values(self) -> None:
        self.assertEqual(average_path_length(1), 0.0)
        self.assertEqual(average_path_length(2), 1.0)
        self.assertGreater(average_path_length(256), average_path_length(64))

    def test_calibration_is_clamped_and_monotonic(self) -> None:
        self.assertEqual(calibrate_risk(0.0), 0.0)
        self.assertEqual(calibrate_risk(1.0), 1.0)
        self.assertLess(calibrate_risk(0.50), calibrate_risk(0.60))


class HeldOutEvaluationTests(unittest.TestCase):
    """Synthetic held-out evaluation. Stealthy single-feature attacks are reported, not asserted."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.normal, cls.attacks = evaluate.evaluate(n_per_class=300)
        cls.by_name = {a.name: a for a in cls.attacks}

    def test_false_positive_rate_is_low(self) -> None:
        self.assertLessEqual(self.normal.rate, 0.08)

    def test_volumetric_attacks_are_detected(self) -> None:
        self.assertGreaterEqual(self.by_name["brute_force"].rate, 0.95)
        self.assertGreaterEqual(self.by_name["path_fuzzing"].rate, 0.85)

    def test_documented_weakness_single_feature_exfiltration_is_missed(self) -> None:
        # Documents a known limitation: the forest misses payload-only anomalies, and the gateway's
        # rule-based scorer does not close the gap either (see README). If this starts failing because the
        # model got better, great - update the README table instead of deleting the test.
        self.assertLess(self.by_name["stealth_exfiltration"].rate, 0.30)


class ServerPayloadTests(unittest.TestCase):
    def test_parse_features_clamps_and_validates(self) -> None:
        features = parse_features({"failedAuthRate": 9, "requestsLastMinute": -5, "isNewIp": True})
        self.assertEqual(features.failed_auth_rate, 1.0)
        self.assertEqual(features.requests_last_minute, 0.0)
        self.assertEqual(features.is_new_ip, 1.0)

    def test_parse_features_rejects_non_numeric_and_booleans(self) -> None:
        with self.assertRaises(ValueError):
            parse_features({"payloadBytes": "lots"})
        with self.assertRaises(ValueError):
            parse_features({"requestsLastMinute": True})
        with self.assertRaises(ValueError):
            parse_features({"pathEntropy": float("nan")})

    def test_score_payload_returns_calibrated_risk(self) -> None:
        low = score_payload({"requestsLastMinute": 11, "payloadBytes": 1600, "pathEntropy": 2.7})
        high = score_payload({"requestsLastMinute": 120, "failedAuthRate": 0.8, "pathEntropy": 4.4, "isNewIp": True})
        self.assertEqual(low["riskLevel"], "Low")
        self.assertIn(high["riskLevel"], ("High", "Critical"))
        self.assertGreater(high["riskScore"], low["riskScore"])


class GatewayServingSkewTests(unittest.TestCase):
    """Regression: the model must treat requests shaped like REAL gateway traffic as benign.

    An earlier baseline used hand-picked ranges (min payload 128 B, narrow entropy band) that did not
    match what the gateway sends (0-byte GET bodies, real route entropy), so ordinary signed requests
    were flagged and answered with 403 in the end-to-end test.
    """

    ROUTES = [
        ("GET", "/api/protected/records", 0),
        ("GET", "/api/protected/records/REC-101", 0),
        ("GET", "/api/protected/admin/status", 0),
        ("POST", "/api/protected/records", 700),
        ("POST", "/api/protected/admin/rotate-keys", 512),
    ]

    def test_realistic_requests_are_never_flagged_at_typical_rates(self) -> None:
        for method, path, payload in self.ROUTES:
            for requests_last_minute in (1, 3, 12, 20):
                with self.subTest(method=method, path=path, rpm=requests_last_minute):
                    result = score_payload(
                        {
                            "requestsLastMinute": requests_last_minute,
                            "failedAuthRate": 0.0,
                            "payloadBytes": payload,
                            "pathEntropy": path_entropy(path),
                        }
                    )
                    self.assertLess(result["riskScore"], 0.5, f"{method} {path} flagged: {result}")

    def test_first_request_in_a_fresh_window_is_benign(self) -> None:
        result = score_payload({"requestsLastMinute": 1, "payloadBytes": 0, "pathEntropy": path_entropy("/api/protected/records")})
        self.assertEqual(result["riskLevel"], "Low")

if __name__ == "__main__":
    unittest.main()
