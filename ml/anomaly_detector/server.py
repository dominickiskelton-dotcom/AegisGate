"""Minimal HTTP microservice exposing the Isolation Forest anomaly detector.

Binds to localhost only, caps request size, and validates all inputs. This is a demo-grade
service (stdlib http.server); put it behind the gateway / a private network, never the internet.
"""

from __future__ import annotations

import json
import math
from http.server import BaseHTTPRequestHandler, HTTPServer

from isolation_forest import (
    IsolationForestDetector,
    RequestFeatures,
    calibrate_risk,
    generate_baseline_training_data,
)

MAX_BODY_BYTES = 16 * 1024
MODEL_NAME = "IsolationForest-64"

DETECTOR = IsolationForestDetector(n_trees=64, sample_size=128, seed=42)
DETECTOR.fit(generate_baseline_training_data())


def _number(payload: dict, key: str, default: float, lo: float, hi: float) -> float:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"'{key}' must be a number")
    value = float(value)
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"'{key}' must be finite")
    return max(lo, min(hi, value))


def parse_features(payload: dict) -> RequestFeatures:
    return RequestFeatures(
        requests_last_minute=_number(payload, "requestsLastMinute", 10.0, 0.0, 100_000.0),
        failed_auth_rate=_number(payload, "failedAuthRate", 0.0, 0.0, 1.0),
        payload_bytes=_number(payload, "payloadBytes", 512.0, 0.0, 1e9),
        path_entropy=_number(payload, "pathEntropy", 2.6, 0.0, 8.0),
        is_new_ip=1.0 if payload.get("isNewIp") is True else 0.0,
        off_hours_admin=1.0 if payload.get("offHoursAdmin") is True else 0.0,
    )


def score_payload(payload: dict) -> dict:
    raw = DETECTOR.score(parse_features(payload))
    risk = calibrate_risk(raw)
    level = "Critical" if risk >= 0.80 else "High" if risk >= 0.60 else "Medium" if risk >= 0.35 else "Low"
    return {"rawScore": raw, "riskScore": risk, "riskLevel": level, "model": MODEL_NAME}


class AnomalyHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"service": "AegisGate.ML.AnomalyDetector", "status": "Healthy", "model": MODEL_NAME})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/score":
            self._send_json(404, {"error": "Not found"})
            return

        if "Content-Length" not in self.headers:
            # Chunked uploads are not supported by this minimal server; say so explicitly.
            self._send_json(411, {"error": "Content-Length required"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": "Invalid body size"})
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Body must be a JSON object")
            self._send_json(200, score_payload(payload))
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(400, {"error": str(exc)})

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - keep stdout quiet
        return

    def _send_json(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8090), AnomalyHandler)
    print("AegisGate ML Anomaly Detector listening on http://127.0.0.1:8090")
    server.serve_forever()
