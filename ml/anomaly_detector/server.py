"""Lightweight HTTP microservice exposing the Isolation Forest anomaly detector."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from isolation_forest import IsolationForestDetector, RequestFeatures, generate_baseline_training_data

DETECTOR = IsolationForestDetector(n_trees=64, sample_size=128, seed=42)
DETECTOR.fit(generate_baseline_training_data())


class AnomalyHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"service": "AegisGate.ML.AnomalyDetector", "status": "Healthy"})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/score":
            self._send_json(404, {"error": "Not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))

        features = RequestFeatures(
            requests_last_minute=float(payload.get("requestsLastMinute", 10.0)),
            failed_auth_rate=float(payload.get("failedAuthRate", 0.0)),
            payload_bytes=float(payload.get("payloadBytes", 512.0)),
            path_entropy=float(payload.get("pathEntropy", 2.6)),
            is_new_ip=1.0 if payload.get("isNewIp", False) else 0.0,
            off_hours_admin=1.0 if payload.get("offHoursAdmin", False) else 0.0,
        )

        score = DETECTOR.score(features)
        level = "Critical" if score >= 0.72 else "High" if score >= 0.60 else "Medium" if score >= 0.48 else "Low"
        self._send_json(200, {"anomalyScore": score, "riskLevel": level, "model": "IsolationForest-64"})

    def _send_json(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8090), AnomalyHandler)
    print("AegisGate ML Anomaly Detector listening on http://localhost:8090")
    server.serve_forever()
