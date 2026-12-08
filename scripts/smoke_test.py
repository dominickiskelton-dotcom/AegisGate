"""End-to-end smoke test against a RUNNING gateway (+ ML service). Used by CI.

Required environment (the CI job / dev-env.ps1 sets these):
    AEGIS_BASE_URL (default http://localhost:5080), AEGIS_DASHBOARD_KEY,
    AEGIS_SECRET_SVC_BILLING, AEGIS_SECRET_SVC_READONLY
Exits non-zero on the first failed expectation.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
from demo_client import send  # noqa: E402

BASE = os.environ.get("AEGIS_BASE_URL", "http://localhost:5080")
FAILURES: list[str] = []


def expect(name: str, condition: bool, detail: str = "") -> None:
    print(f"[{'PASS' if condition else 'FAIL'}] {name} {detail}")
    if not condition:
        FAILURES.append(name)


def get_json(path: str, headers: dict[str, str] | None = None) -> tuple[int, object]:
    request = urllib.request.Request(BASE + path, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, None


def wait_for_health(url: str = BASE + "/health", timeout_s: int = 60) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit(f"{url} did not become healthy in time.")


def main() -> None:
    wait_for_health()
    wait_for_health(os.environ.get("AEGIS_ML_URL", "http://127.0.0.1:8090") + "/health")
    billing = os.environ["AEGIS_SECRET_SVC_BILLING"]
    readonly = os.environ["AEGIS_SECRET_SVC_READONLY"]
    admin_key = {"X-Aegis-Admin-Key": os.environ["AEGIS_DASHBOARD_KEY"]}

    status, _ = get_json("/health")
    expect("health endpoint is public", status == 200)

    status, _ = get_json("/api/protected/records")
    expect("unsigned request is rejected", status == 401, f"(got {status})")

    status, _ = send(BASE, "svc-billing", billing, "GET", "/api/protected/records")
    expect("valid signed request is allowed", status == 200, f"(got {status})")

    status, _ = send(BASE, "svc-billing", billing, "GET", "/api/protected/records", nonce="smoke-replay-1")
    status_replay, _ = send(BASE, "svc-billing", billing, "GET", "/api/protected/records", nonce="smoke-replay-1")
    expect("replayed nonce is rejected", status == 200 and status_replay == 401, f"(got {status}, {status_replay})")

    status, _ = send(BASE, "svc-readonly", readonly, "GET", "/api/protected/admin/status")
    expect("missing RBAC scope is forbidden", status == 403, f"(got {status})")

    status, _ = get_json("/api/telemetry/summary")
    expect("operator API requires the admin key", status == 401, f"(got {status})")

    status, summary = get_json("/api/telemetry/summary", admin_key)
    expect("telemetry summary is served with the key", status == 200 and summary and summary["totalEvents"] >= 3)

    status, report = get_json("/api/audit/verify", admin_key)
    expect("audit hash chain verifies", status == 200 and report and report["isIntact"] is True, str(report))

    status, health = get_json("/health")
    expect("gateway reports ML scoring configured", status == 200 and health["mlScoringConfigured"] is True)

    status, events = get_json("/api/telemetry/events?limit=10", admin_key)
    models_seen = " ".join(e["reason"] for e in events) if events else ""
    expect("ML model participated in scoring", "IsolationForest" in models_seen, "(audit reasons name the model)")

    if FAILURES:
        raise SystemExit(f"{len(FAILURES)} smoke check(s) failed: {FAILURES}")
    print("All smoke checks passed.")


if __name__ == "__main__":
    main()
