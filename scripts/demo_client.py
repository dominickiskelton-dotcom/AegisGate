"""HMAC-signing demo client for AegisGate (stdlib only).

Signs requests with the same canonical string the gateway verifies:
    METHOD \\n PATH_AND_QUERY \\n UNIX_TIMESTAMP \\n NONCE \\n SHA256_HEX(BODY)

Usage (after `. ./scripts/dev-env.ps1`):
    python scripts/demo_client.py --client svc-billing --path /api/protected/records
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import time
import urllib.error
import urllib.request
import uuid


def sign(secret: str, method: str, path_and_query: str, timestamp: int, nonce: str, body: bytes) -> str:
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join([method.upper(), path_and_query, str(timestamp), nonce, body_hash])
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def send(
    base_url: str,
    client_id: str,
    secret: str,
    method: str,
    path_and_query: str,
    body: bytes = b"",
    nonce: str | None = None,
    timestamp: int | None = None,
) -> tuple[int, str]:
    ts = timestamp if timestamp is not None else int(time.time())
    nonce = nonce or uuid.uuid4().hex
    request = urllib.request.Request(
        base_url.rstrip("/") + path_and_query,
        data=body if body else None,
        method=method.upper(),
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Client-Id": client_id,
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Nonce": nonce,
            "X-Aegis-Signature": sign(secret, method, path_and_query, ts, nonce, body),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8")


def secret_for(client_id: str) -> str:
    key = "AEGIS_SECRET_" + client_id.upper().replace("-", "_")
    value = os.environ.get(key)
    if not value:
        raise SystemExit(f"Missing {key}. Run:  . ./scripts/dev-env.ps1")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description="Send a signed request through AegisGate.")
    parser.add_argument("--base", default="http://localhost:5080")
    parser.add_argument("--client", default="svc-billing")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--path", default="/api/protected/records")
    parser.add_argument("--body", default="")
    args = parser.parse_args()

    status, text = send(args.base, args.client, secret_for(args.client), args.method, args.path, args.body.encode("utf-8"))
    print(f"HTTP {status}\n{text}")


if __name__ == "__main__":
    main()
