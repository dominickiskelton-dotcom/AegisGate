# AegisGate

A Zero-Trust API gateway for service-to-service traffic, written in .NET 10, with a behavioral anomaly detector (Isolation Forest, implemented from scratch in Python) and a React operations dashboard.

Every request to `/api/protected/*` must pass, in order: **brute-force lockout → HMAC-SHA256 signature (with replay protection) → sliding-window rate limit → behavioral risk scoring → RBAC + risk-threshold policy → tamper-evident audit logging → upstream forwarding.**

[![CI](https://github.com/dominickiskelton-dotcom/AegisGate/actions/workflows/ci.yml/badge.svg)](https://github.com/dominickiskelton-dotcom/AegisGate/actions/workflows/ci.yml)

> **Honesty note:** this is a portfolio project that demonstrates security engineering patterns. It is not a drop-in replacement for a production gateway (see [Limitations](#known-limitations)). All ML evaluation data is synthetic and says so wherever it is reported.

---

## Architecture

```mermaid
flowchart LR
    Client[Signed API client] -->|"HMAC + timestamp + nonce"| MW

    subgraph GW["AegisGate.Gateway (.NET 10)"]
        MW[ZeroTrustMiddleware]
        MW --> Lock[1. Source lockout]
        Lock --> Auth[2. HMAC verify + replay check]
        Auth --> RL[3. Sliding-window rate limit]
        RL --> Risk[4. Ensemble risk scorer]
        Risk --> Pol[5. RBAC + risk policy]
        Pol --> Audit[(6. Hash-chained audit log)]
        Pol -->|Allow| Fwd[7. Forward upstream]
    end

    Risk --> Rules[Rule-based scorer - always available]
    Risk -.->|"HTTP, 400 ms timeout, optional"| ML[Isolation Forest service - Python]
    Fwd --> Upstream[(Upstream API)]
    UI[React dashboard] -->|"operator API key, injected by the dev proxy"| GW
```

The ensemble **averages every scorer that responds**. If the ML service is down or slow, the gateway keeps working on the rule-based scorer and marks the audit entry `(degraded: a scorer was unavailable)`. That behavior is covered by an integration test.

## Security decisions worth reading

| Decision | Why |
|---|---|
| Signature covers `METHOD, PATH+QUERY, timestamp, nonce, SHA-256(body)` | A signature over only the path lets an attacker change query parameters. The query string is signed, and a test proves tampering is rejected. |
| Constant-time signature comparison (`CryptographicOperations.FixedTimeEquals`) | Avoids a timing side channel on the MAC. |
| Nonce consumed **only after** the signature verifies | Otherwise an attacker could burn a victim's upcoming nonces with forged requests. Covered by a unit test. |
| All auth failures return the same generic `401` | Prevents client-id enumeration. The precise reason goes only to the audit log. |
| Lockout keyed by **source address**, not claimed client id | Credential stuffing rotates client ids; the source is the stable signal. |
| Bounded request bodies and bounded in-memory state | The gateway reads the body to verify its hash, so it enforces a size cap. Rate limiter, nonce store and tracker all prune expired keys. |
| No secrets in the repo | Clients and keys come from configuration/environment. Outside Development the app **refuses to start** with short or missing secrets. `scripts/dev-env.ps1` generates random per-session credentials. |
| Operator API behind an admin key | Telemetry, audit-verification and simulation endpoints are not public. Simulation is off by default and rejected outside Development. |
| Client ids sanitized before logging | They come from an untrusted header; control characters are stripped and length is capped. |

### Audit log: tamper-evident, not tamper-proof

Each entry stores `SHA-256(sequence, timestamp, client, route, decision, score, reason, previousHash)`. The log is persisted as JSON Lines and **re-verified after restart**, so editing a stored decision breaks the chain at that sequence (tested). An attacker who can rewrite the *entire* file and recompute every hash would not be caught by the chain alone; production use would anchor the latest hash in write-once storage or a remote log.

## ML evaluation (synthetic data)

The Isolation Forest (Liu et al., 2008) is trained on generated "normal" traffic and scored on a **held-out** set from a different seed, including benign hard negatives (occasional large uploads and new IPs). Run it yourself: `python ml/anomaly_detector/evaluate.py`.

| Scenario (300 samples each) | Flagged | Notes |
|---|---:|---|
| Normal traffic (false positives) | 3.3% | includes benign large uploads and new IPs |
| Brute force | 100% | high velocity + failed-auth ratio |
| Path fuzzing | 88.3% | random path suffixes; real routes already have high entropy, so separation is weaker than it first looked |
| Stealth: off-hours admin access | 100% | only two features abnormal |
| **Stealth: payload-only exfiltration** | **8.3%** | **a real blind spot, not covered by the rule-based scorer either** |

**About that last row.** With a single abnormal feature the forest scores the request as normal. The rule-based scorer adds only +0.15 for an oversized payload, which is well under the challenge/block thresholds, and the ensemble averages the two scorers, so **payload-only exfiltration is not stopped by risk scoring alone.** To close that gap deterministically, `ZeroTrustPolicyEngine` and `ZeroTrustMiddleware` now enforce per-route `MaxPayloadBytes` limits (`16 KiB` on `/api/protected/admin`, `64 KiB` on `/api/protected/records`, `256 KiB` on `/api/protected`), rejecting oversized payloads with HTTP `413` and a tamper-evident audit entry before ML scoring or upstream forwarding. The ML ensemble's job remains **graceful degradation** (it keeps working when the ML service is down) and agreement-based scoring (a single scorer cannot block a request alone, which limits false positives).

**A lesson from building this (training/serving skew).** The first version trained the forest on hand-picked feature ranges. When run end to end, it scored ordinary signed `GET` requests as anomalies (zero-byte bodies and real route entropy fell outside the training ranges) and the gateway answered `403`. The end-to-end CI job caught it. The baseline is now generated from the same route templates and entropy function the gateway uses, and a regression test asserts that realistic gateway requests are never flagged.

**Caveats:** the data is synthetic and hand-parameterized, so these numbers describe model behavior on these scenarios, not real-world accuracy. The raw-score-to-risk calibration (`RAW_SCORE_FLOOR/CEILING`) was fit on the same synthetic data and would need re-fitting on real traffic. The next step toward credibility is evaluating on a public labeled dataset such as CSIC 2010 or CIC-IDS.
## Testing

| Suite | What it covers | Run |
|---|---|---|
| `tests/AegisGate.Tests` | Signer (replay, tampering, nonce-burning, binary bodies), rate limiter, audit chain, policy engine, ensemble fallback, behavior tracker | `dotnet test tests/AegisGate.Tests` |
| `tests/AegisGate.Gateway.Tests` | The real middleware pipeline in-memory: auth, replay, tampered query/body, lockout, body limit, RBAC, rate limit, ML challenge, ML outage degradation, upstream forwarding and 502, operator API auth, audit persistence and offline tamper detection | `dotnet test tests/AegisGate.Gateway.Tests` |
| `ml/anomaly_detector` | Forest determinism and invariants, calibration, input validation, held-out evaluation assertions | `python -m unittest -v test_anomaly_detector.py` |
| `scripts/smoke_test.py` | Starts nothing itself: drives a **running** gateway + ML service end to end (CI does this on every push) | see CI |

CI runs all of the above plus the dashboard type-check/build on every push.

## Run it locally

```powershell
# 1. Random per-session credentials (nothing secret is committed)
. ./scripts/dev-env.ps1

# 2. ML scoring service (optional; the gateway degrades gracefully without it)
python ml/anomaly_detector/server.py

# 3. Gateway on http://localhost:5080
dotnet run --project src/AegisGate.Gateway

# 4. Send a signed request
python scripts/demo_client.py --client svc-billing --path /api/protected/records

# 5. Dashboard (same shell, so it inherits AEGIS_DASHBOARD_KEY)
cd web; npm install; npm run dev
```

Set `AegisGate__UpstreamBaseUrl` to reverse-proxy verified requests to a real service; without it the built-in demo handlers respond.

## Known limitations

- **Single instance.** Nonce store, rate limiter and behavior tracker are in-memory. Horizontal scaling needs Redis (or similar) behind the existing interfaces (`INonceReplayStore`, `ISlidingWindowRateLimiter`).
- **Source address is the TCP peer.** Behind a load balancer you must configure trusted forwarded headers, otherwise every client looks like one source.
- **Static client credentials** loaded at startup; no rotation, no per-client key versioning.
- **Policies are code-defined** (`ZeroTrustPolicyEngine.DefaultPolicies`), not hot-reloadable.
- **ML data is synthetic** (see above) and the stdlib HTTP server for scoring is demo-grade.
- **No TLS termination or mTLS** in the gateway itself; deploy behind a TLS-terminating proxy.

## Repository layout

```
src/AegisGate.Core/      signer, rate limiter, policy engine, risk scorers, behavior tracker, audit log
src/AegisGate.Gateway/   middleware, configuration, ML client, operator API
tests/                   unit tests (Core) and integration tests (Gateway pipeline)
ml/anomaly_detector/     Isolation Forest, scoring service, held-out evaluation
web/                     React 19 + TypeScript + Vite dashboard
scripts/                 dev credentials, signing demo client, end-to-end smoke test
```
