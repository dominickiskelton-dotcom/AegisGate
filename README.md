# AegisGate — Zero-Trust API Gateway & ML Anomaly Detection Platform

**AegisGate** is a security-first API gateway, machine-learning behavioral anomaly engine, and SOC telemetry dashboard built to enforce **Zero-Trust request verification**, **sliding-window rate limiting**, **RBAC scope policies**, **ML threat scoring**, and **tamper-evident SHA-256 hash-chained audit logging**.

---

## Architecture

```mermaid
flowchart LR
    Client[API Client] -->|HMAC-SHA256 + Timestamp + Nonce| GW[AegisGate.Gateway .NET 10]
    GW -->|1. Constant-Time HMAC & Replay Check| Core[AegisGate.Core]
    GW -->|2. Sliding-Window Rate Limiter| Core
    GW -->|3. Behavioral Feature Scoring| ML[Isolation Forest ML Engine]
    GW -->|4. RBAC + Risk Threshold Policy| Core
    GW -->|5. Append Hash-Chained Event| Audit[(Tamper-Evident Audit Log)]
    UI[React + TypeScript SOC Dashboard] -->|Live Telemetry & Attack Simulation| GW
```

---

## Key Engineering & Security Decisions

1. **Replay-Resistant HMAC-SHA256 Request Signing (`HmacRequestSigner`)**
   - Signs a canonical payload (`METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY_SHA256`) and verifies signatures using `CryptographicOperations.FixedTimeEquals` to prevent timing side-channel attacks.
   - Enforces bounded clock skew (`±5 min`) and single-use nonce consumption (`INonceReplayStore`) to block replay attacks.

2. **Sliding-Window Log Rate Limiter (`SlidingWindowRateLimiter`)**
   - Eliminates fixed-window boundary burst spikes using thread-safe per-route timestamp queues with `X-RateLimit-*` and `Retry-After` headers.

3. **Unsupervised Isolation Forest ML Anomaly Detector (`ml/anomaly_detector`)**
   - Implements Liu et al. (2008) Isolation Forest path-length anomaly scoring $s(x, n) = 2^{-E(h(x))/c(n)}$ over 6 behavioral features: request velocity, failed-auth ratio, log payload size, URL Shannon entropy, novel IP indicator, and off-hours admin access.
   - Evaluated via `test_anomaly_detector.py` achieving **F1 >= 0.90** separating baseline traffic from credential-stuffing and path-fuzzing attacks.

4. **Tamper-Evident SHA-256 Hash-Chained Audit Ledger (`TamperEvidentAuditLog`)**
   - Every security decision is chained to the previous entry (`SHA256(sequence + timestamp + payload + previousHash)`), enabling instant cryptographic verification via `GET /api/audit/verify`.

---

## Project Structure

- `src/AegisGate.Core/` — Cryptographic signer, sliding-window rate limiter, RBAC policy engine, statistical scorer, and hash-chained audit log
- `src/AegisGate.Gateway/` — ASP.NET Core (.NET 10) Zero-Trust middleware and telemetry/simulation APIs
- `tests/AegisGate.Tests/` — xUnit test suite covering security invariants, replay protection, rate limiting, and hash-chain tamper detection
- `ml/anomaly_detector/` — Python 3.12 Isolation Forest engine, HTTP scoring server, and F1 benchmark tests
- `web/` — React 19 + TypeScript + Vite SOC Telemetry & Attack Simulation Dashboard
- `.github/workflows/ci.yml` — Automated CI running .NET tests, Python ML benchmarks, and TypeScript/Vite build

---

## Quick Start

### 1. Run All Tests
```bash
# .NET 10 xUnit suite
dotnet test

# Python 3.12 Isolation Forest & F1 benchmark tests
cd ml/anomaly_detector && python -m unittest -v test_anomaly_detector.py

# React + TypeScript build check
cd web && npm install && npm run build
```

### 2. Run Locally
```bash
# Terminal 1: Gateway API (http://localhost:5080)
dotnet run --project src/AegisGate.Gateway --urls http://localhost:5080

# Terminal 2: ML Scoring Service (http://localhost:8090)
python ml/anomaly_detector/server.py

# Terminal 3: SOC Dashboard (http://localhost:5173)
cd web && npm run dev
```
