# tenacity-pi-edge-resilience

> **Language**: **English** | [简体中文](README.zh.md)

**Durable Raspberry Pi 4B (4 GB RAM) Embedded AI Retry, Circuit-Breaker, 4 GB/80°C Fallback & SQLite WAL Outbox Engine + Apple HIG Forensic Console** — built atop an unmodified, cryptographically pinned copy of [`jd/tenacity`](https://github.com/jd/tenacity) (`Apache-2.0`, commit `72a0d432`, `22` canonical files verified, `179/179` upstream core tests passing with `15` subtests).

Designed to run **100% locally on CPU** with **zero GPU, zero Docker, zero Redis, and zero paid LLM APIs** — hardening edge AI inference (`HeavySLM` / `TinyVLM` / `Heuristic`), CSI/I2C sensor reads, and intermittent MQTT/GPIO uplinks on **Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)**.

---

## Why This Upgrade Exists (Verified Upstream Gaps on Pi 4B 4 GB RAM)

Using unmodified `jd/tenacity` (`72a0d432`) directly inside an embedded AI workflow on a 4 GB Raspberry Pi 4B exposes four concrete, reproducible failure modes:

1. **Retry-Storm Amplification (`tenacity/__init__.py:330-385`)**: During sustained CSI camera, I2C bus, or MQTT uplink outages, unmodified `tenacity` retries every incoming call blindly (`4x` amplification), pegging all 4 Cortex-A72 cores without a circuit breaker or retry token budget (`<= 20%`).
2. **Volatile-RAM Retry Loss on Power Cuts (`tenacity/__init__.py:338-360`)**: Abrupt 5V brownouts or OOM kills mid-backoff erase 100% of in-flight attempts in process RAM and drop exhausted calls with zero SQLite WAL (`synchronous=FULL`) dead-letter outbox recovery.
3. **4 GB RAM-Blind & 80°C Thermal-Blind Retries (`tenacity/wait.py:130-190`)**: Retrying a `1920 MB` `HeavySLM` under concurrent memory pressure breaches the `2560 MB` usable Pi 4B AI ceiling (triggering Linux OOM-kill) and keeps retrying above `80°C` without tier fallback (`HeavySLM -> TinyVLM -> Heuristic`) or fail-closed `THERMAL_SHED` latching.
4. **No Idempotency Fence, Anti-Pickle Gate, or 15-Class Exception Secret Redaction**: Non-idempotent GPIO/cloud calls double-fire on duplicate delivery, base64 pickle / `NaN` JSON / `!!python/` payloads enter blind retry loops, and retry error traces leak Wi-Fi PSKs, MQTT URLs, JWTs, API keys, and PEM keys.

---

## Architecture

```mermaid
flowchart LR
    Edge["Pi 4B Camera / I2C / MQTT / AI Burst"] --> Gate["Anti-Pickle & Strict RFC-8259 Gate + Idempotency Fence"]
    Gate --> Breaker["Circuit Breaker (CLOSED/OPEN/HALF_OPEN) & 20% Retry Budget"]
    Breaker --> Gov["4 GB RAM Fallback Ladder (HeavySLM -> TinyVLM -> Heuristic) & 80C Thermal Latch"]
    Gov --> WAL["DurableOutboxWAL (SQLite WAL FULL · Monotonic Batch Checkpoints)"]
    WAL --> Redact["15-Class OOD Credential Redactor & Isolated audit_sandbox"]
    Redact --> UI["FastAPI + React 19 Apple HIG Forensic Console"]
```

---

## Console Screenshots (Live Production Build · Apple HIG)

| Resilience Inspector (Dark · 1440px) | Resilience Inspector (Light · 1440px) |
| :---: | :---: |
| ![Inspector Dark](docs/screenshots/01_inspector_dark_desktop.png) | ![Inspector Light](docs/screenshots/02_inspector_light_desktop.png) |

| Pi 4B Resilience & WAL Lab (Dark · 1440px) | Security & 15-Class Redact Sandbox (Dark · 1440px) |
| :---: | :---: |
| ![Resilience Lab](docs/screenshots/03_resilience_lab_dark_desktop.png) | ![Security and Redact](docs/screenshots/04_security_dark_desktop.png) |

| Sealed Benchmarks (`10/10` CI Gates) | Tablet (`768px`) & Mobile (`375px`) |
| :---: | :---: |
| ![Benchmarks Dashboard](docs/screenshots/05_benchmarks_dark_desktop.png) | ![Tablet 768](docs/screenshots/06_inspector_tablet_768.png) ![Mobile 375](docs/screenshots/07_inspector_mobile_375.png) |

---

## 3-Tier Sealed External Blind Benchmarks (`10/10` CI Gates Passing)

All 20 unique external dataset files (`32,654,685 B`, strictly outside this repository) are cryptographically verified against the pinned SHA-256 inventory in memory before evaluation executes, and all tracked source files in [docs/test_metrics.json](docs/test_metrics.json) match the current audited tree with zero drift (`verification_status: "evaluated"`, `overall_pass: true`, `drifted_files: []`, `metrics_sha256: a886c271:...:1f016c98`; see [docs/AUDIT_AND_TEST_REPORT.md](docs/AUDIT_AND_TEST_REPORT.md)):

| Benchmark Tier & Dataset | License | Unmodified `jd/tenacity` (`72a0d432`) | `tenacity-pi-edge-resilience` | Verified Gate |
| :--- | :--- | ---: | ---: | :--- |
| **Tier 1A · Dapr & Resilience4j Policy Specs** (`12` specs) | Apache-2.0 | `0/12` (`0.0%`, paired `p95 8.198 ms`) | **`12/12` (`100.0%`, paired `p95 69.361 ms` incl. observed WAL probes)** | **PASS** (`0` errors) |
| **Tier 1B · OmniAnomaly SMD Outage Traces** (`4` nodes, `94,810` rows, `40` windows) | MIT | `10/40` (`25.0%`, `120` OOM) | **`40/40` (`100.0%`)** · **`0` OOM** · **`51.06%` retry storm cut** | **PASS** |
| **Tier 2 · Pi 4B Fault & Adversarial Suite** (`14` cases) | Deterministic | `13` vulnerabilities | **`0` vulnerabilities** (`100.0%` WAL, breaker, 80°C, 4 GB, pickle) | **PASS** |
| **Tier 3 · Interleaved SQLite WAL Outbox** (`120` × `3` rounds, `20%` crash) | Deterministic | `100.0%` (naive per-attempt fsync) | **`100.0%` recovery** · **`76.86%` commit reduction** (`parity: true`) | **PASS** |
| **Tier 3 · DoS, YAML & Policy Bounds** (`7` probes) | Deterministic | Unbounded | **`7/7` (`100.0%` blocked)** | **PASS** |
| **Tier 3 · 15-Class OOD Edge Redaction** (`15` secrets vs `15` benign decoys) | Deterministic | `0%` (unredacted) | **`100.0%` full-span recall · `0.0%` benign FPR** | **PASS** |

---

## REST API Surface (All 8 Locked Routes)

Live FastAPI `app.openapi()` is byte-identical to [backend/docs/openapi.json](backend/docs/openapi.json) (`46,790 B`; see [docs/API_CONTRACT.md](docs/API_CONTRACT.md)):

| Method | Route | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness probe (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | Service metadata, 22-file `jd/tenacity@72a0d432` provenance, live `PI_RES_*` defaults |
| `GET` | `/api/v1/presets` | List 8 deterministic Raspberry Pi 4B embedded AI resilience presets |
| `POST` | `/api/v1/inspect/preset` | Run preset side-by-side on unmodified `jd/tenacity` vs hardened Pi 4B guard |
| `POST` | `/api/v1/inspect/custom` | Run side-by-side comparison on custom call burst & fault injection policy |
| `POST` | `/api/v1/lab/simulate` | Run 2-axis Pi 4B Lab (Retry Storm / 4 GB Fallback + Interleaved SQLite WAL Outbox) |
| `POST` | `/api/v1/security/audit` | Anti-pickle / RFC-8259 gate, isolated `audit_sandbox` replay & 15-class redactor |
| `GET` | `/api/v1/benchmarks` | Fail-closed provenance-verified 3-tier benchmark metrics & verbatim `ci_gates` |

---

## 3-Step Quickstart (Windows / Linux / Raspberry Pi 4B ARM64)

### 1. Backend Setup & Deterministic Tests

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe fastapi "uvicorn[standard]" "pydantic>=2.8" "pydantic-settings>=2.4" "PyYAML>=6.0.2" anyio httpx pytest pytest-asyncio ruff mypy hatchling
uv pip install --python .venv\Scripts\python.exe --no-deps -e backend
$env:PYTHONDONTWRITEBYTECODE = "1"
.\.venv\Scripts\python.exe -B -m pytest tests/backend -v
```

### 2. Start Backend & Apple HIG Frontend Console

```powershell
# Terminal 1: FastAPI backend on :8000
.\.venv\Scripts\python.exe -B -m uvicorn pi_edge_resilience.api:app --host 127.0.0.1 --port 8000

# Terminal 2: React 19 console on :5173 (proxies /api and /health to :8000)
cd frontend
npm install
npm run dev
```

### 3. Reproducing Sealed External Benchmarks

See [datasets/README.md](datasets/README.md) and [docs/USAGE_GUIDE.md](docs/USAGE_GUIDE.md) for pinning the Apache-2.0 Dapr/Resilience4j & MIT OmniAnomaly SMD datasets outside this repository and running:

```powershell
$env:PI_RES_SEALED_DIR = "<external-sealed-dataset-dir>"
.\.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py
```

---

## License & Upstream Attribution

Licensed under the **MIT License** (see [LICENSE](LICENSE)).

Bundles an unmodified copy of [`jd/tenacity`](https://github.com/jd/tenacity) (`commit 72a0d432ffbd14ef7f5d8d41798a3c296db53cfd`) under `backend/upstream_baseline/`:
`Copyright 2016-2026 Julien Danjou` (**Apache License, Version 2.0**, see [backend/upstream_baseline/LICENSE](backend/upstream_baseline/LICENSE)).
