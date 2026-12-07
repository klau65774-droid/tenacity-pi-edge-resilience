# Topic Proposal — Raspberry Pi 4B (4 GB RAM) Embedded AI Workflow Series (#3)

## Portfolio Orthogonality Check

Existing Raspberry Pi 4B Embedded AI Workflow repositories cover:
- **#1 `huey-pi-ai-workflow`** (`coleifer/huey`): Lightweight SQLite task queue & cron batch scheduler.
- **#2 `statemachine-pi-safety-fsm`** (`fgmacedo/python-statemachine`): Deterministic safety-interlocked statechart control plane & GPIO E-Stop guard.

**Orthogonal Gap**: Real-world Pi 4B (4 GB RAM) embedded AI workflows constantly suffer transient CSI camera / I2C sensor glitches, local quantized LLM/VLM memory pressure, 80°C Cortex-A72 thermal throttling, and intermittent LTE/Wi-Fi MQTT uplinks. None of the existing repositories cover **retry-storm suppression, circuit breaking, thermal/RAM-aware graceful model fallback, and SQLite WAL dead-letter outbox recovery**.

---

## Evaluated Indie Candidates (`owner.type == "User"`, Zero Big-Tech Flagships)

| Proposal | Indie Upstream Repo | Stars / License / Size | Last Push | Reproducible Pi 4B 4 GB Gaps | External Blind Datasets (Permissive) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Selected)** | **`jd/tenacity`** | `8,841` / **Apache-2.0** / `789 KB` (`22` core files) | `2026-12-01` | Retry storm amplification (`5x` futile load), `0%` volatile-RAM power-loss survival, RAM/thermal-blind OOM death spirals, non-idempotent side-effect replays, plaintext exception credential leaks | **Dapr + Resilience4j** (`12` Apache-2.0 YAML policy specs) + **NetManAIOps OmniAnomaly SMD** (`4` MIT production node telemetry & ground-truth fault label pairs) |
| 2 | `msiemens/tinydb` | `7,586` / MIT / `1.4 MB` | `2026-12-06` | Full JSON rewrite on every insert causes microSD wear & torn-write corruption on Pi 4B | Overlaps slightly with edge storage/DB repos (`flashdb-edge-tsdb`, `sqlite-vec-hybrid`) |
| 3 | `tkem/cachetools` | `2,799` / MIT / `769 KB` | `2026-12-01` | Volatile in-memory LRU/TTL loses warm inference cache across power cuts; lacks byte-cap & stampede locks | Smaller fault-recovery surface than full retry + circuit-breaker + outbox orchestration |

## Selected Project: Proposal 1 — `tenacity-pi-edge-resilience`

Builds a **100% CPU-local, zero-Docker, zero-Redis, zero-paid-API** hardened embedded AI resilience runtime and Apple macOS Sequoia / iOS 18 HIG forensic console directly atop unmodified `jd/tenacity@72a0d432ffbd14ef7f5d8d41798a3c296db53cfd`.
