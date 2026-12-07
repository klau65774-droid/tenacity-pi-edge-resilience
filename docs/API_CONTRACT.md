# REST API Contract (`tenacity-pi-edge-resilience`)

All routes are served by FastAPI (`pi_edge_resilience.api:create_app`) and locked byte-for-byte in `backend/docs/openapi.json`.

## Global Transport Guarantees

- **Health probe**: `GET /health` -> `200 OK {"status": "ok"}`
- **Request ID**: Every response (including CORS preflight, 4xx, and 5xx) carries `X-Request-Id`.
- **Body size cap**: Strict ASGI streaming byte cap (`PI_RES_MAX_REQUEST_BYTES`, default `262144` bytes). Oversized or malformed `Content-Length` / chunked payloads return `413 Payload Too Large` or `400 Bad Request` cleanly without leaking stack traces.
- **Error envelope**: `{"error": {"code": "<CODE>", "message": "<SAFE_MESSAGE>", "request_id": "<ID>"}}`.

## Locked Routes (8)

| Method | Route | Request Body | Response Schema |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | — | `HealthResponse` (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | — | `MetaResponse` (service metadata, 22-file `jd/tenacity@72a0d432` provenance, live `PI_RES_*` Pi 4B defaults) |
| `GET` | `/api/v1/presets` | — | `PresetListResponse` (`8` deterministic Raspberry Pi 4B resilience presets) |
| `POST` | `/api/v1/inspect/preset` | `{"preset_id": "<id>"}` | `InspectResponse` (unmodified `jd/tenacity` vs hardened guard side-by-side metrics, attempts, breaker state, fallback tier, WAL outbox, trace) |
| `POST` | `/api/v1/inspect/custom` | `CustomInspectRequest` (`calls`, `policy`, `faults`, `title?`, `description?`) | `InspectResponse` |
| `POST` | `/api/v1/lab/simulate` | `LabSimulateRequest` (`storm`, `wal_outbox`) | `LabSimulateResponse` (Axis 1 retry-storm / circuit-breaker / 4 GB & 80°C fallback + Axis 2 interleaved SQLite WAL `synchronous=FULL` outbox crash recovery & clean parity) |
| `POST` | `/api/v1/security/audit` | `SecurityAuditRequest` (`payload_text?`, `log_text`, `idempotency_key?`, `record_replay?`) | `SecurityAuditResponse` (anti-pickle / RFC-8259 gate, isolated `audit_sandbox` replay fence, 15-class OOD full-span redaction) |
| `GET` | `/api/v1/benchmarks` | — | `BenchmarksResponse` (fail-closed provenance-verified 3-tier external blind metrics + verbatim 10 `ci_gates`) |

## Non-Sensitive Environment Variables (`.env.example`)

`PI_RES_TOTAL_RAM_MB`, `PI_RES_OS_RESERVE_MB`, `PI_RES_MAX_AI_RAM_MB`, `PI_RES_THERMAL_WARN_C`, `PI_RES_THERMAL_CRITICAL_C`, `PI_RES_MAX_ATTEMPTS`, `PI_RES_BASE_BACKOFF_MS`, `PI_RES_MAX_BACKOFF_MS`, `PI_RES_BREAKER_FAILURE_THRESHOLD`, `PI_RES_BREAKER_RESET_MS`, `PI_RES_RETRY_BUDGET_RATIO`, `PI_RES_SQLITE_BUSY_TIMEOUT_MS`, `PI_RES_MAX_REQUEST_BYTES`, `PI_RES_REPLAY_TTL_SECONDS`, `PI_RES_CORS_ORIGINS`, `PI_RES_SEALED_DIR`.
