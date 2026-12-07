# Repository Engineering Standards (`tenacity-pi-edge-resilience`)

1. **Immutable Upstream Baseline**: `backend/upstream_baseline/` holds an unmodified, cryptographically pinned snapshot of `jd/tenacity@72a0d432ffbd14ef7f5d8d41798a3c296db53cfd` (Apache-2.0, `22` canonical files verified by `UPSTREAM_META.json`). NEVER modify files inside `backend/upstream_baseline/` and always execute Python with `PYTHONDONTWRITEBYTECODE=1` / `python -B`.
2. **Raspberry Pi 4B (4 GB RAM) Hard Invariants**:
   - Enforce `max_ai_ram_mb <= total_ram_mb - os_reserve_mb` (default `2560 MB` cap on 4 GB hardware) with deterministic fallback tier downgrade (`HeavySLM -> TinyVLM -> Heuristic`).
   - Enforce circuit-breaker tripping + strict retry token budget (`<= 20%` amplification cap) to prevent Cortex-A72 retry storms.
   - Enforce thermal interlock (`warn 75°C`, `critical 80°C`) with adaptive backoff and fail-closed shedding.
   - Persist retry checkpoints & dead-letter outbox entries in SQLite WAL (`synchronous=FULL`, `busy_timeout=5000 ms`) with monotonic checkpoint guards.
   - Enforce anti-pickle deserialization blocking, strict RFC-8259 JSON admission, idempotency replay fencing, and 15-class OOD secret redaction (`100%` full-span recall, `0%` benign FPR).
3. **Contract & Provenance**: Keep `backend/docs/openapi.json` byte-identical to live `app.openapi()` and keep `docs/test_metrics.json` fail-closed verified against the current working tree.
4. **Zero Static Secret Literals or Local Paths**: Construct synthetic test credentials programmatically; never commit local paths, usernames, or proxy URLs.
