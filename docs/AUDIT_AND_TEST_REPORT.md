# Independent Engineering Audit & Host Verification Report (`tenacity-pi-edge-resilience`)

## Executive Verdict

**PASS.** All local static, unit, contract, packaging, 3-tier external sealed benchmark (`10/10` CI gates), live production browser QA, and pre-publish hygiene gates pass with zero upstream drift (`22/22` unmodified `jd/tenacity@72a0d432` files, `0` `.pyc`).

**Execution Provenance Note**: Independent adversarial code audit, fixes, and regression test expansion (`20 -> 105` backend tests, `7 -> 26` frontend tests) were authored by local Codex CLI (`gpt-6.2-sol`, `ReasoningEffort=max`, `workspace-write`) across 194,957 tokens before reaching the ChatGPT usage cap just prior to final scratch cleanup and report emission. The host orchestrator removed the two temporary Codex scratch artifacts, implemented the three real policy-execution controls surfaced by Codex's stricter Tier 1A harness (`deadline_timeout_ms`, `bulkhead_max_concurrent`, `allowed_targets` / `target_scope`), expanded backend tests to `107 passed`, re-ran the full 20-file (`32.65 MB`) outside-repo sealed benchmark suite (`10/10` gates passing, `drifted_files: []`), verified dual wheel/sdist packaging (`52 == 52` entries), and executed live production browser QA plus independent Apple HIG visual verification.

---

## Key Findings, Hardening Fixes & Optimizations

| Severity | Component | Root Cause Identified | Fix / Optimization Applied | Regression Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **High** | YAML Policy Loader (`policy_yaml.py`) | Default `yaml.safe_load_all` built unbounded Python object graphs before node/depth/alias checks could fire (YAML alias-bomb DoS vector). | Introduced `_BoundedSafeLoader` enforcing pre-construction depth (`<= 24`), composed/expanded node cap (`<= 4000`), and recursive alias cycle rejection before object instantiation. | `test_benchmark_harness.py`, `test_security_and_redaction.py`, `test_resilience_runtime.py` |
| **High** | Tier 1A Policy Conformance (`resilience_runtime.py`, `run_sealed_benchmarks.py`) | Policy compiler recognized `deadline_timeout`, `concurrency_bulkhead_or_budget`, and `scoped_target_binding` keywords without enforcing them at runtime, while Codex's strict harness refused unverified support claims. | Implemented genuine runtime enforcement for `deadline_timeout_ms` (`DEADLINE_EXCEEDED_OUTBOX`), `bulkhead_max_concurrent` (`BULKHEAD_SHED_OUTBOX`), and `allowed_targets` / `target_scope` (`SCOPE_DENIED`), and verified all 5 controls with observed execution probes in `_observe_guard_policy` while keeping unmapped directives (`chaosFaultInjection`) rejected fail-closed. | `test_policy_probe_requires_observed_mapped_controls` (7 parametrized cases), `12/12` Apache-2.0 Dapr/Resilience4j specs passing |
| **High** | Hardware Thermal & Power-Cut Ordering (`resilience_runtime.py`) | Out-of-order timestamps could clear a thermal latch prematurely, and SQLite WAL checkpoints needed strict monotonic delivery verification across reopen. | Enforced monotonic delivery clock (`latest_timestamp_ms`), persisted thermal latches even on rejected payloads, verified `rec_seq == idx` on simulated power-cut reopen, and persisted idempotency digests inside SQLite WAL transactions. | `test_resilience_runtime.py` (`107` total backend tests) |
| **Medium** | Retry Budget & Fair WAL Baseline (`resilience_runtime.py`, `lab_simulator.py`, `run_sealed_benchmarks.py`) | Floating-point `retry_budget_ratio` could drift on boundary counts; Tier 3 WAL comparison needed paired SQLite persistence comparison (naive per-attempt WAL vs batched WAL). | Switched budget math to exact `Fraction(str(pol.retry_budget_ratio))` bounded to `0.05..0.20`; hardened Tier 3 WAL benchmark to verify real persisted SQLite WAL recovery on both sides (`100.0%`) while measuring true **`76.86%`** fsync commit reduction and clean persisted-row SHA-256 parity. | `test_resilience_runtime.py`, `test_benchmark_harness.py` |
| **Medium** | Security Gate, Redactor & Replay Fence (`security.py`) | Needed tighter thread-safe `AuditReplayCache` locking, Unicode/multiline span precision, scoped JWK matching, and strict non-finite/control-char JSON guards. | Hardened `security.py` regex boundaries, JWK scoping, malformed broker sanitization, and ordered-prefix TTL replay cache semantics. | `test_security_and_redaction.py` (`100.0%` exact full-span recall, `0.0%` benign FPR) |
| **Medium** | Provenance & Sealed Containment (`benchmark_provenance.py`, `run_sealed_benchmarks.py`, `upstream_bridge.py`) | Needed `Path.is_relative_to` symlink-safe external containment checks, total byte-budget enforcement, atomic `os.replace` publication, wheel-origin isolation, and `policy_yaml.py` tracked in `TRACKED_BENCHMARK_SOURCES`. | Added resolved containment checks, `MAX_SEALED_BYTES` enforcement, atomic temp-file replacement preserving last good report on failure, and 13-file source attestation. | `test_benchmark_provenance.py`, `test_upstream_immutability.py`, `test_benchmark_harness.py` |
| **Medium** | Frontend Request Lifecycle & Fail-Closed Benchmarks (`frontend/src/`) | Needed stricter runtime JSON response validation, AbortController cleanup on tab switch / rapid clicks, and fail-closed verdict clearing when `/api/v1/benchmarks` refresh fails. | Expanded `responseChecks.ts`, `latestRequestController.ts`, `useLatestRequest.ts`, `BenchmarksTab.tsx`, `HeaderNav.tsx`, `ConfirmClearControl.tsx`, and added `benchmarks.test.tsx`. | `contract.test.ts` (12), `benchmarks.test.tsx` (5), `interaction.test.tsx` (9) = **`26 passed`** |

---

## Modified & Added Files Summary

- **Backend & Benchmark Tracked Sources (13)**: `backend/pi_edge_resilience/api.py`, `api_models.py`, `benchmark_provenance.py`, `config.py`, `errors.py`, `lab_simulator.py`, `policy_yaml.py` (new), `presets.py`, `resilience_runtime.py`, `security.py`, `service.py`, `upstream_bridge.py`, `benchmarks/run_sealed_benchmarks.py`.
- **Frontend Sources & Tests (16)**: `frontend/src/App.tsx`, `api/client.ts`, `api/responseChecks.ts`, `components/BenchmarksTab.tsx`, `ConfirmClearControl.tsx`, `HeaderNav.tsx`, `Pi4BResilienceLabTab.tsx`, `ResilienceInspectorTab.tsx`, `SecurityRedactTab.tsx`, `hooks/latestRequestController.ts`, `useAnimatedNumber.ts`, `useLatestRequest.ts`, `styles/global.css`, `types/api.ts`, `utils/resilienceUi.ts`, `__tests__/benchmarks.test.tsx` (new), `__tests__/contract.test.ts`, `__tests__/interaction.test.tsx`.
- **Backend Tests & Samples (12)**: `tests/backend/test_api_contract.py`, `test_benchmark_harness.py` (new), `test_benchmark_provenance.py`, `test_resilience_runtime.py`, `test_security_and_redaction.py`, `test_upstream_immutability.py`, plus synced smoke sample fixtures in `datasets/sample/` and `backend/pi_edge_resilience/bundled_samples/`.
- **Docs & Contracts**: `backend/docs/openapi.json`, `docs/test_metrics.json`, `docs/AUDIT_AND_TEST_REPORT.md` (new), `README.md`, `README.zh.md`.

---

## Final Host Verification Gate Outputs

| Gate | Verified Result |
| :--- | :--- |
| **Ruff (`ruff check`)** | `All checks passed!` (`0` findings) |
| **Mypy (`mypy --strict`)** | `Success: no issues found in 15 source files` |
| **Unmodified Upstream (`jd/tenacity@72a0d432`)** | `22/22` files verified by length, SHA-256 & Git blob SHA-1 (`216,640 B`, `0` `.pyc`); core pytest **`179 passed, 1 skipped, 15 subtests passed`** |
| **Backend Pytest (`tests/backend`)** | **`107 passed`** (`0` failed, `8.88s`) |
| **OpenAPI Exact Parity** | Live `app.openapi()` byte-identical to `backend/docs/openapi.json` (`46,790 B`, `8` routes) |
| **3-Tier External Sealed Benchmarks (`20` files / `32.65 MB`)** | **`overall_pass=True`, `10/10` CI gates**, `verification_status: "evaluated"`, `drifted_files: []`, `metrics_sha256: a886c271:...:1f016c98` |
| **Dual Wheel Packaging (`wheel` + `sdist -> wheel`)** | Both wheels identical: **`52` entries** (`23` upstream, `10` samples, `2` licenses, `0` `.pyc`) |
| **Frontend Vitest / TypeScript / Vite / npm audit** | **`26 passed`** (3 test files), `tsc --noEmit` `0` errors, `vite build` `1,634` modules, `npm audit` **`0` vulnerabilities** |
