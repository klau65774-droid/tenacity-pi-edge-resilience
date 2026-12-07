# Usage & Raspberry Pi 4B (4 GB RAM) Deployment Guide

This guide covers running `tenacity-pi-edge-resilience` locally on Windows/Linux workstations and directly on **Raspberry Pi 4B (4 GB RAM, Raspberry Pi OS 64-bit / ARM64)**.

---

## 1. Installing on Raspberry Pi 4B (4 GB RAM, ARM64)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install ./backend

export PI_RES_TOTAL_RAM_MB=4096
export PI_RES_OS_RESERVE_MB=1024
export PI_RES_MAX_AI_RAM_MB=2560
export PI_RES_THERMAL_WARN_C=75.0
export PI_RES_THERMAL_CRITICAL_C=80.0
export PI_RES_MAX_ATTEMPTS=4
export PI_RES_BREAKER_FAILURE_THRESHOLD=3
export PI_RES_RETRY_BUDGET_RATIO=0.20
export PI_RES_SQLITE_BUSY_TIMEOUT_MS=5000

PYTHONDONTWRITEBYTECODE=1 python -B -m uvicorn pi_edge_resilience.api:app --host 127.0.0.1 --port 8000
```

---

## 2. Python Library Quickstart

```python
from pi_edge_resilience.resilience_runtime import (
    EdgeCallSpec,
    FaultInjectionProfile,
    PiResiliencePolicy,
    execute_guard_resilience_burst,
)

policy = PiResiliencePolicy(
    max_ai_ram_mb=2560,
    thermal_warn_c=75.0,
    thermal_critical_c=80.0,
    max_attempts=4,
    breaker_failure_threshold=3,
    retry_budget_ratio=0.20,
)

calls = [
    EdgeCallSpec(id="c0", label="Frame #1", timestamp_ms=100, model_tier="HeavySLM", model_ram_mb=1920),
    EdgeCallSpec(id="c1", label="Frame #2", timestamp_ms=280, model_tier="HeavySLM", model_ram_mb=1920, transient_failures=1),
]

report = execute_guard_resilience_burst(
    calls,
    policy=policy,
    faults=FaultInjectionProfile(inject_ram_pressure_mb=1100, inject_power_loss_at_index=1),
)
assert report.oom_breaches == 0
assert report.recovered_from_crash is True
```

---

## 3. REST API Examples

```powershell
# Inspect a built-in Pi 4B resilience scenario
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/inspect/preset" `
  -ContentType "application/json" `
  -Body '{"preset_id":"retry_storm_breaker"}'

# Run the 2-axis Pi 4B Resilience & WAL Lab
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/lab/simulate" `
  -ContentType "application/json" `
  -Body '{"storm":{"workload_calls":24,"outage_burst_len":8},"wal_outbox":{"batch_transitions":120,"crash_rate":0.2,"rounds":3}}'
```

---

## 4. Packaging Verification (`wheel` and `sdist -> wheel`)

Both direct wheel builds and wheel rebuilds from an unpacked source distribution include all 22 unmodified `jd/tenacity` baseline files (`+ UPSTREAM_META.json` = 23 entries), 10 bundled smoke samples, both MIT & Apache-2.0 licenses, and `0` `.pyc` files:

```powershell
uv build --wheel --sdist backend
```

---

## 5. Reproducing the 3-Tier Sealed External Benchmarks

1. Download the 20 pinned Apache-2.0 Dapr/Resilience4j & MIT OmniAnomaly SMD files documented in [datasets/README.md](../datasets/README.md) into an external directory outside this repository.
2. Run:

```powershell
$env:PI_RES_SEALED_DIR = "<external-sealed-dir>"
$env:PYTHONDONTWRITEBYTECODE = "1"
.\.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py
```

3. Verify `GET /api/v1/benchmarks` reports `verification_status: "evaluated"`, `overall_pass: true`, all 10 `ci_gates` passing, and `drifted_files: []`.
