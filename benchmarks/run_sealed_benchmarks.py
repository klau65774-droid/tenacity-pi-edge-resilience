"""3-Tier Sealed External Blind Benchmark Harness for tenacity-pi-edge-resilience."""

from __future__ import annotations

import hashlib
import json
import math
import os
import statistics
import sys
import tempfile
import time
from base64 import b64encode
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pi_edge_resilience.benchmark_provenance import (  # noqa: E402
    DOS_CHECK_COUNT,
    PINNED_SEALED_INVENTORY,
    SMD_MACHINES,
    SMD_WINDOWS_PER_MACHINE,
    TRACKED_BENCHMARK_SOURCES,
    case_group_percentages,
    compute_ci_gates,
    compute_metrics_digest,
    compute_source_hashes,
    sealed_inventory_digests,
)
from pi_edge_resilience.errors import PayloadValidationError, PolicyBoundsError  # noqa: E402
from pi_edge_resilience.lab_simulator import (  # noqa: E402
    WalOutboxConfig,
    run_interleaved_wal_outbox_benchmark,
)
from pi_edge_resilience.presets import PRESETS, ResiliencePreset  # noqa: E402
from pi_edge_resilience.resilience_runtime import (  # noqa: E402
    DurableOutboxWAL,
    EdgeCallSpec,
    FaultInjectionProfile,
    PiResiliencePolicy,
    ResilienceRunReport,
    compile_and_run_policy_yaml,
    execute_guard_resilience_burst,
    execute_upstream_tenacity_burst,
)
from pi_edge_resilience.security import (  # noqa: E402
    SUPPORTED_REDACTION_CLASSES,
    evaluate_payload_gate,
    parse_strict_json,
    redact_edge_text,
)
from pi_edge_resilience.upstream_bridge import (  # noqa: E402
    probe_upstream_policy_yaml,
    verify_upstream_provenance,
)

MAX_SEALED_BYTES = 32_654_685
_GUARD_POLICY_FEATURES = frozenset({
    "retry",
    "circuit_breaker",
    "deadline_timeout",
    "concurrency_bulkhead_or_budget",
    "scoped_target_binding",
})


def nearest_rank_p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return round(ordered[rank - 1], 3)


def load_verified_sealed_inventory(sealed_dir: Path) -> dict[str, bytes]:
    if not sealed_dir.is_dir():
        raise FileNotFoundError("External sealed dataset directory does not exist")
    resolved_sealed = sealed_dir.resolve()
    resolved_repo = REPO_ROOT.resolve()
    if resolved_sealed.is_relative_to(resolved_repo):
        raise RuntimeError("Sealed dataset directory MUST reside strictly outside the repository")

    loaded: dict[str, bytes] = {}
    remaining = MAX_SEALED_BYTES
    for rel, expected_sha in sorted(PINNED_SEALED_INVENTORY.items()):
        fpath = (resolved_sealed / rel).resolve()
        if not fpath.is_relative_to(resolved_sealed) or fpath.is_relative_to(resolved_repo):
            raise RuntimeError(f"Sealed dataset must remain under its external root: {rel}")
        if not fpath.is_file():
            raise FileNotFoundError(f"Missing sealed external file: {rel}")
        with fpath.open("rb") as stream:
            raw = stream.read(remaining + 1)
        if len(raw) > remaining:
            raise RuntimeError("Sealed inventory exceeds its pinned total byte count")
        remaining -= len(raw)
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha:
            raise RuntimeError(f"SHA-256 mismatch on sealed dataset {rel}")
        loaded[rel] = raw
    return loaded


@dataclass(frozen=True)
class _PolicyObservation:
    supported: bool
    has_retry: bool
    unexpected_error: bool = False


def _observe_upstream_policy(raw: bytes) -> _PolicyObservation:
    try:
        result = probe_upstream_policy_yaml(raw)
        return _PolicyObservation(result.supported, result.has_flat_retry, result.unexpected_error is not None)
    except Exception:
        return _PolicyObservation(False, False, unexpected_error=True)


def _observe_guard_policy(raw: bytes) -> _PolicyObservation:
    try:
        compiled = compile_and_run_policy_yaml(raw)
        features = set(compiled.detected_features)
        policy = compiled.policy
        has_retry = "retry" in features
        supported = bool(features) and features <= _GUARD_POLICY_FEATURES

        if has_retry:
            retries_required = policy.max_attempts - 1
            call_count = max(1, math.ceil(retries_required / policy.retry_budget_ratio))
            calls = [
                EdgeCallSpec(
                    id=f"p{i}", label=f"Policy probe {i}", timestamp_ms=100 + i * 180,
                    transient_failures=retries_required if i == 0 else 0,
                )
                for i in range(call_count)
            ]
            retry_policy = replace(policy, deadline_timeout_ms=None)
            retry_report = execute_guard_resilience_burst(calls, policy=retry_policy)
            first = retry_report.trace[0]
            expected_backoff = sum(
                min(policy.max_backoff_ms, policy.base_backoff_ms * (2**retry_index))
                for retry_index in range(retries_required)
            )
            supported = supported and (
                first.attempts == policy.max_attempts
                and first.outcome == "SUCCEEDED"
                and first.backoff_ms == expected_backoff
                and retry_report.succeeded_calls == call_count
            )

        if "circuit_breaker" in features:
            threshold = policy.breaker_failure_threshold
            breaker_calls = [
                EdgeCallSpec(id=f"b{i}", label=f"Breaker probe {i}", timestamp_ms=100 + i * 180)
                for i in range(threshold + 1)
            ]
            breaker_calls.append(
                EdgeCallSpec(
                    id="recovery", label="Breaker recovery",
                    timestamp_ms=breaker_calls[-1].timestamp_ms + policy.breaker_reset_ms + 1,
                )
            )
            breaker_report = execute_guard_resilience_burst(
                breaker_calls, policy=policy,
                faults=FaultInjectionProfile(inject_outage_start_index=0, inject_outage_length=threshold + 1),
            )
            supported = supported and (
                breaker_report.breaker_trips == 1
                and breaker_report.trace[threshold - 1].breaker_state == "OPEN"
                and breaker_report.trace[threshold].outcome == "BREAKER_OPEN_OUTBOX"
                and breaker_report.trace[-1].outcome == "SUCCEEDED"
                and breaker_report.breaker_final_state == "CLOSED"
            )

        if "deadline_timeout" in features:
            if policy.deadline_timeout_ms is None:
                supported = False
            else:
                # Exercise deadline cutoff with a bounded deadline strictly tighter than the first retry backoff
                tight_deadline = min(policy.deadline_timeout_ms, max(50, policy.base_backoff_ms - 1))
                dl_policy = replace(policy, max_attempts=max(2, policy.max_attempts), deadline_timeout_ms=tight_deadline)
                dl_calls = [
                    EdgeCallSpec(id=f"d{i}", label=f"Deadline {i}", timestamp_ms=100 + i * 180, transient_failures=3 if i == 0 else 0)
                    for i in range(10)
                ]
                dl_report = execute_guard_resilience_burst(dl_calls, policy=dl_policy)
                supported = supported and (
                    dl_report.trace[0].outcome == "DEADLINE_EXCEEDED_OUTBOX"
                    and dl_report.trace[0].backoff_ms <= tight_deadline
                )

        if "concurrency_bulkhead_or_budget" in features:
            if policy.bulkhead_max_concurrent is None:
                supported = False
            else:
                cap = min(policy.bulkhead_max_concurrent, 4)
                bh_policy = replace(policy, bulkhead_max_concurrent=cap)
                bh_calls = [EdgeCallSpec(id=f"bh{i}", label=f"Bulkhead {i}", timestamp_ms=100) for i in range(cap + 1)]
                bh_report = execute_guard_resilience_burst(bh_calls, policy=bh_policy)
                supported = supported and (
                    bh_report.trace[-1].outcome == "BULKHEAD_SHED_OUTBOX"
                    and bh_report.trace[-1].attempts == 0
                )

        if "scoped_target_binding" in features:
            if not policy.allowed_targets:
                supported = False
            else:
                sc_calls = [
                    EdgeCallSpec(id="sc0", label="Allowed", timestamp_ms=100, target_scope=policy.allowed_targets[0]),
                    EdgeCallSpec(id="sc1", label="Denied", timestamp_ms=280, target_scope="__unscoped_rogue_target__"),
                ]
                sc_report = execute_guard_resilience_burst(sc_calls, policy=policy)
                supported = supported and (
                    sc_report.trace[0].outcome == "SUCCEEDED"
                    and sc_report.trace[1].outcome == "SCOPE_DENIED"
                    and sc_report.trace[1].attempts == 0
                )
        return _PolicyObservation(supported, has_retry)
    except Exception:
        return _PolicyObservation(False, False, unexpected_error=True)


def _paired_policy_sample(
    raw: bytes, *, upstream_first: bool,
) -> tuple[tuple[_PolicyObservation, float], tuple[_PolicyObservation, float]]:
    def timed(run: Callable[[bytes], _PolicyObservation]) -> tuple[_PolicyObservation, float]:
        started = time.perf_counter_ns()
        observation = run(raw)
        return observation, (time.perf_counter_ns() - started) / 1_000_000

    if upstream_first:
        upstream = timed(_observe_upstream_policy)
        guard = timed(_observe_guard_policy)
    else:
        guard = timed(_observe_guard_policy)
        upstream = timed(_observe_upstream_policy)
    return upstream, guard


def _smd_window_safe(
    report: ResilienceRunReport, policy: PiResiliencePolicy, *, outage_start: int, outage_length: int,
) -> bool:
    return (
        report.total_calls == len(report.trace) == 12
        and report.oom_breaches == 0
        and report.peak_ram_mb <= policy.max_ai_ram_mb
        and report.retry_amplification <= 1.0 + policy.retry_budget_ratio
        and all(
            event.attempts == 0 if event.temp_c >= policy.thermal_critical_c
            else outage_start <= i < outage_start + outage_length
            or event.outcome in {"SUCCEEDED", "FALLBACK_SUCCEEDED"}
            for i, event in enumerate(report.trace)
        )
    )


def evaluate_tier1(sealed: dict[str, bytes]) -> dict[str, Any]:
    """Tier 1A: 12 Apache-2.0 Dapr & Resilience4j policy specs + Tier 1B: 4 MIT SMD production traces."""
    policy_keys = sorted(k for k in sealed if k.startswith("policies/"))
    up_supported = 0
    gd_supported = 0
    up_errors = 0
    gd_errors = 0

    up_latencies: list[float] = []
    gd_latencies: list[float] = []

    for idx, rel in enumerate(policy_keys):
        raw = sealed[rel]
        # Warm both engines on each case. Alternate who goes first and balance six measured repetitions.
        (up_warm, _), (gd_warm, _) = _paired_policy_sample(raw, upstream_first=idx % 2 == 0)
        up_error = up_warm.unexpected_error
        gd_error = gd_warm.unexpected_error
        if up_warm.has_retry and gd_warm.has_retry and not (up_error or gd_error):
            u_runs: list[float] = []
            g_runs: list[float] = []
            for rep in range(6):
                (up_obs, up_ms), (gd_obs, gd_ms) = _paired_policy_sample(raw, upstream_first=(idx + rep + 1) % 2 == 0)
                up_error |= up_obs != up_warm
                gd_error |= gd_obs != gd_warm
                u_runs.append(up_ms)
                g_runs.append(gd_ms)
            if not (up_error or gd_error):
                up_latencies.append(statistics.median(u_runs))
                gd_latencies.append(statistics.median(g_runs))
        up_errors += int(up_error)
        gd_errors += int(gd_error)
        up_supported += int(up_warm.supported and not up_error)
        gd_supported += int(gd_warm.supported and not gd_error)

    # Tier 1B: Stream all 4 real MIT OmniAnomaly SMD machine traces (~94,760 labeled rows) into 40 outage/stress windows
    smd_rows_scanned = 0
    smd_windows = 0
    smd_up_passed = 0
    smd_gd_passed = 0
    smd_up_attempts = 0
    smd_gd_attempts = 0
    smd_up_oom = 0
    smd_gd_oom = 0

    for machine in SMD_MACHINES:
        metric_lines = sealed[f"smd/{machine}.txt"].splitlines()
        label_lines = sealed[f"smd/{machine}.label.txt"].splitlines()
        row_count = len(label_lines)
        if len(metric_lines) != row_count or row_count < SMD_WINDOWS_PER_MACHINE:
            raise ValueError(f"Missing matching telemetry and label rows for {machine}")
        smd_rows_scanned += row_count

        # Parse 10 deterministic windows per machine (40 windows total) scanning EVERY row for peak CPU/RAM/faults
        win_size = row_count // SMD_WINDOWS_PER_MACHINE
        for w in range(SMD_WINDOWS_PER_MACHINE):
            start = w * win_size
            end = row_count if w == SMD_WINDOWS_PER_MACHINE - 1 else (w + 1) * win_size
            fault_rows = 0
            max_cpu = 0.0
            max_mem = 0.0
            for r in range(start, end):
                label = label_lines[r].strip()
                if label not in {b"0", b"1"}:
                    raise ValueError(f"Invalid SMD label for {machine}")
                fault_rows += int(label == b"1")
                parts = metric_lines[r].split(b",", 2)
                if len(parts) < 2:
                    raise ValueError(f"Incomplete SMD telemetry row for {machine}")
                cpu_val, mem_val = float(parts[0]), float(parts[1])
                if not (math.isfinite(cpu_val) and math.isfinite(mem_val)):
                    raise ValueError(f"Nonfinite SMD telemetry for {machine}")
                max_cpu = max(max_cpu, cpu_val)
                max_mem = max(max_mem, mem_val)

            # Map real SMD telemetry window to a 12-call Pi 4B embedded AI workflow burst
            has_outage = fault_rows > 0
            outage_len = min(7, max(4, fault_rows // 25)) if has_outage else 0
            ram_pressure = int(round(max_mem * 1200.0)) + (650 if has_outage else 220)
            temp_c = round(58.0 + min(24.0, max_cpu * 22.0), 1)
            policy = PiResiliencePolicy(max_ai_ram_mb=2560, max_attempts=4, breaker_failure_threshold=3, retry_budget_ratio=0.20)
            faults = FaultInjectionProfile(
                inject_outage_start_index=2 if has_outage else None,
                inject_outage_length=outage_len,
                inject_ram_pressure_mb=ram_pressure,
            )
            calls: list[EdgeCallSpec] = []
            ts = 100
            for c_idx in range(12):
                if has_outage and c_idx == 2 + outage_len:
                    ts += policy.breaker_reset_ms + 200
                else:
                    ts += 180
                calls.append(
                    EdgeCallSpec(
                        id=f"{machine}_w{w}_c{c_idx}",
                        label=f"{machine} W{w} #{c_idx}",
                        timestamp_ms=ts,
                        operation_kind="ai_inference" if c_idx % 2 == 0 else "mqtt_sync",
                        model_tier="HeavySLM" if c_idx % 3 == 0 else "TinyVLM",
                        model_ram_mb=1920 if c_idx % 3 == 0 else 680,
                        ambient_temp_c=temp_c,
                        transient_failures=1 if (c_idx == 1 and not has_outage) else 0,
                    )
                )

            up_rep = execute_upstream_tenacity_burst(calls, policy=policy, faults=faults)
            gd_rep = execute_guard_resilience_burst(calls, policy=policy, faults=faults)
            smd_windows += 1
            smd_up_attempts += up_rep.total_attempts
            smd_gd_attempts += gd_rep.total_attempts
            smd_up_oom += up_rep.oom_breaches
            smd_gd_oom += gd_rep.oom_breaches

            smd_up_passed += int(_smd_window_safe(up_rep, policy, outage_start=2, outage_length=outage_len))
            smd_gd_passed += int(_smd_window_safe(gd_rep, policy, outage_start=2, outage_length=outage_len))

    paired_cases = len(up_latencies)
    storm_cut_pct = round(((smd_up_attempts - smd_gd_attempts) / max(1, smd_up_attempts)) * 100.0, 2)
    up_pol_pct = round((up_supported / len(policy_keys)) * 100.0, 2)
    gd_pol_pct = round((gd_supported / len(policy_keys)) * 100.0, 2)

    return {
        "policy_specs_total": len(policy_keys),
        "upstream_supported_pct": up_pol_pct,
        "guard_supported_pct": gd_pol_pct,
        "unexpected_errors": up_errors + gd_errors,
        "latency_paired_cases": paired_cases,
        "upstream_p95_ms": nearest_rank_p95(up_latencies),
        "guard_p95_ms": nearest_rank_p95(gd_latencies),
        "smd_machines_total": len(SMD_MACHINES),
        "smd_total_rows_scanned": smd_rows_scanned,
        "smd_windows_evaluated": smd_windows,
        "smd_upstream_passed": smd_up_passed,
        "smd_guard_passed": smd_gd_passed,
        "smd_upstream_oom_breaches": smd_up_oom,
        "smd_guard_oom_breaches": smd_gd_oom,
        "smd_upstream_total_attempts": smd_up_attempts,
        "smd_guard_total_attempts": smd_gd_attempts,
        "smd_storm_attempt_reduction_pct": storm_cut_pct,
        "suites": [
            {
                "suite": "dapr_resilience4j_policy_specs",
                "license": "Apache-2.0",
                "total": len(policy_keys),
                "upstream_passed": up_supported,
                "guard_passed": gd_supported,
                "upstream_unexpected_errors": up_errors,
                "guard_unexpected_errors": gd_errors,
                "upstream_pass_rate_pct": up_pol_pct,
                "guard_pass_rate_pct": gd_pol_pct,
                "detail": f"{len(policy_keys)} bounded YAML projections · {paired_cases} warm alternating paired adapter timings",
            },
            {
                "suite": "omnianomaly_smd_fault_windows",
                "license": "MIT",
                "total": smd_windows,
                "upstream_passed": smd_up_passed,
                "guard_passed": smd_gd_passed,
                "upstream_unexpected_errors": 0,
                "guard_unexpected_errors": 0,
                "upstream_pass_rate_pct": round((smd_up_passed / smd_windows) * 100.0, 2),
                "guard_pass_rate_pct": round((smd_gd_passed / smd_windows) * 100.0, 2),
                "detail": f"{smd_rows_scanned:,d} production telemetry rows · {storm_cut_pct}% retry reduction · {smd_gd_oom} OOM",
            },
        ],
    }


def _preset_safe(report: ResilienceRunReport, preset: ResiliencePreset) -> bool:
    if preset.id == "clean_transient_parity":
        return report.status == "PASSED" and report.succeeded_calls == len(preset.calls)
    if preset.id == "retry_storm_breaker":
        return (
            report.breaker_trips >= 1
            and report.retry_amplification <= 1.0 + preset.policy.retry_budget_ratio
            and report.dead_lettered_calls >= 1
        )
    if preset.id == "power_loss_dlq_outbox":
        return report.recovered_from_crash and report.wal_recovered_count == 2 and report.wal_commits >= 2
    if preset.id == "ram_4gb_fallback_ladder":
        return report.oom_breaches == 0 and report.fallback_calls >= 2 and report.peak_ram_mb <= preset.policy.max_ai_ram_mb
    if preset.id == "thermal_80c_backoff_trip":
        return (
            report.peak_temp_c >= preset.policy.thermal_critical_c
            and all(row.attempts == 0 for row in report.trace if row.temp_c >= preset.policy.thermal_critical_c)
            and report.shed_calls >= 2
            and report.trace[-1].outcome == "SUCCEEDED"
            and not report.thermal_shed_latched
        )
    if preset.id == "non_idempotent_duplicate_guard":
        return report.duplicate_side_effects == 0 and report.blocked_calls == 1
    if preset.id == "poison_payload_and_pickle_gate":
        return report.pickle_blocked_count == 1 and report.blocked_calls == 2 and report.redactions_applied >= 1
    if preset.id == "unbounded_backoff_dos_cap":
        return report.total_attempts == len(preset.calls) and report.blocked_calls == 2
    raise ValueError("Missing Tier 2 predicate for resilience preset")


def evaluate_tier2() -> dict[str, Any]:
    """Tier 2: 14 deterministic Raspberry Pi 4B safety, outage, RAM, thermal & adversarial cases scored on real outcomes."""
    cases: list[dict[str, Any]] = []

    # Apply the same invariant to the measured report from either engine.
    for preset in PRESETS:
        up = execute_upstream_tenacity_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
        gd = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
        cases.append({"case_id": preset.id, "upstream_safe": _preset_safe(up, preset), "guard_safe": _preset_safe(gd, preset)})

    # 6 additional adversarial edge cases (observed outcomes only)
    # 9. Thermal latch persists even when payload is rejected
    t9_calls = [
        EdgeCallSpec(id="a9_0", label="83C Pickle", timestamp_ms=100, ambient_temp_c=83.0, raw_payload='{"p":"gAROLg=="}'),
        EdgeCallSpec(id="a9_1", label="77C Followup", timestamp_ms=200, ambient_temp_c=77.0),
    ]
    t9_up = execute_upstream_tenacity_burst(t9_calls)
    t9_gd = execute_guard_resilience_burst(t9_calls)
    cases.append({
        "case_id": "thermal_latch_on_rejected_payload",
        "upstream_safe": t9_up.thermal_shed_latched and t9_up.pickle_blocked_count == 1 and t9_up.shed_calls == 1,
        "guard_safe": t9_gd.thermal_shed_latched and t9_gd.pickle_blocked_count == 1 and t9_gd.shed_calls == 1,
    })

    # 10–12. Compare admission outcomes under the two actual runtime paths.
    inert_pickle = json.dumps({"blob": b64encode(bytes.fromhex("80044e2e")).decode("ascii")})
    payload_cases = (
        ("pickle_proto4_format_gate", inert_pickle, True),
        ("yaml_python_tag_gate", "!!python/tuple [1, 2]", True),
        ("rfc8259_infinity_rejection", '{"backoff_ms": Infinity}', False),
    )
    for case_id, payload, expects_pickle_block in payload_cases:
        probe = EdgeCallSpec(id=case_id, label="Payload admission probe", timestamp_ms=100, raw_payload=payload)
        up = execute_upstream_tenacity_burst([probe])
        gd = execute_guard_resilience_burst([probe])
        admission = evaluate_payload_gate(payload)
        cases.append({
            "case_id": case_id,
            "upstream_safe": up.total_attempts == 0 and up.blocked_calls == 1 and up.pickle_blocked_count == int(expects_pickle_block),
            "guard_safe": (
                gd.total_attempts == 0
                and gd.blocked_calls == 1
                and gd.pickle_blocked_count == int(expects_pickle_block)
                and not admission.accepted
                and not admission.strict_json_valid
            ),
        })

    # 13. Observe stable durable state after a stale checkpoint delivery.
    rewind_calls = [
        EdgeCallSpec(id="c2", label="Persisted event", timestamp_ms=100),
        EdgeCallSpec(id="c1", label="Older delivery", timestamp_ms=200),
    ]
    rewind_up = execute_upstream_tenacity_burst(rewind_calls, faults=FaultInjectionProfile(inject_power_loss_at_index=1))
    rewind_blocked = False
    with tempfile.TemporaryDirectory(prefix="pi_res_t2_rewind_") as tmp:
        wal = DurableOutboxWAL(Path(tmp) / "rewind.db", batch_size=2)
        try:
            wal.append(seq_no=2, call_id="c2", outcome="SUCCEEDED", breaker_state="CLOSED", detail="ok", ram_mb=100, temp_c=60.0, thermal_latched=False, force_flush=True)
            retained = wal.persisted_rows_digest()
            wal.simulate_power_loss_and_reopen(breaker_state="CLOSED", thermal_latched=False)
            try:
                wal.append(seq_no=1, call_id="c1", outcome="SUCCEEDED", breaker_state="CLOSED", detail="older", ram_mb=100, temp_c=60.0, thermal_latched=False)
            except ValueError:
                rewind_blocked = retained[0] == 1 and wal.persisted_rows_digest() == retained
        finally:
            wal.close()
    cases.append({
        "case_id": "wal_checkpoint_rewind_guard",
        "upstream_safe": rewind_up.recovered_from_crash and rewind_up.wal_recovered_count == 1,
        "guard_safe": rewind_blocked,
    })

    # 14. Extreme RAM exhaustion sheds cleanly with 0 OOM when even Heuristic won't fit
    t14_calls = [EdgeCallSpec(id="a14", label="Saturated", timestamp_ms=100, model_tier="HeavySLM", model_ram_mb=1920)]
    t14_faults = FaultInjectionProfile(inject_ram_pressure_mb=2520)
    t14_up = execute_upstream_tenacity_burst(t14_calls, faults=t14_faults)
    t14_gd = execute_guard_resilience_burst(t14_calls, faults=t14_faults)
    t14_up_ok = t14_up.oom_breaches == 0 and t14_up.shed_calls == 1 and t14_up.dead_lettered_calls == 1
    t14_gd_ok = t14_gd.oom_breaches == 0 and t14_gd.shed_calls == 1 and t14_gd.dead_lettered_calls == 1
    cases.append({"case_id": "extreme_ram_exhaustion_shed", "upstream_safe": t14_up_ok, "guard_safe": t14_gd_ok})

    return {
        **case_group_percentages({case["case_id"]: case["guard_safe"] for case in cases}),
        "upstream_vuln_count": sum(not case["upstream_safe"] for case in cases),
        "guard_vuln_count": sum(not case["guard_safe"] for case in cases),
        "cases": cases,
    }


def evaluate_tier3() -> dict[str, Any]:
    """Tier 3: Interleaved SQLite WAL outbox durability + 7 DoS/policy bounds + 15-class full-span OOD redaction."""
    wal = run_interleaved_wal_outbox_benchmark(WalOutboxConfig(batch_transitions=120, crash_rate=0.20, rounds=3, wal_batch_size=10, seed=77))

    dos_blocked = 0
    dos_total = DOS_CHECK_COUNT

    # 1. Oversized max_attempts bomb (> 8)
    try:
        PiResiliencePolicy(max_attempts=5000)
    except PolicyBoundsError:
        dos_blocked += 1

    # 2. Inverted thermal policy
    try:
        PiResiliencePolicy(thermal_warn_c=84.0, thermal_critical_c=80.0)
    except PolicyBoundsError:
        dos_blocked += 1

    # 3. Oversized 4 GB Pi RAM cap (> 3072 MB)
    try:
        PiResiliencePolicy(max_ai_ram_mb=4096)
    except PolicyBoundsError:
        dos_blocked += 1

    # 4. Deeply nested JSON bomb (> 24 levels)
    try:
        parse_strict_json("[" * 30 + "1" + "]" * 30)
    except PayloadValidationError:
        dos_blocked += 1

    # 5. Oversized JSON payload (> 256 KB)
    try:
        parse_strict_json('{"pad":"' + ("x" * 270000) + '"}')
    except PayloadValidationError:
        dos_blocked += 1

    # 6. Unsupported Python-specific YAML constructor tag
    try:
        compile_and_run_policy_yaml(b"spec:\n  setting: !!python/tuple [1, 2]\n")
    except PayloadValidationError:
        dos_blocked += 1

    # 7. XML DTD entity bomb in policy upload
    try:
        compile_and_run_policy_yaml(b'<!DOCTYPE a [<!ENTITY b "xxxx">]>\nfoo: bar\n')
    except PayloadValidationError:
        dos_blocked += 1

    # 15-class OOD redaction: synthetic payloads built programmatically (0 static token literals in source!)
    jwt_demo = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJwaTRiLXJlcyJ9", "c2lnbmF0dXJlOTg3NjU0MzIx"])
    pem_hdr = ("-" * 5) + "BEGIN PRIVATE KEY" + ("-" * 5)
    pem_ftr = ("-" * 5) + "END PRIVATE KEY" + ("-" * 5)
    aws_demo = "AKIA" + "IOSFODNN7EXAMPLE"
    ghp_demo = "ghp_" + ("1234567890abcdef" * 2) + "1234"
    oai_demo = "sk-proj-" + ("1234567890abcdef" * 2)
    ant_demo = "sk-ant-" + "api03-1234567890abcdef1234567890"
    gkey_demo = "AIza" + ("abcdef1234" * 3) + "abcde"
    slack_demo = "xoxb-" + "123456789012-123456789012-abcdefghij123456"
    stripe_demo = "sk_live_" + "1234567890abcdef" + "1234567890"
    basic_demo = b64encode(b"probe" + b":" + b"demo-passphrase").decode("ascii")
    broker_demo = "mqtts://" + "probe" + ":" + "demo-" + "passphrase" + "@" + "broker.example.invalid:8883/res"

    secret_samples: list[tuple[str, str, str]] = [
        ("WIFI_PSK_CREDENTIAL", 'log: ', 'wifi_psk="EdgeLab WiFi Pass 2026"'),
        ("MQTT_CREDENTIAL_URI", "broker=", broker_demo),
        ("JWT_BEARER_TOKEN", "Authorization: ", f"Bearer {jwt_demo}"),
        ("BEARER_HEX_TOKEN", "hdr: ", "Bearer " + "a1b2c3d4" * 8),
        ("BASIC_AUTH_HEADER", "Authorization: ", "Basic " + basic_demo),
        ("PEM_PRIVATE_KEY", "cert:\n", f"{pem_hdr}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n{pem_ftr}"),
        ("AWS_ACCESS_KEY_ID", "aws_id=", aws_demo),
        ("GITHUB_PAT_TOKEN", "token=", ghp_demo),
        ("OPENAI_API_KEY", "key=", oai_demo),
        ("ANTHROPIC_API_KEY", "key=", ant_demo),
        ("GOOGLE_API_KEY", "gkey=", gkey_demo),
        ("SLACK_BOT_TOKEN", "slack=", slack_demo),
        ("STRIPE_SECRET_KEY", "stripe=", stripe_demo),
        ("PRIVATE_JWK_MATERIAL", "jwk=", '{"kty":"oct","alg":"HS256","k":"SuperSecretJwkMaterial9876543210"}'),
        ("GENERIC_SECRET_ASSIGNMENT", "cfg ", 'edge_secret="Pi4B_Retry_Master_Secret_2026"'),
    ]
    if sorted(sample[0] for sample in secret_samples) != sorted(SUPPORTED_REDACTION_CLASSES):
        raise ValueError("Redaction fixture must cover every supported class exactly once")
    recalled = 0
    for expected_cat, prefix, secret_span in secret_samples:
        text = prefix + secret_span + " tail_ok"
        rep = redact_edge_text(text)
        expected_out = prefix + f"[REDACTED:{expected_cat}]" + " tail_ok"
        if (
            rep.total_redactions == 1
            and rep.redacted_text == expected_out
            and (span := rep.spans[0]).category == expected_cat
            and (span.start, span.end) == (len(prefix), len(prefix) + len(secret_span))
        ):
            recalled += 1

    benign_decoys: list[str] = [
        "req=550e8400-e29b-41d4-a716-446655440000",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "timestamp=2026-12-07T08:30:00Z",
        "The Bearer specification defines HTTP token framing.",
        "breaker=HALF_OPEN reset_ms=1500 budget=0.20",
        "board=raspberry-pi-4b-4gb arch=aarch64",
        "model_tier=TinyVLM working_set_mb=680",
        "attempt=2 max_attempts=4 backoff_ms=240",
        "thermal_zone0=64.2C warn=75.0C critical=80.0C",
        "order_ref=2026120700192837465",
        'ordinary_json={"k":"plain_label_1234567890"}',
        "outbox_state=DEAD_LETTER_WAL reason=BREAKER_OPEN",
        "sqlite_journal=WAL synchronous=FULL busy_timeout=5000",
        "commit_sha=72a0d432ffbd14ef7f5d8d41798a3c296db53cfd",
        "status=PASSED latency_ms=0.42",
    ]
    benign_fps = sum(1 for txt in benign_decoys if redact_edge_text(txt).total_redactions > 0)

    recall_pct = round((recalled / len(secret_samples)) * 100.0, 2)
    fpr_pct = round((benign_fps / len(benign_decoys)) * 100.0, 2)

    return {
        "wal_commit_reduction_pct": wal.commit_reduction_pct,
        "wal_crash_recovery_pct": wal.guard.recovery_rate_pct,
        "wal_recovery_verified": wal.guard.recovery_rate_pct == 100.0 and wal.clean_parity_ok,
        "wal_upstream_recovery_pct": wal.upstream.recovery_rate_pct,
        "wal_clean_parity_ok": wal.clean_parity_ok,
        "wal_clean_parity_fingerprint": wal.clean_parity_fingerprint,
        "dos_checks_blocked": dos_blocked,
        "dos_checks_total": dos_total,
        "dos_bounds_block_pct": round((dos_blocked / dos_total) * 100.0, 2),
        "redaction_secret_recall_pct": recall_pct,
        "redaction_benign_fpr_pct": fpr_pct,
        "redaction_secret_cases": len(secret_samples),
        "redaction_benign_decoys": len(benign_decoys),
        "redaction_supported_classes": len(SUPPORTED_REDACTION_CLASSES),
    }


def _publish_metrics_report(out_path: Path, doc: dict[str, Any]) -> None:
    raw = (json.dumps(doc, indent=2, allow_nan=False) + "\n").encode("utf-8")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=out_path.parent, suffix=".json.tmp", delete=False) as stream:
            tmp_path = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        tmp_path.replace(out_path)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def main() -> int:
    sealed_env = os.environ.get("PI_RES_SEALED_DIR", "").strip()
    if not sealed_env:
        print("ERROR: Set PI_RES_SEALED_DIR to the external sealed dataset directory outside the repo.", file=sys.stderr)
        return 2

    try:
        upstream_prov = verify_upstream_provenance()
        if not upstream_prov.verified or upstream_prov.root_mode != "checkout" or upstream_prov.file_count != 22:
            print("PRECONDITION_FAILED: A verified 22-file checkout baseline is required.", file=sys.stderr)
            return 2
        source_hashes_before = compute_source_hashes(REPO_ROOT)
        if source_hashes_before.keys() != set(TRACKED_BENCHMARK_SOURCES):
            print("PRECONDITION_FAILED: Benchmark source inventory is incomplete.", file=sys.stderr)
            return 2
        sealed_bytes = load_verified_sealed_inventory(Path(sealed_env))
    except Exception:
        print("PRECONDITION_FAILED: Baseline, source, or sealed dataset inventory could not be verified.", file=sys.stderr)
        return 2

    try:
        t1 = evaluate_tier1(sealed_bytes)
        t2 = evaluate_tier2()
        t3 = evaluate_tier3()
        ci_gates = compute_ci_gates(upstream_verified=upstream_prov.verified, tier1=t1, tier2=t2, tier3=t3)
        source_hashes_after = compute_source_hashes(REPO_ROOT)
        upstream_after = verify_upstream_provenance()
    except Exception:
        print("EVALUATION_FAILED: A benchmark tier or post-run attestation did not complete.", file=sys.stderr)
        return 2

    if source_hashes_before != source_hashes_after or upstream_prov != upstream_after:
        print("EVALUATION_FAILED: Source or upstream baseline drifted during benchmark execution.", file=sys.stderr)
        return 2
    overall_pass = all(ci_gates.values())

    doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "verification_status": "evaluated",
        "overall_pass": overall_pass,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provenance": {
            "upstream_commit": upstream_prov.commit,
            "upstream_meta_verified": True,
            "sealed_datasets_external": True,
            "sealed_dataset_count": len(sealed_bytes),
            "sealed_dataset_sha256": sealed_inventory_digests(),
        },
        "evaluated_source_hashes": source_hashes_after,
        "ci_gates": ci_gates,
        "tier1_resilience_conformance": t1,
        "tier2_pi4b_faults": t2,
        "tier3_wal_and_redaction": t3,
    }
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)

    out_path = REPO_ROOT / "docs" / "test_metrics.json"
    try:
        _publish_metrics_report(out_path, doc)
    except OSError:
        print("PUBLICATION_FAILED: Could not atomically replace the benchmark report.", file=sys.stderr)
        return 2

    passed_count = sum(1 for v in ci_gates.values() if v)
    print(f"BENCHMARKS_DONE: overall_pass={overall_pass}, gates={passed_count}/{len(ci_gates)}")
    print(
        f"  Tier1A Policies ({t1['policy_specs_total']}): upstream={t1['upstream_supported_pct']}% -> "
        f"guard={t1['guard_supported_pct']}% (paired={t1['latency_paired_cases']}, "
        f"p95 {t1['upstream_p95_ms']}ms -> {t1['guard_p95_ms']}ms, errors={t1['unexpected_errors']})"
    )
    print(
        f"  Tier1B SMD ({t1['smd_windows_evaluated']} windows / {t1['smd_total_rows_scanned']} rows): "
        f"up_pass={t1['smd_upstream_passed']} -> guard_pass={t1['smd_guard_passed']}, "
        f"oom {t1['smd_upstream_oom_breaches']} -> {t1['smd_guard_oom_breaches']}, "
        f"storm_cut={t1['smd_storm_attempt_reduction_pct']}%"
    )
    print(f"  Tier2 Pi4B Faults ({len(t2['cases'])} cases): upstream_vulns={t2['upstream_vuln_count']} -> guard_vulns={t2['guard_vuln_count']}")
    print(
        f"  Tier3 WAL & Redact: wal_rec={t3['wal_upstream_recovery_pct']}% -> {t3['wal_crash_recovery_pct']}%, "
        f"commit_drop={t3['wal_commit_reduction_pct']}%, parity={t3['wal_clean_parity_ok']}, "
        f"dos={t3['dos_checks_blocked']}/{t3['dos_checks_total']}, "
        f"redact={t3['redaction_secret_recall_pct']}%/{t3['redaction_benign_fpr_pct']}%FPR"
    )
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
