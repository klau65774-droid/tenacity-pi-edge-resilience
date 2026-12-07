"""Unit and regression tests for Pi 4B circuit breaker, 4 GB fallback, 80C latch, and SQLite WAL outbox."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from pi_edge_resilience.errors import PayloadValidationError, PolicyBoundsError
from pi_edge_resilience.lab_simulator import (
    StormSimConfig,
    WalOutboxConfig,
    run_interleaved_wal_outbox_benchmark,
    run_storm_and_fallback_sim,
)
from pi_edge_resilience.presets import PRESETS
from pi_edge_resilience.resilience_runtime import (
    DurableOutboxWAL,
    EdgeCallSpec,
    FaultInjectionProfile,
    PiResiliencePolicy,
    compile_and_run_policy_yaml,
    execute_guard_resilience_burst,
    execute_upstream_tenacity_burst,
)


def test_retry_storm_circuit_breaker_trips_and_recovers_half_open() -> None:
    preset = next(p for p in PRESETS if p.id == "retry_storm_breaker")
    up = execute_upstream_tenacity_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    gd = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    assert up.total_attempts > gd.total_attempts * 2
    assert gd.breaker_trips >= 1
    assert gd.breaker_final_state == "CLOSED"
    assert gd.dead_lettered_calls >= 3


def test_ram_4gb_fallback_ladder_prevents_oom() -> None:
    preset = next(p for p in PRESETS if p.id == "ram_4gb_fallback_ladder")
    up = execute_upstream_tenacity_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    gd = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    assert up.oom_breaches >= 2
    assert gd.oom_breaches == 0
    assert gd.peak_ram_mb <= 2560
    assert gd.fallback_calls >= 2


def test_thermal_latch_persists_even_when_payload_rejected_and_resets_below_warn() -> None:
    calls = [
        EdgeCallSpec(id="c0", label="82C Pickle", timestamp_ms=100, ambient_temp_c=82.5, raw_payload='{"p":"gAROLg=="}'),
        EdgeCallSpec(id="c1", label="77C Still Latched", timestamp_ms=200, ambient_temp_c=77.0),
        EdgeCallSpec(id="c2", label="70C Cooled", timestamp_ms=400, ambient_temp_c=70.0),
    ]
    gd = execute_guard_resilience_burst(calls)
    assert gd.pickle_blocked_count == 1
    assert gd.trace[1].outcome == "THERMAL_SHED_OUTBOX"
    assert gd.trace[2].outcome == "SUCCEEDED"
    assert gd.thermal_shed_latched is False


def test_wal_power_loss_recovery_and_rewind_rejection(tmp_path: Path) -> None:
    db_file = tmp_path / "outbox.db"
    wal = DurableOutboxWAL(db_file, batch_size=2)
    try:
        wal.append(seq_no=1, call_id="c1", outcome="SUCCEEDED", breaker_state="CLOSED", detail="ok", ram_mb=300, temp_c=60.0, thermal_latched=False)
        wal.append(seq_no=2, call_id="c2", outcome="DEAD_LETTER_WAL", breaker_state="OPEN", detail="saved", ram_mb=300, temp_c=64.0, thermal_latched=True)
        rec_seq, rec_breaker, rec_therm = wal.simulate_power_loss_and_reopen(breaker_state="OPEN", thermal_latched=True)
        assert rec_seq == 2
        assert rec_breaker == "OPEN"
        assert rec_therm is True
        with pytest.raises(ValueError):
            wal.append(seq_no=2, call_id="dup", outcome="SUCCEEDED", breaker_state="CLOSED", detail="dup", ram_mb=100, temp_c=60.0, thermal_latched=False)
        cnt, digest = wal.persisted_rows_digest()
        assert cnt == 2
        assert len(digest) == 64
    finally:
        wal.close()


def test_idempotency_fence_blocks_duplicate_side_effect() -> None:
    preset = next(p for p in PRESETS if p.id == "non_idempotent_duplicate_guard")
    up = execute_upstream_tenacity_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    gd = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    assert up.duplicate_side_effects == 1
    assert gd.duplicate_side_effects == 0
    assert gd.blocked_calls == 1


def test_clean_transient_parity_matches_upstream() -> None:
    preset = next(p for p in PRESETS if p.id == "clean_transient_parity")
    up = execute_upstream_tenacity_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    gd = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy, faults=preset.faults)
    assert up.status == "PASSED"
    assert gd.status == "PASSED"
    assert up.succeeded_calls == gd.succeeded_calls == len(preset.calls)


def test_policy_bounds_reject_unsafe_values() -> None:
    with pytest.raises(PolicyBoundsError):
        PiResiliencePolicy(max_attempts=50)
    with pytest.raises(PolicyBoundsError):
        PiResiliencePolicy(max_ai_ram_mb=4096)
    with pytest.raises(PolicyBoundsError):
        PiResiliencePolicy(thermal_warn_c=82.0, thermal_critical_c=80.0)


def test_lab_simulators_reduce_attempts_and_preserve_wal_parity() -> None:
    storm = run_storm_and_fallback_sim(StormSimConfig(workload_calls=24, outage_burst_len=8, seed=42))
    assert storm.guard_oom_breaches == 0
    assert storm.attempt_reduction_pct >= 40.0
    assert len(storm.timeline) == 24

    wal = run_interleaved_wal_outbox_benchmark(WalOutboxConfig(batch_transitions=80, crash_rate=0.20, rounds=2, wal_batch_size=10, seed=9))
    assert wal.guard.recovery_rate_pct == 100.0
    assert wal.commit_reduction_pct >= 70.0
    assert wal.clean_parity_ok is True


@pytest.mark.parametrize("deliveries", [1, 4, 5, 9, 10])
def test_retry_tokens_are_floored_at_twenty_percent(deliveries: int) -> None:
    calls = [EdgeCallSpec(id=f"d{i}", label="Transient sensor read", timestamp_ms=i, transient_failures=1) for i in range(deliveries)]
    result = execute_guard_resilience_burst(calls, policy=PiResiliencePolicy(breaker_failure_threshold=20))
    assert sum(max(0, row.attempts - 1) for row in result.trace) == deliveries // 5
    assert result.total_attempts == deliveries + deliveries // 5


@pytest.mark.parametrize("threshold", [80.1, float("nan")])
def test_direct_policy_rejects_unsafe_or_unknown_critical_limit(threshold: float) -> None:
    with pytest.raises(PolicyBoundsError):
        PiResiliencePolicy(thermal_critical_c=threshold)


def test_direct_policy_rejects_excess_budget_and_unknown_temperature_samples() -> None:
    with pytest.raises(PolicyBoundsError):
        PiResiliencePolicy(retry_budget_ratio=0.21)
    with pytest.raises(PayloadValidationError):
        EdgeCallSpec(id="read", label="Sensor", timestamp_ms=0, ambient_temp_c=float("nan"))
    with pytest.raises(PayloadValidationError):
        FaultInjectionProfile(inject_thermal_spike_c=float("inf"))


def test_breaker_uses_monotonic_time_and_ram_admitted_half_open_probe() -> None:
    calls = [
        EdgeCallSpec(id="a", label="Failed read", timestamp_ms=1000, non_retryable=True),
        EdgeCallSpec(id="b", label="Delayed failed read", timestamp_ms=900, non_retryable=True),
        EdgeCallSpec(id="c", label="During cooldown", timestamp_ms=1100),
        EdgeCallSpec(id="d", label="RAM rejection", timestamp_ms=1200, model_ram_mb=4096),
        EdgeCallSpec(id="e", label="Delayed probe", timestamp_ms=950, transient_failures=1),
        EdgeCallSpec(id="f", label="During next cooldown", timestamp_ms=1300),
        EdgeCallSpec(id="g", label="Successful probe", timestamp_ms=1400),
    ]
    policy = PiResiliencePolicy(breaker_failure_threshold=2, breaker_reset_ms=200, enable_tier_fallback=False)
    result = execute_guard_resilience_burst(calls, policy=policy)
    assert [row.outcome for row in result.trace] == [
        "NON_RETRYABLE_BLOCKED", "NON_RETRYABLE_BLOCKED", "BREAKER_OPEN_OUTBOX", "RAM_SHED_OUTBOX",
        "DEAD_LETTER_WAL", "BREAKER_OPEN_OUTBOX", "SUCCEEDED",
    ]
    assert result.trace[3].breaker_state == "OPEN"
    assert result.trace[4].attempts == result.trace[6].attempts == 1
    assert result.breaker_trips == 2
    assert result.breaker_final_state == "CLOSED"


def test_stale_cool_samples_do_not_reset_latch_and_new_sample_survives_reopen() -> None:
    calls = [
        EdgeCallSpec(id="hot", label="Rejected request", timestamp_ms=200, ambient_temp_c=80.0, raw_payload="unfinished"),
        EdgeCallSpec(id="old", label="Delayed cold sensor read", timestamp_ms=199, ambient_temp_c=65.0),
        EdgeCallSpec(id="same", label="Repeated timestamp", timestamp_ms=200, ambient_temp_c=65.0),
        EdgeCallSpec(id="warn", label="Warning boundary", timestamp_ms=201, ambient_temp_c=75.0),
        EdgeCallSpec(id="fresh", label="Fresh cold sensor read", timestamp_ms=202, ambient_temp_c=74.9),
    ]
    result = execute_guard_resilience_burst(calls, faults=FaultInjectionProfile(inject_power_loss_at_index=4))
    assert [row.outcome for row in result.trace] == [
        "QUARANTINED_NON_RETRYABLE", "THERMAL_SHED_OUTBOX", "THERMAL_SHED_OUTBOX", "THERMAL_SHED_OUTBOX", "SUCCEEDED",
    ]
    assert result.recovered_from_crash and result.wal_recovered_count == 4
    assert result.thermal_shed_latched is False


def test_warm_fallback_retains_adaptive_backoff_within_budget() -> None:
    preset = next(p for p in PRESETS if p.id == "thermal_80c_backoff_trip")
    result = execute_guard_resilience_burst(list(preset.calls), policy=preset.policy)
    first = result.trace[0]
    assert (first.outcome, first.executed_tier, first.attempts, first.backoff_ms) == ("FALLBACK_SUCCEEDED", "TinyVLM", 2, 180)


def _append_event(wal: DurableOutboxWAL, seq: int, *, force_flush: bool = False) -> None:
    wal.append(
        seq_no=seq,
        call_id=f"event-{seq}",
        outcome="SUCCEEDED",
        breaker_state="CLOSED",
        detail="buffered",
        ram_mb=420,
        temp_c=62.0,
        thermal_latched=False,
        force_flush=force_flush,
    )


def test_uncommitted_wal_rows_are_discarded_on_reopen(tmp_path: Path) -> None:
    with DurableOutboxWAL(tmp_path / "state.db", batch_size=4) as wal:
        _append_event(wal, 1, force_flush=True)
        _append_event(wal, 2)
        assert wal.reopen_after_power_loss() == (1, "CLOSED", False)
        assert wal.persisted_rows_digest()[0] == 1
        _append_event(wal, 2, force_flush=True)
        assert wal.persisted_rows_digest()[0] == 2


def test_wal_rollback_keeps_batch_retryable_without_partial_commit(tmp_path: Path) -> None:
    db_path = tmp_path / "retry.db"
    with DurableOutboxWAL(db_path, batch_size=4) as wal, closing(sqlite3.connect(db_path)) as writer:
        with writer:
            writer.execute(
                "CREATE TRIGGER inject_write_failure BEFORE INSERT ON resilience_outbox "
                "WHEN NEW.seq_no = 2 BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END"
            )
        _append_event(wal, 1)
        _append_event(wal, 2)
        with pytest.raises(sqlite3.IntegrityError, match="simulated write failure"):
            wal.flush(breaker_state="CLOSED", thermal_latched=False)
        assert wal.persisted_rows_digest()[0] == 0
        assert writer.execute("SELECT last_seq FROM checkpoint_meta").fetchone() == (0,)
        assert wal.commits == 1

        with writer:
            writer.execute("DROP TRIGGER inject_write_failure")
        wal.flush(breaker_state="CLOSED", thermal_latched=False)
        assert wal.reopen_after_power_loss() == (2, "CLOSED", False)
        assert wal.persisted_rows_digest()[0] == 2
        assert wal.commits == 2


def test_wal_refuses_new_writer_and_missing_checkpoint(tmp_path: Path) -> None:
    db_path = tmp_path / "checkpoint.db"
    with DurableOutboxWAL(db_path) as wal, closing(sqlite3.connect(db_path)) as writer:
        with pytest.raises(RuntimeError, match="initialized run"):
            DurableOutboxWAL(db_path)
        with writer:
            writer.execute("DELETE FROM checkpoint_meta")
        with pytest.raises(RuntimeError, match="inconsistent"):
            wal.reopen_after_power_loss()


def test_idempotency_checkpoint_persists_digest_and_redacts_both_traces(tmp_path: Path) -> None:
    dummy_key = "gh" + "p_" + "A1" * 18
    call = EdgeCallSpec(id="actuate", label=dummy_key, timestamp_ms=0, side_effecting=True, idempotency_key=dummy_key)
    db_path = tmp_path / "replay.db"
    faults = FaultInjectionProfile(inject_duplicate_delivery_index=0, inject_power_loss_at_index=1)
    report = execute_guard_resilience_burst([call], faults=faults, db_path=db_path)
    assert report.trace[1].outcome == "DUPLICATE_FENCED"
    assert report.recovered_from_crash and report.wal_recovered_count == 1
    assert report.status == "DEGRADED"
    assert dummy_key not in repr(report)
    assert dummy_key not in repr(execute_upstream_tenacity_burst([call], faults=faults))
    with closing(sqlite3.connect(db_path)) as reader:
        assert reader.execute("SELECT key_digest, seq_no FROM applied_idempotency").fetchall() == [
            (hashlib.sha256(dummy_key.encode()).hexdigest(), 1),
        ]
        assert dummy_key not in repr(reader.execute("SELECT detail FROM resilience_outbox").fetchall())


def test_unkeyed_side_effect_cannot_consume_a_retry() -> None:
    calls = [
        EdgeCallSpec(id="action", label="Actuation", timestamp_ms=0, side_effecting=True, transient_failures=1),
        EdgeCallSpec(id="read", label="Read only", timestamp_ms=1, transient_failures=1),
        *[EdgeCallSpec(id=f"ok{i}", label="Clean read", timestamp_ms=i) for i in range(2, 5)],
    ]
    result = execute_guard_resilience_burst(calls)
    assert (result.trace[0].outcome, result.trace[0].attempts) == ("DEAD_LETTER_WAL", 1)
    assert (result.trace[1].outcome, result.trace[1].attempts) == ("SUCCEEDED", 2)


def test_policy_yaml_counts_expanded_nodes_and_preserves_bounded_aliases() -> None:
    text = b"base: &policy {maxAttempts: 2}\ninstance: *policy\n"
    compiled = compile_and_run_policy_yaml(text, max_nodes=9)
    assert compiled.node_count == 9
    assert compiled.policy.max_attempts == 2
    with pytest.raises(PayloadValidationError, match="node count"):
        compile_and_run_policy_yaml(text, max_nodes=8)
    assert compile_and_run_policy_yaml(b"retry: {maxAttempts: true}").policy.max_attempts == 4


def test_policy_yaml_nesting_is_bounded_before_construction() -> None:
    document = b"scopes: " + b"[" * 25 + b"frame" + b"]" * 25
    with pytest.raises(PayloadValidationError, match="nesting depth"):
        compile_and_run_policy_yaml(document)


def test_wal_lab_compares_observed_equal_commit_schedules(monkeypatch: pytest.MonkeyPatch) -> None:
    original = DurableOutboxWAL.simulate_power_loss_and_reopen
    reopened = []

    def observe_reopen(self: DurableOutboxWAL, *, breaker_state: str, thermal_latched: bool) -> tuple[int, str, bool]:
        result = original(self, breaker_state=breaker_state, thermal_latched=thermal_latched)
        reopened.append(result[0])
        return result

    monkeypatch.setattr(DurableOutboxWAL, "simulate_power_loss_and_reopen", observe_reopen)
    result = run_interleaved_wal_outbox_benchmark(WalOutboxConfig(batch_transitions=20, crash_rate=0.2, rounds=2, wal_batch_size=1))
    assert result.guard == result.upstream
    assert result.guard.commits_per_round == 21
    assert result.guard.recovery_rate_pct == 100.0
    assert result.commit_reduction_pct == 0.0
    assert result.clean_parity_ok
    assert len(reopened) == 2 * (2 * (4 + 1) + 1)
