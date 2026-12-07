"""2-Axis Raspberry Pi 4B Resilience Lab: Retry Storm / 4 GB Fallback + Interleaved SQLite WAL Outbox."""

from __future__ import annotations

import random
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .errors import PolicyBoundsError
from .resilience_runtime import (
    DurableOutboxWAL,
    EdgeCallSpec,
    FaultInjectionProfile,
    ModelTier,
    PiResiliencePolicy,
    execute_guard_resilience_burst,
    execute_upstream_tenacity_burst,
)


@dataclass(frozen=True)
class StormSimConfig:
    workload_calls: int = 24
    outage_burst_len: int = 8
    max_ai_ram_mb: int = 2560
    ambient_temp_c: float = 66.0
    breaker_threshold: int = 3
    retry_budget_ratio: float = 0.20
    seed: int = 42
    thermal_warn_c: float = 75.0
    thermal_critical_c: float = 80.0
    sqlite_busy_timeout_ms: int = 5000

    def __post_init__(self) -> None:
        if not (1 <= self.workload_calls <= 64 and 0 <= self.outage_burst_len <= 32):
            raise PolicyBoundsError("Storm workload must fit 1..64 calls and a 0..32 call outage")


@dataclass(frozen=True)
class StormTimelineRow:
    index: int
    call_id: str
    upstream_attempts: int
    guard_attempts: int
    guard_outcome: str
    breaker_state: str
    ram_mb: int
    temp_c: float


@dataclass(frozen=True)
class StormSimResult:
    workload_calls: int
    upstream_total_attempts: int
    guard_total_attempts: int
    attempt_reduction_pct: float
    upstream_amplification: float
    guard_amplification: float
    upstream_oom_breaches: int
    guard_oom_breaches: int
    upstream_peak_ram_mb: int
    guard_peak_ram_mb: int
    guard_breaker_trips: int
    guard_fallback_calls: int
    guard_outbox_persisted: int
    timeline: tuple[StormTimelineRow, ...]


@dataclass(frozen=True)
class WalOutboxConfig:
    batch_transitions: int = 120
    crash_rate: float = 0.20
    rounds: int = 3
    wal_batch_size: int = 10
    seed: int = 77
    sqlite_busy_timeout_ms: int = 5000

    def __post_init__(self) -> None:
        if not (1 <= self.batch_transitions <= 300 and 1 <= self.rounds <= 5 and 0.0 <= self.crash_rate <= 0.50):
            raise PolicyBoundsError("WAL workload must fit 1..300 transitions, 1..5 rounds and a 0..50% cut rate")
        if not (1 <= self.wal_batch_size <= 32 and 250 <= self.sqlite_busy_timeout_ms <= 30000):
            raise PolicyBoundsError("WAL batch size and busy timeout must be within 1..32 and 250..30000 ms")


@dataclass(frozen=True)
class WalSideResult:
    commits_per_round: float
    recovery_rate_pct: float
    lost_events: int
    persisted_events: int


@dataclass(frozen=True)
class WalOutboxResult:
    rounds: int
    batch_transitions: int
    crash_rate: float
    upstream: WalSideResult
    guard: WalSideResult
    commit_reduction_pct: float
    clean_parity_ok: bool
    clean_parity_fingerprint: str


def run_storm_and_fallback_sim(cfg: StormSimConfig) -> StormSimResult:
    """Run paired unmodified tenacity vs hardened Pi 4B guard under outage + memory/thermal stress."""
    rng = random.Random(cfg.seed)
    policy = PiResiliencePolicy(
        max_ai_ram_mb=cfg.max_ai_ram_mb,
        thermal_warn_c=cfg.thermal_warn_c,
        thermal_critical_c=cfg.thermal_critical_c,
        breaker_failure_threshold=cfg.breaker_threshold,
        retry_budget_ratio=cfg.retry_budget_ratio,
        sqlite_busy_timeout_ms=cfg.sqlite_busy_timeout_ms,
        max_attempts=4,
    )
    outage_start = max(2, cfg.workload_calls // 4)
    outage_len = min(cfg.outage_burst_len, max(0, cfg.workload_calls - outage_start - 2))
    faults = FaultInjectionProfile(
        inject_outage_start_index=outage_start if outage_len > 0 else None,
        inject_outage_length=outage_len,
        inject_ram_pressure_mb=820,
    )

    calls: list[EdgeCallSpec] = []
    ts = 100
    for i in range(cfg.workload_calls):
        is_heavy = (i % 3 == 0)
        tier: ModelTier = "HeavySLM" if is_heavy else "TinyVLM"
        ram = 1920 if is_heavy else 680
        # Advance timestamp past breaker reset after outage ends so half-open probe succeeds
        if outage_len > 0 and i == outage_start + outage_len:
            ts += policy.breaker_reset_ms + 200
        else:
            ts += 180
        temp = cfg.ambient_temp_c + (6.5 if (outage_start <= i < outage_start + outage_len) else rng.uniform(-1.2, 2.4))
        transient = 1 if (i % 5 == 1 and not (outage_start <= i < outage_start + outage_len)) else 0
        calls.append(
            EdgeCallSpec(
                id=f"w{i:02d}",
                label=f"EdgeCall #{i + 1}",
                timestamp_ms=ts,
                operation_kind="ai_inference" if is_heavy else "mqtt_sync",
                model_tier=tier,
                model_ram_mb=ram,
                ambient_temp_c=round(temp, 1),
                transient_failures=transient,
            )
        )

    up = execute_upstream_tenacity_burst(calls, policy=policy, faults=faults)
    gd = execute_guard_resilience_burst(calls, policy=policy, faults=faults)

    reduction = round(((up.total_attempts - gd.total_attempts) / max(1, up.total_attempts)) * 100.0, 2)
    timeline = tuple(
        StormTimelineRow(
            index=i,
            call_id=calls[i].id,
            upstream_attempts=up.trace[i].attempts,
            guard_attempts=gd.trace[i].attempts,
            guard_outcome=gd.trace[i].outcome,
            breaker_state=gd.trace[i].breaker_state,
            ram_mb=gd.trace[i].ram_used_mb,
            temp_c=gd.trace[i].temp_c,
        )
        for i in range(len(calls))
    )

    return StormSimResult(
        workload_calls=cfg.workload_calls,
        upstream_total_attempts=up.total_attempts,
        guard_total_attempts=gd.total_attempts,
        attempt_reduction_pct=reduction,
        upstream_amplification=up.retry_amplification,
        guard_amplification=gd.retry_amplification,
        upstream_oom_breaches=up.oom_breaches,
        guard_oom_breaches=gd.oom_breaches,
        upstream_peak_ram_mb=up.peak_ram_mb,
        guard_peak_ram_mb=gd.peak_ram_mb,
        guard_breaker_trips=gd.breaker_trips,
        guard_fallback_calls=gd.fallback_calls,
        guard_outbox_persisted=gd.dead_lettered_calls,
        timeline=timeline,
    )


def _run_wal_pair(
    cfg: WalOutboxConfig, n: int, cut_points: set[int],
) -> tuple[tuple[int, int, str], tuple[int, int, str]]:
    with (
        tempfile.TemporaryDirectory(prefix="pi_res_wal_pair_") as tmp,
        DurableOutboxWAL(Path(tmp) / "reference.db", busy_timeout_ms=cfg.sqlite_busy_timeout_ms, batch_size=1) as reference,
        DurableOutboxWAL(Path(tmp) / "batched.db", busy_timeout_ms=cfg.sqlite_busy_timeout_ms, batch_size=cfg.wal_batch_size) as batched,
    ):
        for seq_no in range(1, n + 1):
            for wal in (reference, batched):
                wal.append(
                    seq_no=seq_no,
                    call_id=f"event-{seq_no:03d}",
                    outcome="DEAD_LETTER_WAL" if seq_no % 5 == 0 else "SUCCEEDED",
                    breaker_state="CLOSED",
                    detail="persisted",
                    ram_mb=420,
                    temp_c=64.0,
                    thermal_latched=False,
                )
                if seq_no in cut_points:
                    checkpoint = wal.simulate_power_loss_and_reopen(breaker_state="CLOSED", thermal_latched=False)
                    if checkpoint != (seq_no, "CLOSED", False):
                        raise RuntimeError("WAL lab failed to recover the acknowledged checkpoint")

        for wal in (reference, batched):
            checkpoint = wal.simulate_power_loss_and_reopen(breaker_state="CLOSED", thermal_latched=False)
            if checkpoint != (n, "CLOSED", False):
                raise RuntimeError("WAL lab failed to recover the final checkpoint")
        reference_count, reference_digest = reference.persisted_rows_digest()
        batched_count, batched_digest = batched.persisted_rows_digest()
        return (reference.commits, reference_count, reference_digest), (batched.commits, batched_count, batched_digest)


def run_interleaved_wal_outbox_benchmark(cfg: WalOutboxConfig) -> WalOutboxResult:
    """Compare observed single-row and batched WAL commits over identical acknowledged cut points."""
    rng = random.Random(cfg.seed)
    total_events = cfg.batch_transitions * cfg.rounds
    cuts_per_round = round(cfg.batch_transitions * cfg.crash_rate)
    reference_commits = 0
    reference_persisted = 0
    batched_commits = 0
    batched_persisted = 0
    crash_parity = True

    for _ in range(cfg.rounds):
        cut_points = set(rng.sample(range(1, cfg.batch_transitions + 1), cuts_per_round))
        (ref_commits, ref_count, ref_digest), (gd_commits, gd_count, gd_digest) = _run_wal_pair(
            cfg, cfg.batch_transitions, cut_points,
        )
        reference_commits += ref_commits
        reference_persisted += ref_count
        batched_commits += gd_commits
        batched_persisted += gd_count
        crash_parity = crash_parity and ref_count == gd_count == cfg.batch_transitions and ref_digest == gd_digest

    (_, clean_ref_count, clean_ref_digest), (_, clean_guard_count, clean_guard_digest) = _run_wal_pair(cfg, 24, set())
    clean_parity = clean_ref_count == clean_guard_count == 24 and clean_ref_digest == clean_guard_digest
    return WalOutboxResult(
        rounds=cfg.rounds,
        batch_transitions=cfg.batch_transitions,
        crash_rate=cfg.crash_rate,
        upstream=WalSideResult(
            commits_per_round=round(reference_commits / cfg.rounds, 2),
            recovery_rate_pct=round(100 * reference_persisted / total_events, 2),
            lost_events=total_events - reference_persisted,
            persisted_events=reference_persisted,
        ),
        guard=WalSideResult(
            commits_per_round=round(batched_commits / cfg.rounds, 2),
            recovery_rate_pct=round(100 * batched_persisted / total_events, 2),
            lost_events=total_events - batched_persisted,
            persisted_events=batched_persisted,
        ),
        commit_reduction_pct=round(100 * (reference_commits - batched_commits) / reference_commits, 2),
        clean_parity_ok=clean_parity and crash_parity,
        clean_parity_fingerprint=clean_guard_digest,
    )
