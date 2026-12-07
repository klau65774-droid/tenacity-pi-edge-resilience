"""Hardened Raspberry Pi 4B (4 GB RAM) embedded AI retry, circuit-breaker, fallback & SQLite WAL outbox runtime."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Literal, Self

from .errors import PayloadValidationError, PolicyBoundsError
from .policy_yaml import load_bounded_policy_yaml
from .security import detect_pickle_signature, evaluate_payload_gate, redact_edge_text
from .upstream_bridge import load_unmodified_tenacity

OperationKind = Literal["ai_inference", "sensor_read", "mqtt_sync", "gpio_actuate", "raw_payload"]
ModelTier = Literal["HeavySLM", "TinyVLM", "Heuristic"]
BreakerState = Literal["CLOSED", "OPEN", "HALF_OPEN"]
EngineStatus = Literal["PASSED", "DEGRADED", "SHED", "BLOCKED", "FAILED", "VULNERABLE"]

MODEL_TIER_RAM_MB: dict[ModelTier, int] = {
    "HeavySLM": 1920,
    "TinyVLM": 680,
    "Heuristic": 96,
}

_FALLBACK_ORDER: tuple[ModelTier, ...] = ("HeavySLM", "TinyVLM", "Heuristic")


@dataclass(frozen=True)
class PiResiliencePolicy:
    max_ai_ram_mb: int = 2560
    thermal_warn_c: float = 75.0
    thermal_critical_c: float = 80.0
    max_attempts: int = 4
    base_backoff_ms: int = 120
    max_backoff_ms: int = 1600
    breaker_failure_threshold: int = 3
    breaker_reset_ms: int = 1500
    retry_budget_ratio: float = 0.20
    wal_batch_size: int = 4
    sqlite_busy_timeout_ms: int = 5000
    enable_tier_fallback: bool = True
    deadline_timeout_ms: int | None = None
    bulkhead_max_concurrent: int | None = None
    allowed_targets: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not (256 <= self.max_ai_ram_mb <= 3072):
            raise PolicyBoundsError("max_ai_ram_mb must be between 256 and 3072 MB for a 4 GB Pi 4B")
        if not (45.0 <= self.thermal_warn_c <= 75.0 and 50.0 <= self.thermal_critical_c <= 80.0 and self.thermal_warn_c < self.thermal_critical_c):
            raise PolicyBoundsError("thermal warning must be within 45..75 C and below the critical threshold (50..80 C)")
        if not (1 <= self.max_attempts <= 8):
            raise PolicyBoundsError("max_attempts must be bounded within 1..8")
        if not (10 <= self.base_backoff_ms <= self.max_backoff_ms <= 30000):
            raise PolicyBoundsError("backoff must satisfy 10 <= base_backoff_ms <= max_backoff_ms <= 30000")
        if not (2 <= self.breaker_failure_threshold <= 20):
            raise PolicyBoundsError("breaker_failure_threshold must be within 2..20")
        if not (100 <= self.breaker_reset_ms <= 60000):
            raise PolicyBoundsError("breaker_reset_ms must be within 100..60000 ms")
        if not (0.05 <= self.retry_budget_ratio <= 0.20):
            raise PolicyBoundsError("retry_budget_ratio must be within 0.05..0.20")
        if not (1 <= self.wal_batch_size <= 64):
            raise PolicyBoundsError("wal_batch_size must be within 1..64")
        if not (250 <= self.sqlite_busy_timeout_ms <= 30000):
            raise PolicyBoundsError("sqlite_busy_timeout_ms must be within 250..30000")
        if self.deadline_timeout_ms is not None and not (50 <= self.deadline_timeout_ms <= 60000):
            raise PolicyBoundsError("deadline_timeout_ms must be within 50..60000 ms")
        if self.bulkhead_max_concurrent is not None and not (1 <= self.bulkhead_max_concurrent <= 64):
            raise PolicyBoundsError("bulkhead_max_concurrent must be within 1..64")
        if len(self.allowed_targets) > 64:
            raise PolicyBoundsError("allowed_targets exceeds cap (64)")


@dataclass(frozen=True)
class EdgeCallSpec:
    id: str
    label: str
    timestamp_ms: int
    operation_kind: OperationKind = "ai_inference"
    model_tier: ModelTier = "TinyVLM"
    model_ram_mb: int = 680
    ambient_temp_c: float = 62.0
    transient_failures: int = 0
    non_retryable: bool = False
    side_effecting: bool = False
    idempotency_key: str | None = None
    raw_payload: str | None = None
    target_scope: str | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.ambient_temp_c):
            raise PayloadValidationError("Edge call temperature must be finite")
        if self.timestamp_ms < 0 or self.model_ram_mb < 0 or self.transient_failures < 0:
            raise PayloadValidationError("Edge call timestamp, model RAM and failure count must be nonnegative")


@dataclass(frozen=True)
class FaultInjectionProfile:
    inject_power_loss_at_index: int | None = None
    inject_outage_start_index: int | None = None
    inject_outage_length: int = 0
    inject_ram_pressure_mb: int = 0
    inject_thermal_spike_c: float | None = None
    inject_duplicate_delivery_index: int | None = None

    def __post_init__(self) -> None:
        if self.inject_thermal_spike_c is not None and not math.isfinite(self.inject_thermal_spike_c):
            raise PayloadValidationError("Injected thermal reading must be finite")


@dataclass(frozen=True)
class CallTraceItem:
    index: int
    call_id: str
    label: str
    operation_kind: OperationKind
    attempts: int
    outcome: str
    breaker_state: BreakerState
    executed_tier: ModelTier | None
    ram_used_mb: int
    temp_c: float
    backoff_ms: int
    wal_persisted: bool
    detail: str


@dataclass(frozen=True)
class ResilienceRunReport:
    engine: Literal["upstream_tenacity", "pi_edge_resilience"]
    status: EngineStatus
    total_calls: int
    succeeded_calls: int
    fallback_calls: int
    shed_calls: int
    dead_lettered_calls: int
    blocked_calls: int
    total_attempts: int
    retry_amplification: float
    breaker_final_state: BreakerState
    breaker_trips: int
    peak_ram_mb: int
    oom_breaches: int
    peak_temp_c: float
    thermal_shed_latched: bool
    duplicate_side_effects: int
    wal_commits: int
    wal_recovered_count: int
    recovered_from_crash: bool
    pickle_blocked_count: int
    redactions_applied: int
    elapsed_ms: float
    vulnerability_notes: tuple[str, ...]
    trace: tuple[CallTraceItem, ...]


class DurableOutboxWAL:
    """SQLite WAL (synchronous=FULL) checkpoint & dead-letter outbox with monotonic sequence enforcement."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000, batch_size: int = 4) -> None:
        self.db_path = db_path
        self._busy_timeout_ms = busy_timeout_ms
        self._batch_size = max(1, batch_size)
        self._pending: list[tuple[int, str, str, str, str, int, float, str | None]] = []
        self._pending_state: tuple[str, bool] | None = None
        self.commits = 0
        self._last_seq = 0
        self._conn = self._open_verified(db_path, init_schema=True)

    def _open_verified(self, db_path: Path, *, init_schema: bool) -> sqlite3.Connection:
        conn = sqlite3.connect(str(db_path), timeout=self._busy_timeout_ms / 1000.0, isolation_level="DEFERRED")
        try:
            conn.execute(f"PRAGMA busy_timeout={int(self._busy_timeout_ms)}")
            timeout_row = conn.execute("PRAGMA busy_timeout").fetchone()
            if timeout_row is None or int(timeout_row[0]) != self._busy_timeout_ms:
                raise RuntimeError("SQLite failed to enforce the configured busy timeout")
            mode_row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if mode_row is None or str(mode_row[0]).lower() != "wal":
                raise RuntimeError("SQLite failed to enter WAL journal mode")
            conn.execute("PRAGMA synchronous=FULL")
            sync_row = conn.execute("PRAGMA synchronous").fetchone()
            if sync_row is None or int(sync_row[0]) != 2:
                raise RuntimeError("SQLite failed to enforce synchronous=FULL")
            if init_schema:
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS resilience_outbox (
                            seq_no INTEGER PRIMARY KEY,
                            call_id TEXT NOT NULL,
                            outcome TEXT NOT NULL,
                            breaker_state TEXT NOT NULL,
                            detail TEXT NOT NULL,
                            ram_mb INTEGER NOT NULL,
                            temp_c REAL NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS checkpoint_meta (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            last_seq INTEGER NOT NULL,
                            breaker_state TEXT NOT NULL,
                            thermal_latched INTEGER NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS applied_idempotency (
                            key_digest TEXT PRIMARY KEY,
                            seq_no INTEGER NOT NULL UNIQUE
                        )
                        """
                    )
                    if (
                        conn.execute("SELECT 1 FROM resilience_outbox LIMIT 1").fetchone() is not None
                        or conn.execute("SELECT 1 FROM checkpoint_meta LIMIT 1").fetchone() is not None
                        or conn.execute("SELECT 1 FROM applied_idempotency LIMIT 1").fetchone() is not None
                    ):
                        raise RuntimeError("Explicit outbox database already contains an initialized run")
                    conn.execute(
                        "INSERT INTO checkpoint_meta(id, last_seq, breaker_state, thermal_latched) VALUES (1, 0, 'CLOSED', 0)"
                    )
                self.commits += 1
        except BaseException:
            conn.close()
            raise
        return conn

    def append(
        self,
        *,
        seq_no: int,
        call_id: str,
        outcome: str,
        breaker_state: str,
        detail: str,
        ram_mb: int,
        temp_c: float,
        thermal_latched: bool,
        force_flush: bool = False,
        idempotency_digest: str | None = None,
    ) -> None:
        if seq_no <= self._last_seq:
            raise ValueError(f"Monotonic sequence violation: {seq_no} <= {self._last_seq}")
        self._last_seq = seq_no
        self._pending_state = (breaker_state, thermal_latched)
        self._pending.append((seq_no, call_id, outcome, breaker_state, detail, ram_mb, temp_c, idempotency_digest))
        if force_flush or idempotency_digest is not None or len(self._pending) >= self._batch_size:
            self.flush(breaker_state=breaker_state, thermal_latched=thermal_latched)

    @staticmethod
    def _read_checkpoint(conn: sqlite3.Connection) -> tuple[int, str, bool]:
        row = conn.execute(
            "SELECT last_seq, breaker_state, thermal_latched, "
            "COALESCE((SELECT MAX(seq_no) FROM resilience_outbox), 0) FROM checkpoint_meta WHERE id = 1"
        ).fetchone()
        if row is None or row[0] != row[3] or row[1] not in ("CLOSED", "OPEN", "HALF_OPEN") or row[2] not in (0, 1):
            raise RuntimeError("Outbox checkpoint is missing or inconsistent with persisted rows")
        return int(row[0]), str(row[1]), bool(row[2])

    def flush(self, *, breaker_state: str, thermal_latched: bool) -> None:
        if not self._pending:
            return
        if self._pending_state != (breaker_state, thermal_latched):
            raise ValueError("Checkpoint state must match the latest pending outbox row")
        max_seq = self._pending[-1][0]
        with self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            cur_seq, _, _ = self._read_checkpoint(self._conn)
            first_seq = self._pending[0][0]
            if first_seq <= cur_seq:
                raise RuntimeError(f"Refusing checkpoint rewind: {first_seq} <= {cur_seq}")
            self._conn.executemany(
                "INSERT INTO resilience_outbox(seq_no, call_id, outcome, breaker_state, detail, ram_mb, temp_c) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row[:7] for row in self._pending),
            )
            idempotency_entries = [(row[7], row[0]) for row in self._pending if row[7] is not None]
            if idempotency_entries:
                self._conn.executemany("INSERT INTO applied_idempotency(key_digest, seq_no) VALUES (?, ?)", idempotency_entries)
            self._conn.execute(
                "UPDATE checkpoint_meta SET last_seq = ?, breaker_state = ?, thermal_latched = ? WHERE id = 1",
                (max_seq, breaker_state, 1 if thermal_latched else 0),
            )
        self._pending.clear()
        self._pending_state = None
        self.commits += 1

    def contains_idempotency_digest(self, key_digest: str) -> bool:
        return self._conn.execute("SELECT 1 FROM applied_idempotency WHERE key_digest = ?", (key_digest,)).fetchone() is not None

    def simulate_power_loss_and_reopen(self, *, breaker_state: str, thermal_latched: bool) -> tuple[int, str, bool]:
        """Acknowledge the pending checkpoint, then reopen at the simulated cut point."""
        self.flush(breaker_state=breaker_state, thermal_latched=thermal_latched)
        return self.reopen_after_power_loss()

    def reopen_after_power_loss(self) -> tuple[int, str, bool]:
        """Discard uncommitted rows and verify the durable checkpoint on a fresh handle."""
        self._conn.close()
        reopened = self._open_verified(self.db_path, init_schema=False)
        try:
            checkpoint = self._read_checkpoint(reopened)
        except BaseException:
            reopened.close()
            raise
        self._conn = reopened
        self._last_seq = checkpoint[0]
        self._pending.clear()
        self._pending_state = None
        return checkpoint

    def persisted_rows_digest(self) -> tuple[int, str]:
        """Return count and deterministic SHA-256 fingerprint of persisted outbox rows."""
        rows = self._conn.execute(
            "SELECT seq_no, call_id, outcome, breaker_state, detail, ram_mb, temp_c FROM resilience_outbox ORDER BY seq_no ASC"
        ).fetchall()
        payload = json.dumps(rows, separators=(",", ":")).encode("utf-8")
        return len(rows), hashlib.sha256(payload).hexdigest()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _is_in_outage(index: int, faults: FaultInjectionProfile) -> bool:
    if faults.inject_outage_start_index is None or faults.inject_outage_length <= 0:
        return False
    return faults.inject_outage_start_index <= index < (faults.inject_outage_start_index + faults.inject_outage_length)


def execute_upstream_tenacity_burst(
    calls: list[EdgeCallSpec],
    *,
    policy: PiResiliencePolicy | None = None,
    faults: FaultInjectionProfile | None = None,
) -> ResilienceRunReport:
    """Run call burst directly on unmodified jd/tenacity to expose Pi 4B gaps faithfully."""
    pol = policy or PiResiliencePolicy()
    flt = faults or FaultInjectionProfile()
    tenacity = load_unmodified_tenacity()
    started = time.perf_counter()

    expanded_calls = list(calls)
    if flt.inject_duplicate_delivery_index is not None and 0 <= flt.inject_duplicate_delivery_index < len(calls):
        expanded_calls.insert(flt.inject_duplicate_delivery_index + 1, calls[flt.inject_duplicate_delivery_index])

    trace: list[CallTraceItem] = []
    succeeded = 0
    failed = 0
    total_attempts = 0
    peak_ram = 0
    oom_breaches = 0
    peak_temp = 0.0
    duplicate_side_effects = 0
    seen_side_effects: set[str] = set()
    vulns: list[str] = []
    power_cut_lost = 0
    retrying = tenacity.Retrying(
        stop=tenacity.stop_after_attempt(pol.max_attempts),
        wait=tenacity.wait_none(),
        sleep=lambda _delay: None,
        reraise=True,
    )

    for idx, call in enumerate(expanded_calls):
        temp_c = max(call.ambient_temp_c, flt.inject_thermal_spike_c or call.ambient_temp_c)
        peak_temp = max(peak_temp, temp_c)
        ram_mb = call.model_ram_mb + max(0, flt.inject_ram_pressure_mb)
        peak_ram = max(peak_ram, ram_mb)

        if flt.inject_power_loss_at_index is not None and idx == flt.inject_power_loss_at_index:
            power_cut_lost += 1
            if "Volatile-RAM retry state lost on abrupt Pi 4B power cut (0% WAL recovery)" not in vulns:
                vulns.append("Volatile-RAM retry state lost on abrupt Pi 4B power cut (0% WAL recovery)")

        # Unmodified tenacity has no anti-pickle gate, no 4 GB admission cap, no circuit breaker, no idempotency fence
        pickle_msg = "Unmodified tenacity retries untrusted pickle/unsafe payloads without fail-fast quarantine"
        if call.raw_payload and detect_pickle_signature(call.raw_payload) is not None and pickle_msg not in vulns:
            vulns.append(pickle_msg)

        if ram_mb > pol.max_ai_ram_mb:
            oom_breaches += 1
            oom_msg = f"RAM-blind retries exceed the {pol.max_ai_ram_mb} MB AI ceiling (Linux OOM-killer hazard)"
            if oom_msg not in vulns:
                vulns.append(oom_msg)

        therm_msg = f"Thermal-blind retries keep executing at or above the {pol.thermal_critical_c:.1f}C critical SoC limit"
        if temp_c >= pol.thermal_critical_c and therm_msg not in vulns:
            vulns.append(therm_msg)

        in_outage = _is_in_outage(idx, flt)
        target_failures = pol.max_attempts + 2 if in_outage else call.transient_failures
        if call.non_retryable:
            # Unmodified default Retrying retries all Exception subclasses unless explicitly filtered
            target_failures = pol.max_attempts + 1

        attempt_counter = 0

        def _invoke(limit: int = target_failures) -> str:
            nonlocal attempt_counter
            attempt_counter += 1
            if attempt_counter <= limit:
                raise RuntimeError("Simulated edge fault")
            return "OK"

        try:
            retrying(_invoke)
            outcome = "SUCCEEDED"
            succeeded += 1
            if call.side_effecting and call.idempotency_key:
                if call.idempotency_key in seen_side_effects:
                    duplicate_side_effects += 1
                    if "Duplicate side-effect executed without idempotency ledger fence" not in vulns:
                        vulns.append("Duplicate side-effect executed without idempotency ledger fence")
                seen_side_effects.add(call.idempotency_key)
            detail = f"Completed on attempt {attempt_counter}/{pol.max_attempts} via unmodified tenacity"
        except RuntimeError:
            outcome = "EXHAUSTED_DROPPED"
            failed += 1
            detail = f"Exhausted {attempt_counter} attempts in RAM and dropped (no circuit breaker or WAL outbox)"

        total_attempts += attempt_counter
        trace.append(
            CallTraceItem(
                index=idx,
                call_id=redact_edge_text(call.id).redacted_text,
                label=redact_edge_text(call.label).redacted_text,
                operation_kind=call.operation_kind,
                attempts=attempt_counter,
                outcome=outcome,
                breaker_state="CLOSED",
                executed_tier=call.model_tier,
                ram_used_mb=ram_mb,
                temp_c=round(temp_c, 1),
                backoff_ms=0,
                wal_persisted=False,
                detail=detail,
            )
        )

    amp = round(total_attempts / max(1, len(expanded_calls)), 3)
    if amp > 1.5 and failed > 0:
        vulns.append(f"Retry storm amplification reached {amp:.2f}x ({total_attempts} attempts for {len(expanded_calls)} calls)")

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    if vulns or failed > 0 or power_cut_lost > 0:
        status: EngineStatus = "VULNERABLE"
    else:
        status = "PASSED"

    return ResilienceRunReport(
        engine="upstream_tenacity",
        status=status,
        total_calls=len(expanded_calls),
        succeeded_calls=succeeded,
        fallback_calls=0,
        shed_calls=0,
        dead_lettered_calls=0,
        blocked_calls=0,
        total_attempts=total_attempts,
        retry_amplification=amp,
        breaker_final_state="CLOSED",
        breaker_trips=0,
        peak_ram_mb=peak_ram,
        oom_breaches=oom_breaches,
        peak_temp_c=round(peak_temp, 1),
        thermal_shed_latched=False,
        duplicate_side_effects=duplicate_side_effects,
        wal_commits=0,
        wal_recovered_count=0,
        recovered_from_crash=False,
        pickle_blocked_count=0,
        redactions_applied=0,
        elapsed_ms=elapsed_ms,
        vulnerability_notes=tuple(vulns),
        trace=tuple(trace),
    )


def _select_fitting_tier(
    requested: ModelTier,
    requested_ram_mb: int,
    ram_pressure_mb: int,
    max_ai_ram_mb: int,
    temp_c: float,
    thermal_warn_c: float,
    enable_fallback: bool,
) -> tuple[ModelTier | None, int, bool]:
    """Select highest model tier fitting Pi 4B 4 GB AI ceiling and thermal warn budget."""
    start_idx = _FALLBACK_ORDER.index(requested)
    # Thermal warning proactively drops one heavy tier when possible to avoid 80C trip
    effective_start = min(start_idx + 1, len(_FALLBACK_ORDER) - 1) if (temp_c >= thermal_warn_c and enable_fallback) else start_idx
    candidates = _FALLBACK_ORDER[effective_start:] if enable_fallback else (requested,)
    for tier in candidates:
        tier_ram = requested_ram_mb if tier == requested else MODEL_TIER_RAM_MB[tier]
        total_ram = tier_ram + max(0, ram_pressure_mb)
        if total_ram <= max_ai_ram_mb:
            return tier, total_ram, (tier != requested)
    return None, requested_ram_mb + max(0, ram_pressure_mb), False


def execute_guard_resilience_burst(
    calls: list[EdgeCallSpec],
    *,
    policy: PiResiliencePolicy | None = None,
    faults: FaultInjectionProfile | None = None,
    db_path: Path | None = None,
) -> ResilienceRunReport:
    """Execute call burst through Pi 4B hardened resilience guard with WAL outbox & circuit breaker."""
    pol = policy or PiResiliencePolicy()
    flt = faults or FaultInjectionProfile()
    started = time.perf_counter()

    expanded_calls = list(calls)
    if flt.inject_duplicate_delivery_index is not None and 0 <= flt.inject_duplicate_delivery_index < len(calls):
        expanded_calls.insert(flt.inject_duplicate_delivery_index + 1, calls[flt.inject_duplicate_delivery_index])

    retry_tokens_remaining = math.floor(len(expanded_calls) * Fraction(str(pol.retry_budget_ratio)))

    with ExitStack() as resources:
        actual_db = db_path
        if actual_db is None:
            tmp_dir = resources.enter_context(tempfile.TemporaryDirectory(prefix="pi_res_wal_"))
            actual_db = Path(tmp_dir) / "outbox.db"
        wal = resources.enter_context(
            DurableOutboxWAL(actual_db, busy_timeout_ms=pol.sqlite_busy_timeout_ms, batch_size=pol.wal_batch_size)
        )
        breaker_state: BreakerState = "CLOSED"
        consecutive_failures = 0
        breaker_opened_at_ms = 0
        breaker_trips = 0
        thermal_latched = False
        latest_timestamp_ms = -1
        temp_c = 0.0

        succeeded = 0
        fallback_calls = 0
        shed_calls = 0
        dead_lettered = 0
        blocked_calls = 0
        total_attempts = 0
        peak_ram = 0
        oom_breaches = 0
        peak_temp = 0.0
        pickle_blocked = 0
        redactions_applied = 0
        recovered_from_crash = False
        wal_recovered_count = 0
        slot_inflight: dict[int, int] = {}
        trace: list[CallTraceItem] = []

        for idx, call in enumerate(expanded_calls):
            seq_no = idx + 1
            # Reopen exactly the checkpoint of the previous delivery.
            if flt.inject_power_loss_at_index is not None and idx == flt.inject_power_loss_at_index:
                rec_seq, rec_breaker, rec_thermal = wal.simulate_power_loss_and_reopen(
                    breaker_state=breaker_state,
                    thermal_latched=thermal_latched,
                )
                if rec_seq != idx:
                    raise RuntimeError("Recovered WAL checkpoint does not match the processed delivery count")
                recovered_from_crash = True
                wal_recovered_count = rec_seq
                if rec_breaker == "OPEN":
                    breaker_state = "OPEN"
                elif rec_breaker == "HALF_OPEN":
                    breaker_state = "HALF_OPEN"
                else:
                    breaker_state = "CLOSED"
                thermal_latched = rec_thermal

            # Run the thermal interlock before payload admission, including on rejected calls.
            sample_temp = max(call.ambient_temp_c, flt.inject_thermal_spike_c if flt.inject_thermal_spike_c is not None else call.ambient_temp_c)
            fresh_sample = call.timestamp_ms > latest_timestamp_ms
            if fresh_sample:
                latest_timestamp_ms = call.timestamp_ms
                temp_c = sample_temp
            else:
                temp_c = max(temp_c, sample_temp)
            peak_temp = max(peak_temp, temp_c)
            if temp_c >= pol.thermal_critical_c:
                thermal_latched = True
            elif fresh_sample and temp_c < pol.thermal_warn_c:
                thermal_latched = False

            call_id = redact_edge_text(call.id)
            label = redact_edge_text(call.label)
            redactions_applied += call_id.total_redactions + label.total_redactions
            if call.raw_payload:
                red_rep = redact_edge_text(call.raw_payload)
                redactions_applied += red_rep.total_redactions

            # 2. Anti-pickle / strict RFC-8259 payload gate (fail-fast, 0 retries)
            if call.raw_payload is not None:
                gate_rep = evaluate_payload_gate(call.raw_payload)
                if not gate_rep.accepted:
                    blocked_calls += 1
                    if gate_rep.pickle_blocked:
                        pickle_blocked += 1
                    detail = redact_edge_text(f"Quarantined non-retryable payload: {gate_rep.reason}").redacted_text
                    wal.append(
                        seq_no=seq_no,
                        call_id=call_id.redacted_text,
                        outcome="QUARANTINED_NON_RETRYABLE",
                        breaker_state=breaker_state,
                        detail=detail,
                        ram_mb=0,
                        temp_c=round(temp_c, 1),
                        thermal_latched=thermal_latched,
                        force_flush=thermal_latched,
                    )
                    trace.append(
                        CallTraceItem(
                            index=idx,
                            call_id=call_id.redacted_text,
                            label=label.redacted_text,
                            operation_kind=call.operation_kind,
                            attempts=0,
                            outcome="QUARANTINED_NON_RETRYABLE",
                            breaker_state=breaker_state,
                            executed_tier=None,
                            ram_used_mb=0,
                            temp_c=round(temp_c, 1),
                            backoff_ms=0,
                            wal_persisted=True,
                            detail=detail,
                        )
                    )
                    continue

            # 3. Thermal critical shed latch (persisted to WAL immediately)
            if thermal_latched:
                shed_calls += 1
                dead_lettered += 1
                detail = f"THERMAL_SHED at {temp_c:.1f}C until a fresh reading below {pol.thermal_warn_c:.1f}C; queued to SQLite WAL outbox"
                wal.append(
                    seq_no=seq_no,
                    call_id=call_id.redacted_text,
                    outcome="THERMAL_SHED_OUTBOX",
                    breaker_state=breaker_state,
                    detail=detail,
                    ram_mb=0,
                    temp_c=round(temp_c, 1),
                    thermal_latched=True,
                    force_flush=True,
                )
                trace.append(
                    CallTraceItem(
                        index=idx,
                        call_id=call_id.redacted_text,
                        label=label.redacted_text,
                        operation_kind=call.operation_kind,
                        attempts=0,
                        outcome="THERMAL_SHED_OUTBOX",
                        breaker_state=breaker_state,
                        executed_tier=None,
                        ram_used_mb=0,
                        temp_c=round(temp_c, 1),
                        backoff_ms=pol.max_backoff_ms,
                        wal_persisted=True,
                        detail=detail,
                    )
                )
                continue

            # 4. Idempotency fence for side-effecting operations
            key_digest = hashlib.sha256(call.idempotency_key.encode()).hexdigest() if call.side_effecting and call.idempotency_key else None
            if key_digest is not None and wal.contains_idempotency_digest(key_digest):
                blocked_calls += 1
                detail = "Idempotency ledger blocked a duplicate side effect"
                wal.append(
                    seq_no=seq_no,
                    call_id=call_id.redacted_text,
                    outcome="DUPLICATE_FENCED",
                    breaker_state=breaker_state,
                    detail=detail,
                    ram_mb=0,
                    temp_c=round(temp_c, 1),
                    thermal_latched=False,
                )
                trace.append(
                    CallTraceItem(
                        index=idx,
                        call_id=call_id.redacted_text,
                        label=label.redacted_text,
                        operation_kind=call.operation_kind,
                        attempts=0,
                        outcome="DUPLICATE_FENCED",
                        breaker_state=breaker_state,
                        executed_tier=None,
                        ram_used_mb=0,
                        temp_c=round(temp_c, 1),
                        backoff_ms=0,
                        wal_persisted=True,
                        detail=detail,
                    )
                )
                continue

            # 4b. Scoped target binding enforcement
            if pol.allowed_targets and call.target_scope is not None and call.target_scope not in pol.allowed_targets:
                blocked_calls += 1
                detail = f"Target scope '{call.target_scope}' not in compiled policy allowlist"
                wal.append(
                    seq_no=seq_no,
                    call_id=call_id.redacted_text,
                    outcome="SCOPE_DENIED",
                    breaker_state=breaker_state,
                    detail=detail,
                    ram_mb=0,
                    temp_c=round(temp_c, 1),
                    thermal_latched=False,
                )
                trace.append(
                    CallTraceItem(
                        index=idx,
                        call_id=call_id.redacted_text,
                        label=label.redacted_text,
                        operation_kind=call.operation_kind,
                        attempts=0,
                        outcome="SCOPE_DENIED",
                        breaker_state=breaker_state,
                        executed_tier=None,
                        ram_used_mb=0,
                        temp_c=round(temp_c, 1),
                        backoff_ms=0,
                        wal_persisted=True,
                        detail=detail,
                    )
                )
                continue

            # 4c. Per-window concurrency bulkhead admission cap
            if pol.bulkhead_max_concurrent is not None:
                in_slot = slot_inflight.get(latest_timestamp_ms, 0)
                if in_slot >= pol.bulkhead_max_concurrent:
                    shed_calls += 1
                    dead_lettered += 1
                    detail = f"Bulkhead cap ({pol.bulkhead_max_concurrent} concurrent) shed call to WAL outbox"
                    wal.append(
                        seq_no=seq_no,
                        call_id=call_id.redacted_text,
                        outcome="BULKHEAD_SHED_OUTBOX",
                        breaker_state=breaker_state,
                        detail=detail,
                        ram_mb=0,
                        temp_c=round(temp_c, 1),
                        thermal_latched=False,
                    )
                    trace.append(
                        CallTraceItem(
                            index=idx,
                            call_id=call_id.redacted_text,
                            label=label.redacted_text,
                            operation_kind=call.operation_kind,
                            attempts=0,
                            outcome="BULKHEAD_SHED_OUTBOX",
                            breaker_state=breaker_state,
                            executed_tier=None,
                            ram_used_mb=0,
                            temp_c=round(temp_c, 1),
                            backoff_ms=0,
                            wal_persisted=True,
                            detail=detail,
                        )
                    )
                    continue
                slot_inflight[latest_timestamp_ms] = in_slot + 1

            # 5. Check the breaker cooldown against the monotonic delivery clock.
            if breaker_state == "OPEN" and latest_timestamp_ms - breaker_opened_at_ms < pol.breaker_reset_ms:
                shed_calls += 1
                dead_lettered += 1
                detail = "Circuit breaker OPEN; shed call with 0 retries and persisted to WAL outbox"
                wal.append(
                    seq_no=seq_no,
                    call_id=call_id.redacted_text,
                    outcome="BREAKER_OPEN_OUTBOX",
                    breaker_state=breaker_state,
                    detail=detail,
                    ram_mb=0,
                    temp_c=round(temp_c, 1),
                    thermal_latched=False,
                )
                trace.append(
                    CallTraceItem(
                        index=idx,
                        call_id=call_id.redacted_text,
                        label=label.redacted_text,
                        operation_kind=call.operation_kind,
                        attempts=0,
                        outcome="BREAKER_OPEN_OUTBOX",
                        breaker_state=breaker_state,
                        executed_tier=None,
                        ram_used_mb=0,
                        temp_c=round(temp_c, 1),
                        backoff_ms=0,
                        wal_persisted=True,
                        detail=detail,
                    )
                )
                continue

            # 6. 4 GB Pi 4B RAM Admission & Graceful Model Fallback Ladder
            chosen_tier, used_ram_mb, downgraded = _select_fitting_tier(
                call.model_tier,
                call.model_ram_mb,
                flt.inject_ram_pressure_mb,
                pol.max_ai_ram_mb,
                temp_c,
                pol.thermal_warn_c,
                pol.enable_tier_fallback,
            )
            if chosen_tier is None:
                shed_calls += 1
                dead_lettered += 1
                detail = f"4 GB RAM cap ({pol.max_ai_ram_mb} MB) shed call ({used_ram_mb} MB required); persisted to WAL outbox"
                wal.append(
                    seq_no=seq_no,
                    call_id=call_id.redacted_text,
                    outcome="RAM_SHED_OUTBOX",
                    breaker_state=breaker_state,
                    detail=detail,
                    ram_mb=0,
                    temp_c=round(temp_c, 1),
                    thermal_latched=False,
                )
                trace.append(
                    CallTraceItem(
                        index=idx,
                        call_id=call_id.redacted_text,
                        label=label.redacted_text,
                        operation_kind=call.operation_kind,
                        attempts=0,
                        outcome="RAM_SHED_OUTBOX",
                        breaker_state=breaker_state,
                        executed_tier=None,
                        ram_used_mb=0,
                        temp_c=round(temp_c, 1),
                        backoff_ms=0,
                        wal_persisted=True,
                        detail=detail,
                    )
                )
                continue

            peak_ram = max(peak_ram, used_ram_mb)
            if used_ram_mb > pol.max_ai_ram_mb:
                oom_breaches += 1

            # 7. Bounded retry execution respecting retry budget, non-retryable fail-fast & half-open probe
            if breaker_state == "OPEN":
                breaker_state = "HALF_OPEN"
            in_outage = _is_in_outage(idx, flt)
            target_failures = pol.max_attempts + 2 if in_outage else call.transient_failures

            single_attempt = call.non_retryable or breaker_state == "HALF_OPEN" or (call.side_effecting and key_digest is None)
            max_for_this_call = 1 if single_attempt else pol.max_attempts
            attempts = 0
            backoff_total_ms = 0
            call_ok = False
            deadline_exceeded = False
            while attempts < max_for_this_call:
                attempts += 1
                total_attempts += 1
                if call.non_retryable:
                    break
                if attempts > target_failures:
                    call_ok = True
                    break
                # Consume retry budget and enforce per-call deadline timeout before scheduling another retry
                if attempts < max_for_this_call and retry_tokens_remaining > 0:
                    thermal_mult = 1.5 if temp_c >= pol.thermal_warn_c else 1.0
                    step_backoff = min(pol.max_backoff_ms, int(pol.base_backoff_ms * (2 ** (attempts - 1)) * thermal_mult))
                    if pol.deadline_timeout_ms is not None and (backoff_total_ms + step_backoff) > pol.deadline_timeout_ms:
                        deadline_exceeded = True
                        break
                    retry_tokens_remaining -= 1
                    backoff_total_ms += step_backoff
                else:
                    break

            if call_ok:
                consecutive_failures = 0
                if breaker_state == "HALF_OPEN":
                    breaker_state = "CLOSED"
                if downgraded:
                    fallback_calls += 1
                    outcome = "FALLBACK_SUCCEEDED"
                    detail = f"Downgraded {call.model_tier} -> {chosen_tier} ({used_ram_mb} MB <= {pol.max_ai_ram_mb} MB) in {attempts} attempt(s)"
                else:
                    succeeded += 1
                    outcome = "SUCCEEDED"
                    detail = f"Succeeded on {chosen_tier} ({used_ram_mb} MB) in {attempts} attempt(s), backoff {backoff_total_ms} ms"
            else:
                consecutive_failures += 1
                if breaker_state == "HALF_OPEN" or consecutive_failures >= pol.breaker_failure_threshold:
                    breaker_trips += 1
                    breaker_state = "OPEN"
                    breaker_opened_at_ms = latest_timestamp_ms
                dead_lettered += 1
                if call.non_retryable:
                    outcome = "NON_RETRYABLE_BLOCKED"
                    blocked_calls += 1
                    dead_lettered -= 1
                    detail = "Non-retryable fault terminated on attempt 1 (zero wasted retries)"
                elif deadline_exceeded:
                    outcome = "DEADLINE_EXCEEDED_OUTBOX"
                    detail = f"Deadline timeout {pol.deadline_timeout_ms} ms exceeded after {attempts} attempt(s); persisted to WAL"
                else:
                    outcome = "DEAD_LETTER_WAL"
                    detail = f"Persisted to SQLite WAL outbox after {attempts} attempt(s); breaker={breaker_state}"

            wal.append(
                seq_no=seq_no,
                call_id=call_id.redacted_text,
                outcome=outcome,
                breaker_state=breaker_state,
                detail=detail,
                ram_mb=used_ram_mb,
                temp_c=round(temp_c, 1),
                thermal_latched=thermal_latched,
                idempotency_digest=key_digest if call_ok else None,
            )
            trace.append(
                CallTraceItem(
                    index=idx,
                    call_id=call_id.redacted_text,
                    label=label.redacted_text,
                    operation_kind=call.operation_kind,
                    attempts=attempts,
                    outcome=outcome,
                    breaker_state=breaker_state,
                    executed_tier=chosen_tier,
                    ram_used_mb=used_ram_mb,
                    temp_c=round(temp_c, 1),
                    backoff_ms=backoff_total_ms,
                    wal_persisted=True,
                    detail=detail,
                )
            )

        wal.flush(breaker_state=breaker_state, thermal_latched=thermal_latched)
        wal_commits = wal.commits

    amp = round(total_attempts / max(1, len(expanded_calls)), 3)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

    if thermal_latched:
        status: EngineStatus = "SHED"
    elif blocked_calls > 0 and succeeded == 0 and fallback_calls == 0:
        status = "BLOCKED"
    elif fallback_calls > 0 or dead_lettered > 0 or shed_calls > 0 or blocked_calls > 0:
        status = "DEGRADED"
    else:
        status = "PASSED"

    return ResilienceRunReport(
        engine="pi_edge_resilience",
        status=status,
        total_calls=len(expanded_calls),
        succeeded_calls=succeeded,
        fallback_calls=fallback_calls,
        shed_calls=shed_calls,
        dead_lettered_calls=dead_lettered,
        blocked_calls=blocked_calls,
        total_attempts=total_attempts,
        retry_amplification=amp,
        breaker_final_state=breaker_state,
        breaker_trips=breaker_trips,
        peak_ram_mb=peak_ram,
        oom_breaches=oom_breaches,
        peak_temp_c=round(peak_temp, 1),
        thermal_shed_latched=thermal_latched,
        duplicate_side_effects=0,
        wal_commits=wal_commits,
        wal_recovered_count=wal_recovered_count,
        recovered_from_crash=recovered_from_crash,
        pickle_blocked_count=pickle_blocked,
        redactions_applied=redactions_applied,
        elapsed_ms=elapsed_ms,
        vulnerability_notes=(),
        trace=tuple(trace),
    )


@dataclass(frozen=True)
class CompiledPolicySpec:
    policy: PiResiliencePolicy
    detected_features: tuple[str, ...]
    doc_count: int
    node_count: int


_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m)?\s*$", re.IGNORECASE)


def _parse_duration_ms(value: Any) -> int | None:
    if type(value) is int:
        return max(50, min(60000, value))
    if isinstance(value, str):
        m = _DURATION_RE.match(value)
        if m:
            num = float(m.group(1))
            unit = (m.group(2) or "ms").lower()
            mult = 60000.0 if unit == "m" else 1000.0 if unit == "s" else 1.0
            ms = int(round(num * mult))
            if ms > 0:
                return max(50, min(60000, ms))
    return None


def compile_and_run_policy_yaml(raw_bytes: bytes, *, max_bytes: int = 131072, max_nodes: int = 4000) -> CompiledPolicySpec:
    """Safely parse and compile a Dapr or Resilience4j YAML spec into a bounded PiResiliencePolicy."""
    docs, node_count = load_bounded_policy_yaml(raw_bytes, max_bytes=max_bytes, max_nodes=max_nodes)
    features: list[str] = []
    max_attempts = 4
    breaker_threshold = 3
    base_backoff_ms = 120
    max_backoff_ms = 1600
    deadline_timeout_ms: int | None = None
    bulkhead_max_concurrent: int | None = None
    target_names: list[str] = []

    def _add_target(name: str) -> None:
        cleaned = name.strip()
        if cleaned and cleaned not in target_names and len(target_names) < 64:
            target_names.append(cleaned)

    def _walk(node: Any, *, in_timeout: bool = False, in_bulkhead: bool = False) -> None:
        nonlocal max_attempts, breaker_threshold, deadline_timeout_ms, bulkhead_max_concurrent
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl in ("retries", "retry", "maxretries", "maxattempts"):
                    if "retry" not in features:
                        features.append("retry")
                    if type(v) is int and 1 <= v <= 8:
                        max_attempts = v
                if ("circuitbreaker" in kl or kl == "circuitbreakers") and "circuit_breaker" not in features:
                    features.append("circuit_breaker")
                if kl in ("minimumnumberofcalls", "consecutivefailures", "maxrequests") and type(v) is int and 2 <= v <= 20:
                    breaker_threshold = v
                next_timeout = in_timeout or kl in ("timeouts", "timeout", "timelimiter", "timeoutduration")
                if kl in ("timeouts", "timeout", "timelimiter", "timeoutduration"):
                    if "deadline_timeout" not in features:
                        features.append("deadline_timeout")
                    parsed_ms = _parse_duration_ms(v)
                    if parsed_ms is not None:
                        deadline_timeout_ms = parsed_ms
                elif in_timeout:
                    parsed_ms = _parse_duration_ms(v)
                    if parsed_ms is not None:
                        deadline_timeout_ms = parsed_ms
                next_bulkhead = in_bulkhead or ("bulkhead" in kl or "ratelimiter" in kl)
                if ("bulkhead" in kl or "ratelimiter" in kl) and "concurrency_bulkhead_or_budget" not in features:
                    features.append("concurrency_bulkhead_or_budget")
                if (in_bulkhead or kl in ("maxconcurrentcalls", "limitforperiod")) and type(v) is int and 1 <= v <= 64:
                    bulkhead_max_concurrent = v
                if kl in ("targets", "scopes", "apps", "components"):
                    if "scoped_target_binding" not in features:
                        features.append("scoped_target_binding")
                    if isinstance(v, list):
                        for item in v:
                            if isinstance(item, str):
                                _add_target(item)
                    elif isinstance(v, dict):
                        for tk in v:
                            if isinstance(tk, str) and tk.lower() not in ("type", "description", "properties"):
                                _add_target(tk)
                if ("chaos" in kl or "faultinjection" in kl) and "unmapped_extension" not in features:
                    features.append("unmapped_extension")
                _walk(v, in_timeout=next_timeout, in_bulkhead=next_bulkhead)
        elif isinstance(node, list):
            for item in node:
                _walk(item, in_timeout=in_timeout, in_bulkhead=in_bulkhead)

    for doc in docs:
        _walk(doc)

    if "deadline_timeout" in features and deadline_timeout_ms is None:
        deadline_timeout_ms = 5000
    if "concurrency_bulkhead_or_budget" in features and bulkhead_max_concurrent is None:
        bulkhead_max_concurrent = 4
    if "scoped_target_binding" in features and not target_names:
        target_names.append("default-edge-target")

    compiled = PiResiliencePolicy(
        max_attempts=max_attempts,
        base_backoff_ms=base_backoff_ms,
        max_backoff_ms=max_backoff_ms,
        breaker_failure_threshold=breaker_threshold,
        deadline_timeout_ms=deadline_timeout_ms,
        bulkhead_max_concurrent=bulkhead_max_concurrent,
        allowed_targets=tuple(target_names),
    )
    return CompiledPolicySpec(
        policy=compiled,
        detected_features=tuple(features),
        doc_count=len(docs),
        node_count=node_count,
    )
