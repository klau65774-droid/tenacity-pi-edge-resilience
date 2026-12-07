"""Service orchestration layer binding runtime, presets, lab simulator, security, and provenance."""

from __future__ import annotations

import json
from dataclasses import asdict, replace

from . import __version__
from .api_models import (
    BenchmarksResponse,
    CallTraceDTO,
    CustomInspectRequest,
    EdgeCallInput,
    EngineRunDTO,
    FaultInput,
    InspectComparisonDTO,
    InspectResponse,
    LabSimulateRequest,
    LabSimulateResponse,
    MetaResponse,
    PayloadGateDTO,
    PiDefaultsDTO,
    PolicyInput,
    PresetListResponse,
    PresetSummaryDTO,
    RedactionDTO,
    RedactionSpanDTO,
    ReplayResultDTO,
    SecurityAuditRequest,
    SecurityAuditResponse,
    StormAxisResponse,
    StormTimelineDTO,
    UpstreamMetaDTO,
    WalOutboxAxisResponse,
    WalSideDTO,
)
from .benchmark_provenance import load_verified_benchmark_report
from .config import PiResilienceSettings, get_settings
from .errors import PayloadValidationError
from .lab_simulator import (
    StormSimConfig,
    WalOutboxConfig,
    run_interleaved_wal_outbox_benchmark,
    run_storm_and_fallback_sim,
)
from .presets import PRESET_BY_ID, PRESETS
from .resilience_runtime import (
    EdgeCallSpec,
    FaultInjectionProfile,
    PiResiliencePolicy,
    ResilienceRunReport,
    execute_guard_resilience_burst,
    execute_upstream_tenacity_burst,
)
from .security import (
    SUPPORTED_REDACTION_CLASSES,
    AuditReplayCache,
    evaluate_payload_gate,
    redact_edge_text,
)
from .upstream_bridge import verify_upstream_provenance


def _to_engine_dto(report: ResilienceRunReport) -> EngineRunDTO:
    return EngineRunDTO(
        engine=report.engine,
        status=report.status,
        total_calls=report.total_calls,
        succeeded_calls=report.succeeded_calls,
        fallback_calls=report.fallback_calls,
        shed_calls=report.shed_calls,
        dead_lettered_calls=report.dead_lettered_calls,
        blocked_calls=report.blocked_calls,
        total_attempts=report.total_attempts,
        retry_amplification=report.retry_amplification,
        breaker_final_state=report.breaker_final_state,
        breaker_trips=report.breaker_trips,
        peak_ram_mb=report.peak_ram_mb,
        oom_breaches=report.oom_breaches,
        peak_temp_c=report.peak_temp_c,
        thermal_shed_latched=report.thermal_shed_latched,
        duplicate_side_effects=report.duplicate_side_effects,
        wal_commits=report.wal_commits,
        wal_recovered_count=report.wal_recovered_count,
        recovered_from_crash=report.recovered_from_crash,
        pickle_blocked_count=report.pickle_blocked_count,
        redactions_applied=report.redactions_applied,
        elapsed_ms=report.elapsed_ms,
        vulnerability_notes=list(report.vulnerability_notes),
        trace=[CallTraceDTO(**asdict(item)) for item in report.trace],
    )


def _build_comparison(up: ResilienceRunReport, gd: ResilienceRunReport) -> InspectComparisonDTO:
    saved = max(0, up.total_attempts - gd.total_attempts)
    red_pct = round((saved / max(1, up.total_attempts)) * 100.0, 2) if up.total_attempts > 0 else 0.0
    clean_parity = (
        up.status == "PASSED"
        and gd.status == "PASSED"
        and up.succeeded_calls == gd.succeeded_calls
        and up.oom_breaches == gd.oom_breaches == 0
    )
    return InspectComparisonDTO(
        attempts_saved=saved,
        attempt_reduction_pct=red_pct,
        oom_prevented=max(0, up.oom_breaches - gd.oom_breaches),
        duplicates_prevented=max(0, up.duplicate_side_effects - gd.duplicate_side_effects),
        crash_recovered=gd.recovered_from_crash,
        clean_parity=clean_parity,
    )


class ResilienceWorkbenchService:
    """Stateless-by-default service with isolated `audit_sandbox` replay fence."""

    def __init__(self, settings: PiResilienceSettings | None = None) -> None:
        self._settings = settings or get_settings()
        self._replay_cache = AuditReplayCache(ttl_seconds=self._settings.replay_ttl_seconds)
        s = self._settings
        self._default_policy = PiResiliencePolicy(
            max_ai_ram_mb=s.max_ai_ram_mb,
            thermal_warn_c=s.thermal_warn_c,
            thermal_critical_c=s.thermal_critical_c,
            max_attempts=s.max_attempts,
            base_backoff_ms=s.base_backoff_ms,
            max_backoff_ms=s.max_backoff_ms,
            breaker_failure_threshold=s.breaker_failure_threshold,
            breaker_reset_ms=s.breaker_reset_ms,
            retry_budget_ratio=s.retry_budget_ratio,
            sqlite_busy_timeout_ms=s.sqlite_busy_timeout_ms,
        )

    def _effective_policy(self, policy: PiResiliencePolicy) -> PiResiliencePolicy:
        defaults = self._default_policy
        return replace(
            policy,
            max_ai_ram_mb=min(policy.max_ai_ram_mb, defaults.max_ai_ram_mb),
            thermal_warn_c=min(policy.thermal_warn_c, defaults.thermal_warn_c),
            thermal_critical_c=min(policy.thermal_critical_c, defaults.thermal_critical_c),
            retry_budget_ratio=min(policy.retry_budget_ratio, defaults.retry_budget_ratio),
            sqlite_busy_timeout_ms=defaults.sqlite_busy_timeout_ms,
        )

    def get_meta(self) -> MetaResponse:
        up = verify_upstream_provenance()
        s = self._settings
        return MetaResponse(
            service="tenacity-pi-edge-resilience",
            version=__version__,
            target_hardware="Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)",
            upstream=UpstreamMetaDTO(**asdict(up)),
            defaults=PiDefaultsDTO(
                total_ram_mb=s.total_ram_mb,
                os_reserve_mb=s.os_reserve_mb,
                max_ai_ram_mb=s.max_ai_ram_mb,
                thermal_warn_c=s.thermal_warn_c,
                thermal_critical_c=s.thermal_critical_c,
                max_attempts=s.max_attempts,
                base_backoff_ms=s.base_backoff_ms,
                max_backoff_ms=s.max_backoff_ms,
                breaker_failure_threshold=s.breaker_failure_threshold,
                breaker_reset_ms=s.breaker_reset_ms,
                retry_budget_ratio=s.retry_budget_ratio,
                sqlite_busy_timeout_ms=s.sqlite_busy_timeout_ms,
            ),
            supported_redaction_classes=list(SUPPORTED_REDACTION_CLASSES),
        )

    def list_presets(self) -> PresetListResponse:
        items: list[PresetSummaryDTO] = []
        for p in PRESETS:
            items.append(
                PresetSummaryDTO(
                    id=p.id,
                    title=p.title,
                    category=p.category,
                    upstream_gap=p.upstream_gap,
                    description=p.description,
                    call_count=len(p.calls),
                    policy=PolicyInput(**asdict(self._effective_policy(p.policy))),
                    faults=FaultInput(**asdict(p.faults)),
                    calls=[EdgeCallInput(**asdict(c)) for c in p.calls],
                )
            )
        return PresetListResponse(presets=items)

    def inspect_preset(self, preset_id: str) -> InspectResponse:
        preset = PRESET_BY_ID.get(preset_id)
        if preset is None:
            raise PayloadValidationError("Unknown preset ID", code="PRESET_NOT_FOUND", status_code=404)
        calls = list(preset.calls)
        policy = self._effective_policy(preset.policy)
        up = execute_upstream_tenacity_burst(calls, policy=policy, faults=preset.faults)
        gd = execute_guard_resilience_burst(calls, policy=policy, faults=preset.faults)
        return InspectResponse(
            scenario_id=preset.id,
            title=preset.title,
            category=preset.category,
            upstream_gap=preset.upstream_gap,
            description=preset.description,
            upstream=_to_engine_dto(up),
            guard=_to_engine_dto(gd),
            comparison=_build_comparison(up, gd),
        )

    def inspect_custom(self, req: CustomInspectRequest) -> InspectResponse:
        policy = self._effective_policy(replace(self._default_policy, **req.policy.model_dump(exclude_unset=True)))
        faults = FaultInjectionProfile(
            inject_power_loss_at_index=req.faults.inject_power_loss_at_index,
            inject_outage_start_index=req.faults.inject_outage_start_index,
            inject_outage_length=req.faults.inject_outage_length,
            inject_ram_pressure_mb=req.faults.inject_ram_pressure_mb,
            inject_thermal_spike_c=req.faults.inject_thermal_spike_c,
            inject_duplicate_delivery_index=req.faults.inject_duplicate_delivery_index,
        )
        calls = [
            EdgeCallSpec(
                id=c.id,
                label=c.label,
                timestamp_ms=c.timestamp_ms,
                operation_kind=c.operation_kind,
                model_tier=c.model_tier,
                model_ram_mb=c.model_ram_mb,
                ambient_temp_c=c.ambient_temp_c,
                transient_failures=c.transient_failures,
                non_retryable=c.non_retryable,
                side_effecting=c.side_effecting,
                idempotency_key=c.idempotency_key,
                raw_payload=c.raw_payload,
            )
            for c in req.calls
        ]
        up = execute_upstream_tenacity_burst(calls, policy=policy, faults=faults)
        gd = execute_guard_resilience_burst(calls, policy=policy, faults=faults)
        return InspectResponse(
            scenario_id="custom",
            title=redact_edge_text(req.title).redacted_text,
            category="Custom",
            upstream_gap="User-defined Pi 4B resilience stream",
            description=redact_edge_text(req.description).redacted_text,
            upstream=_to_engine_dto(up),
            guard=_to_engine_dto(gd),
            comparison=_build_comparison(up, gd),
        )

    def simulate_lab(self, req: LabSimulateRequest) -> LabSimulateResponse:
        defaults = self._default_policy
        storm_res = run_storm_and_fallback_sim(
            StormSimConfig(
                workload_calls=req.storm.workload_calls,
                outage_burst_len=req.storm.outage_burst_len,
                max_ai_ram_mb=min(req.storm.max_ai_ram_mb, defaults.max_ai_ram_mb),
                ambient_temp_c=req.storm.ambient_temp_c,
                breaker_threshold=req.storm.breaker_threshold,
                retry_budget_ratio=min(req.storm.retry_budget_ratio, defaults.retry_budget_ratio),
                seed=req.storm.seed,
                thermal_warn_c=defaults.thermal_warn_c,
                thermal_critical_c=defaults.thermal_critical_c,
                sqlite_busy_timeout_ms=defaults.sqlite_busy_timeout_ms,
            )
        )
        wal_res = run_interleaved_wal_outbox_benchmark(
            WalOutboxConfig(
                batch_transitions=req.wal_outbox.batch_transitions,
                crash_rate=req.wal_outbox.crash_rate,
                rounds=req.wal_outbox.rounds,
                wal_batch_size=req.wal_outbox.wal_batch_size,
                seed=req.wal_outbox.seed,
                sqlite_busy_timeout_ms=defaults.sqlite_busy_timeout_ms,
            )
        )
        return LabSimulateResponse(
            storm=StormAxisResponse(
                workload_calls=storm_res.workload_calls,
                upstream_total_attempts=storm_res.upstream_total_attempts,
                guard_total_attempts=storm_res.guard_total_attempts,
                attempt_reduction_pct=storm_res.attempt_reduction_pct,
                upstream_amplification=storm_res.upstream_amplification,
                guard_amplification=storm_res.guard_amplification,
                upstream_oom_breaches=storm_res.upstream_oom_breaches,
                guard_oom_breaches=storm_res.guard_oom_breaches,
                upstream_peak_ram_mb=storm_res.upstream_peak_ram_mb,
                guard_peak_ram_mb=storm_res.guard_peak_ram_mb,
                guard_breaker_trips=storm_res.guard_breaker_trips,
                guard_fallback_calls=storm_res.guard_fallback_calls,
                guard_outbox_persisted=storm_res.guard_outbox_persisted,
                timeline=[StormTimelineDTO(**asdict(row)) for row in storm_res.timeline],
            ),
            wal_outbox=WalOutboxAxisResponse(
                rounds=wal_res.rounds,
                batch_transitions=wal_res.batch_transitions,
                crash_rate=wal_res.crash_rate,
                upstream=WalSideDTO(**asdict(wal_res.upstream)),
                guard=WalSideDTO(**asdict(wal_res.guard)),
                commit_reduction_pct=wal_res.commit_reduction_pct,
                clean_parity_ok=wal_res.clean_parity_ok,
                clean_parity_fingerprint=wal_res.clean_parity_fingerprint,
            ),
        )

    def run_security_audit(self, req: SecurityAuditRequest) -> SecurityAuditResponse:
        gate = evaluate_payload_gate(req.payload_text)
        red = redact_edge_text(req.log_text)
        raw_for_replay = json.dumps([req.payload_text, req.log_text], ensure_ascii=False, separators=(",", ":"))
        replay = self._replay_cache.check_or_record(
            namespace="audit_sandbox",
            idempotency_key=req.idempotency_key,
            raw_payload=raw_for_replay,
            record=req.record_replay,
            redaction=red,
        )
        return SecurityAuditResponse(
            payload_gate=PayloadGateDTO(**asdict(gate)),
            replay=ReplayResultDTO(**asdict(replay)),
            redaction=RedactionDTO(
                redacted_text=red.redacted_text,
                total_redactions=red.total_redactions,
                categories_hit=list(red.categories_hit),
                spans=[RedactionSpanDTO(**asdict(sp)) for sp in red.spans],
                supported_classes=len(SUPPORTED_REDACTION_CLASSES),
            ),
        )

    def get_benchmarks(self) -> BenchmarksResponse:
        doc = load_verified_benchmark_report()
        return BenchmarksResponse(**doc)
