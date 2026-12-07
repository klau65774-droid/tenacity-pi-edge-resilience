"""Pydantic v2 request and response schemas for the locked 8-route REST API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

OperationKind = Literal["ai_inference", "sensor_read", "mqtt_sync", "gpio_actuate", "raw_payload"]
ModelTier = Literal["HeavySLM", "TinyVLM", "Heuristic"]
BreakerState = Literal["CLOSED", "OPEN", "HALF_OPEN"]
EngineStatus = Literal["PASSED", "DEGRADED", "SHED", "BLOCKED", "FAILED", "VULNERABLE"]


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"


class UpstreamMetaDTO(BaseModel):
    verified: bool
    repo: str
    commit: str
    license: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    root_mode: str


class PiDefaultsDTO(BaseModel):
    total_ram_mb: int
    os_reserve_mb: int
    max_ai_ram_mb: int
    thermal_warn_c: float
    thermal_critical_c: float
    max_attempts: int
    base_backoff_ms: int
    max_backoff_ms: int
    breaker_failure_threshold: int
    breaker_reset_ms: int
    retry_budget_ratio: float
    sqlite_busy_timeout_ms: int


class MetaResponse(BaseModel):
    service: str
    version: str
    target_hardware: str
    upstream: UpstreamMetaDTO
    defaults: PiDefaultsDTO
    supported_redaction_classes: list[str]


class PolicyInput(BaseModel):
    max_ai_ram_mb: int = Field(default=2560, ge=256, le=3072)
    thermal_warn_c: float = Field(default=75.0, ge=45.0, le=75.0)
    thermal_critical_c: float = Field(default=80.0, ge=50.0, le=80.0)
    max_attempts: int = Field(default=4, ge=1, le=8)
    base_backoff_ms: int = Field(default=120, ge=10, le=5000)
    max_backoff_ms: int = Field(default=1600, ge=50, le=30000)
    breaker_failure_threshold: int = Field(default=3, ge=2, le=20)
    breaker_reset_ms: int = Field(default=1500, ge=100, le=60000)
    retry_budget_ratio: float = Field(default=0.20, ge=0.05, le=0.20)
    wal_batch_size: int = Field(default=4, ge=1, le=64)
    enable_tier_fallback: bool = True


class FaultInput(BaseModel):
    inject_power_loss_at_index: int | None = Field(default=None, ge=0, le=128)
    inject_outage_start_index: int | None = Field(default=None, ge=0, le=128)
    inject_outage_length: int = Field(default=0, ge=0, le=64)
    inject_ram_pressure_mb: int = Field(default=0, ge=0, le=3072)
    inject_thermal_spike_c: float | None = Field(default=None, ge=20.0, le=105.0)
    inject_duplicate_delivery_index: int | None = Field(default=None, ge=0, le=128)


class EdgeCallInput(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=120)
    timestamp_ms: int = Field(ge=0, le=10_000_000)
    operation_kind: OperationKind = "ai_inference"
    model_tier: ModelTier = "TinyVLM"
    model_ram_mb: int = Field(default=680, ge=0, le=4096)
    ambient_temp_c: float = Field(default=62.0, ge=10.0, le=105.0)
    transient_failures: int = Field(default=0, ge=0, le=10)
    non_retryable: bool = False
    side_effecting: bool = False
    idempotency_key: str | None = Field(default=None, max_length=120)
    raw_payload: str | None = Field(default=None, max_length=8192)


class PresetSummaryDTO(BaseModel):
    id: str
    title: str
    category: str
    upstream_gap: str
    description: str
    call_count: int
    policy: PolicyInput
    faults: FaultInput
    calls: list[EdgeCallInput]


class PresetListResponse(BaseModel):
    presets: list[PresetSummaryDTO]


class PresetInspectRequest(BaseModel):
    preset_id: str = Field(min_length=1, max_length=64)


class CustomInspectRequest(BaseModel):
    title: str = Field(default="Custom Pi 4B Resilience Scenario", max_length=120)
    description: str = Field(default="User-defined embedded AI burst and fault injection stream.", max_length=500)
    policy: PolicyInput = Field(default_factory=PolicyInput)
    faults: FaultInput = Field(default_factory=FaultInput)
    calls: list[EdgeCallInput] = Field(min_length=1, max_length=64)


class CallTraceDTO(BaseModel):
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


class EngineRunDTO(BaseModel):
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
    vulnerability_notes: list[str]
    trace: list[CallTraceDTO]


class InspectComparisonDTO(BaseModel):
    attempts_saved: int
    attempt_reduction_pct: float
    oom_prevented: int
    duplicates_prevented: int
    crash_recovered: bool
    clean_parity: bool


class InspectResponse(BaseModel):
    scenario_id: str
    title: str
    category: str
    upstream_gap: str
    description: str
    upstream: EngineRunDTO
    guard: EngineRunDTO
    comparison: InspectComparisonDTO


class StormAxisInput(BaseModel):
    workload_calls: int = Field(default=24, ge=8, le=64)
    outage_burst_len: int = Field(default=8, ge=0, le=32)
    max_ai_ram_mb: int = Field(default=2560, ge=512, le=3072)
    ambient_temp_c: float = Field(default=66.0, ge=40.0, le=85.0)
    breaker_threshold: int = Field(default=3, ge=2, le=10)
    retry_budget_ratio: float = Field(default=0.20, ge=0.05, le=0.20)
    seed: int = Field(default=42, ge=0, le=999999)


class WalOutboxAxisInput(BaseModel):
    batch_transitions: int = Field(default=120, ge=20, le=300)
    crash_rate: float = Field(default=0.20, ge=0.0, le=0.50)
    rounds: int = Field(default=3, ge=1, le=5)
    wal_batch_size: int = Field(default=10, ge=2, le=32)
    seed: int = Field(default=77, ge=0, le=999999)


class LabSimulateRequest(BaseModel):
    storm: StormAxisInput = Field(default_factory=StormAxisInput)
    wal_outbox: WalOutboxAxisInput = Field(default_factory=WalOutboxAxisInput)


class StormTimelineDTO(BaseModel):
    index: int
    call_id: str
    upstream_attempts: int
    guard_attempts: int
    guard_outcome: str
    breaker_state: str
    ram_mb: int
    temp_c: float


class StormAxisResponse(BaseModel):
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
    timeline: list[StormTimelineDTO]


class WalSideDTO(BaseModel):
    commits_per_round: float
    recovery_rate_pct: float
    lost_events: int
    persisted_events: int


class WalOutboxAxisResponse(BaseModel):
    rounds: int
    batch_transitions: int
    crash_rate: float
    upstream: WalSideDTO
    guard: WalSideDTO
    commit_reduction_pct: float
    clean_parity_ok: bool
    clean_parity_fingerprint: str


class LabSimulateResponse(BaseModel):
    storm: StormAxisResponse
    wal_outbox: WalOutboxAxisResponse


class SecurityAuditRequest(BaseModel):
    payload_text: str | None = Field(default=None, max_length=32768)
    log_text: str = Field(default="", max_length=65536)
    idempotency_key: str = Field(default="pi4b-res-001", min_length=1, max_length=120)
    record_replay: bool = False


class RedactionSpanDTO(BaseModel):
    category: str
    start: int
    end: int
    replacement: str


class PayloadGateDTO(BaseModel):
    accepted: bool
    pickle_blocked: bool
    strict_json_valid: bool
    reason: str
    sanitized_broker_url: str | None = None


class ReplayResultDTO(BaseModel):
    namespace: str
    idempotency_key: str
    status: str
    seen_count: int
    payload_conflict: bool
    redacted_preview: str


class RedactionDTO(BaseModel):
    redacted_text: str
    total_redactions: int
    categories_hit: list[str]
    spans: list[RedactionSpanDTO]
    supported_classes: int


class SecurityAuditResponse(BaseModel):
    payload_gate: PayloadGateDTO
    replay: ReplayResultDTO
    redaction: RedactionDTO


class BenchmarksResponse(BaseModel):
    schema_version: str
    verification_status: str
    overall_pass: bool
    generated_at: str
    provenance: dict[str, Any]
    drifted_files: list[str]
    ci_gates: dict[str, bool]
    tier1_resilience_conformance: dict[str, Any]
    tier2_pi4b_faults: dict[str, Any]
    tier3_wal_and_redaction: dict[str, Any]
