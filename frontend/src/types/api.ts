export type OperationKind = "ai_inference" | "sensor_read" | "mqtt_sync" | "gpio_actuate" | "raw_payload";
export type ModelTier = "HeavySLM" | "TinyVLM" | "Heuristic";
export type BreakerState = "CLOSED" | "OPEN" | "HALF_OPEN";
export type EngineStatus = "PASSED" | "DEGRADED" | "SHED" | "BLOCKED" | "FAILED" | "VULNERABLE";

export interface UpstreamMeta {
  verified: boolean;
  repo: string;
  commit: string;
  license: string;
  file_count: number;
  total_bytes: number;
  meta_sha256: string;
  root_mode: string;
}

export interface PiDefaults {
  total_ram_mb: number;
  os_reserve_mb: number;
  max_ai_ram_mb: number;
  thermal_warn_c: number;
  thermal_critical_c: number;
  max_attempts: number;
  base_backoff_ms: number;
  max_backoff_ms: number;
  breaker_failure_threshold: number;
  breaker_reset_ms: number;
  retry_budget_ratio: number;
  sqlite_busy_timeout_ms: number;
}

export interface MetaResponse {
  service: string;
  version: string;
  target_hardware: string;
  upstream: UpstreamMeta;
  defaults: PiDefaults;
  supported_redaction_classes: string[];
}

export interface PolicyInput {
  max_ai_ram_mb: number;
  thermal_warn_c: number;
  thermal_critical_c: number;
  max_attempts: number;
  base_backoff_ms: number;
  max_backoff_ms: number;
  breaker_failure_threshold: number;
  breaker_reset_ms: number;
  retry_budget_ratio: number;
  wal_batch_size: number;
  enable_tier_fallback: boolean;
}

export interface FaultInput {
  inject_power_loss_at_index: number | null;
  inject_outage_start_index: number | null;
  inject_outage_length: number;
  inject_ram_pressure_mb: number;
  inject_thermal_spike_c: number | null;
  inject_duplicate_delivery_index: number | null;
}

export interface EdgeCallInput {
  id: string;
  label: string;
  timestamp_ms: number;
  operation_kind: OperationKind;
  model_tier: ModelTier;
  model_ram_mb: number;
  ambient_temp_c: number;
  transient_failures: number;
  non_retryable: boolean;
  side_effecting: boolean;
  idempotency_key: string | null;
  raw_payload: string | null;
}

export interface PresetSummary {
  id: string;
  title: string;
  category: string;
  upstream_gap: string;
  description: string;
  call_count: number;
  policy: PolicyInput;
  faults: FaultInput;
  calls: EdgeCallInput[];
}

export interface PresetListResponse {
  presets: PresetSummary[];
}

export interface CustomInspectRequest {
  title: string;
  description: string;
  policy: PolicyInput;
  faults: FaultInput;
  calls: EdgeCallInput[];
}

export interface CallTraceItem {
  index: number;
  call_id: string;
  label: string;
  operation_kind: OperationKind;
  attempts: number;
  outcome: string;
  breaker_state: BreakerState;
  executed_tier: ModelTier | null;
  ram_used_mb: number;
  temp_c: number;
  backoff_ms: number;
  wal_persisted: boolean;
  detail: string;
}

export interface EngineRun {
  engine: "upstream_tenacity" | "pi_edge_resilience";
  status: EngineStatus;
  total_calls: number;
  succeeded_calls: number;
  fallback_calls: number;
  shed_calls: number;
  dead_lettered_calls: number;
  blocked_calls: number;
  total_attempts: number;
  retry_amplification: number;
  breaker_final_state: BreakerState;
  breaker_trips: number;
  peak_ram_mb: number;
  oom_breaches: number;
  peak_temp_c: number;
  thermal_shed_latched: boolean;
  duplicate_side_effects: number;
  wal_commits: number;
  wal_recovered_count: number;
  recovered_from_crash: boolean;
  pickle_blocked_count: number;
  redactions_applied: number;
  elapsed_ms: number;
  vulnerability_notes: string[];
  trace: CallTraceItem[];
}

export interface InspectComparison {
  attempts_saved: number;
  attempt_reduction_pct: number;
  oom_prevented: number;
  duplicates_prevented: number;
  crash_recovered: boolean;
  clean_parity: boolean;
}

export interface InspectResponse {
  scenario_id: string;
  title: string;
  category: string;
  upstream_gap: string;
  description: string;
  upstream: EngineRun;
  guard: EngineRun;
  comparison: InspectComparison;
}

export interface StormAxisInput {
  workload_calls: number;
  outage_burst_len: number;
  max_ai_ram_mb: number;
  ambient_temp_c: number;
  breaker_threshold: number;
  retry_budget_ratio: number;
  seed: number;
}

export interface WalOutboxAxisInput {
  batch_transitions: number;
  crash_rate: number;
  rounds: number;
  wal_batch_size: number;
  seed: number;
}

export interface LabSimulateRequest {
  storm: StormAxisInput;
  wal_outbox: WalOutboxAxisInput;
}

export interface StormTimelineRow {
  index: number;
  call_id: string;
  upstream_attempts: number;
  guard_attempts: number;
  guard_outcome: string;
  breaker_state: string;
  ram_mb: number;
  temp_c: number;
}

export interface StormAxisResponse {
  workload_calls: number;
  upstream_total_attempts: number;
  guard_total_attempts: number;
  attempt_reduction_pct: number;
  upstream_amplification: number;
  guard_amplification: number;
  upstream_oom_breaches: number;
  guard_oom_breaches: number;
  upstream_peak_ram_mb: number;
  guard_peak_ram_mb: number;
  guard_breaker_trips: number;
  guard_fallback_calls: number;
  guard_outbox_persisted: number;
  timeline: StormTimelineRow[];
}

export interface WalSide {
  commits_per_round: number;
  recovery_rate_pct: number;
  lost_events: number;
  persisted_events: number;
}

export interface WalOutboxAxisResponse {
  rounds: number;
  batch_transitions: number;
  crash_rate: number;
  upstream: WalSide;
  guard: WalSide;
  commit_reduction_pct: number;
  clean_parity_ok: boolean;
  clean_parity_fingerprint: string;
}

export interface LabSimulateResponse {
  storm: StormAxisResponse;
  wal_outbox: WalOutboxAxisResponse;
}

export interface SecurityAuditRequest {
  payload_text?: string | null;
  log_text: string;
  idempotency_key: string;
  record_replay: boolean;
}

export interface RedactionSpan {
  category: string;
  start: number;
  end: number;
  replacement: string;
}

export interface SecurityAuditResponse {
  payload_gate: {
    accepted: boolean;
    pickle_blocked: boolean;
    strict_json_valid: boolean;
    reason: string;
    sanitized_broker_url: string | null;
  };
  replay: {
    namespace: string;
    idempotency_key: string;
    status: string;
    seen_count: number;
    payload_conflict: boolean;
    redacted_preview: string;
  };
  redaction: {
    redacted_text: string;
    total_redactions: number;
    categories_hit: string[];
    spans: RedactionSpan[];
    supported_classes: number;
  };
}

export interface BenchmarkSuiteItem {
  suite: string;
  license: string;
  total: number;
  upstream_passed: number;
  guard_passed: number;
  upstream_unexpected_errors: number;
  guard_unexpected_errors: number;
  upstream_pass_rate_pct: number;
  guard_pass_rate_pct: number;
  detail: string;
}

interface BenchmarkReport {
  schema_version: string;
  overall_pass: boolean;
  generated_at: string;
  provenance: {
    upstream_commit?: string;
    upstream_meta_verified?: boolean;
    sealed_datasets_external?: boolean;
    sealed_dataset_count?: number;
    metrics_sha256?: string;
    verification_status?: string;
    drifted_files?: string[];
    reason?: string;
  };
  drifted_files: string[];
  ci_gates: Record<string, boolean>;
}

export interface EvaluatedBenchmarksResponse extends BenchmarkReport {
  verification_status: "evaluated";
  tier1_resilience_conformance: {
    policy_specs_total: number;
    upstream_supported_pct: number;
    guard_supported_pct: number;
    unexpected_errors: number;
    latency_paired_cases: number;
    upstream_p95_ms: number;
    guard_p95_ms: number;
    smd_machines_total: number;
    smd_total_rows_scanned: number;
    smd_windows_evaluated: number;
    smd_upstream_passed: number;
    smd_guard_passed: number;
    smd_upstream_oom_breaches: number;
    smd_guard_oom_breaches: number;
    smd_storm_attempt_reduction_pct: number;
    suites: BenchmarkSuiteItem[];
  };
  tier2_pi4b_faults: {
    power_loss_recovery_pct: number;
    storm_breaker_protection_pct: number;
    thermal_fail_safe_pct: number;
    ram_4gb_zero_oom_pct: number;
    pickle_and_idempotency_pct: number;
    upstream_vuln_count: number;
    guard_vuln_count: number;
    cases: Array<{ case_id: string; upstream_safe: boolean; guard_safe: boolean }>;
  };
  tier3_wal_and_redaction: {
    wal_commit_reduction_pct: number;
    wal_crash_recovery_pct: number;
    wal_upstream_recovery_pct: number;
    wal_clean_parity_ok: boolean;
    dos_checks_blocked: number;
    dos_checks_total: number;
    redaction_secret_recall_pct: number;
    redaction_benign_fpr_pct: number;
    redaction_secret_cases: number;
    redaction_benign_decoys: number;
    redaction_supported_classes: number;
  };
}

interface UnverifiedBenchmarksResponse extends BenchmarkReport {
  verification_status: "unverified" | "stale" | "tampered";
  overall_pass: false;
  tier1_resilience_conformance: Record<string, never>;
  tier2_pi4b_faults: Record<string, never>;
  tier3_wal_and_redaction: Record<string, never>;
}

export type BenchmarksResponse = EvaluatedBenchmarksResponse | UnverifiedBenchmarksResponse;
