import type {
  BenchmarkSuiteItem,
  BenchmarksResponse,
  CallTraceItem,
  EdgeCallInput,
  EngineRun,
  EvaluatedBenchmarksResponse,
  FaultInput,
  InspectComparison,
  InspectResponse,
  LabSimulateResponse,
  MetaResponse,
  PiDefaults,
  PolicyInput,
  PresetListResponse,
  PresetSummary,
  RedactionSpan,
  SecurityAuditResponse,
  StormAxisResponse,
  StormTimelineRow,
  UpstreamMeta,
  WalOutboxAxisResponse,
  WalSide,
} from "../types/api";

type Guard<T> = (value: unknown) => value is T;
type Fields<T> = { [Key in keyof T]-?: Guard<T[Key]> };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function recordOf<T>(fields: Fields<T>): Guard<T> {
  const entries: [string, (value: unknown) => boolean][] = Object.entries(fields);
  return (value): value is T =>
    isRecord(value) && entries.every(([key, check]) => check(value[key]));
}

function arrayOf<T>(check: Guard<T>): Guard<T[]> {
  return (value): value is T[] => Array.isArray(value) && value.every(check);
}

function nullable<T>(check: Guard<T>): Guard<T | null> {
  return (value): value is T | null => value === null || check(value);
}

function optional<T>(check: Guard<T>): Guard<T | undefined> {
  return (value): value is T | undefined => value === undefined || check(value);
}

function oneOf<T extends string>(...options: T[]): Guard<T> {
  const allowed = new Set<string>(options);
  return (value): value is T => typeof value === "string" && allowed.has(value);
}

function validator<T>(label: string, check: Guard<T>): (value: unknown) => T {
  return (value) => {
    if (!check(value)) throw new Error(`Malformed API response (${label})`);
    return value;
  };
}

const isString = (value: unknown): value is string => typeof value === "string";
const isBoolean = (value: unknown): value is boolean => typeof value === "boolean";
const isNumber = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const isInteger = (value: unknown): value is number => isNumber(value) && Number.isSafeInteger(value);
const isCount = (value: unknown): value is number => isInteger(value) && value >= 0;
const isRate = (value: unknown): value is number => isNumber(value) && value >= 0 && value <= 100;
const isStringArray = arrayOf(isString);
const isOperation = oneOf("ai_inference", "sensor_read", "mqtt_sync", "gpio_actuate", "raw_payload");
const isTier = oneOf("HeavySLM", "TinyVLM", "Heuristic");
const isBreakerState = oneOf("CLOSED", "OPEN", "HALF_OPEN");

const isUpstreamMeta = recordOf<UpstreamMeta>({
  verified: isBoolean,
  repo: isString,
  commit: isString,
  license: isString,
  file_count: isCount,
  total_bytes: isCount,
  meta_sha256: isString,
  root_mode: isString,
});

const isPiDefaults = recordOf<PiDefaults>({
  total_ram_mb: isCount,
  os_reserve_mb: isCount,
  max_ai_ram_mb: isCount,
  thermal_warn_c: isNumber,
  thermal_critical_c: isNumber,
  max_attempts: isCount,
  base_backoff_ms: isCount,
  max_backoff_ms: isCount,
  breaker_failure_threshold: isCount,
  breaker_reset_ms: isCount,
  retry_budget_ratio: isNumber,
  sqlite_busy_timeout_ms: isCount,
});

const isPolicy = recordOf<PolicyInput>({
  max_ai_ram_mb: isCount,
  thermal_warn_c: isNumber,
  thermal_critical_c: isNumber,
  max_attempts: isCount,
  base_backoff_ms: isCount,
  max_backoff_ms: isCount,
  breaker_failure_threshold: isCount,
  breaker_reset_ms: isCount,
  retry_budget_ratio: isNumber,
  wal_batch_size: isCount,
  enable_tier_fallback: isBoolean,
});

const isFaults = recordOf<FaultInput>({
  inject_power_loss_at_index: nullable(isCount),
  inject_outage_start_index: nullable(isCount),
  inject_outage_length: isCount,
  inject_ram_pressure_mb: isCount,
  inject_thermal_spike_c: nullable(isNumber),
  inject_duplicate_delivery_index: nullable(isCount),
});

const isEdgeCall = recordOf<EdgeCallInput>({
  id: isString,
  label: isString,
  timestamp_ms: isCount,
  operation_kind: isOperation,
  model_tier: isTier,
  model_ram_mb: isCount,
  ambient_temp_c: isNumber,
  transient_failures: isCount,
  non_retryable: isBoolean,
  side_effecting: isBoolean,
  idempotency_key: nullable(isString),
  raw_payload: nullable(isString),
});

const isPreset = recordOf<PresetSummary>({
  id: isString,
  title: isString,
  category: isString,
  upstream_gap: isString,
  description: isString,
  call_count: isCount,
  policy: isPolicy,
  faults: isFaults,
  calls: arrayOf(isEdgeCall),
});

const isCallTrace = recordOf<CallTraceItem>({
  index: isCount,
  call_id: isString,
  label: isString,
  operation_kind: isOperation,
  attempts: isCount,
  outcome: isString,
  breaker_state: isBreakerState,
  executed_tier: nullable(isTier),
  ram_used_mb: isCount,
  temp_c: isNumber,
  backoff_ms: isCount,
  wal_persisted: isBoolean,
  detail: isString,
});

const isEngineRun = recordOf<EngineRun>({
  engine: oneOf("upstream_tenacity", "pi_edge_resilience"),
  status: oneOf("PASSED", "DEGRADED", "SHED", "BLOCKED", "FAILED", "VULNERABLE"),
  total_calls: isCount,
  succeeded_calls: isCount,
  fallback_calls: isCount,
  shed_calls: isCount,
  dead_lettered_calls: isCount,
  blocked_calls: isCount,
  total_attempts: isCount,
  retry_amplification: isNumber,
  breaker_final_state: isBreakerState,
  breaker_trips: isCount,
  peak_ram_mb: isCount,
  oom_breaches: isCount,
  peak_temp_c: isNumber,
  thermal_shed_latched: isBoolean,
  duplicate_side_effects: isCount,
  wal_commits: isCount,
  wal_recovered_count: isCount,
  recovered_from_crash: isBoolean,
  pickle_blocked_count: isCount,
  redactions_applied: isCount,
  elapsed_ms: isNumber,
  vulnerability_notes: isStringArray,
  trace: arrayOf(isCallTrace),
});

const isInspectComparison = recordOf<InspectComparison>({
  attempts_saved: isInteger,
  attempt_reduction_pct: isNumber,
  oom_prevented: isInteger,
  duplicates_prevented: isInteger,
  crash_recovered: isBoolean,
  clean_parity: isBoolean,
});

const isStormTimelineRow = recordOf<StormTimelineRow>({
  index: isCount,
  call_id: isString,
  upstream_attempts: isCount,
  guard_attempts: isCount,
  guard_outcome: isString,
  breaker_state: isString,
  ram_mb: isCount,
  temp_c: isNumber,
});

const isStormAxis = recordOf<StormAxisResponse>({
  workload_calls: isCount,
  upstream_total_attempts: isCount,
  guard_total_attempts: isCount,
  attempt_reduction_pct: isNumber,
  upstream_amplification: isNumber,
  guard_amplification: isNumber,
  upstream_oom_breaches: isCount,
  guard_oom_breaches: isCount,
  upstream_peak_ram_mb: isCount,
  guard_peak_ram_mb: isCount,
  guard_breaker_trips: isCount,
  guard_fallback_calls: isCount,
  guard_outbox_persisted: isCount,
  timeline: arrayOf(isStormTimelineRow),
});

const isWalSide = recordOf<WalSide>({
  commits_per_round: isNumber,
  recovery_rate_pct: isRate,
  lost_events: isCount,
  persisted_events: isCount,
});

const isWalOutboxAxis = recordOf<WalOutboxAxisResponse>({
  rounds: isCount,
  batch_transitions: isCount,
  crash_rate: isNumber,
  upstream: isWalSide,
  guard: isWalSide,
  commit_reduction_pct: isNumber,
  clean_parity_ok: isBoolean,
  clean_parity_fingerprint: isString,
});

const isRedactionSpan = recordOf<RedactionSpan>({
  category: isString,
  start: isCount,
  end: isCount,
  replacement: isString,
});

const isPayloadGate = recordOf<SecurityAuditResponse["payload_gate"]>({
  accepted: isBoolean,
  pickle_blocked: isBoolean,
  strict_json_valid: isBoolean,
  reason: isString,
  sanitized_broker_url: nullable(isString),
});

const isReplay = recordOf<SecurityAuditResponse["replay"]>({
  namespace: isString,
  idempotency_key: isString,
  status: isString,
  seen_count: isCount,
  payload_conflict: isBoolean,
  redacted_preview: isString,
});

const isRedaction = recordOf<SecurityAuditResponse["redaction"]>({
  redacted_text: isString,
  total_redactions: isCount,
  categories_hit: isStringArray,
  spans: arrayOf(isRedactionSpan),
  supported_classes: isCount,
});

const benchmarkGateKeys = [
  "upstream_provenance_verified",
  "tier1_policy_guard_100pct",
  "tier1_zero_unexpected_errors",
  "tier1_smd_zero_oom_and_storm_cut",
  "tier2_power_loss_100pct_recovery",
  "tier2_adversarial_zero_guard_vulns",
  "tier3_wal_commit_reduction_ge_70pct",
  "tier3_wal_clean_parity_verified",
  "tier3_dos_bounds_100pct",
  "tier3_redaction_100pct_recall_0pct_fpr",
];

function isBenchmarkGateMap(value: unknown): value is Record<string, boolean> {
  return isRecord(value) &&
    Object.keys(value).length === benchmarkGateKeys.length &&
    benchmarkGateKeys.every((key) => Object.hasOwn(value, key) && isBoolean(value[key]));
}

const isBenchmarkProvenance = recordOf<BenchmarksResponse["provenance"]>({
  upstream_commit: optional(isString),
  upstream_meta_verified: optional(isBoolean),
  sealed_datasets_external: optional(isBoolean),
  sealed_dataset_count: optional(isCount),
  metrics_sha256: optional(isString),
  verification_status: optional(isString),
  drifted_files: optional(isStringArray),
  reason: optional(isString),
});

const isBenchmarkSuite = recordOf<BenchmarkSuiteItem>({
  suite: isString,
  license: isString,
  total: isCount,
  upstream_passed: isCount,
  guard_passed: isCount,
  upstream_unexpected_errors: isCount,
  guard_unexpected_errors: isCount,
  upstream_pass_rate_pct: isRate,
  guard_pass_rate_pct: isRate,
  detail: isString,
});

const isTier1 = recordOf<EvaluatedBenchmarksResponse["tier1_resilience_conformance"]>({
  policy_specs_total: isCount,
  upstream_supported_pct: isRate,
  guard_supported_pct: isRate,
  unexpected_errors: isCount,
  latency_paired_cases: isCount,
  upstream_p95_ms: isNumber,
  guard_p95_ms: isNumber,
  smd_machines_total: isCount,
  smd_total_rows_scanned: isCount,
  smd_windows_evaluated: isCount,
  smd_upstream_passed: isCount,
  smd_guard_passed: isCount,
  smd_upstream_oom_breaches: isCount,
  smd_guard_oom_breaches: isCount,
  smd_storm_attempt_reduction_pct: isNumber,
  suites: arrayOf(isBenchmarkSuite),
});

const isTier2Case = recordOf<EvaluatedBenchmarksResponse["tier2_pi4b_faults"]["cases"][number]>({
  case_id: isString,
  upstream_safe: isBoolean,
  guard_safe: isBoolean,
});

const isTier2 = recordOf<EvaluatedBenchmarksResponse["tier2_pi4b_faults"]>({
  power_loss_recovery_pct: isRate,
  storm_breaker_protection_pct: isRate,
  thermal_fail_safe_pct: isRate,
  ram_4gb_zero_oom_pct: isRate,
  pickle_and_idempotency_pct: isRate,
  upstream_vuln_count: isCount,
  guard_vuln_count: isCount,
  cases: arrayOf(isTier2Case),
});

const isTier3 = recordOf<EvaluatedBenchmarksResponse["tier3_wal_and_redaction"]>({
  wal_commit_reduction_pct: isNumber,
  wal_crash_recovery_pct: isRate,
  wal_upstream_recovery_pct: isRate,
  wal_clean_parity_ok: isBoolean,
  dos_checks_blocked: isCount,
  dos_checks_total: isCount,
  redaction_secret_recall_pct: isRate,
  redaction_benign_fpr_pct: isRate,
  redaction_secret_cases: isCount,
  redaction_benign_decoys: isCount,
  redaction_supported_classes: isCount,
});

const isEmptyRecord = (value: unknown): value is Record<string, never> =>
  isRecord(value) && Object.keys(value).length === 0;
const isUnverified = oneOf("unverified", "stale", "tampered");

function isBenchmarkReport(value: unknown): value is BenchmarksResponse {
  if (
    !isRecord(value) ||
    value.schema_version !== "1.0.0" ||
    !isString(value.generated_at) ||
    !isBoolean(value.overall_pass) ||
    !isStringArray(value.drifted_files) ||
    !isBenchmarkProvenance(value.provenance) ||
    !isBenchmarkGateMap(value.ci_gates)
  ) return false;

  const gates = Object.values(value.ci_gates);
  if (value.verification_status !== "evaluated") {
    return isUnverified(value.verification_status) && !value.overall_pass && gates.every((ok) => !ok) &&
      [value.tier1_resilience_conformance, value.tier2_pi4b_faults, value.tier3_wal_and_redaction].every(isEmptyRecord);
  }

  return value.generated_at.length > 0 &&
    value.drifted_files.length === 0 &&
    value.provenance.verification_status === "evaluated" &&
    value.provenance.drifted_files?.length === 0 &&
    value.provenance.upstream_meta_verified === true &&
    value.provenance.sealed_datasets_external === true &&
    value.provenance.sealed_dataset_count === 20 &&
    typeof value.provenance.upstream_commit === "string" &&
    /^[a-f0-9]{40}$/.test(value.provenance.upstream_commit) &&
    typeof value.provenance.metrics_sha256 === "string" &&
    /^[a-f0-9]{8}(?::[a-f0-9]{8}){7}$/.test(value.provenance.metrics_sha256) &&
    (!value.overall_pass || gates.every(Boolean)) &&
    isTier1(value.tier1_resilience_conformance) &&
    isTier2(value.tier2_pi4b_faults) &&
    isTier3(value.tier3_wal_and_redaction);
}

export const validateMetaResponse = validator("meta", recordOf<MetaResponse>({
  service: isString,
  version: isString,
  target_hardware: isString,
  upstream: isUpstreamMeta,
  defaults: isPiDefaults,
  supported_redaction_classes: isStringArray,
}));

export const validatePresetListResponse = validator("presets", recordOf<PresetListResponse>({
  presets: arrayOf(isPreset),
}));

export const validateInspectResponse = validator("inspect", recordOf<InspectResponse>({
  scenario_id: isString,
  title: isString,
  category: isString,
  upstream_gap: isString,
  description: isString,
  upstream: isEngineRun,
  guard: isEngineRun,
  comparison: isInspectComparison,
}));

export const validateLabSimulateResponse = validator("lab", recordOf<LabSimulateResponse>({
  storm: isStormAxis,
  wal_outbox: isWalOutboxAxis,
}));

export const validateSecurityAuditResponse = validator("security", recordOf<SecurityAuditResponse>({
  payload_gate: isPayloadGate,
  replay: isReplay,
  redaction: isRedaction,
}));

export const validateBenchmarksResponse = validator("benchmarks", isBenchmarkReport);
