"""Fail-closed provenance verification and drift detection for sealed 3-tier benchmarks."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .upstream_bridge import verify_upstream_provenance

TRACKED_BENCHMARK_SOURCES: tuple[str, ...] = (
    "backend/pi_edge_resilience/api.py",
    "backend/pi_edge_resilience/api_models.py",
    "backend/pi_edge_resilience/benchmark_provenance.py",
    "backend/pi_edge_resilience/config.py",
    "backend/pi_edge_resilience/errors.py",
    "backend/pi_edge_resilience/lab_simulator.py",
    "backend/pi_edge_resilience/policy_yaml.py",
    "backend/pi_edge_resilience/presets.py",
    "backend/pi_edge_resilience/resilience_runtime.py",
    "backend/pi_edge_resilience/security.py",
    "backend/pi_edge_resilience/service.py",
    "backend/pi_edge_resilience/upstream_bridge.py",
    "benchmarks/run_sealed_benchmarks.py",
)

EXPECTED_CI_GATES: tuple[str, ...] = (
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
)

# Exact cryptographic inventory of 20 external files (32,654,685 bytes).
PINNED_SEALED_INVENTORY: dict[str, str] = {
    "policies/dapr_cfg_kafka.yaml": "ecd95598e3b6f7001f0766f8ca987b668ff5f8d694a771717d1b9b1a543afbbd",
    "policies/dapr_cfg_kafka_grpc.yaml": "5b544aed5c1ab790c65f678cea6f8b5a2643d22a7d2b140d095751f002cdb925",
    "policies/dapr_cfg_pubsub.yaml": "539c8404cee2302bddc3e4e8d6901ea77b061d77f23d6734a6738a55ca72632e",
    "policies/dapr_cfg_redis.yaml": "84b4221d1660422cee31c8d08743da08bc4965ed3ba239349aa31d822f8534df",
    "policies/dapr_cfg_resiliency.yaml": "bba3133fe5a755e71381fcd948671d1a6b200ca44079bf6ab526f4d23e0b7748",
    "policies/dapr_cfg_servicebus.yaml": "71a350ea619f8dd8caa067e8eb6988900a52d34c973f35978170cd97e94ba0a0",
    "policies/dapr_crd_resiliency.yaml": "62ca4e10fd61793f44265a3864f2863cf55508a681ac689508262257deb51356",
    "policies/dapr_testdata_resiliency.yaml": "2aa02ccc09c567059520288df2f127fa3807f574aa6950067e5e26a4c9c7b9a0",
    "policies/dapr_testdata_scoped.yaml": "50677acc86378592be032077e275c663b949451944b2dea278c13c4d89ce36da",
    "policies/r4j_commons_resilience.yaml": "f66bbef9250dd4c704771f9b9d8bf62b5e3d88cb7ef6d8a1421e5e401ce064c0",
    "policies/r4j_sb3_application.yaml": "ce3b229c380ffadf1c66699e876966ab7fb3d177eada6e694923af483e8d808c",
    "policies/r4j_sb4_application.yaml": "90cad569b7032e3b0e87dba46ca3366303d467d25d6c1482bfa53ba95f5a03c2",
    "smd/machine-1-2.label.txt": "c2dbb3e4f89c9eb48f30fd1ddae48b80e7ae7ad7ca9abf2ffd71b6557ef2bb20",
    "smd/machine-1-2.txt": "f409991af7c049d3f286a8cf89dc2fa99114bea8753f6c3aea4bd24cb03eb015",
    "smd/machine-1-3.label.txt": "755d57179625682172ae85f9483749cff576ff3282d0af294271a40ab6ea7b28",
    "smd/machine-1-3.txt": "f3c134d45ffa7aed66587dba893111396c8c7ea3b6fa7f76895955b26b1a75ef",
    "smd/machine-1-4.label.txt": "a470a3f7b66ec3d080fc5ee3d9565e0f3bfcfa16a1650259f771736327fa9a8b",
    "smd/machine-1-4.txt": "98ade00e57eac63e8f81a506a8e848803b58590835ab2b3cf53d1f0459900bd3",
    "smd/machine-1-5.label.txt": "e7e2e611e12b5e9e2558ed955ad271f1f408fbdd7fbbfdfc72eb745ade567815",
    "smd/machine-1-5.txt": "98b8979f21b4b68c7308f38dd093b9bff4275814578365103c692f28f60f61c5",
}

SMD_MACHINES = ("machine-1-2", "machine-1-3", "machine-1-4", "machine-1-5")
SMD_WINDOWS_PER_MACHINE = 10
DOS_CHECK_COUNT = 7
REDACTION_CASE_COUNT = 15
MAX_METRICS_BYTES = 256 * 1024

TIER2_CASE_GROUPS: dict[str, tuple[str, ...]] = {
    "power_loss_recovery_pct": ("power_loss_dlq_outbox", "wal_checkpoint_rewind_guard"),
    "storm_breaker_protection_pct": ("retry_storm_breaker", "unbounded_backoff_dos_cap"),
    "thermal_fail_safe_pct": ("thermal_80c_backoff_trip", "thermal_latch_on_rejected_payload"),
    "ram_4gb_zero_oom_pct": ("ram_4gb_fallback_ladder", "extreme_ram_exhaustion_shed"),
    "pickle_and_idempotency_pct": (
        "poison_payload_and_pickle_gate",
        "pickle_proto4_format_gate",
        "yaml_python_tag_gate",
        "non_idempotent_duplicate_guard",
    ),
}
TIER2_CASE_IDS = {
    "clean_transient_parity",
    "rfc8259_infinity_rejection",
    *(case_id for group in TIER2_CASE_GROUPS.values() for case_id in group),
}

_NonnegativeInt = Annotated[int, Field(ge=0)]
_NonnegativeFloat = Annotated[float, Field(ge=0)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Reduction = Annotated[float, Field(le=100)]
_HexSha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class _MetricsModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class _Suite(_MetricsModel):
    suite: str
    license: str
    total: _NonnegativeInt
    upstream_passed: _NonnegativeInt
    guard_passed: _NonnegativeInt
    upstream_unexpected_errors: _NonnegativeInt
    guard_unexpected_errors: _NonnegativeInt
    upstream_pass_rate_pct: _Percent
    guard_pass_rate_pct: _Percent
    detail: Annotated[str, Field(min_length=1, max_length=256)]


class _Tier1(_MetricsModel):
    policy_specs_total: _NonnegativeInt
    upstream_supported_pct: _Percent
    guard_supported_pct: _Percent
    unexpected_errors: _NonnegativeInt
    latency_paired_cases: _NonnegativeInt
    upstream_p95_ms: _NonnegativeFloat
    guard_p95_ms: _NonnegativeFloat
    smd_machines_total: _NonnegativeInt
    smd_total_rows_scanned: _NonnegativeInt
    smd_windows_evaluated: _NonnegativeInt
    smd_upstream_passed: _NonnegativeInt
    smd_guard_passed: _NonnegativeInt
    smd_upstream_oom_breaches: _NonnegativeInt
    smd_guard_oom_breaches: _NonnegativeInt
    smd_upstream_total_attempts: _NonnegativeInt
    smd_guard_total_attempts: _NonnegativeInt
    smd_storm_attempt_reduction_pct: _Reduction
    suites: Annotated[list[_Suite], Field(min_length=2, max_length=2)]


class _Tier2Case(_MetricsModel):
    case_id: str
    upstream_safe: bool
    guard_safe: bool


class _Tier2(_MetricsModel):
    power_loss_recovery_pct: _Percent
    storm_breaker_protection_pct: _Percent
    thermal_fail_safe_pct: _Percent
    ram_4gb_zero_oom_pct: _Percent
    pickle_and_idempotency_pct: _Percent
    upstream_vuln_count: _NonnegativeInt
    guard_vuln_count: _NonnegativeInt
    cases: Annotated[list[_Tier2Case], Field(min_length=len(TIER2_CASE_IDS), max_length=len(TIER2_CASE_IDS))]


class _Tier3(_MetricsModel):
    wal_commit_reduction_pct: _Reduction
    wal_crash_recovery_pct: _Percent
    wal_recovery_verified: bool
    wal_upstream_recovery_pct: _Percent
    wal_clean_parity_ok: bool
    wal_clean_parity_fingerprint: _HexSha256
    dos_checks_blocked: _NonnegativeInt
    dos_checks_total: _NonnegativeInt
    dos_bounds_block_pct: _Percent
    redaction_secret_recall_pct: _Percent
    redaction_benign_fpr_pct: _Percent
    redaction_secret_cases: _NonnegativeInt
    redaction_benign_decoys: _NonnegativeInt
    redaction_supported_classes: _NonnegativeInt


class _Provenance(_MetricsModel):
    upstream_commit: Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
    upstream_meta_verified: bool
    sealed_datasets_external: bool
    sealed_dataset_count: _NonnegativeInt
    sealed_dataset_sha256: dict[str, str]
    metrics_sha256: Annotated[str, Field(pattern=r"^(?:[a-f0-9]{8}:){7}[a-f0-9]{8}$")]


class _BenchmarkDocument(_MetricsModel):
    schema_version: Literal["1.0.0"]
    verification_status: Literal["evaluated"]
    overall_pass: bool
    generated_at: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")]
    provenance: _Provenance
    evaluated_source_hashes: dict[str, _HexSha256]
    ci_gates: dict[str, bool]
    tier1_resilience_conformance: _Tier1
    tier2_pi4b_faults: _Tier2
    tier3_wal_and_redaction: _Tier3


def compute_ci_gates(
    *,
    upstream_verified: bool,
    tier1: dict[str, Any],
    tier2: dict[str, Any],
    tier3: dict[str, Any],
) -> dict[str, bool]:
    """Derive all ten gates from measured tier outcomes, shared by runner and reader."""
    return _compute_ci_gates(
        upstream_verified,
        _Tier1.model_validate(tier1),
        _Tier2.model_validate(tier2),
        _Tier3.model_validate(tier3),
    )


def _compute_ci_gates(upstream_verified: bool, t1: _Tier1, t2: _Tier2, t3: _Tier3) -> dict[str, bool]:
    _validate_tier_outcomes(t1, t2, t3)
    return {
        "upstream_provenance_verified": upstream_verified,
        "tier1_policy_guard_100pct": t1.guard_supported_pct == 100.0,
        "tier1_zero_unexpected_errors": t1.unexpected_errors == 0,
        "tier1_smd_zero_oom_and_storm_cut": (
            t1.smd_guard_passed == t1.smd_windows_evaluated
            and t1.smd_guard_oom_breaches == 0
            and t1.smd_storm_attempt_reduction_pct >= 50.0
        ),
        "tier2_power_loss_100pct_recovery": t2.power_loss_recovery_pct == 100.0,
        "tier2_adversarial_zero_guard_vulns": t2.guard_vuln_count == 0,
        "tier3_wal_commit_reduction_ge_70pct": t3.wal_commit_reduction_pct >= 70.0,
        "tier3_wal_clean_parity_verified": t3.wal_clean_parity_ok and t3.wal_recovery_verified,
        "tier3_dos_bounds_100pct": t3.dos_checks_blocked == t3.dos_checks_total,
        "tier3_redaction_100pct_recall_0pct_fpr": (
            t3.redaction_secret_recall_pct == 100.0 and t3.redaction_benign_fpr_pct == 0.0
        ),
    }


def case_group_percentages(guard_safe_by_case: dict[str, bool]) -> dict[str, float]:
    return {
        metric: round(sum(guard_safe_by_case[case_id] for case_id in case_ids) / len(case_ids) * 100.0, 2)
        for metric, case_ids in TIER2_CASE_GROUPS.items()
    }


def _validate_tier_outcomes(t1: _Tier1, t2: _Tier2, t3: _Tier3) -> None:
    """Check denominators and summary metrics against recorded case/suite outcomes."""
    policies, smd = t1.suites
    for suite in t1.suites:
        if not suite.total or any(
            passed + errors > suite.total or rate != round(passed / suite.total * 100.0, 2)
            for passed, errors, rate in (
                (suite.upstream_passed, suite.upstream_unexpected_errors, suite.upstream_pass_rate_pct),
                (suite.guard_passed, suite.guard_unexpected_errors, suite.guard_pass_rate_pct),
            )
        ):
            raise ValueError("Inconsistent benchmark suite counts")

    policy_count = sum(rel.startswith("policies/") for rel in PINNED_SEALED_INVENTORY)
    if (
        policies.suite != "dapr_resilience4j_policy_specs"
        or policies.license != "Apache-2.0"
        or policies.total != t1.policy_specs_total
        or policies.total != policy_count
        or t1.latency_paired_cases > policies.total
        or policies.upstream_pass_rate_pct != t1.upstream_supported_pct
        or policies.guard_pass_rate_pct != t1.guard_supported_pct
        or smd.suite != "omnianomaly_smd_fault_windows"
        or smd.license != "MIT"
        or smd.total != t1.smd_windows_evaluated
        or t1.smd_machines_total != len(SMD_MACHINES)
        or smd.total != t1.smd_machines_total * SMD_WINDOWS_PER_MACHINE
        or t1.smd_total_rows_scanned < smd.total
        or smd.upstream_passed != t1.smd_upstream_passed
        or smd.guard_passed != t1.smd_guard_passed
        or sum(s.upstream_unexpected_errors + s.guard_unexpected_errors for s in t1.suites) != t1.unexpected_errors
        or t1.smd_storm_attempt_reduction_pct
        != round((t1.smd_upstream_total_attempts - t1.smd_guard_total_attempts) / max(1, t1.smd_upstream_total_attempts) * 100.0, 2)
    ):
        raise ValueError("Inconsistent Tier 1 benchmark measurements")

    guard_outcomes = {case.case_id: case.guard_safe for case in t2.cases}
    if (
        guard_outcomes.keys() != TIER2_CASE_IDS
        or t2.upstream_vuln_count != sum(not case.upstream_safe for case in t2.cases)
        or t2.guard_vuln_count != sum(not case.guard_safe for case in t2.cases)
        or any(getattr(t2, name) != pct for name, pct in case_group_percentages(guard_outcomes).items())
    ):
        raise ValueError("Inconsistent Tier 2 benchmark measurements")

    if (
        t3.dos_checks_total != DOS_CHECK_COUNT
        or t3.dos_checks_blocked > t3.dos_checks_total
        or t3.dos_bounds_block_pct != round(t3.dos_checks_blocked / t3.dos_checks_total * 100.0, 2)
        or t3.wal_recovery_verified != (t3.wal_crash_recovery_pct == 100.0 and t3.wal_clean_parity_ok)
        or t3.redaction_secret_cases != REDACTION_CASE_COUNT
        or t3.redaction_benign_decoys != REDACTION_CASE_COUNT
        or t3.redaction_supported_classes != REDACTION_CASE_COUNT
    ):
        raise ValueError("Inconsistent Tier 3 benchmark measurements")


def format_colon_sha256(hex_digest: str) -> str:
    clean = hex_digest.strip().lower()
    return ":".join(clean[i : i + 8] for i in range(0, len(clean), 8))


def compute_source_hashes(repo_root: Path) -> dict[str, str]:
    """Compute canonical LF-normalized SHA-256 hashes for all tracked benchmark sources."""
    hashes: dict[str, str] = {}
    base = repo_root.resolve()
    for rel in TRACKED_BENCHMARK_SOURCES:
        fpath = (base / rel).resolve()
        if fpath.is_relative_to(base) and fpath.is_file():
            data = fpath.read_bytes().replace(b"\r\n", b"\n")
            hashes[rel] = hashlib.sha256(data).hexdigest()
    return hashes


def compute_metrics_digest(doc: dict[str, Any]) -> str:
    """Compute canonical digest over metrics document excluding metrics_sha256."""
    clone = doc.copy()
    prov = doc.get("provenance")
    if isinstance(prov, dict):
        clone["provenance"] = {key: value for key, value in prov.items() if key != "metrics_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return format_colon_sha256(hashlib.sha256(canonical).hexdigest())


def sealed_inventory_digests() -> dict[str, str]:
    return {name: format_colon_sha256(sha) for name, sha in sorted(PINNED_SEALED_INVENTORY.items())}


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(items)
    if len(out) != len(items):
        raise ValueError("Duplicate benchmark JSON object key")
    return out


def _reject_json_constant(_: str) -> None:
    raise ValueError("Nonfinite benchmark JSON number")


def resolve_repo_root() -> Path | None:
    """Locate repository root when running from checkout (None when installed purely from wheel)."""
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "backend" / "pi_edge_resilience").is_dir() and (candidate / "benchmarks").is_dir():
        return candidate
    return None


def _degraded_response(reason: str, *, status: str = "unverified", drifted: list[str] | None = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "verification_status": status,
        "overall_pass": False,
        "generated_at": "",
        "provenance": {
            "upstream_commit": "",
            "upstream_meta_verified": False,
            "sealed_datasets_external": True,
            "sealed_dataset_count": 0,
            "metrics_sha256": "",
            "verification_status": status,
            "drifted_files": drifted or [],
            "reason": reason,
        },
        "drifted_files": drifted or [],
        "ci_gates": {gate: False for gate in EXPECTED_CI_GATES},
        "tier1_resilience_conformance": {},
        "tier2_pi4b_faults": {},
        "tier3_wal_and_redaction": {},
    }


def load_verified_benchmark_report(metrics_path: Path | None = None, repo_root: Path | None = None) -> dict[str, Any]:
    """Load docs/test_metrics.json with strict fail-closed digest, schema, upstream & source-drift checks."""
    try:
        checkout = resolve_repo_root()
        if checkout is None or (repo_root is not None and repo_root.resolve() != checkout):
            return _degraded_response("Running checkout source attestation unavailable")
        target_path = metrics_path or checkout / "docs" / "test_metrics.json"
        if not target_path.is_file():
            return _degraded_response("Benchmark report docs/test_metrics.json not found")
        with target_path.open("rb") as stream:
            payload = stream.read(MAX_METRICS_BYTES + 1)
    except FileNotFoundError:
        return _degraded_response("Benchmark report docs/test_metrics.json not found")
    except (OSError, RuntimeError):
        return _degraded_response("Benchmark report cannot be read")
    if len(payload) > MAX_METRICS_BYTES:
        return _degraded_response("Benchmark report exceeds size limit", status="tampered")

    try:
        raw: dict[str, Any] = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_json_constant,
        )
        doc = _BenchmarkDocument.model_validate(raw)
        expected_digest = compute_metrics_digest(raw)
    except (ValueError, RecursionError, OverflowError):
        return _degraded_response("Invalid benchmark report schema or JSON", status="tampered")
    if doc.provenance.metrics_sha256 != expected_digest:
        return _degraded_response("metrics_sha256 digest mismatch (tampered report)", status="tampered")

    if (
        not doc.provenance.upstream_meta_verified
        or not doc.provenance.sealed_datasets_external
        or doc.provenance.sealed_dataset_count != len(PINNED_SEALED_INVENTORY)
        or doc.provenance.sealed_dataset_sha256 != sealed_inventory_digests()
        or not doc.evaluated_source_hashes.keys() <= set(TRACKED_BENCHMARK_SOURCES)
        or doc.ci_gates.keys() != set(EXPECTED_CI_GATES)
    ):
        return _degraded_response("Invalid benchmark provenance inventory", status="tampered")

    try:
        up = verify_upstream_provenance()
    except Exception:
        return _degraded_response("Upstream baseline verification failed", status="tampered")
    if up.root_mode != "checkout":
        return _degraded_response("Wheel installation has no checkout source attestation")
    if not up.verified or up.file_count != 22:
        return _degraded_response("Upstream baseline verification failed", status="tampered")
    if doc.provenance.upstream_commit != up.commit:
        return _degraded_response("Recorded upstream_commit does not match pinned baseline", status="stale")

    try:
        current_hashes = compute_source_hashes(checkout)
    except (OSError, RuntimeError):
        return _degraded_response("Benchmark source attestation unavailable")
    drifted = [
        rel for rel in TRACKED_BENCHMARK_SOURCES
        if rel not in current_hashes or doc.evaluated_source_hashes.get(rel) != current_hashes[rel]
    ]
    if drifted:
        return _degraded_response("Benchmark sources changed since evaluation", status="stale", drifted=drifted)

    try:
        datetime.strptime(doc.generated_at, "%Y-%m-%dT%H:%M:%SZ")
        gates = _compute_ci_gates(
            True, doc.tier1_resilience_conformance, doc.tier2_pi4b_faults, doc.tier3_wal_and_redaction,
        )
    except (ValueError, OverflowError):
        return _degraded_response("Inconsistent benchmark measurements", status="tampered")
    if doc.ci_gates != gates or doc.overall_pass != all(gates.values()):
        return _degraded_response("CI gates disagree with benchmark measurements", status="tampered")

    raw["drifted_files"] = []
    raw["provenance"]["verification_status"] = "evaluated"
    raw["provenance"]["drifted_files"] = []
    return raw
