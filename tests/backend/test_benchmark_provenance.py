"""Fail-closed provenance verification tests for docs/test_metrics.json."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pi_edge_resilience import benchmark_provenance
from pi_edge_resilience.benchmark_provenance import (
    EXPECTED_CI_GATES,
    MAX_METRICS_BYTES,
    compute_metrics_digest,
    compute_source_hashes,
    load_verified_benchmark_report,
)
from pi_edge_resilience.upstream_bridge import verify_upstream_provenance

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_doc() -> dict[str, Any]:
    """Reuse the committed report's shape in a disposable verifier fixture."""
    doc: dict[str, Any] = json.loads((REPO_ROOT / "docs" / "test_metrics.json").read_bytes())
    doc["evaluated_source_hashes"] = compute_source_hashes(REPO_ROOT)
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    return doc


def _write_fixture(path: Path, doc: dict[str, Any]) -> Path:
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_valid_report_evaluates_cleanly(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    path = _write_fixture(tmp_path / "metrics.json", doc)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "evaluated"
    assert out["ci_gates"] == doc["ci_gates"]
    assert out["overall_pass"] is all(doc["ci_gates"].values())
    assert out["drifted_files"] == []


def test_tampered_digest_fails_closed(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    path = tmp_path / "tampered.json"
    doc["overall_pass"] = not doc["overall_pass"]
    path.write_text(json.dumps(doc), encoding="utf-8")
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False
    assert "digest mismatch" in out["provenance"]["reason"]


@pytest.mark.parametrize(
    ("section", "field", "value"),
    (
        ("ci_gates", EXPECTED_CI_GATES[0], "yes"),
        ("ci_gates", EXPECTED_CI_GATES[0], False),
        ("ci_gates", "unrecognized_gate", True),
        ("provenance", "sealed_dataset_count", 19),
        ("provenance", "sealed_dataset_sha256", {}),
        ("tier1_resilience_conformance", "policy_specs_total", True),
        ("tier1_resilience_conformance", "suites", []),
        ("tier1_resilience_conformance", "smd_guard_passed", 41),
        ("tier2_pi4b_faults", "cases", []),
        ("tier2_pi4b_faults", "guard_vuln_count", 15),
        ("tier3_wal_and_redaction", "dos_checks_total", 0),
        ("tier3_wal_and_redaction", "wal_clean_parity_fingerprint", "not-a-digest"),
    ),
)
def test_digest_alone_does_not_validate_schema_or_measurements(
    tmp_path: Path, section: str, field: str, value: object,
) -> None:
    doc = _make_valid_doc()
    doc[section][field] = value
    path = _write_fixture(tmp_path / "metrics.json", doc)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False
    assert not any(out["ci_gates"].values())
    assert out["tier1_resilience_conformance"] == {}


def test_source_drift_degrades_to_stale(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    source = "backend/pi_edge_resilience/api.py"
    newly_tracked = "backend/pi_edge_resilience/policy_yaml.py"
    doc["evaluated_source_hashes"][source] = "0" * 64
    doc["evaluated_source_hashes"].pop(newly_tracked)
    path = _write_fixture(tmp_path / "stale.json", doc)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "stale"
    assert out["overall_pass"] is False
    assert out["drifted_files"] == [source, newly_tracked]
    assert not any(out["ci_gates"].values())
    assert out["tier2_pi4b_faults"] == {}


def test_evaluated_failure_preserves_measured_metrics(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    doc["tier3_wal_and_redaction"]["redaction_benign_fpr_pct"] = 6.67
    doc["ci_gates"]["tier3_redaction_100pct_recall_0pct_fpr"] = False
    doc["overall_pass"] = False
    out = load_verified_benchmark_report(metrics_path=_write_fixture(tmp_path / "measured-failure.json", doc))
    assert out["verification_status"] == "evaluated"
    assert out["overall_pass"] is False
    assert out["tier3_wal_and_redaction"]["redaction_benign_fpr_pct"] == 6.67


def test_explicit_report_cannot_bypass_checkout_or_wheel_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _write_fixture(tmp_path / "metrics.json", _make_valid_doc())
    monkeypatch.setattr(benchmark_provenance, "resolve_repo_root", lambda: None)
    assert load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)["verification_status"] == "unverified"

    monkeypatch.setattr(benchmark_provenance, "resolve_repo_root", lambda: REPO_ROOT)
    wheel = replace(verify_upstream_provenance(), root_mode="wheel")
    monkeypatch.setattr(benchmark_provenance, "verify_upstream_provenance", lambda: wheel)
    assert load_verified_benchmark_report(metrics_path=path)["verification_status"] == "unverified"


@pytest.mark.parametrize(
    "raw",
    (b'{"schema_version":"1.0.0","schema_version":"1.0.0"}', b'{"timing":NaN}', b" " * (MAX_METRICS_BYTES + 1)),
    ids=("duplicate-key", "non-rfc-number", "oversized"),
)
def test_inadmissible_report_returns_safe_empty_shape(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "metrics.json"
    path.write_bytes(raw)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert set(out["ci_gates"]) == set(EXPECTED_CI_GATES)
    assert not any(out["ci_gates"].values())
    assert out["tier3_wal_and_redaction"] == {}
    assert str(tmp_path) not in out["provenance"]["reason"]
