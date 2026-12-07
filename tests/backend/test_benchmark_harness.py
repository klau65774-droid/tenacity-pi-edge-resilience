"""Exercise benchmark methodology with local synthetic inputs only."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from benchmarks import run_sealed_benchmarks as harness
from pi_edge_resilience.resilience_runtime import (
    EdgeCallSpec,
    PiResiliencePolicy,
    execute_upstream_tenacity_burst,
)


def test_inventory_verifies_bytes_and_enforces_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repository"
    external = tmp_path / "external"
    repo.mkdir()
    external.mkdir()
    raw = b"policy: fixture\n"
    target = external / "fixture.yaml"
    target.write_bytes(raw)
    monkeypatch.setattr(harness, "REPO_ROOT", repo)
    monkeypatch.setattr(harness, "PINNED_SEALED_INVENTORY", {"fixture.yaml": hashlib.sha256(raw).hexdigest()})
    monkeypatch.setattr(harness, "MAX_SEALED_BYTES", len(raw))

    assert harness.load_verified_sealed_inventory(external) == {"fixture.yaml": raw}
    with pytest.raises(RuntimeError, match="strictly outside"):
        harness.load_verified_sealed_inventory(repo)
    target.write_bytes(b"X" * len(raw))
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        harness.load_verified_sealed_inventory(external)
    target.write_bytes(raw + b" ")
    with pytest.raises(RuntimeError, match="pinned total byte count"):
        harness.load_verified_sealed_inventory(external)


def test_inventory_checks_resolved_file_containment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repository"
    external = tmp_path / "external"
    repo.mkdir()
    external.mkdir()
    target = repo / "fixture.yaml"
    target.write_bytes(b"policy: fixture\n")
    alias = external / target.name
    resolve = Path.resolve

    def resolve_fixture_path(path: Path, *, strict: bool = False) -> Path:
        return target if path == alias else resolve(path, strict=strict)

    monkeypatch.setattr(harness, "REPO_ROOT", repo)
    monkeypatch.setattr(harness, "PINNED_SEALED_INVENTORY", {target.name: hashlib.sha256(target.read_bytes()).hexdigest()})
    monkeypatch.setattr(Path, "resolve", resolve_fixture_path)
    with pytest.raises(RuntimeError, match="under its external root"):
        harness.load_verified_sealed_inventory(external)


@pytest.mark.parametrize(
    ("raw", "supported"),
    (
        (b"retry:\n  maxAttempts: 2\n", True),
        (b"retry:\n  maxAttempts: 8\n", True),
        (b"circuitBreakers:\n  sample:\n    maxRequests: 2\n", True),
        (b"retry:\n  maxAttempts: 2\ntimeouts:\n  value: 500ms\n", True),
        (b"bulkhead:\n  maxConcurrentCalls: 2\nscopes:\n  - edge-camera\n", True),
        (b"retry:\n  maxAttempts: 2\nchaosFaultInjection:\n  dropRate: 0.5\n", False),
        (b"title: Plain data\n", False),
    ),
)
def test_policy_probe_requires_observed_mapped_controls(raw: bytes, supported: bool) -> None:
    result = harness._observe_guard_policy(raw)
    assert not result.unexpected_error
    assert result.supported is supported


def test_tier1_warm_pairs_alternate_and_attribute_observation_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    source = {
        "policies/alpha.yaml": b"alpha",
        "policies/beta.yaml": b"beta",
        "smd/sample.txt": b"0.1,0.2,0.3\n" * 10,
        "smd/sample.label.txt": b"0\n" * 10,
    }
    observed: list[tuple[bytes, str]] = []

    def upstream(raw: bytes) -> harness._PolicyObservation:
        observed.append((raw, "upstream"))
        return harness._PolicyObservation(True, True)

    def guard(raw: bytes) -> harness._PolicyObservation:
        was_warmed = (raw, "guard") in observed
        observed.append((raw, "guard"))
        if raw == b"alpha" and was_warmed:
            return harness._PolicyObservation(False, False, unexpected_error=True)
        return harness._PolicyObservation(True, True)

    calls = [EdgeCallSpec(id=f"c{i}", label="Sample", timestamp_ms=i * 180) for i in range(12)]
    report = execute_upstream_tenacity_burst(calls)
    monkeypatch.setattr(harness, "SMD_MACHINES", ("sample",))
    monkeypatch.setattr(harness, "_observe_upstream_policy", upstream)
    monkeypatch.setattr(harness, "_observe_guard_policy", guard)
    monkeypatch.setattr(harness, "execute_upstream_tenacity_burst", lambda *args, **kwargs: report)
    monkeypatch.setattr(harness, "execute_guard_resilience_burst", lambda *args, **kwargs: report)

    result = harness.evaluate_tier1(source)
    assert result["latency_paired_cases"] == 1
    assert result["unexpected_errors"] == 1
    assert result["suites"][0]["upstream_unexpected_errors"] == 0
    assert result["suites"][0]["guard_unexpected_errors"] == 1
    assert result["suites"][0]["upstream_passed"] == 2
    assert result["suites"][0]["guard_passed"] == 1
    for index, raw in enumerate((b"alpha", b"beta")):
        order = [engine for policy, engine in observed if policy == raw]
        first = ("upstream", "guard") if index == 0 else ("guard", "upstream")
        second = first[::-1]
        assert order == [*first, *(second + first) * 3]


def test_smd_requires_matching_rows_and_successful_healthy_events(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(harness, "SMD_MACHINES", ("sample",))
    with pytest.raises(ValueError, match="matching telemetry"):
        harness.evaluate_tier1({
            "smd/sample.txt": b"0.1,0.2,0.3\n" * 10,
            "smd/sample.label.txt": b"0\n" * 9,
        })

    policy = PiResiliencePolicy()
    calls = [EdgeCallSpec(id=f"c{i}", label="Sample", timestamp_ms=i * 180) for i in range(12)]
    report = execute_upstream_tenacity_burst(calls, policy=policy)
    assert harness._smd_window_safe(report, policy, outage_start=2, outage_length=0)
    unavailable = replace(report.trace[0], attempts=0, outcome="BREAKER_OPEN_OUTBOX")
    changed = replace(report, trace=(unavailable, *report.trace[1:]))
    assert not harness._smd_window_safe(changed, policy, outage_start=2, outage_length=0)
    unprotected = replace(report.trace[0], temp_c=80.0)
    changed = replace(report, trace=(unprotected, *report.trace[1:]))
    assert not harness._smd_window_safe(changed, policy, outage_start=2, outage_length=0)


def test_tier2_counts_are_derived_from_observed_cases() -> None:
    tier2 = harness.evaluate_tier2()
    cases = tier2["cases"]
    assert len(cases) == 14
    assert tier2["upstream_vuln_count"] == sum(not case["upstream_safe"] for case in cases)
    assert tier2["guard_vuln_count"] == sum(not case["guard_safe"] for case in cases)
    cases_by_id = {case["case_id"]: case for case in cases}
    for case_id in ("pickle_proto4_format_gate", "yaml_python_tag_gate", "rfc8259_infinity_rejection", "wal_checkpoint_rewind_guard"):
        assert cases_by_id[case_id]["guard_safe"] is True
        assert cases_by_id[case_id]["upstream_safe"] is False


def test_tier3_bounded_policy_and_redaction_fixtures() -> None:
    tier3 = harness.evaluate_tier3()
    assert tier3["dos_checks_blocked"] == tier3["dos_checks_total"] == 7
    assert tier3["redaction_secret_cases"] == tier3["redaction_benign_decoys"] == tier3["redaction_supported_classes"] == 15
    assert tier3["redaction_secret_recall_pct"] == 100.0
    assert tier3["redaction_benign_fpr_pct"] == 0.0


def test_failed_publication_keeps_last_complete_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "metrics.json"
    harness._publish_metrics_report(target, {"generation": 1})
    previous = target.read_bytes()

    def replace_unavailable(_: Path, destination: Path) -> Path:
        assert destination == target
        raise OSError("simulated replace failure")

    monkeypatch.setattr(Path, "replace", replace_unavailable)
    with pytest.raises(OSError, match="simulated replace failure"):
        harness._publish_metrics_report(target, {"generation": 2})
    assert target.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [target]
