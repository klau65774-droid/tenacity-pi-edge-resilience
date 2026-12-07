"""Verify cryptographic immutability and isolated loading of pinned unmodified jd/tenacity."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from pi_edge_resilience import upstream_bridge
from pi_edge_resilience.errors import UpstreamBaselineError
from pi_edge_resilience.upstream_bridge import (
    load_unmodified_tenacity,
    probe_upstream_policy_yaml,
    resolve_upstream_dir,
    verify_upstream_provenance,
)


def test_upstream_provenance_verified_22_files_zero_pyc() -> None:
    prov = verify_upstream_provenance()
    assert prov.verified is True
    assert prov.file_count == 22
    assert prov.license == "Apache-2.0"
    assert prov.commit == "72a0d432ffbd14ef7f5d8d41798a3c296db53cfd"
    root, _ = resolve_upstream_dir()
    assert list(root.rglob("*.pyc")) == []
    assert list(root.rglob("__pycache__")) == []


def test_isolated_loader_does_not_pollute_sys_path_or_flags() -> None:
    before_path = list(sys.path)
    before_flag = sys.dont_write_bytecode
    mod = load_unmodified_tenacity()
    assert hasattr(mod, "Retrying")
    assert hasattr(mod, "stop_after_attempt")
    assert list(sys.path) == before_path
    assert sys.dont_write_bytecode == before_flag


def test_upstream_policy_probe_distinguishes_flat_retry_from_circuit_breaker() -> None:
    flat_yaml = b"policies:\n  retries:\n    basic:\n      maxRetries: 3\n"
    full_yaml = b"policies:\n  retries:\n    basic:\n      maxRetries: 3\n  circuitBreakers:\n    cb:\n      maxRequests: 1\n"
    r_flat = probe_upstream_policy_yaml(flat_yaml)
    r_full = probe_upstream_policy_yaml(full_yaml)
    assert r_flat.supported is True
    assert r_flat.observed_retry_attempts == r_flat.parsed_retry_attempts == 3
    assert r_full.supported is False
    assert "circuit_breaker" in r_full.unsupported_features


def test_cold_concurrent_loader_preserves_ambient_module_identity() -> None:
    code = """
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from types import ModuleType

from pi_edge_resilience.upstream_bridge import load_unmodified_tenacity

ambient = ModuleType('tenacity')
ambient_wait = ModuleType('tenacity.wait')
sys.modules['tenacity'] = ambient
sys.modules['tenacity.wait'] = ambient_wait
path_before = list(sys.path)
flags_before = sys.dont_write_bytecode

with ThreadPoolExecutor(max_workers=8) as executor:
    loaded = list(executor.map(lambda _: load_unmodified_tenacity(), range(32)))

first = loaded[0]
assert all(mod is first for mod in loaded)
assert first is not ambient
assert first.wait is not ambient_wait
assert sys.modules['tenacity'] is ambient
assert sys.modules['tenacity.wait'] is ambient_wait
assert sys.path == path_before
assert sys.dont_write_bytecode is flags_before

async def sample():
    return 'success'

assert asyncio.run(first.AsyncRetrying()(sample)) == 'success'
"""
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr


def test_pinned_manifest_digest_is_verified_independently(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upstream_bridge, "_PINNED_META_SHA256", "0" * 64)
    with pytest.raises(UpstreamBaselineError, match="digest mismatch"):
        verify_upstream_provenance()


def test_wheel_resolution_prefers_embedded_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package_dir = tmp_path / "package"
    bundled = package_dir / "_bundled_upstream"
    bundled.mkdir(parents=True)
    adjacent_checkout = tmp_path / "upstream_baseline"
    adjacent_checkout.mkdir()
    (adjacent_checkout / "UPSTREAM_META.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(upstream_bridge, "__file__", str(package_dir / "upstream_bridge.py"))
    assert resolve_upstream_dir() == (bundled.resolve(), "wheel")
    with pytest.raises(UpstreamBaselineError, match="read pinned"):
        verify_upstream_provenance()
