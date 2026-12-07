"""Cryptographic verification and isolated bytecode-free loader for unmodified jd/tenacity."""

from __future__ import annotations

import builtins
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import sys
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from .errors import PayloadValidationError, UpstreamBaselineError
from .policy_yaml import load_bounded_policy_yaml

_UPSTREAM_NS = "_pi_pinned_tenacity"
_PINNED_META_SHA256 = "faafd1ef79444bc22245f79c101e3a7b54c2c2d89c66d6add13b127520e235b1"
_LOAD_LOCK = threading.Lock()
_CACHED_TENACITY: ModuleType | None = None


@dataclass(frozen=True)
class UpstreamProvenance:
    verified: bool
    repo: str
    commit: str
    license: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    root_mode: str


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def resolve_upstream_dir() -> tuple[Path, str]:
    """Locate unmodified upstream baseline either in repo checkout or packaged wheel."""
    pkg_dir = Path(__file__).resolve().parent
    wheel_candidate = pkg_dir / "_bundled_upstream"
    if wheel_candidate.is_dir():
        return wheel_candidate, "wheel"
    repo_candidate = pkg_dir.parent / "upstream_baseline"
    if (repo_candidate / "UPSTREAM_META.json").is_file():
        return repo_candidate, "checkout"
    raise UpstreamBaselineError("Pinned jd/tenacity upstream baseline directory not found")


def verify_upstream_provenance() -> UpstreamProvenance:
    """Cryptographically verify every file in the unmodified jd/tenacity baseline."""
    provenance, _ = _read_verified_upstream(*resolve_upstream_dir())
    return provenance


def _read_verified_upstream(root: Path, root_mode: str) -> tuple[UpstreamProvenance, dict[str, bytes]]:
    meta_path = root / "UPSTREAM_META.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UpstreamBaselineError("Failed to read pinned UPSTREAM_META.json") from exc
    if not isinstance(meta, dict):
        raise UpstreamBaselineError("Malformed UPSTREAM_META.json")

    recorded_meta_sha = str(meta.get("meta_sha256", ""))
    meta_without_digest = {k: v for k, v in meta.items() if k != "meta_sha256"}
    computed_meta_sha = hashlib.sha256(
        json.dumps(meta_without_digest, indent=2, sort_keys=True).encode("utf-8")
    ).hexdigest()
    if recorded_meta_sha != computed_meta_sha or computed_meta_sha != _PINNED_META_SHA256:
        raise UpstreamBaselineError("UPSTREAM_META.json digest mismatch")

    files_map = meta.get("files")
    if not isinstance(files_map, dict) or len(files_map) != 22:
        raise UpstreamBaselineError("UPSTREAM_META.json missing pinned file inventory")

    actual_files = set()
    for path in root.rglob("*"):
        if path.is_symlink() or path.name == "__pycache__" or path.suffix in {".pyc", ".pyo"}:
            raise UpstreamBaselineError("Forbidden link or bytecode artifact in upstream baseline")
        if path.is_file():
            actual_files.add(path.relative_to(root).as_posix())
    if actual_files != set(files_map) | {"UPSTREAM_META.json"}:
        raise UpstreamBaselineError("Upstream baseline does not match the pinned file inventory")

    total_bytes = 0
    sources: dict[str, bytes] = {}
    for rel, expected in files_map.items():
        if not isinstance(rel, str) or not isinstance(expected, dict):
            raise UpstreamBaselineError("Malformed entry in UPSTREAM_META.json")
        fpath = root / rel
        if not fpath.is_file():
            raise UpstreamBaselineError(f"Missing pinned upstream file: {rel}")
        data = fpath.read_bytes()
        if len(data) != expected.get("bytes"):
            raise UpstreamBaselineError(f"Byte-length drift in upstream file: {rel}")
        if hashlib.sha256(data).hexdigest() != expected.get("sha256"):
            raise UpstreamBaselineError(f"SHA-256 drift in upstream file: {rel}")
        if _git_blob_sha1(data) != expected.get("git_blob_sha1"):
            raise UpstreamBaselineError(f"Git blob SHA-1 drift in upstream file: {rel}")
        total_bytes += len(data)
        if rel.startswith("tenacity/") and rel.endswith(".py"):
            sources[rel] = data

    return UpstreamProvenance(
        verified=True,
        repo=str(meta.get("upstream_repo", "https://github.com/jd/tenacity")),
        commit=str(meta.get("upstream_commit", "")),
        license=str(meta.get("upstream_license", "Apache-2.0")),
        file_count=len(files_map),
        total_bytes=total_bytes,
        meta_sha256=recorded_meta_sha,
        root_mode=root_mode,
    ), sources


def _pinned_import(
    name: str,
    globals: dict[str, Any] | None = None,
    locals: dict[str, Any] | None = None,
    fromlist: Sequence[str] = (),
    level: int = 0,
) -> Any:
    # The pinned source uses both absolute and relative imports. Only its own
    # absolute imports are rebound to the private namespace.
    if level == 0 and (name == "tenacity" or name.startswith("tenacity.")):
        name = _UPSTREAM_NS + name[len("tenacity"):]
    return builtins.__import__(name, globals, locals, fromlist, level)


_PINNED_BUILTINS = {**vars(builtins), "__import__": _pinned_import}


class _BytecodeFreeSourceLoader(importlib.abc.Loader):
    """Loads pinned upstream Python source strictly from memory without writing .pyc files."""

    def __init__(self, source_path: Path, source: bytes) -> None:
        self._source_path = source_path
        self._source = source

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> ModuleType | None:
        return None

    def exec_module(self, module: ModuleType) -> None:
        module.__file__ = str(self._source_path)
        module.__dict__["__builtins__"] = _PINNED_BUILTINS
        code = compile(self._source, str(self._source_path), "exec", dont_inherit=True)
        exec(code, module.__dict__)


class _PinnedTenacityFinder(importlib.abc.MetaPathFinder):
    """Isolated finder binding only `_pi_pinned_tenacity.*` without polluting global sys.path."""

    def __init__(self, root: Path, sources: dict[str, bytes]) -> None:
        self._root = root
        self._sources = sources

    def find_spec(
        self,
        fullname: str,
        path: Any = None,
        target: ModuleType | None = None,
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname != _UPSTREAM_NS and not fullname.startswith(_UPSTREAM_NS + "."):
            return None
        rel = "/".join(("tenacity", *fullname.split(".")[1:]))
        init_file = rel + "/__init__.py"
        is_package = init_file in self._sources
        module_file = init_file if is_package else rel + ".py"
        source = self._sources.get(module_file)
        if source is None:
            raise ModuleNotFoundError(f"No pinned module named {fullname}", name=fullname)
        loader = _BytecodeFreeSourceLoader(self._root / module_file, source)
        return importlib.util.spec_from_loader(fullname, loader, is_package=is_package)


def load_unmodified_tenacity() -> ModuleType:
    """Verify and load unmodified jd/tenacity into an isolated bytecode-free namespace."""
    global _CACHED_TENACITY
    with _LOAD_LOCK:
        if _CACHED_TENACITY is not None:
            return _CACHED_TENACITY
        root, mode = resolve_upstream_dir()
        _, sources = _read_verified_upstream(root, mode)
        if any(name == _UPSTREAM_NS or name.startswith(_UPSTREAM_NS + ".") for name in tuple(sys.modules)):
            raise UpstreamBaselineError("Pinned Tenacity namespace is occupied")

        finder = _PinnedTenacityFinder(root, sources)
        sys.meta_path.insert(0, finder)
        try:
            mod = importlib.import_module(_UPSTREAM_NS)
        except BaseException:
            sys.meta_path.remove(finder)
            for name in tuple(sys.modules):
                if name == _UPSTREAM_NS or name.startswith(_UPSTREAM_NS + "."):
                    sys.modules.pop(name, None)
            raise
        _CACHED_TENACITY = mod
        return mod


@dataclass(frozen=True)
class UpstreamPolicyProbeResult:
    supported: bool
    has_flat_retry: bool
    unsupported_features: tuple[str, ...]
    parsed_retry_attempts: int
    unexpected_error: str | None = None
    observed_retry_attempts: int = 0


def probe_upstream_policy_yaml(raw_bytes: bytes) -> UpstreamPolicyProbeResult:
    """Check whether unmodified jd/tenacity alone satisfies a Dapr/Resilience4j YAML policy spec."""
    try:
        docs, _ = load_bounded_policy_yaml(raw_bytes)
    except PayloadValidationError as exc:
        return UpstreamPolicyProbeResult(
            supported=False,
            has_flat_retry=False,
            unsupported_features=("parse_error",),
            parsed_retry_attempts=0,
            unexpected_error=exc.message,
        )

    tenacity = load_unmodified_tenacity()
    unsupported: list[str] = []
    has_flat_retry = False
    requested_attempts: int | None = None

    def _walk(node: Any) -> None:
        nonlocal has_flat_retry, requested_attempts
        if isinstance(node, dict):
            for key, value in node.items():
                kl = str(key).lower()
                if kl in ("retries", "retry", "maxretries", "maxattempts"):
                    has_flat_retry = True
                    if type(value) is int and 1 <= value <= 10:
                        requested_attempts = max(requested_attempts or 0, value)
                if ("circuitbreaker" in kl or kl == "circuitbreakers") and "circuit_breaker" not in unsupported:
                    unsupported.append("circuit_breaker")
                if kl in ("timeouts", "timeout", "timelimiter") and "deadline_timeout" not in unsupported:
                    unsupported.append("deadline_timeout")
                if ("bulkhead" in kl or "ratelimiter" in kl) and "concurrency_bulkhead_or_budget" not in unsupported:
                    unsupported.append("concurrency_bulkhead_or_budget")
                if kl in ("targets", "scopes", "apps", "components") and "scoped_target_binding" not in unsupported:
                    unsupported.append("scoped_target_binding")
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    for doc in docs:
        _walk(doc)

    max_attempts = (requested_attempts or 3) if has_flat_retry else 0
    attempts = 0
    if has_flat_retry:
        retrying = tenacity.Retrying(
            stop=tenacity.stop_after_attempt(max_attempts),
            wait=tenacity.wait_none(),
            sleep=lambda _delay: None,
            reraise=True,
        )

        def _flat_probe() -> str:
            nonlocal attempts
            attempts += 1
            if attempts < max_attempts:
                raise RuntimeError("Simulated transient policy probe fault")
            return "ok"

        retrying(_flat_probe)

    supported = has_flat_retry and attempts == max_attempts and not unsupported
    return UpstreamPolicyProbeResult(
        supported=supported,
        has_flat_retry=has_flat_retry,
        unsupported_features=tuple(unsupported),
        parsed_retry_attempts=max_attempts,
        observed_retry_attempts=attempts,
    )
