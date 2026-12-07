"""Domain exception hierarchy for tenacity-pi-edge-resilience."""

from __future__ import annotations


class EdgeResilienceError(Exception):
    """Base error with safe HTTP status code and machine-readable error code."""

    def __init__(self, code: str, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class PayloadValidationError(EdgeResilienceError):
    """Raised when an inbound JSON/YAML/event payload violates strict admission rules."""

    def __init__(self, message: str, *, code: str = "INVALID_PAYLOAD", status_code: int = 400) -> None:
        super().__init__(code=code, message=message, status_code=status_code)


class PickleDeserializationError(EdgeResilienceError):
    """Raised when raw or base64-encoded Python pickle / YAML unsafe tags are detected."""

    def __init__(self, message: str = "Blocked untrusted pickle or unsafe serialization payload") -> None:
        super().__init__(code="PICKLE_PAYLOAD_BLOCKED", message=message, status_code=400)


class PolicyBoundsError(EdgeResilienceError):
    """Raised when retry, backoff, memory, or thermal settings exceed Pi 4B safety caps."""

    def __init__(self, message: str, *, code: str = "POLICY_BOUNDS_EXCEEDED") -> None:
        super().__init__(code=code, message=message, status_code=422)


class ProvenanceError(EdgeResilienceError):
    """Raised when upstream baseline or benchmark provenance fails cryptographic verification."""

    def __init__(self, message: str, *, code: str = "PROVENANCE_FAILED", status_code: int = 500) -> None:
        super().__init__(code=code, message=message, status_code=status_code)


class UpstreamBaselineError(EdgeResilienceError):
    """Raised when the pinned unmodified jd/tenacity baseline cannot be verified or loaded."""

    def __init__(self, message: str) -> None:
        super().__init__(code="UPSTREAM_BASELINE_ERROR", message=message, status_code=500)
