"""Anti-pickle admission gate, strict RFC-8259 JSON parser, O(expired) replay fence, and 15-class edge redactor."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import pickletools
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from threading import Lock
from typing import Any

from .errors import PayloadValidationError, PickleDeserializationError

SUPPORTED_REDACTION_CLASSES: tuple[str, ...] = (
    "WIFI_PSK_CREDENTIAL",
    "MQTT_CREDENTIAL_URI",
    "JWT_BEARER_TOKEN",
    "BEARER_HEX_TOKEN",
    "BASIC_AUTH_HEADER",
    "PEM_PRIVATE_KEY",
    "AWS_ACCESS_KEY_ID",
    "GITHUB_PAT_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "SLACK_BOT_TOKEN",
    "STRIPE_SECRET_KEY",
    "PRIVATE_JWK_MATERIAL",
    "GENERIC_SECRET_ASSIGNMENT",
)

_PICKLE_PROTO_HEADERS: tuple[bytes, ...] = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{4,}+={0,2}(?![A-Za-z0-9+/=])")
_URLSAFE_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_=-])[A-Za-z0-9_-]{4,}+={0,2}(?![A-Za-z0-9_=-])")
_UNSAFE_YAML_TAG_RE = re.compile(r"(?:!!|tag:yaml\.org,2002:)python/|__reduce__|cos\nsystem", re.IGNORECASE)
_CONTROL_ASCII_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_WHITESPACE = " \t\r\n"

_PEM_BOUNDARY = re.compile(("-" * 5) + r"(BEGIN|END) ([A-Z0-9 ]{0,48}PRIVATE KEY)" + ("-" * 5))
_BROKER_SCHEME = re.compile(r"(?a:\b)(?:mqtts?|amqps?|rediss?|https?)://", re.IGNORECASE)
_URI_PREFIX = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//")
_URI_AUTHORITY = re.compile(r"[^/?#\s\"'<>]*")
_URI_TAIL = re.compile(r"[^\s\"'<>]*")
_JSON_STRING = r'"(?:[^"\\\r\n]++|\\[^\r\n])*+"'
_LOG_STRING_TOKEN = r'"(?:[^"\\\r\n]++|\\[^\r\n])*+(?:"|\\?(?=[\r\n]|\Z))'
_JWK_TOKEN = re.compile(rf'"(kty|k|d|p|q|dp|dq|qi)"[ \t\r\n]*+:[ \t\r\n]*+({_JSON_STRING})|[{{}}\[\]]|{_LOG_STRING_TOKEN}')
_JWK_FIELDS = {
    "oct": {"k"},
    "RSA": {"d", "p", "q", "dp", "dq", "qi"},
    "EC": {"d"},
    "OKP": {"d"},
}
_WIFI_VALUE = r'''(?:"(?:[^"\\\r\n]|\\[^\r\n]){4,}+"|'(?:[^'\\\r\n]|\\[^\r\n]){4,}+'|[^\s,;}"']{6,}+)'''
_SECRET_VALUE = r'''(?:"(?:[^"\\\r\n]|\\[^\r\n]){6,}+"|'(?:[^'\\\r\n]|\\[^\r\n]){6,}+'|[^\s,;}"']{8,}+)'''

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("JWT_BEARER_TOKEN", re.compile(r"(?a:\b)Bearer\s++eyJ[A-Za-z0-9_-]{6,}+\.eyJ[A-Za-z0-9_-]{6,}+\.[A-Za-z0-9_-]{8,}+", re.IGNORECASE)),
    ("BASIC_AUTH_HEADER", re.compile(r"(?a:\b)Basic\s++[A-Za-z0-9+/]{8,}+={0,2}+(?![A-Za-z0-9+/=])", re.IGNORECASE)),
    ("BEARER_HEX_TOKEN", re.compile(r"(?a:\b)Bearer\s++(?:[0-9a-f]{24,}+|(?=[A-Za-z0-9._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,}+)(?![A-Za-z0-9._~+/=-])", re.IGNORECASE)),
    ("ANTHROPIC_API_KEY", re.compile(r"(?a:\b)sk-ant-[A-Za-z0-9_-]{16,}+")),
    ("OPENAI_API_KEY", re.compile(r"(?a:\b)sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}+")),
    ("GITHUB_PAT_TOKEN", re.compile(r"(?a:\b)(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}+|github_pat_[A-Za-z0-9_]{24,}+)(?![A-Za-z0-9_])")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"(?a:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?a:\b)")),
    ("GOOGLE_API_KEY", re.compile(r"(?a:\b)AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("SLACK_BOT_TOKEN", re.compile(r"(?a:\b)xox[baprs]-[0-9]{6,}+-[0-9]{6,}+-[A-Za-z0-9]{10,}+(?a:\b)")),
    ("STRIPE_SECRET_KEY", re.compile(r"(?a:\b)sk_(?:live|test)_[0-9A-Za-z]{16,}+(?a:\b)")),
    ("WIFI_PSK_CREDENTIAL", re.compile(rf'''(?<![A-Za-z0-9_])"?(?:wifi_psk|wpa_passphrase|psk|ssid_password)"?\s*+[:=]\s*+{_WIFI_VALUE}''', re.IGNORECASE)),
    ("GENERIC_SECRET_ASSIGNMENT", re.compile(rf'''(?<![A-Za-z0-9_])"?(?:edge_secret|api_secret|client_secret|access_token|refresh_token|device_password|db_password|signing_key|master_secret)"?\s*+[:=]\s*+{_SECRET_VALUE}''', re.IGNORECASE)),
)


@dataclass(frozen=True)
class RedactionSpan:
    category: str
    start: int
    end: int
    replacement: str


@dataclass(frozen=True)
class RedactionReport:
    redacted_text: str
    total_redactions: int
    categories_hit: tuple[str, ...]
    spans: tuple[RedactionSpan, ...]


@dataclass(frozen=True)
class PayloadGateReport:
    accepted: bool
    pickle_blocked: bool
    strict_json_valid: bool
    reason: str
    sanitized_broker_url: str | None = None


def _is_pickle_stream(raw: bytes) -> bool:
    if len(raw) >= 2 and raw[:2] in _PICKLE_PROTO_HEADERS:
        return True
    if len(raw) < 3 or not raw.endswith(b"."):
        return False
    if raw[:1] in (b"(", b"c", b"}"):
        return True  # Keep the historical fail-closed markers for text protocols.
    try:
        for opcode, _, position in pickletools.genops(raw):
            if opcode.name == "STOP":
                return position == len(raw) - 1
    except (ValueError, UnicodeError, OverflowError):
        pass
    return False


def detect_pickle_signature(text: str, *, scan_legacy_text: bool = True) -> str | None:
    """Detect raw pickle markers, unsafe YAML tags, or base64-encoded pickle payloads without deserializing."""
    if _UNSAFE_YAML_TAG_RE.search(text):
        return "Detected unsafe Python deserialization tag or reduce gadget"
    stripped = text.strip(_JSON_WHITESPACE)
    if len(stripped) >= 2 and stripped[0] == "\x80" and stripped[1] in "\x02\x03\x04\x05":
        return "Detected raw Python pickle protocol header"
    if scan_legacy_text and stripped.endswith(".") and _is_pickle_stream(stripped.encode("utf-8", errors="ignore")):
        return "Detected raw Python pickle stream"
    for pattern, alphabet in ((_B64_CANDIDATE_RE, None), (_URLSAFE_B64_CANDIDATE_RE, b"-_")):
        for match in pattern.finditer(text):
            token = match[0]
            if alphabet is not None and "-" not in token and "_" not in token:
                continue
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                decoded = base64.b64decode(padded, altchars=alphabet, validate=True)
            except (binascii.Error, ValueError):
                continue
            if _is_pickle_stream(decoded):
                return "Detected base64-encoded Python pickle stream"
    return None


def _check_json_string(value: str, *, reject_serialized: bool) -> None:
    if _SURROGATE_RE.search(value):
        raise PayloadValidationError("JSON strings must contain valid Unicode scalar values")
    if reject_serialized and (reason := detect_pickle_signature(value, scan_legacy_text=False)):
        raise PickleDeserializationError(reason)


def _check_json_shape(obj: Any, *, max_depth: int, reject_serialized: bool, depth: int = 0) -> None:
    if depth > max_depth:
        raise PayloadValidationError(f"JSON nesting depth exceeds cap ({max_depth})")
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        raise PayloadValidationError("Non-finite RFC-8259 numeric constant rejected")
    if isinstance(obj, str):
        _check_json_string(obj, reject_serialized=reject_serialized)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_json_string(k, reject_serialized=reject_serialized)
            _check_json_shape(v, max_depth=max_depth, reject_serialized=reject_serialized, depth=depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 1024:
            raise PayloadValidationError("JSON array exceeds max element count (1024)")
        for item in obj:
            _check_json_shape(item, max_depth=max_depth, reject_serialized=reject_serialized, depth=depth + 1)


def parse_json_document(raw_text: str, *, max_depth: int = 24, reject_serialized: bool = False) -> Any:
    """Parse a byte-bounded JSON document with unambiguous keys and interoperable Unicode."""
    if _CONTROL_ASCII_RE.search(raw_text):
        raise PayloadValidationError("Payload contains illegal unescaped ASCII control bytes")

    def _reject_constant(_token: str) -> Any:
        raise PayloadValidationError("Non-standard JSON numeric constant rejected")

    def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(pairs) > 512:
            raise PayloadValidationError("JSON object exceeds max key count (512)")
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise PayloadValidationError("JSON object contains duplicate member names")
        return obj

    try:
        parsed = json.loads(raw_text, parse_constant=_reject_constant, object_pairs_hook=_unique_object)
        _check_json_shape(parsed, max_depth=max_depth, reject_serialized=reject_serialized)
    except json.JSONDecodeError as exc:
        raise PayloadValidationError(f"Invalid RFC-8259 JSON: {exc.msg} at line {exc.lineno}") from exc
    except RecursionError as exc:
        raise PayloadValidationError(f"JSON nesting depth exceeds cap ({max_depth})") from exc
    except ValueError as exc:
        raise PayloadValidationError("JSON number exceeds parser limits") from exc

    return parsed


def parse_strict_json(raw_text: str, *, max_bytes: int = 262144, max_depth: int = 24) -> Any:
    """Apply size, serialization, and strict JSON admission to an embedded event."""
    try:
        exceeds_cap = len(raw_text) > max_bytes or len(raw_text.encode("utf-8")) > max_bytes
    except UnicodeEncodeError as exc:
        raise PayloadValidationError("Payload must be valid UTF-8 text") from exc
    if exceeds_cap:
        raise PayloadValidationError(f"Payload exceeds max size ({max_bytes} bytes)", status_code=413)
    if (reason := detect_pickle_signature(raw_text)) is not None:
        raise PickleDeserializationError(reason)
    return parse_json_document(raw_text, max_depth=max_depth, reject_serialized=True)


def sanitize_broker_url(url: str) -> str:
    """Strip embedded username/password credentials from MQTT/HTTP/Redis broker URLs safely."""
    stripped = url.strip()
    prefix = _URI_PREFIX.match(stripped)
    if prefix is None:
        return "[REDACTED]" if "@" in stripped else redact_edge_text(stripped).redacted_text
    end_marker = re.search(r"[/?#]", stripped[prefix.end() :])
    end = prefix.end() + end_marker.start() if end_marker is not None else len(stripped)
    _, separator, host = stripped[prefix.end() : end].rpartition("@")
    # Work on the authority even if the port or IPv6 bracket syntax is invalid.
    if separator:
        return stripped[: prefix.end()] + "[REDACTED]@" + redact_edge_text(host + stripped[end:]).redacted_text
    return redact_edge_text(stripped).redacted_text


def _pem_spans(text: str) -> Iterator[tuple[int, int]]:
    pending: tuple[int, str] | None = None
    for match in _PEM_BOUNDARY.finditer(text):
        kind, label = match.groups()
        if pending is None and kind == "BEGIN":
            pending = (match.start(), label)
        elif pending is not None and kind == "END" and label == pending[1]:
            yield pending[0], match.end()
            pending = None
    if pending is not None:
        yield pending[0], len(text)


def _broker_spans(text: str) -> Iterator[tuple[int, int]]:
    previous_end = 0
    for match in _BROKER_SCHEME.finditer(text):
        if match.start() < previous_end:
            continue
        authority = _URI_AUTHORITY.match(text, match.end())
        assert authority is not None
        userinfo, separator, _ = authority[0].rpartition("@")
        if separator and ":" in userinfo:
            tail = _URI_TAIL.match(text, authority.end())
            assert tail is not None
            previous_end = tail.end()
            yield match.start(), previous_end


@dataclass
class _JwkObject:
    start: int
    key_type: str = ""
    private_fields: set[str] | None = None


def _jwk_spans(text: str) -> Iterator[tuple[int, int]]:
    if '"kty"' not in text:
        return
    # None marks an array frame. Fields in a child object or array cannot complete its parent's JWK.
    stack: list[_JwkObject | None] = []
    for token in _JWK_TOKEN.finditer(text):
        part = token[0]
        if part == "{":
            stack.append(_JwkObject(token.start()))
        elif part == "[":
            stack.append(None)
        elif stack:
            scope = stack[-1]
            if part == "}" and scope is not None:
                stack.pop()
                if scope.private_fields and scope.private_fields & _JWK_FIELDS.get(scope.key_type, set()):
                    yield scope.start, token.end()
            elif part == "]" and scope is None:
                stack.pop()
            elif scope is not None and (key := token[1]) is not None:
                value = token[2]
                if key == "kty":
                    scope.key_type = value[1:-1]
                elif len(value) > 2:
                    if scope.private_fields is None:
                        scope.private_fields = set()
                    scope.private_fields.add(key)


def redact_edge_text(text: str) -> RedactionReport:
    """Redact all 15 edge credential classes with non-overlapping full-span replacement."""
    if not text:
        return RedactionReport(redacted_text="", total_redactions=0, categories_hit=(), spans=())

    candidates = [(start, end, "PEM_PRIVATE_KEY") for start, end in _pem_spans(text)]
    candidates.extend((start, end, "MQTT_CREDENTIAL_URI") for start, end in _broker_spans(text))
    candidates.extend((start, end, "PRIVATE_JWK_MATERIAL") for start, end in _jwk_spans(text))
    for category, pattern in _REDACTION_RULES:
        for match in pattern.finditer(text):
            start, end = match.span()
            if end > start:
                candidates.append((start, end, category))

    # Use the earliest longest category for each union of overlapping spans.
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))

    chosen: list[RedactionSpan] = []
    for start, end, category in candidates:
        if chosen and start < chosen[-1].end:
            previous = chosen[-1]
            if end > previous.end:
                chosen[-1] = RedactionSpan(previous.category, previous.start, end, previous.replacement)
        else:
            chosen.append(RedactionSpan(category=category, start=start, end=end, replacement=f"[REDACTED:{category}]"))

    if not chosen:
        return RedactionReport(redacted_text=text, total_redactions=0, categories_hit=(), spans=())

    pieces: list[str] = []
    pos = 0
    for span in chosen:
        pieces.append(text[pos : span.start])
        pieces.append(span.replacement)
        pos = span.end
    pieces.append(text[pos:])

    categories_hit = tuple(dict.fromkeys(span.category for span in chosen))
    return RedactionReport(
        redacted_text="".join(pieces),
        total_redactions=len(chosen),
        categories_hit=categories_hit,
        spans=tuple(chosen),
    )


def evaluate_payload_gate(payload_text: str | None) -> PayloadGateReport:
    """Evaluate inbound edge payload against anti-pickle and strict RFC-8259 rules."""
    if payload_text is None or not payload_text.strip(_JSON_WHITESPACE):
        return PayloadGateReport(
            accepted=True,
            pickle_blocked=False,
            strict_json_valid=True,
            reason="No raw event payload submitted; default telemetry gate clear.",
        )

    try:
        parsed = parse_strict_json(payload_text)
    except PickleDeserializationError as exc:
        return PayloadGateReport(
            accepted=False,
            pickle_blocked=True,
            strict_json_valid=False,
            reason=exc.message,
        )
    except PayloadValidationError as exc:
        return PayloadGateReport(
            accepted=False,
            pickle_blocked=False,
            strict_json_valid=False,
            reason=exc.message,
        )

    broker_safe: str | None = None
    if isinstance(parsed, dict):
        for key in ("broker_url", "mqtt_url", "uplink_url"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                broker_safe = sanitize_broker_url(val)
                break

    return PayloadGateReport(
        accepted=True,
        pickle_blocked=False,
        strict_json_valid=True,
        reason="Strict RFC-8259 JSON accepted with no blocked serialization signatures.",
        sanitized_broker_url=broker_safe,
    )


@dataclass
class _ReplayRecord:
    expires_at: float
    payload_sha256: str
    seen_count: int


@dataclass(frozen=True)
class ReplayCheckResult:
    namespace: str
    idempotency_key: str
    status: str
    seen_count: int
    payload_conflict: bool
    redacted_preview: str


class AuditReplayCache:
    """Bounded O(expired) ordered-prefix TTL replay fence isolated by namespace."""

    def __init__(
        self,
        *,
        ttl_seconds: int = 600,
        max_entries: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ttl_seconds = max(1, ttl_seconds)
        self._max_entries = max(16, max_entries)
        self._clock = clock or time.monotonic
        self._last_time = -math.inf
        self._lock = Lock()
        self._entries: OrderedDict[tuple[str, str], _ReplayRecord] = OrderedDict()

    def _advance_clock(self) -> float:
        # Called with the lock held, so constant-TTL entries are ordered by expiration.
        now = max(self._last_time, self._clock())
        self._last_time = now
        while self._entries:
            oldest = next(iter(self._entries.values()))
            if oldest.expires_at > now:
                break
            self._entries.popitem(last=False)
        return now

    def check_or_record(
        self,
        *,
        namespace: str,
        idempotency_key: str,
        raw_payload: str,
        record: bool,
        redaction: RedactionReport | None = None,
    ) -> ReplayCheckResult:
        key = (namespace, idempotency_key.strip() or "default-key")
        digest = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
        # Preview only this submission, even when the key conflicts with another submission.
        preview = (redaction or redact_edge_text(raw_payload)).redacted_text[:180]
        display_key = redact_edge_text(key[1]).redacted_text

        with self._lock:
            now = self._advance_clock()
            existing = self._entries.get(key)
            conflict = existing is not None and existing.payload_sha256 != digest
            if existing is not None:
                if record:
                    existing.seen_count += 1
                    existing.expires_at = now + self._ttl_seconds
                    self._entries.move_to_end(key)
                    status = "REPLAY_PAYLOAD_CONFLICT" if conflict else "DUPLICATE_BLOCKED"
                else:
                    status = "READ_ONLY_CONFLICT" if conflict else "READ_ONLY_SEEN"
                seen = existing.seen_count
            elif record:
                if len(self._entries) >= self._max_entries:
                    self._entries.popitem(last=False)
                self._entries[key] = _ReplayRecord(now + self._ttl_seconds, digest, 1)
                status = "RECORDED_FIRST_SEEN"
                seen = 1
            else:
                status = "READ_ONLY_NEW"
                seen = 0

        return ReplayCheckResult(
            namespace=namespace,
            idempotency_key=display_key,
            status=status,
            seen_count=seen,
            payload_conflict=conflict,
            redacted_preview=preview,
        )

    def size(self) -> int:
        with self._lock:
            self._advance_clock()
            return len(self._entries)
