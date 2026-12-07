"""Tests for anti-pickle gate, strict RFC-8259 JSON, O(expired) replay cache, and 15-class OOD redactor."""

from __future__ import annotations

import base64
import json
import pickle
from concurrent.futures import ThreadPoolExecutor

import pytest

from pi_edge_resilience.errors import PayloadValidationError, PickleDeserializationError
from pi_edge_resilience.security import (
    SUPPORTED_REDACTION_CLASSES,
    AuditReplayCache,
    evaluate_payload_gate,
    parse_strict_json,
    redact_edge_text,
    sanitize_broker_url,
)


def test_pickle_and_strict_json_gates() -> None:
    assert evaluate_payload_gate('{"blob":"gAROLg=="}').pickle_blocked is True
    assert evaluate_payload_gate("!!python/tuple [1, 2]").pickle_blocked is True
    with pytest.raises(PickleDeserializationError):
        parse_strict_json('{"blob":"gASVCAAAAAAAAACMBHRlc3SULg=="}')
    with pytest.raises(PayloadValidationError):
        parse_strict_json('{"score": NaN}')
    with pytest.raises(PayloadValidationError):
        parse_strict_json("[" * 30 + "1" + "]" * 30)
    password = "sample-" + "passphrase"
    ok = evaluate_payload_gate(json.dumps({"ok": True, "mqtt_url": f"mqtts://node:{password}@broker.test:8883/a"}))
    assert ok.accepted is True
    assert ok.sanitized_broker_url == "mqtts://[REDACTED]@broker.test:8883/a"


@pytest.mark.parametrize(
    "document",
    [
        '{"sample": 1, "sample": 2}',
        '{"reading": 1e999}',
        json.dumps({"text": chr(0xD800)}),
        json.dumps({chr(0xDFFF): 1}),
        "[" * 1500 + "0" + "]" * 1500,
        "9" * 5000,
        "\v",
    ],
    ids=["duplicate-key", "nonfinite-number", "incomplete-text", "incomplete-key", "parser-depth", "integer-limit", "invalid-space"],
)
def test_invalid_json_remains_a_controlled_rejection(document: str) -> None:
    gate = evaluate_payload_gate(document)
    assert not gate.accepted and not gate.strict_json_valid
    assert not gate.pickle_blocked


@pytest.mark.parametrize("protocol", [0, 1, 2, 3, 4, 5])
def test_gate_recognizes_inert_serialized_fixtures_for_all_protocols(protocol: int) -> None:
    blob = base64.b64encode(pickle.dumps(["example", 42], protocol=protocol)).decode("ascii")
    assert evaluate_payload_gate(json.dumps({"sample": blob})).pickle_blocked


def test_escaped_text_and_long_inert_serialized_fixtures_are_classified() -> None:
    raw = pickle.dumps(["sample" * 700], protocol=4)
    large_blob = base64.b64encode(raw).decode("ascii")
    assert evaluate_payload_gate(json.dumps({"sample": large_blob})).pickle_blocked
    assert evaluate_payload_gate(json.dumps({"sample": raw[:2].decode("latin-1")})).pickle_blocked
    assert evaluate_payload_gate(json.dumps({"sample": "!<tag:yaml.org,2002:python/tuple> [1]"})).pickle_blocked
    assert parse_strict_json(json.dumps({"sample": "Edge telemetry 🌡️"})) == {"sample": "Edge telemetry 🌡️"}


def test_malformed_broker_url_sanitized_safely() -> None:
    password = "example" + "-value"
    assert sanitize_broker_url(f"mqtts://node:{password}@[bad-host:8883/topic") == "mqtts://[REDACTED]@[bad-host:8883/topic"
    assert sanitize_broker_url(f"mqtts://node:{password} @broker.test:invalid/topic") == "mqtts://[REDACTED]@broker.test:invalid/topic"
    assert sanitize_broker_url("mqtts://broker.test/topic@channel") == "mqtts://broker.test/topic@channel"


def test_all_15_redaction_classes_exact_full_span_and_zero_benign_fp() -> None:
    assert len(SUPPORTED_REDACTION_CLASSES) == 15
    jwt_demo = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJwaTRiIn0", "c2lnbmF0dXJlMTIzNDU2Nzg5"])
    pem_hdr = ("-" * 5) + "BEGIN PRIVATE KEY" + ("-" * 5)
    pem_ftr = ("-" * 5) + "END PRIVATE KEY" + ("-" * 5)
    samples = [
        ("WIFI_PSK_CREDENTIAL", 'wifi_psk="EdgeLab WiFi 2026"'),
        ("MQTT_CREDENTIAL_URI", "mqtts://pi4b:Pass9988@broker.internal:8883/res"),
        ("JWT_BEARER_TOKEN", f"Bearer {jwt_demo}"),
        ("BEARER_HEX_TOKEN", "Bearer " + "deadbeef" * 4),
        ("BASIC_AUTH_HEADER", "Basic cGk0YjpzZWNyZXRwYXNz=="),
        ("PEM_PRIVATE_KEY", f"{pem_hdr}\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n{pem_ftr}"),
        ("AWS_ACCESS_KEY_ID", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("GITHUB_PAT_TOKEN", "ghp_" + ("1234567890abcdef" * 2) + "1234"),
        ("OPENAI_API_KEY", "sk-proj-" + ("1234567890abcdef" * 2)),
        ("ANTHROPIC_API_KEY", "sk-ant-" + "api03-1234567890abcdef1234567890"),
        ("GOOGLE_API_KEY", "AIza" + "SyD-1234567890abcdef1234567890abcde"),
        ("SLACK_BOT_TOKEN", "xoxb-" + "123456789012-123456789012-abcdefghij123456"),
        ("STRIPE_SECRET_KEY", "sk_live_" + "1234567890abcdef" + "1234567890"),
        ("PRIVATE_JWK_MATERIAL", '{"kty":"oct","alg":"HS256","k":"SuperSecretJwkMaterial9876543210"}'),
        ("GENERIC_SECRET_ASSIGNMENT", 'edge_secret="Pi4B_Retry_Secret_2026"'),
    ]
    for expected_cat, secret in samples:
        rep = redact_edge_text(f"ctx {secret} end")
        assert rep.total_redactions == 1, expected_cat
        assert rep.redacted_text == f"ctx [REDACTED:{expected_cat}] end"

    # Scoped JWK must not touch adjacent benign JSON "k" field
    jwk_mixed = '{"k":"plain_label_1234567890"} {"kty":"oct","k":"SuperSecretJwkMaterial9876543210"}'
    mixed_rep = redact_edge_text(jwk_mixed)
    assert mixed_rep.total_redactions == 1
    assert mixed_rep.redacted_text == '{"k":"plain_label_1234567890"} [REDACTED:PRIVATE_JWK_MATERIAL]'


def test_unicode_adjacent_secrets_and_escaped_assignments_cover_full_spans() -> None:
    key = "ghp_" + "abcdef0123456789" * 2
    quoted_secret = json.dumps('edge "lab" passphrase')
    for prefix, secret, suffix, category in (
        ("边缘", key, "遥测", "GITHUB_PAT_TOKEN"),
        ("🌡️ ", '"wifi_psk":' + quoted_secret, " done", "WIFI_PSK_CREDENTIAL"),
    ):
        report = redact_edge_text(prefix + secret + suffix)
        assert report.redacted_text == f"{prefix}[REDACTED:{category}]{suffix}"
        assert [(span.start, span.end) for span in report.spans] == [(len(prefix), len(prefix + secret))]


def test_multiline_pem_and_private_jwk_with_nested_metadata_cover_full_objects() -> None:
    begin = "-" * 5 + "BEGIN ENCRYPTED PRIVATE KEY" + "-" * 5
    end = "-" * 5 + "END ENCRYPTED PRIVATE KEY" + "-" * 5
    long_pem = f"{begin}\n" + ("A" * 64 + "\n") * 145 + end
    assert redact_edge_text(f"before {long_pem} after").redacted_text == "before [REDACTED:PEM_PRIVATE_KEY] after"

    private_jwk = json.dumps({"d": "sample" * 200, "info": {"label": "key {label}"}, "kty": "RSA"}, indent=2)
    public_object = '{"kty":"RSA","metadata":{"d":"display-only-label"}}'
    text = f"{public_object}\nkeys=[{private_jwk}]"
    assert redact_edge_text(text).redacted_text == f"{public_object}\nkeys=[[REDACTED:PRIVATE_JWK_MATERIAL]]"


def test_overlapping_matches_cover_the_longer_tail() -> None:
    sample = "edge_secret=mqtts://node:" + "demo-" + "value@broker.test/control,tail"
    report = redact_edge_text(f"trace {sample} done")
    assert report.redacted_text == "trace [REDACTED:GENERIC_SECRET_ASSIGNMENT] done"
    assert report.spans[0].end == len("trace " + sample)


def test_ordered_prefix_ttl_replay_cache() -> None:
    now = [100.0]
    cache = AuditReplayCache(ttl_seconds=10, clock=lambda: now[0])
    r0 = cache.check_or_record(namespace="audit_sandbox", idempotency_key="k1", raw_payload="payload-a", record=False)
    assert r0.status == "READ_ONLY_NEW"
    assert cache.size() == 0

    r1 = cache.check_or_record(namespace="audit_sandbox", idempotency_key="k1", raw_payload="payload-a", record=True)
    assert r1.status == "RECORDED_FIRST_SEEN"
    assert r1.seen_count == 1

    r2 = cache.check_or_record(namespace="audit_sandbox", idempotency_key="k1", raw_payload="payload-b", record=True)
    assert r2.status == "REPLAY_PAYLOAD_CONFLICT"
    assert r2.payload_conflict is True
    assert r2.redacted_preview == "payload-b"

    now[0] += 11.0
    assert cache.size() == 0


def test_replay_does_not_age_backward_or_share_keys_between_namespaces() -> None:
    now = [100.0]
    cache = AuditReplayCache(ttl_seconds=10, clock=lambda: now[0])
    assert cache.size() == 0
    now[0] = 90.0
    for namespace in ("first", "second"):
        first = cache.check_or_record(namespace=namespace, idempotency_key="k1", raw_payload=namespace, record=True)
        assert first.status == "RECORDED_FIRST_SEEN"
    now[0] = 105.0
    assert cache.size() == 2
    now[0] = 110.0
    assert cache.size() == 0


def test_concurrent_replay_updates_admit_exactly_one_first_record() -> None:
    cache = AuditReplayCache()

    def record(_index: int) -> tuple[str, int]:
        result = cache.check_or_record(namespace="audit", idempotency_key="shared", raw_payload="sample", record=True)
        return result.status, result.seen_count

    with ThreadPoolExecutor(max_workers=8) as workers:
        outcomes = list(workers.map(record, range(48)))
    assert outcomes.count(("RECORDED_FIRST_SEEN", 1)) == 1
    assert sorted(seen for _, seen in outcomes) == list(range(1, 49))
    assert cache.size() == 1
