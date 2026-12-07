"""REST API contract, OpenAPI byte parity, ASGI size guard, and error envelope tests."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from pi_edge_resilience.api import create_app
from pi_edge_resilience.config import PiResilienceSettings


def test_all_8_routes_and_openapi_byte_parity() -> None:
    app = create_app()
    openapi_path = Path(__file__).resolve().parents[2] / "backend" / "docs" / "openapi.json"
    live_bytes = (json.dumps(app.openapi(), indent=2) + "\n").encode("utf-8")
    assert openapi_path.read_bytes() == live_bytes

    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json() == {"status": "ok"}
        assert "X-Request-Id" in h.headers

        meta = client.get("/api/v1/meta")
        assert meta.status_code == 200
        assert meta.json()["upstream"]["file_count"] == 22

        presets = client.get("/api/v1/presets")
        assert presets.status_code == 200
        assert len(presets.json()["presets"]) == 8

        insp = client.post("/api/v1/inspect/preset", json={"preset_id": "retry_storm_breaker"})
        assert insp.status_code == 200
        assert insp.json()["guard"]["breaker_trips"] >= 1

        cust = client.post(
            "/api/v1/inspect/custom",
            json={
                "calls": [{"id": "c1", "label": "Check", "timestamp_ms": 100}],
            },
        )
        assert cust.status_code == 200
        assert cust.json()["guard"]["status"] == "PASSED"

        lab = client.post("/api/v1/lab/simulate", json={})
        assert lab.status_code == 200
        assert lab.json()["wal_outbox"]["clean_parity_ok"] is True

        sec = client.post(
            "/api/v1/security/audit",
            json={"payload_text": '{"blob":"gAROLg=="}', "log_text": "req=550e8400-e29b-41d4-a716-446655440000"},
        )
        assert sec.status_code == 200
        assert sec.json()["payload_gate"]["pickle_blocked"] is True
        assert sec.json()["redaction"]["total_redactions"] == 0

        bench = client.get("/api/v1/benchmarks")
        assert bench.status_code == 200
        assert "ci_gates" in bench.json()


def test_body_size_cap_and_malformed_content_length() -> None:
    app = create_app(PiResilienceSettings(max_request_bytes=4096))
    with TestClient(app) as client:
        r_big = client.post(
            "/api/v1/security/audit",
            content=("{" + '"log_text":"' + ("a" * 5000) + '"}').encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert r_big.status_code == 413
        assert r_big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert "X-Request-Id" in r_big.headers

        r_bad = client.post(
            "/api/v1/security/audit",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": "not-a-number"},
        )
        assert r_bad.status_code == 400
        assert r_bad.json()["error"]["code"] == "INVALID_CONTENT_LENGTH"


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"\xb2")],
        [(b"content-length", b"2"), (b"content-length", b"2")],
        [(b"content-length", b"3")],
        [(b"content-length", b"2"), (b"transfer-encoding", b"chunked")],
    ],
    ids=["non-ascii-digit", "duplicate", "length-mismatch", "ambiguous-framing"],
)
def test_content_length_has_strict_single_header_and_actual_length(headers: list[tuple[bytes, bytes]]) -> None:
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/security/audit", content=b"{}", headers=[*headers, (b"content-type", b"application/json")])
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_CONTENT_LENGTH"
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]


def test_long_decimal_content_length_is_bounded_and_leading_zeroes_are_valid() -> None:
    with TestClient(create_app(PiResilienceSettings(max_request_bytes=4096))) as client:
        oversized = client.post("/api/v1/security/audit", content=b"{}", headers={"Content-Length": "9" * 5000})
        padded = client.post(
            "/api/v1/security/audit", content=b"{}", headers={"Content-Length": "0" * 15 + "2", "Content-Type": "application/json"}
        )
    assert oversized.status_code == 413
    assert padded.status_code == 200


def test_streaming_body_cap_applies_at_byte_boundary_and_stops_reading() -> None:
    async def run() -> None:
        origin = "https://console.example.test"
        app = create_app(PiResilienceSettings(max_request_bytes=4096, cors_origins=origin))
        envelope = b'{"log_text":""}'
        valid_body = envelope[:13] + b"a" * (4096 - len(envelope)) + envelope[13:]

        async def at_limit() -> AsyncIterator[bytes]:
            yield valid_body[:100]
            yield valid_body[100:]

        async def exceeds_limit() -> AsyncIterator[bytes]:
            yield valid_body
            yield b" "
            raise AssertionError("Request body was read past the first oversized chunk")

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://audit.test") as client:
            exact = await client.post("/api/v1/security/audit", content=at_limit(), headers={"Content-Type": "application/json"})
            assert exact.status_code == 200
            for method, route in (("POST", "/api/v1/security/audit"), ("GET", "/health"), ("OPTIONS", "/api/v1/security/audit")):
                too_large = await client.request(
                    method, route, content=exceeds_limit(), headers={"Origin": origin, "Access-Control-Request-Method": "POST"}
                )
                assert too_large.status_code == 413
                assert too_large.headers["access-control-allow-origin"] == origin
                assert too_large.json()["error"]["request_id"] == too_large.headers["x-request-id"]

    asyncio.run(run())


def test_preflights_route_errors_and_server_failures_have_matching_request_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    origin = "https://console.example.test"
    app = create_app(PiResilienceSettings(cors_origins=origin))

    def fail() -> None:
        raise RuntimeError("Unpublished runtime details")

    monkeypatch.setattr(app.state.service, "get_meta", fail)
    with TestClient(app) as client:
        preflight = client.options("/api/v1/meta", headers={"Origin": origin, "Access-Control-Request-Method": "GET"})
        assert preflight.status_code == 200
        assert preflight.headers["access-control-allow-origin"] == origin
        rejected = client.options("/api/v1/meta", headers={"Origin": origin, "Access-Control-Request-Method": "DELETE"})
        no_route = client.get("/not-a-route")
        no_method = client.post("/health")
        server_error = client.get("/api/v1/meta", headers={"Origin": origin, "X-Request-Id": "client-id"})

    assert server_error.headers["access-control-allow-origin"] == origin
    assert "Unpublished runtime details" not in server_error.text
    assert no_method.headers["allow"] == "GET"
    for status, code, response in (
        (400, "CORS_REJECTED", rejected), (404, "NOT_FOUND", no_route),
        (405, "METHOD_NOT_ALLOWED", no_method), (500, "INTERNAL_ERROR", server_error),
    ):
        assert response.status_code == status
        assert response.json()["error"]["request_id"] == response.headers["x-request-id"]
        assert response.json()["error"]["code"] == code
    assert len({response.headers["x-request-id"] for response in (preflight, rejected, no_route, no_method, server_error)}) == 5


@pytest.mark.parametrize("body", [b'{"log_text":"a","log_text":"b"}', b'{"value":NaN}', b'{"log_text":"\\ud800"}'])
def test_http_json_admission_rejects_ambiguous_numbers_keys_and_text(body: bytes) -> None:
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/security/audit", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_replay_hash_separates_payload_and_log_and_returns_only_current_preview() -> None:
    with TestClient(create_app()) as client:
        first = client.post("/api/v1/security/audit", json={"payload_text": "{}\n", "log_text": "ready", "record_replay": True})
        next_request = client.post("/api/v1/security/audit", json={"payload_text": "{}", "log_text": "\nready"})
    assert first.json()["replay"]["status"] == "RECORDED_FIRST_SEEN"
    replay = next_request.json()["replay"]
    assert replay["status"] == "READ_ONLY_CONFLICT"
    assert replay["redacted_preview"] == "\nready"


@pytest.mark.parametrize("override", [{"thermal_warn_c": 76}, {"thermal_critical_c": 81}, {"retry_budget_ratio": 0.21}])
def test_hard_policy_ceilings_apply_to_settings_and_http_overrides(override: dict[str, float]) -> None:
    with pytest.raises(ValidationError):
        PiResilienceSettings.model_validate(override)
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/inspect/custom", json={"calls": [{"id": "c1", "label": "Check", "timestamp_ms": 0}], "policy": override}
        )
        assert response.status_code == 422


def test_deployment_limits_govern_preset_custom_and_lab_requests() -> None:
    settings = PiResilienceSettings(
        total_ram_mb=1800, os_reserve_mb=1000, thermal_warn_c=55, thermal_critical_c=70, retry_budget_ratio=0.10
    )
    with TestClient(create_app(settings)) as client:
        presets = client.get("/api/v1/presets").json()["presets"]
        assert all(item["policy"]["max_ai_ram_mb"] == 800 for item in presets)
        custom = client.post(
            "/api/v1/inspect/custom",
            json={
                "policy": {"max_ai_ram_mb": 3072, "thermal_warn_c": 75, "thermal_critical_c": 80, "retry_budget_ratio": 0.20},
                "calls": [
                    {"id": "c1", "label": "Warm", "timestamp_ms": 0, "model_tier": "HeavySLM", "model_ram_mb": 1920, "ambient_temp_c": 56},
                    {"id": "c2", "label": "Hot", "timestamp_ms": 500, "ambient_temp_c": 72},
                ],
            },
        )
        assert custom.status_code == 200
        trace = custom.json()["guard"]["trace"]
        assert trace[0]["executed_tier"] == "TinyVLM" and trace[0]["ram_used_mb"] <= 800
        assert trace[1]["attempts"] == 0 and trace[1]["outcome"] == "THERMAL_SHED_OUTBOX"
        lab = client.post("/api/v1/lab/simulate", json={"storm": {"max_ai_ram_mb": 3072, "ambient_temp_c": 71}})
        assert lab.status_code == 200
        assert lab.json()["storm"]["guard_peak_ram_mb"] <= 800
        assert all(row["guard_attempts"] == 0 for row in lab.json()["storm"]["timeline"] if row["temp_c"] >= 70)
