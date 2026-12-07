"""8 deterministic Raspberry Pi 4B (4 GB RAM) embedded AI resilience preset scenarios."""

from __future__ import annotations

import json
from dataclasses import dataclass

from .resilience_runtime import EdgeCallSpec, FaultInjectionProfile, PiResiliencePolicy


@dataclass(frozen=True)
class ResiliencePreset:
    id: str
    title: str
    category: str
    upstream_gap: str
    description: str
    policy: PiResiliencePolicy
    faults: FaultInjectionProfile
    calls: tuple[EdgeCallSpec, ...]


_DEMO_BROKER_PAYLOAD = json.dumps({
    "blob": "gAROLg==",
    "mqtt_url": "mqtts://" + "demo" + ":" + "sample-" + "device" + "@" + "broker.invalid:8883/in",
})


PRESETS: tuple[ResiliencePreset, ...] = (
    ResiliencePreset(
        id="retry_storm_breaker",
        title="CSI / MQTT Retry Storm",
        category="Circuit Breaker",
        upstream_gap="tenacity/__init__.py:330-385",
        description="A six-call camera/MQTT outage produces 26 attempts for 8 deliveries with unmodified tenacity; the guard trips after 3 faults and caps retry amplification.",
        policy=PiResiliencePolicy(max_attempts=4, breaker_failure_threshold=3, breaker_reset_ms=1500, retry_budget_ratio=0.20),
        faults=FaultInjectionProfile(inject_outage_start_index=1, inject_outage_length=6),
        calls=(
            EdgeCallSpec(id="c0", label="Frame #1 OK", timestamp_ms=100, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680),
            EdgeCallSpec(id="c1", label="Uplink #2 Drop", timestamp_ms=250, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c2", label="Uplink #3 Drop", timestamp_ms=400, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c3", label="Uplink #4 Drop", timestamp_ms=550, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c4", label="Uplink #5 Shed", timestamp_ms=700, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c5", label="Uplink #6 Shed", timestamp_ms=850, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c6", label="Uplink #7 Shed", timestamp_ms=1000, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
            EdgeCallSpec(id="c7", label="Probe #8 Recover", timestamp_ms=2600, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420),
        ),
    ),
    ResiliencePreset(
        id="power_loss_dlq_outbox",
        title="Power-Loss WAL Outbox",
        category="SQLite WAL",
        upstream_gap="tenacity/__init__.py:338-360",
        description="Abrupt Pi 4B 5V brownout mid-burst erases volatile tenacity retry state; hardened SQLite WAL (synchronous=FULL) reopens intact with 100% checkpoint survival.",
        policy=PiResiliencePolicy(max_attempts=4, wal_batch_size=2),
        faults=FaultInjectionProfile(inject_power_loss_at_index=2),
        calls=(
            EdgeCallSpec(id="p0", label="Edge Frame #1", timestamp_ms=100, operation_kind="sensor_read", model_tier="TinyVLM", model_ram_mb=320),
            EdgeCallSpec(id="p1", label="TinyVLM Retry", timestamp_ms=280, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680, transient_failures=1),
            EdgeCallSpec(id="p2", label="Post-Boot Sync", timestamp_ms=600, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420, transient_failures=1),
            EdgeCallSpec(id="p3", label="Alert Commit", timestamp_ms=900, operation_kind="gpio_actuate", model_tier="Heuristic", model_ram_mb=96),
        ),
    ),
    ResiliencePreset(
        id="ram_4gb_fallback_ladder",
        title="4 GB RAM Tier Fallback",
        category="4 GB Budget",
        upstream_gap="tenacity/__init__.py:330-350",
        description="Under 1100 MB concurrent memory pressure, unmodified tenacity retries 1920 MB HeavySLM into Linux OOM (3020 MB > 2560 MB); guard downgrades HeavySLM -> TinyVLM -> Heuristic with 0 OOM.",
        policy=PiResiliencePolicy(max_ai_ram_mb=2560, enable_tier_fallback=True),
        faults=FaultInjectionProfile(inject_ram_pressure_mb=1100),
        calls=(
            EdgeCallSpec(id="r0", label="HeavySLM #1", timestamp_ms=100, operation_kind="ai_inference", model_tier="HeavySLM", model_ram_mb=1920),
            EdgeCallSpec(id="r1", label="HeavySLM #2", timestamp_ms=300, operation_kind="ai_inference", model_tier="HeavySLM", model_ram_mb=1920, transient_failures=1),
            EdgeCallSpec(id="r2", label="TinyVLM #3", timestamp_ms=500, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680),
            EdgeCallSpec(id="r3", label="Heuristic #4", timestamp_ms=700, operation_kind="ai_inference", model_tier="Heuristic", model_ram_mb=96),
            EdgeCallSpec(id="r4", label="Heuristic #5", timestamp_ms=900, operation_kind="ai_inference", model_tier="Heuristic", model_ram_mb=96),
        ),
    ),
    ResiliencePreset(
        id="thermal_80c_backoff_trip",
        title="80C Thermal Shed Latch",
        category="Thermal Guard",
        upstream_gap="tenacity/wait.py:130-190",
        description="Cortex-A72 spikes to 82.4C mid-workflow; unmodified tenacity keeps hammering CPU retries while guard proactively downgrades at 75C and latches fail-closed THERMAL_SHED at 80C.",
        policy=PiResiliencePolicy(thermal_warn_c=75.0, thermal_critical_c=80.0),
        faults=FaultInjectionProfile(),
        calls=(
            EdgeCallSpec(id="t0", label="Warm 76.2C", timestamp_ms=100, operation_kind="ai_inference", model_tier="HeavySLM", model_ram_mb=1920, ambient_temp_c=76.2, transient_failures=1),
            EdgeCallSpec(id="t1", label="Spike 82.4C", timestamp_ms=300, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680, ambient_temp_c=82.4),
            EdgeCallSpec(id="t2", label="Hold 78.5C", timestamp_ms=500, operation_kind="mqtt_sync", model_tier="TinyVLM", model_ram_mb=420, ambient_temp_c=78.5),
            EdgeCallSpec(id="t3", label="Cooldown 71.0C", timestamp_ms=900, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96, ambient_temp_c=71.0),
            EdgeCallSpec(id="t4", label="Cooled Telemetry", timestamp_ms=1100, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96, ambient_temp_c=69.0),
        ),
    ),
    ResiliencePreset(
        id="non_idempotent_duplicate_guard",
        title="Idempotent Actuation Fence",
        category="Idempotency",
        upstream_gap="tenacity/__init__.py:330-370",
        description="Duplicate network delivery replays a side-effecting GPIO/cloud actuation; unmodified tenacity double-fires while guard blocks duplicate idempotency keys.",
        policy=PiResiliencePolicy(max_attempts=3),
        faults=FaultInjectionProfile(inject_duplicate_delivery_index=1),
        calls=(
            EdgeCallSpec(id="i0", label="Sensor Check", timestamp_ms=100, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96),
            EdgeCallSpec(id="i1", label="Valve Actuate", timestamp_ms=260, operation_kind="gpio_actuate", model_tier="Heuristic", model_ram_mb=96, side_effecting=True, idempotency_key="valve-open-001"),
            EdgeCallSpec(id="i2", label="Telemetry Ack", timestamp_ms=420, operation_kind="mqtt_sync", model_tier="Heuristic", model_ram_mb=96),
        ),
    ),
    ResiliencePreset(
        id="poison_payload_and_pickle_gate",
        title="Anti-Pickle & Poison Gate",
        category="Security Gate",
        upstream_gap="tenacity/retry.py:60-115",
        description="Base64 Python pickle stream and malformed NaN JSON trigger blind retries in unmodified tenacity; hardened gate quarantines them in 0 retries and redacts embedded credentials.",
        policy=PiResiliencePolicy(max_attempts=4),
        faults=FaultInjectionProfile(),
        calls=(
            EdgeCallSpec(id="s0", label="Pickle Payload", timestamp_ms=100, operation_kind="raw_payload", model_tier="Heuristic", model_ram_mb=96, non_retryable=True, raw_payload=_DEMO_BROKER_PAYLOAD),
            EdgeCallSpec(id="s1", label="NaN JSON Poison", timestamp_ms=250, operation_kind="raw_payload", model_tier="Heuristic", model_ram_mb=96, non_retryable=True, raw_payload='{"confidence": NaN}'),
            EdgeCallSpec(id="s2", label="Clean Frame", timestamp_ms=400, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680),
        ),
    ),
    ResiliencePreset(
        id="unbounded_backoff_dos_cap",
        title="Non-Retryable Fail-Fast",
        category="DoS Bounds",
        upstream_gap="tenacity/retry.py:72-95",
        description="Permanent 4xx / hardware bus NACK faults waste 4x attempts per call in default tenacity; hardened guard terminates non-retryable failures on attempt 1 with zero backoff stall.",
        policy=PiResiliencePolicy(max_attempts=4, breaker_failure_threshold=4),
        faults=FaultInjectionProfile(),
        calls=(
            EdgeCallSpec(id="d0", label="I2C Auth NACK", timestamp_ms=100, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96, non_retryable=True),
            EdgeCallSpec(id="d1", label="HTTP 403 Reject", timestamp_ms=220, operation_kind="mqtt_sync", model_tier="Heuristic", model_ram_mb=96, non_retryable=True),
            EdgeCallSpec(id="d2", label="Local TinyVLM OK", timestamp_ms=340, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680),
        ),
    ),
    ResiliencePreset(
        id="clean_transient_parity",
        title="Clean Transient Parity",
        category="Parity Baseline",
        upstream_gap="None (baseline parity check)",
        description="One transient glitch across five cool, low-memory calls: both unmodified jd/tenacity and the guard recover with identical success outcomes.",
        policy=PiResiliencePolicy(max_attempts=3),
        faults=FaultInjectionProfile(),
        calls=(
            EdgeCallSpec(id="b0", label="CSI Frame #1", timestamp_ms=100, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96),
            EdgeCallSpec(id="b1", label="TinyVLM Glitch", timestamp_ms=260, operation_kind="ai_inference", model_tier="TinyVLM", model_ram_mb=680, transient_failures=1),
            EdgeCallSpec(id="b2", label="MQTT Ack #3", timestamp_ms=420, operation_kind="mqtt_sync", model_tier="Heuristic", model_ram_mb=96),
            EdgeCallSpec(id="b3", label="CSI Frame #4", timestamp_ms=580, operation_kind="sensor_read", model_tier="Heuristic", model_ram_mb=96),
            EdgeCallSpec(id="b4", label="MQTT Ack #5", timestamp_ms=740, operation_kind="mqtt_sync", model_tier="Heuristic", model_ram_mb=96),
        ),
    ),
)

PRESET_BY_ID: dict[str, ResiliencePreset] = {preset.id: preset for preset in PRESETS}
