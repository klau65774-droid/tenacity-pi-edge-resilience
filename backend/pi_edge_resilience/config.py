"""Typed configuration for Raspberry Pi 4B (4 GB RAM) embedded AI resilience runtime."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PiResilienceSettings(BaseSettings):
    """Runtime defaults tuned for Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)."""

    model_config = SettingsConfigDict(
        env_prefix="PI_RES_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    total_ram_mb: Annotated[int, Field(ge=1024, le=16384)] = 4096
    os_reserve_mb: Annotated[int, Field(ge=256, le=4096)] = 1024
    max_ai_ram_mb: Annotated[int, Field(ge=256, le=3072)] = 2560
    thermal_warn_c: Annotated[float, Field(ge=45.0, le=75.0)] = 75.0
    thermal_critical_c: Annotated[float, Field(ge=50.0, le=80.0)] = 80.0
    max_attempts: Annotated[int, Field(ge=1, le=8)] = 4
    base_backoff_ms: Annotated[int, Field(ge=10, le=5000)] = 120
    max_backoff_ms: Annotated[int, Field(ge=50, le=30000)] = 1600
    breaker_failure_threshold: Annotated[int, Field(ge=2, le=20)] = 3
    breaker_reset_ms: Annotated[int, Field(ge=100, le=60000)] = 1500
    retry_budget_ratio: Annotated[float, Field(ge=0.05, le=0.20)] = 0.20
    sqlite_busy_timeout_ms: Annotated[int, Field(ge=250, le=30000)] = 5000
    max_request_bytes: Annotated[int, Field(ge=4096, le=2097152)] = 262144
    replay_ttl_seconds: Annotated[int, Field(ge=10, le=86400)] = 600
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4173,http://localhost:4173"
    sealed_dir: str = ""

    @field_validator("cors_origins")
    @classmethod
    def _clean_cors(cls, value: str) -> str:
        parts = [item.strip() for item in value.split(",") if item.strip()]
        return ",".join(parts)

    @model_validator(mode="after")
    def _validate_hardware_bounds(self) -> PiResilienceSettings:
        usable_mb = self.total_ram_mb - self.os_reserve_mb
        if usable_mb < 256:
            raise ValueError("total_ram_mb - os_reserve_mb must leave at least 256 MB usable RAM")
        if self.max_ai_ram_mb > usable_mb:
            self.max_ai_ram_mb = usable_mb
        if self.thermal_warn_c >= self.thermal_critical_c:
            raise ValueError("thermal_warn_c must be strictly less than thermal_critical_c")
        if self.max_backoff_ms < self.base_backoff_ms:
            raise ValueError("max_backoff_ms must be >= base_backoff_ms")
        return self

    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> PiResilienceSettings:
    """Return cached runtime settings."""
    return PiResilienceSettings()


def clear_settings_cache() -> None:
    """Reset settings cache (used by tests)."""
    get_settings.cache_clear()
