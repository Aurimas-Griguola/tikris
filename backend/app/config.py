"""Application settings loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

_EPHEMERAL_SESSION_SECRET = secrets.token_urlsafe(32)


class Settings(BaseSettings):
    """Runtime configuration for Tikris."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Tikris"
    app_version: str = "0.1.0"
    env: Literal["development", "production", "test"] = Field(
        default="development",
        alias="TIKRIS_ENV",
    )
    database_url: str = Field(
        default="sqlite+aiosqlite:///./data/tikris.db",
        alias="TIKRIS_DATABASE_URL",
    )

    # Optional LLM provider credentials (auto selects Gemini -> OpenAI -> offline heuristic)
    llm_provider: Literal["auto", "gemini", "openai", "offline"] = Field(
        default="auto",
        alias="TIKRIS_LLM_PROVIDER",
    )
    gemini_api_key: SecretStr | None = Field(default=None, alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-4-hydrogen", alias="GEMINI_MODEL")
    gemini_fallback_model: str = Field(
        default="gemini-3.5-flash-lite",
        alias="GEMINI_FALLBACK_MODEL",
    )
    gemini_thinking_level: Literal["low", "medium", "high", "xhigh"] = Field(
        default="low",
        alias="GEMINI_THINKING_LEVEL",
    )
    openai_api_key: SecretStr | None = Field(default=None, alias="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")

    # Security, SSRF & Rate Limiting
    require_domain_verification: bool = Field(
        default=True,
        alias="TIKRIS_REQUIRE_DOMAIN_VERIFICATION",
    )
    allow_local_targets_in_dev: bool = Field(
        default=False,
        alias="TIKRIS_ALLOW_LOCAL_TARGETS_IN_DEV",
    )
    max_concurrent_probes: int = Field(
        default=5,
        ge=1,
        le=10,
        alias="TIKRIS_MAX_CONCURRENT_PROBES",
    )
    probe_timeout_seconds: float = Field(
        default=15.0,
        ge=2.0,
        le=60.0,
        alias="TIKRIS_PROBE_TIMEOUT_SECONDS",
    )
    scan_timeout_seconds: float = Field(
        default=180.0,
        ge=30.0,
        le=300.0,
        alias="TIKRIS_SCAN_TIMEOUT_SECONDS",
    )
    max_response_bytes: int = Field(default=32_768, ge=1024, le=131_072)
    max_daily_scans_per_domain: int = Field(
        default=10,
        ge=1,
        le=100,
        alias="TIKRIS_MAX_DAILY_SCANS_PER_DOMAIN",
    )
    max_requests_per_ip_per_hour: int = Field(
        default=30,
        ge=5,
        le=500,
        alias="TIKRIS_MAX_REQUESTS_PER_IP_PER_HOUR",
    )
    max_pdf_requests_per_ip_per_hour: int = Field(
        default=20,
        ge=3,
        le=200,
        alias="TIKRIS_MAX_PDF_REQUESTS_PER_IP_PER_HOUR",
    )
    max_active_scans_global: int = Field(
        default=6,
        ge=1,
        le=50,
        alias="TIKRIS_MAX_ACTIVE_SCANS_GLOBAL",
    )
    max_active_scans_per_ip: int = Field(
        default=2,
        ge=1,
        le=10,
        alias="TIKRIS_MAX_ACTIVE_SCANS_PER_IP",
    )
    gemini_rpm_limit: int = Field(
        default=12,
        ge=2,
        le=300,
        alias="TIKRIS_GEMINI_RPM_LIMIT",
    )
    trust_proxy_headers: bool = Field(
        default=False,
        alias="TIKRIS_TRUST_PROXY_HEADERS",
    )
    session_secret: SecretStr = Field(
        default_factory=lambda: SecretStr(_EPHEMERAL_SESSION_SECRET),
        alias="TIKRIS_SESSION_SECRET",
    )
    verification_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    public_base_url: str = Field(
        default="http://localhost:8000",
        alias="TIKRIS_PUBLIC_BASE_URL",
    )

    def resolved_llm_provider(self) -> Literal["gemini", "openai", "offline"]:
        """Resolve which judge/sandbox provider is active given configured keys."""
        if self.llm_provider == "offline":
            return "offline"
        if self.llm_provider == "gemini":
            has_gemini = bool(self.gemini_api_key and self.gemini_api_key.get_secret_value())
            return "gemini" if has_gemini else "offline"
        if self.llm_provider == "openai":
            has_openai = bool(self.openai_api_key and self.openai_api_key.get_secret_value())
            return "openai" if has_openai else "offline"
        # auto
        if self.gemini_api_key and self.gemini_api_key.get_secret_value():
            return "gemini"
        if self.openai_api_key and self.openai_api_key.get_secret_value():
            return "openai"
        return "offline"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
