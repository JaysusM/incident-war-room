"""Application settings loaded from environment variables and `.env`."""

import os
from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class RuntimeMode(StrEnum):
    """Execution mode controlling live vs. deterministic offline providers."""

    OFFLINE = "offline"
    LIVE = "live"


class ChatAdapterKind(StrEnum):
    """Single active ChatOps channel adapter allowed per deployment."""

    NONE = "none"
    TELEGRAM = "telegram"
    DISCORD = "discord"
    WEBHOOK = "webhook"


class Settings(BaseSettings):
    """Typed runtime configuration for `incident-warroom`.

    Live credentials and optional MCP servers (server logs, Sentry, Linear,
    read-only database) are optional so the entire system runs and tests
    deterministically offline with zero external secrets.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    warroom_mode: RuntimeMode = RuntimeMode.OFFLINE
    log_level: str = "INFO"

    # API server
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_auth_token: SecretStr | None = None
    allow_unsigned_webhooks: bool = False
    webhooks_async_default: bool = False

    # Persistence & approval lifecycle
    database_path: Path = Path("./data/incident_warroom.db")
    action_ttl_seconds: float = Field(default=86_400.0, ge=0.0)

    # Server-side Human-in-the-Loop RBAC allowlist (comma-separated actor IDs)
    authorized_approvers: str = Field(default="")

    # LLM configuration (token pricing is computed automatically via genai-prices)
    llm_model: str = "test"
    llm_fallback_models: str = ""
    llm_max_tool_requests: int = Field(default=20, ge=1)
    llm_max_input_tokens: int = Field(default=250_000, ge=1000)
    llm_max_tool_output_chars: int = Field(default=6_000, ge=500)
    llm_max_retries: int = Field(default=2, ge=0)
    llm_request_timeout_seconds: float = Field(default=45.0, gt=0.0)
    llm_investigation_timeout_seconds: float = Field(default=120.0, gt=0.0)
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    gemini_api_key: SecretStr | None = None
    google_api_key: SecretStr | None = None
    google_cloud_project: str | None = None
    google_cloud_location: str | None = None
    google_application_credentials: str | None = None
    openrouter_api_key: SecretStr | None = None
    deepseek_api_key: SecretStr | None = None

    # Webhook signature secrets
    github_webhook_secret: SecretStr | None = None
    sentry_webhook_secret: SecretStr | None = None
    chat_webhook_secret: SecretStr | None = None

    # External MCP credentials & endpoints (HTTP URL or local stdio command; optional when unset)
    github_token: SecretStr | None = None
    github_mcp_url: str | None = None
    github_mcp_command: str | None = None
    github_mcp_toolsets: str | None = "repos,pull_requests"
    gitlab_token: SecretStr | None = None
    gitlab_mcp_url: str | None = None
    gitlab_mcp_command: str | None = None
    server_logs_mcp_url: str | None = None
    server_logs_mcp_command: str | None = None
    sentry_auth_token: SecretStr | None = None
    sentry_org: str | None = None
    sentry_mcp_url: str | None = None
    sentry_mcp_command: str | None = None
    linear_api_key: SecretStr | None = None
    linear_mcp_url: str | None = None
    linear_mcp_command: str | None = None
    database_mcp_url: str | None = None
    database_mcp_command: str | None = None

    # Optional repository graph pre-check (reads repo-graph.json from the named repo via VCS MCP)
    repo_graph_enabled: bool = True
    repo_graph_path: str = "repo-graph.json"
    repo_graph_cache_ttl_seconds: float = Field(default=300.0, ge=0.0)
    repo_graph_max_prompt_chars: int = Field(default=4_000, ge=500)

    # MCP resilience defaults (timeouts, retries, and failure cutoff cooldown)
    mcp_timeout_seconds: float = 15.0
    mcp_max_retries: int = 2
    mcp_cutoff_failure_threshold: int = 3
    mcp_cutoff_reset_seconds: float = 30.0

    # ChatOps adapter (only one active channel is allowed at a time)
    chat_adapter: ChatAdapterKind | None = None
    discord_bot_token: SecretStr | None = None
    discord_channel_id: int | None = None
    telegram_bot_token: SecretStr | None = None
    telegram_chat_id: int | None = None
    webhook_adapter_outbound_url: str | None = None

    @field_validator("chat_adapter", mode="before")
    @classmethod
    def _normalize_chat_adapter(cls, value: object) -> object:
        """Normalize `CHAT_ADAPTER` case and treat blank values as `None`."""
        if isinstance(value, str):
            cleaned = value.strip().lower()
            return cleaned or None
        return value

    @field_validator(
        "discord_channel_id",
        "telegram_chat_id",
        "github_mcp_toolsets",
        "google_cloud_project",
        "google_cloud_location",
        "google_application_credentials",
        "api_auth_token",
        "github_webhook_secret",
        "sentry_webhook_secret",
        "chat_webhook_secret",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: object) -> object:
        """Treat blank `.env` values (e.g. `DISCORD_CHANNEL_ID=`) as `None`."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def approver_allowlist(self) -> frozenset[str]:
        """Parse comma-separated `AUTHORIZED_APPROVERS` into a normalized set."""
        return frozenset(
            actor.strip() for actor in self.authorized_approvers.split(",") if actor.strip()
        )

    @property
    def fallback_model_list(self) -> list[str]:
        """Parse comma-separated `LLM_FALLBACK_MODELS` into an ordered list."""
        return [m.strip() for m in self.llm_fallback_models.split(",") if m.strip()]

    def apply_llm_api_keys(self) -> None:
        """Bridge `.env`-loaded LLM keys into process environment for `pydantic-ai` providers.

        Uses `os.environ.setdefault` so explicitly exported shell environment variables
        always take precedence.
        """
        if self.openai_api_key is not None:
            key = self.openai_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("OPENAI_API_KEY", key)
        if self.anthropic_api_key is not None:
            key = self.anthropic_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("ANTHROPIC_API_KEY", key)
        if self.google_api_key is not None:
            key = self.google_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("GOOGLE_API_KEY", key)
        if self.gemini_api_key is not None:
            key = self.gemini_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("GEMINI_API_KEY", key)
                os.environ.setdefault("GOOGLE_API_KEY", key)
        if self.google_cloud_project and self.google_cloud_project.strip():
            os.environ.setdefault("GOOGLE_CLOUD_PROJECT", self.google_cloud_project.strip())
        if self.google_cloud_location and self.google_cloud_location.strip():
            os.environ.setdefault("GOOGLE_CLOUD_LOCATION", self.google_cloud_location.strip())
        if self.google_application_credentials and self.google_application_credentials.strip():
            creds_path = Path(self.google_application_credentials.strip())
            if not creds_path.exists():
                container_candidate = Path("/app/.credentials") / creds_path.name
                if container_candidate.exists():
                    os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = str(container_candidate)
                else:
                    os.environ.setdefault("GOOGLE_APPLICATION_CREDENTIALS", str(creds_path))
            else:
                os.environ.setdefault("GOOGLE_APPLICATION_CREDENTIALS", str(creds_path))
        if self.openrouter_api_key is not None:
            key = self.openrouter_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("OPENROUTER_API_KEY", key)
        if self.deepseek_api_key is not None:
            key = self.deepseek_api_key.get_secret_value().strip()
            if key:
                os.environ.setdefault("DEEPSEEK_API_KEY", key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached `Settings` instance."""
    return Settings()
