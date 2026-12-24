"""Pydantic schemas, enums, and protocols for the MCP orchestration layer."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Protocol

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import (
    IncidentEvent,
    McpServerHealth,
    McpToolDescriptor,
)


class McpServerName(StrEnum):
    """Supported external MCP server identifiers (VCS, optional logs/trackers, optional DB)."""

    GITHUB = "github"
    GITLAB = "gitlab"
    SERVER_LOGS = "server_logs"
    SENTRY = "sentry"
    LINEAR = "linear"
    DATABASE = "database"


OPTIONAL_MCP_SERVERS: Final[tuple[McpServerName, ...]] = (
    McpServerName.SERVER_LOGS,
    McpServerName.SENTRY,
    McpServerName.LINEAR,
    McpServerName.DATABASE,
)

OFFICIAL_MCP_URLS: Final[dict[McpServerName, str]] = {
    McpServerName.GITHUB: "https://api.githubcopilot.com/mcp/",
    McpServerName.GITLAB: "https://gitlab.com/api/v4/mcp",
    McpServerName.SENTRY: "https://mcp.sentry.dev/mcp",
    McpServerName.LINEAR: "https://mcp.linear.app/mcp/readonly",
}


class CutoffState(StrEnum):
    """Failure cutoff state machine states (closed -> open cooldown -> half-open probe)."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class FaultMode(StrEnum):
    """Injectable upstream failure scenarios for resilience testing."""

    NONE = "none"
    TIMEOUT = "timeout"
    RATE_LIMIT_429 = "rate_limit_429"
    SERVER_ERROR_500 = "server_error_500"
    MALFORMED_PAYLOAD = "malformed_payload"


class ResilienceConfig(BaseModel):
    """Per-server timeout, retry, and failure cutoff cooldown configuration."""

    model_config = ConfigDict(frozen=True)

    timeout_seconds: float = Field(default=5.0, gt=0.0)
    max_retries: int = Field(default=2, ge=0)
    failure_threshold: int = Field(default=3, ge=1)
    reset_timeout_seconds: float = Field(default=30.0, gt=0.0)
    base_backoff_seconds: float = Field(default=0.01, ge=0.0)


@dataclass(frozen=True, slots=True)
class McpCallResult[T]:
    """Structured outcome of a resilience-wrapped MCP server call."""

    server: str
    ok: bool
    data: T | None
    health: McpServerHealth
    error: str | None = None
    latency_ms: float = 0.0
    attempts: int = 0


class FaultInjectionRule(BaseModel):
    """Deterministic fault injection schedule for an offline fake MCP server."""

    model_config = ConfigDict(frozen=True)

    server: McpServerName
    mode: FaultMode = FaultMode.NONE
    fail_times: int | None = Field(default=None, ge=1)
    delay_seconds: float = Field(default=0.0, ge=0.0)


class RecordedToolCall(BaseModel):
    """Recorded invocation against `OfflineFakeMcpServer.execute_tool`."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class McpProvider(Protocol):
    """Protocol implemented by both live MCP clients and offline fake MCP servers."""

    @property
    def server_name(self) -> McpServerName:
        """Return the canonical MCP server identifier."""
        ...

    async def list_tools(self) -> list[McpToolDescriptor]:
        """Discover tools advertised by this MCP server via `tools/list`."""
        ...

    async def fetch_context(self, event: IncidentEvent) -> dict[str, Any]:
        """Execute read-only evidence collection for the given incident event."""
        ...

    async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a named MCP tool call after policy and Human-in-the-Loop verification."""
        ...


class DiscoveredToolset(BaseModel):
    """Verified read-only tools discovered dynamically across configured MCP servers."""

    model_config = ConfigDict(frozen=True)

    readonly_tools: list[McpToolDescriptor] = Field(default_factory=list[McpToolDescriptor])
    blocked_write_tools: list[str] = Field(default_factory=list)
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
    degraded_servers: list[str] = Field(default_factory=list)
    skipped_servers: list[str] = Field(default_factory=list)


class AggregatedContext(BaseModel):
    """Combined read-only context gathered concurrently from all configured MCP servers."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    evidence: dict[str, dict[str, Any]] = Field(default_factory=dict)
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
    degraded_servers: list[str] = Field(default_factory=list)
    skipped_servers: list[str] = Field(default_factory=list)
    latencies_ms: dict[str, float] = Field(default_factory=dict)
