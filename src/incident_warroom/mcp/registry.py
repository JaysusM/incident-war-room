"""MCP client manager orchestrating parallel VCS, optional log, and optional DB calls."""

from enum import StrEnum
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import IncidentEvent, McpServerHealth, ProposedAction


class McpServerName(StrEnum):
    """Supported external MCP server identifiers (VCS, optional logs/trackers, optional DB)."""

    GITHUB = "github"
    GITLAB = "gitlab"
    SERVER_LOGS = "server_logs"
    SENTRY = "sentry"
    LINEAR = "linear"
    DATABASE = "database"


class McpProvider(Protocol):
    """Protocol implemented by both live MCP clients and offline fault-injecting mocks."""

    @property
    def server_name(self) -> McpServerName:
        """Return the canonical MCP server identifier."""
        ...

    async def fetch_context(self, event: IncidentEvent) -> dict[str, Any]:
        """Execute read-only evidence collection for the given incident event."""
        ...

    async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a named MCP tool call after policy and Human-in-the-Loop verification."""
        ...


class AggregatedContext(BaseModel):
    """Combined read-only context gathered concurrently from all configured MCP servers."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    evidence: dict[str, dict[str, Any]] = Field(default_factory=dict)
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
    degraded_servers: list[str] = Field(default_factory=list)
    skipped_servers: list[str] = Field(default_factory=list)
    latencies_ms: dict[str, float] = Field(default_factory=dict)


class McpRegistry:
    """Manages VCS (GitHub/GitLab), optional logs/Sentry/Linear, and optional DB MCPs."""

    def __init__(self, providers: dict[McpServerName, McpProvider] | None = None) -> None:
        self._providers: dict[McpServerName, McpProvider] = dict(providers or {})

    async def gather_incident_context(self, event: IncidentEvent) -> AggregatedContext:
        """Query all configured MCP servers concurrently with graceful degradation."""
        raise NotImplementedError

    async def execute_approved_action(self, action: ProposedAction) -> dict[str, Any]:
        """Dispatch a pre-authorized, human-approved write action to its target MCP server."""
        raise NotImplementedError
