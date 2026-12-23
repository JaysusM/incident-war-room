"""Deterministic fault-injecting mock MCP providers for offline tests and evals."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import IncidentEvent
from incident_warroom.mcp.registry import McpServerName


class FaultMode(StrEnum):
    """Injectable upstream failure scenarios for resilience testing."""

    NONE = "none"
    TIMEOUT = "timeout"
    RATE_LIMIT_429 = "rate_limit_429"
    SERVER_ERROR_500 = "server_error_500"
    MALFORMED_PAYLOAD = "malformed_payload"


class FaultInjectionRule(BaseModel):
    """Deterministic fault injection schedule for a mock MCP server."""

    model_config = ConfigDict(frozen=True)

    server: McpServerName
    mode: FaultMode = FaultMode.NONE
    fail_times: int | None = Field(default=None, ge=1)
    delay_seconds: float = Field(default=0.0, ge=0.0)


class MockMcpProvider:
    """Offline mock MCP server supporting fixture responses and injected faults.

    Full fixture replay, call recording, and transient/permanent fault injection
    will be implemented in Phase 2.
    """

    def __init__(
        self,
        server_name: McpServerName,
        fixture_data: dict[str, Any] | None = None,
        fault_rule: FaultInjectionRule | None = None,
    ) -> None:
        self._server_name = server_name
        self._fixture_data: dict[str, Any] = dict(fixture_data or {})
        self._fault_rule = fault_rule

    @property
    def server_name(self) -> McpServerName:
        """Return the canonical MCP server identifier."""
        return self._server_name

    async def fetch_context(self, event: IncidentEvent) -> dict[str, Any]:
        """Return deterministic fixture evidence or raise an injected fault."""
        raise NotImplementedError("Implemented in Phase 2")

    async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Simulate executing an approved MCP write tool and record the call."""
        raise NotImplementedError("Implemented in Phase 2")
