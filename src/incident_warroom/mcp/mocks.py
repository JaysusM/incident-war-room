"""Deterministic fault-injecting offline fake MCP servers for local runs, tests, and evals."""

import asyncio
from copy import deepcopy
from enum import StrEnum
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import IncidentEvent
from incident_warroom.mcp.registry import McpServerName
from incident_warroom.mcp.resilience import (
    McpMalformedPayloadError,
    McpRateLimitError,
    McpServerError,
    McpTimeoutError,
)


class FaultMode(StrEnum):
    """Injectable upstream failure scenarios for resilience testing."""

    NONE = "none"
    TIMEOUT = "timeout"
    RATE_LIMIT_429 = "rate_limit_429"
    SERVER_ERROR_500 = "server_error_500"
    MALFORMED_PAYLOAD = "malformed_payload"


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


class OfflineFakeMcpServer:
    """Offline fake MCP server returning canned fixture data or simulated upstream faults."""

    def __init__(
        self,
        server_name: McpServerName,
        fixture_data: dict[str, Any] | None = None,
        fault_rule: FaultInjectionRule | None = None,
    ) -> None:
        self.server_name = server_name
        self._fixture_data: dict[str, Any] = dict(fixture_data or {})
        self._fault_rule = fault_rule
        self._faults_triggered = 0
        self.fetch_calls: list[str] = []
        self.tool_calls: list[RecordedToolCall] = []

    async def fetch_context(self, event: IncidentEvent) -> dict[str, Any]:
        """Return deterministic fixture evidence or raise a simulated fault."""
        self.fetch_calls.append(event.event_id)
        await self._maybe_delay_and_fault()

        by_incident = self._fixture_data.get("by_incident")
        if isinstance(by_incident, dict):
            incident_map = cast(dict[str, dict[str, Any]], by_incident)
            if event.event_id in incident_map:
                return deepcopy(incident_map[event.event_id])
        return deepcopy(self._fixture_data)

    async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Simulate executing a tool call and record it for assertions."""
        await self._maybe_delay_and_fault()
        self.tool_calls.append(RecordedToolCall(tool_name=tool_name, arguments=deepcopy(arguments)))

        tool_fixtures = self._fixture_data.get("tools")
        if isinstance(tool_fixtures, dict):
            tool_map = cast(dict[str, dict[str, Any]], tool_fixtures)
            if tool_name in tool_map:
                return deepcopy(tool_map[tool_name])

        return {
            "status": "ok",
            "server": self.server_name.value,
            "tool": tool_name,
            "url": f"https://offline.local/{self.server_name.value}/pr/{len(self.tool_calls)}",
            "arguments": deepcopy(arguments),
        }

    async def _maybe_delay_and_fault(self) -> None:
        rule = self._fault_rule
        if rule is None:
            return
        if rule.delay_seconds > 0.0:
            await asyncio.sleep(rule.delay_seconds)
        if rule.mode is FaultMode.NONE:
            return
        if rule.fail_times is not None and self._faults_triggered >= rule.fail_times:
            return

        self._faults_triggered += 1
        server = self.server_name.value
        if rule.mode is FaultMode.TIMEOUT:
            raise McpTimeoutError(server, "Simulated upstream timeout.")
        if rule.mode is FaultMode.RATE_LIMIT_429:
            raise McpRateLimitError(server, "Simulated HTTP 429 rate limit.")
        if rule.mode is FaultMode.SERVER_ERROR_500:
            raise McpServerError(server, "Simulated HTTP 500 server error.")
        if rule.mode is FaultMode.MALFORMED_PAYLOAD:
            raise McpMalformedPayloadError(server, "Simulated malformed response payload.")
