"""Deterministic fault-injecting offline fake MCP servers for local runs, tests, and evals."""

import asyncio
from copy import deepcopy
from enum import StrEnum
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import IncidentEvent, McpToolDescriptor
from incident_warroom.mcp.errors import (
    McpMalformedPayloadError,
    McpRateLimitError,
    McpServerError,
    McpTimeoutError,
)
from incident_warroom.mcp.registry import McpServerName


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


def _default_tools_for(server: McpServerName) -> list[McpToolDescriptor]:
    """Return realistic default advertised tools (read-only + write) for offline simulation."""
    s = server.value
    if server is McpServerName.GITHUB:
        return [
            McpToolDescriptor(server=s, name="get_file_contents", read_only_hint=True),
            McpToolDescriptor(server=s, name="search_code", read_only_hint=True),
            McpToolDescriptor(server=s, name="list_commits", read_only_hint=True),
            McpToolDescriptor(server=s, name="create_pull_request", read_only_hint=False),
            McpToolDescriptor(
                server=s, name="delete_branch", read_only_hint=False, destructive_hint=True
            ),
        ]
    if server is McpServerName.GITLAB:
        return [
            McpToolDescriptor(server=s, name="get_file_contents", read_only_hint=True),
            McpToolDescriptor(server=s, name="list_recent_mrs", read_only_hint=True),
            McpToolDescriptor(server=s, name="create_merge_request", read_only_hint=False),
        ]
    if server is McpServerName.DATABASE:
        return [
            McpToolDescriptor(server=s, name="describe_schema", read_only_hint=True),
            McpToolDescriptor(server=s, name="run_readonly_query", read_only_hint=True),
            McpToolDescriptor(
                server=s, name="execute_sql", read_only_hint=False, destructive_hint=True
            ),
        ]
    if server is McpServerName.SERVER_LOGS:
        return [
            McpToolDescriptor(server=s, name="query_logs", read_only_hint=True),
            McpToolDescriptor(
                server=s, name="purge_logs", read_only_hint=False, destructive_hint=True
            ),
        ]
    if server is McpServerName.SENTRY:
        return [
            McpToolDescriptor(server=s, name="list_issues", read_only_hint=True),
            McpToolDescriptor(server=s, name="get_issue_events", read_only_hint=True),
            McpToolDescriptor(server=s, name="resolve_issue", read_only_hint=False),
        ]
    return [
        McpToolDescriptor(server=s, name="search_issues", read_only_hint=True),
        McpToolDescriptor(server=s, name="create_issue", read_only_hint=False),
    ]


class OfflineFakeMcpServer:
    """Offline fake MCP server returning canned fixture data or simulated upstream faults."""

    def __init__(
        self,
        server_name: McpServerName,
        fixture_data: dict[str, Any] | None = None,
        fault_rule: FaultInjectionRule | None = None,
        *,
        tools: list[McpToolDescriptor] | None = None,
    ) -> None:
        self.server_name = server_name
        self._fixture_data: dict[str, Any] = dict(fixture_data or {})
        self._fault_rule = fault_rule
        self._tools: list[McpToolDescriptor] = (
            _default_tools_for(server_name) if tools is None else list(tools)
        )
        self._faults_triggered = 0
        self.fetch_calls: list[str] = []
        self.tool_calls: list[RecordedToolCall] = []

    async def list_tools(self) -> list[McpToolDescriptor]:
        """Return advertised MCP tools or raise a simulated fault."""
        await self._maybe_delay_and_fault()
        return list(self._tools)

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
