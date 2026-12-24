"""Live MCP SDK v2 client adapter implementing `McpProvider` over Streamable HTTP."""

import json
from typing import Any, cast

import httpx2
import mcp
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, TextContent, Tool

from incident_warroom.domain.models import ActionRisk, IncidentEvent, McpToolDescriptor
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.errors import (
    McpClientError,
    McpMalformedPayloadError,
    McpRateLimitError,
    McpServerError,
    McpTimeoutError,
    McpToolDiscoveryError,
    McpUpstreamError,
)
from incident_warroom.mcp.registry import McpServerName


class LiveMcpClient:
    """Live `mcp` v2 SDK client wrapper instantiated only when `WARROOM_MODE=live`."""

    def __init__(
        self,
        *,
        server_name: McpServerName,
        url: str,
        bearer_token: str | None = None,
        context_tool_name: str | None = None,
        read_timeout_seconds: float = 5.0,
        policy: AccessPolicy | None = None,
    ) -> None:
        self.server_name = server_name
        self.url = url
        self._bearer_token = bearer_token
        self._context_tool_name = context_tool_name
        self._read_timeout_seconds = read_timeout_seconds
        self._policy = policy or AccessPolicy(authorized_approvers=frozenset())

    def _headers(self) -> dict[str, str]:
        if self._bearer_token:
            return {"Authorization": f"Bearer {self._bearer_token}"}
        return {}

    async def list_tools(self) -> list[McpToolDescriptor]:
        """Discover advertised tools and annotations from the remote MCP server."""
        try:
            async with (
                httpx2.AsyncClient(headers=self._headers()) as http_client,
                streamable_http_client(self.url, http_client=http_client) as (
                    read_stream,
                    write_stream,
                ),
                mcp.ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=self._read_timeout_seconds,
                ) as session,
            ):
                await session.initialize()
                listed = await session.list_tools()
        except mcp.RequestTimeoutError as exc:
            raise McpTimeoutError(self.server_name.value, str(exc)) from exc
        except mcp.ConnectionClosedError as exc:
            raise McpServerError(self.server_name.value, str(exc), status_code=503) from exc
        except mcp.MCPError as exc:
            raise self._classify_mcp_error(exc) from exc
        except McpUpstreamError:
            raise
        except Exception as exc:
            raise self._classify_generic_error(exc) from exc

        return [self.normalize_tool_descriptor(tool) for tool in listed.tools]

    async def fetch_context(self, event: IncidentEvent) -> dict[str, Any]:
        """Invoke the configured or first discovered read-only tool for `event`."""
        tool_name = self._context_tool_name
        if tool_name is None:
            discovered = await self.list_tools()
            readonly = [
                tool
                for tool in discovered
                if self._policy.classify_discovered_tool(tool) is ActionRisk.READ
            ]
            if not readonly:
                raise McpToolDiscoveryError(
                    self.server_name.value,
                    f"No read-only tools discovered on MCP server '{self.server_name.value}'.",
                )
            tool_name = readonly[0].name

        arguments: dict[str, Any] = {
            "incident_id": event.event_id,
            "service": event.service,
            "query": event.title,
        }
        if event.repository:
            arguments["repository"] = event.repository
        return await self.execute_tool(tool_name, arguments)

    async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a tool call against the remote MCP server via Streamable HTTP."""
        try:
            async with (
                httpx2.AsyncClient(headers=self._headers()) as http_client,
                streamable_http_client(self.url, http_client=http_client) as (
                    read_stream,
                    write_stream,
                ),
                mcp.ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=self._read_timeout_seconds,
                ) as session,
            ):
                await session.initialize()
                raw_result = await session.call_tool(
                    tool_name,
                    arguments,
                    read_timeout_seconds=self._read_timeout_seconds,
                )
        except mcp.RequestTimeoutError as exc:
            raise McpTimeoutError(self.server_name.value, str(exc)) from exc
        except mcp.ConnectionClosedError as exc:
            raise McpServerError(self.server_name.value, str(exc), status_code=503) from exc
        except mcp.MCPError as exc:
            raise self._classify_mcp_error(exc) from exc
        except McpUpstreamError:
            raise
        except Exception as exc:
            raise self._classify_generic_error(exc) from exc

        return self.normalize_tool_result(raw_result)

    def normalize_tool_descriptor(self, tool: Tool) -> McpToolDescriptor:
        """Convert an MCP v2 `Tool` into a domain `McpToolDescriptor`."""
        annotations = tool.annotations
        return McpToolDescriptor(
            server=self.server_name.value,
            name=tool.name,
            description=tool.description or "",
            input_schema=dict(tool.input_schema),
            read_only_hint=None if annotations is None else annotations.read_only_hint,
            destructive_hint=None if annotations is None else annotations.destructive_hint,
        )

    def normalize_tool_result(self, raw_result: Any) -> dict[str, Any]:
        """Convert an MCP v2 `CallToolResult` into a plain dictionary."""
        if not isinstance(raw_result, CallToolResult):
            raise McpMalformedPayloadError(
                self.server_name.value,
                f"Unexpected MCP result type: {type(raw_result).__name__}",
            )
        if raw_result.is_error:
            message = self._extract_text(raw_result) or "Remote MCP tool returned is_error=True."
            raise McpServerError(self.server_name.value, message)

        if raw_result.structured_content is not None:
            return dict(raw_result.structured_content)

        text = self._extract_text(raw_result)
        if not text:
            return {}
        try:
            parsed: Any = json.loads(text)
        except json.JSONDecodeError:
            return {"text": text}
        if isinstance(parsed, dict):
            typed_map = cast(dict[object, Any], parsed)
            return {str(key): value for key, value in typed_map.items()}
        return {"items": parsed}

    @staticmethod
    def _extract_text(result: CallToolResult) -> str:
        parts = [block.text for block in result.content if isinstance(block, TextContent)]
        return "\n".join(parts).strip()

    def _classify_mcp_error(self, exc: mcp.MCPError) -> McpUpstreamError:
        message = str(exc)
        if "429" in message:
            return McpRateLimitError(self.server_name.value, message)
        if any(code in message for code in ("500", "502", "503", "504")):
            return McpServerError(self.server_name.value, message)
        return McpClientError(self.server_name.value, message)

    def _classify_generic_error(self, exc: Exception) -> McpUpstreamError:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 429:
            return McpRateLimitError(self.server_name.value, str(exc))
        if isinstance(status_code, int) and status_code >= 500:
            return McpServerError(self.server_name.value, str(exc), status_code=status_code)
        if isinstance(status_code, int) and 400 <= status_code < 500:
            return McpClientError(self.server_name.value, str(exc), status_code=status_code)
        return McpServerError(self.server_name.value, str(exc))
