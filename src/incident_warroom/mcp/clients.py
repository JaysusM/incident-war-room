"""Live MCP SDK v2 client adapters implementing `McpProvider` over HTTP or stdio."""

import contextvars
import json
import os
import shlex
from abc import ABC, abstractmethod
from collections.abc import AsyncGenerator, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from typing import Any, cast

import httpx2
import mcp
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, EmbeddedResource, TextContent, TextResourceContents, Tool

from incident_warroom.domain.models import ActionRisk, IncidentEvent, McpToolDescriptor
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.errors import (
    McpClientError,
    McpMalformedPayloadError,
    McpRateLimitError,
    McpServerError,
    McpTimeoutError,
    McpToolDiscoveryError,
    McpToolError,
    McpUpstreamError,
)
from incident_warroom.mcp.schemas import McpServerName


class BaseMcpClient(ABC):
    """Shared MCP SDK v2 session, normalization, and error-classification base class."""

    def __init__(
        self,
        *,
        server_name: McpServerName,
        context_tool_name: str | None = None,
        read_timeout_seconds: float = 5.0,
        policy: AccessPolicy | None = None,
    ) -> None:
        self.server_name = server_name
        self._context_tool_name = context_tool_name
        self._read_timeout_seconds = read_timeout_seconds
        self._policy = policy or AccessPolicy(authorized_approvers=frozenset())

    @abstractmethod
    def _open_session(self) -> AbstractAsyncContextManager[mcp.ClientSession]:
        """Open and initialize an MCP `ClientSession` over the concrete transport."""

    @asynccontextmanager
    async def session_scope(self) -> AsyncGenerator[None]:
        """Optional task-bound scope allowing implementations to reuse an active session."""
        yield

    async def close(self) -> None:
        """Close any long-lived client transport resources cleanly."""
        return None

    async def list_tools(self) -> list[McpToolDescriptor]:
        """Discover advertised tools and annotations from the MCP server."""
        try:
            async with self._open_session() as session:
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
        """Execute a tool call against the MCP server."""
        try:
            async with self._open_session() as session:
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
            raise self._classify_tool_error(message)

        if raw_result.structured_content is not None:
            return dict(raw_result.structured_content)

        text = self._extract_text(raw_result)
        resources = self._extract_text_resources(raw_result)
        if resources:
            if len(resources) == 1:
                payload: dict[str, Any] = dict(resources[0])
                if text:
                    payload["summary"] = text
                return payload
            payload = {"resources": resources}
            if text:
                payload["summary"] = text
            return payload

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

    @staticmethod
    def _extract_text_resources(result: CallToolResult) -> list[dict[str, Any]]:
        extracted: list[dict[str, Any]] = []
        for block in result.content:
            if isinstance(block, EmbeddedResource) and isinstance(
                block.resource, TextResourceContents
            ):
                extracted.append(
                    {
                        "uri": str(block.resource.uri),
                        "mime_type": block.resource.mime_type,
                        "content": block.resource.text,
                    }
                )
        return extracted

    def _classify_tool_error(self, message: str) -> McpUpstreamError:
        """Classify a `CallToolResult(is_error=True)` payload into transient vs. tool error."""
        lowered = message.lower()
        if "429" in lowered or "rate limit" in lowered or "too many requests" in lowered:
            return McpRateLimitError(self.server_name.value, message)
        if any(
            marker in lowered
            for marker in (
                "500",
                "502",
                "503",
                "504",
                "internal server error",
                "bad gateway",
                "service unavailable",
                "gateway timeout",
            )
        ):
            return McpServerError(self.server_name.value, message)
        return McpToolError(self.server_name.value, message)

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


class LiveMcpClient(BaseMcpClient):
    """Live `mcp` v2 SDK client wrapper over Streamable HTTP (`WARROOM_MODE=live`)."""

    def __init__(
        self,
        *,
        server_name: McpServerName,
        url: str,
        bearer_token: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        context_tool_name: str | None = None,
        read_timeout_seconds: float = 5.0,
        policy: AccessPolicy | None = None,
    ) -> None:
        super().__init__(
            server_name=server_name,
            context_tool_name=context_tool_name,
            read_timeout_seconds=read_timeout_seconds,
            policy=policy,
        )
        self.url = url
        self._bearer_token = bearer_token
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self._http_client: httpx2.AsyncClient | None = None

    def _headers(self) -> dict[str, str]:
        headers = dict(self.extra_headers)
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    def _get_http_client(self) -> httpx2.AsyncClient:
        """Return a lazily initialized, reusable `httpx2.AsyncClient` for HTTP pooling."""
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx2.AsyncClient(headers=self._headers())
        return self._http_client

    async def close(self) -> None:
        """Close the shared `httpx2.AsyncClient` connection pool cleanly."""
        if self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()
        self._http_client = None

    @asynccontextmanager
    async def _open_session(self) -> AsyncGenerator[mcp.ClientSession]:
        http_client = self._get_http_client()
        async with (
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
            yield session


class StdioMcpClient(BaseMcpClient):
    """Live `mcp` v2 SDK client wrapper over local `stdio` subprocess transport."""

    def __init__(
        self,
        *,
        server_name: McpServerName,
        command: str,
        args: list[str] | None = None,
        env: Mapping[str, str] | None = None,
        context_tool_name: str | None = None,
        read_timeout_seconds: float = 10.0,
        policy: AccessPolicy | None = None,
    ) -> None:
        super().__init__(
            server_name=server_name,
            context_tool_name=context_tool_name,
            read_timeout_seconds=read_timeout_seconds,
            policy=policy,
        )
        self.command = command
        self.args = list(args or [])
        self._extra_env = dict(env or {})
        self._scoped_state: contextvars.ContextVar[list[Any] | None] = contextvars.ContextVar(
            f"warroom_stdio_scope_{id(self)}",
            default=None,
        )

    @classmethod
    def from_command_line(
        cls,
        *,
        server_name: McpServerName,
        command_line: str,
        env: Mapping[str, str] | None = None,
        read_timeout_seconds: float = 10.0,
        policy: AccessPolicy | None = None,
    ) -> "StdioMcpClient":
        """Parse a shell-style command string (e.g. `npx -y @org/mcp`) into a client."""
        tokens = shlex.split(command_line)
        if not tokens:
            raise ValueError(f"Empty MCP stdio command for server '{server_name.value}'.")
        return cls(
            server_name=server_name,
            command=tokens[0],
            args=tokens[1:],
            env=env,
            read_timeout_seconds=read_timeout_seconds,
            policy=policy,
        )

    def build_server_params(self) -> StdioServerParameters:
        """Build `StdioServerParameters` preserving current PATH/HOME plus extra env vars."""
        merged_env = {**os.environ, **self._extra_env} if self._extra_env else None
        return StdioServerParameters(
            command=self.command,
            args=self.args,
            env=merged_env,
        )

    @asynccontextmanager
    async def session_scope(self) -> AsyncGenerator[None]:
        """Reuse one initialized stdio subprocess across calls within the same task."""
        if self._scoped_state.get() is not None:
            yield
            return
        slot: list[Any] = [None, None]
        token = self._scoped_state.set(slot)
        try:
            yield
        finally:
            self._scoped_state.reset(token)
            stack: AsyncExitStack | None = slot[0]
            slot[0] = None
            slot[1] = None
            if stack is not None:
                await stack.aclose()

    @asynccontextmanager
    async def _open_session(self) -> AsyncGenerator[mcp.ClientSession]:
        slot = self._scoped_state.get()
        if slot is None:
            params = self.build_server_params()
            async with (
                stdio_client(params) as (read_stream, write_stream),
                mcp.ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=self._read_timeout_seconds,
                ) as session,
            ):
                await session.initialize()
                yield session
            return

        if slot[1] is None:
            stack = AsyncExitStack()
            try:
                params = self.build_server_params()
                read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
                session = await stack.enter_async_context(
                    mcp.ClientSession(
                        read_stream,
                        write_stream,
                        read_timeout_seconds=self._read_timeout_seconds,
                    )
                )
                await session.initialize()
            except BaseException:
                await stack.aclose()
                raise
            slot[0] = stack
            slot[1] = session

        scoped_session = cast(mcp.ClientSession, slot[1])
        try:
            yield scoped_session
        except Exception:
            broken_stack: AsyncExitStack | None = slot[0]
            slot[0] = None
            slot[1] = None
            if broken_stack is not None:
                await broken_stack.aclose()
            raise
