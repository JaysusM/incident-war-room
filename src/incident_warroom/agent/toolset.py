"""Dynamic read-only MCP `FunctionToolset` builder and token-bounded output truncation."""

import json
import logging
import re
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic_ai import Tool
from pydantic_ai.toolsets import FunctionToolset

from incident_warroom.agent.redaction import RedactionFilter
from incident_warroom.agent.schemas import ProgressReporter
from incident_warroom.domain.errors import DomainPolicyError
from incident_warroom.domain.models import ActionRisk, McpServerHealth
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import DiscoveredToolset, McpServerName

logger = logging.getLogger(__name__)
_TOOL_NAME_SAFE_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def _normalize_tool_schema(raw_schema: dict[str, Any]) -> dict[str, Any]:
    schema = dict(raw_schema)
    if schema.get("type") != "object":
        schema["type"] = "object"
    if not isinstance(schema.get("properties"), dict):
        schema["properties"] = {}
    return schema


def _sanitize_tool_name(server: str, tool_name: str, seen: set[str]) -> str:
    base = _TOOL_NAME_SAFE_RE.sub("_", f"{server}__{tool_name}").strip("_") or "mcp_tool"
    candidate = base[:64]
    suffix = 2
    while candidate in seen:
        tag = f"_{suffix}"
        candidate = f"{base[: 64 - len(tag)]}{tag}"
        suffix += 1
    seen.add(candidate)
    return candidate


def truncate_tool_output(data: dict[str, Any], max_chars: int) -> dict[str, Any]:
    """Bound MCP tool output returned to the LLM to prevent context/TPM explosions."""
    serialized = json.dumps(data, sort_keys=True, default=str)
    if len(serialized) <= max_chars:
        return data
    return {
        "truncated": True,
        "original_chars": len(serialized),
        "preview": (
            f"{serialized[:max_chars]}... "
            "[truncated to stay within token budget; narrow your path or page size if needed]"
        ),
    }


def build_readonly_toolset(
    registry: McpRegistry,
    discovered: DiscoveredToolset,
    *,
    evidence_sink: dict[str, list[dict[str, Any]]],
    health_sink: dict[str, McpServerHealth],
    latency_sink: dict[str, float],
    on_progress: ProgressReporter | None = None,
    max_tool_output_chars: int = 6_000,
    redactor: RedactionFilter | None = None,
) -> FunctionToolset[None]:
    """Build a `pydantic-ai` `FunctionToolset` containing strictly verified READ MCP tools."""
    toolset: FunctionToolset[None] = FunctionToolset()
    seen_names: set[str] = set()
    call_counter = [0]
    active_redactor = redactor or RedactionFilter()

    for descriptor in discovered.readonly_tools:
        if registry.policy.classify_discovered_tool(descriptor) is not ActionRisk.READ:
            continue
        try:
            server_enum = McpServerName(descriptor.server.strip().lower())
        except ValueError:
            continue

        exposed_name = _sanitize_tool_name(server_enum.value, descriptor.name, seen_names)
        description = (
            descriptor.description
            or f"Read-only MCP tool '{descriptor.name}' on server '{server_enum.value}'."
        )
        json_schema = _normalize_tool_schema(descriptor.input_schema)
        tool_fn = _make_readonly_tool_caller(
            registry=registry,
            server=server_enum,
            tool_name=descriptor.name,
            evidence_sink=evidence_sink,
            health_sink=health_sink,
            latency_sink=latency_sink,
            on_progress=on_progress,
            call_counter=call_counter,
            max_tool_output_chars=max_tool_output_chars,
            redactor=active_redactor,
        )
        toolset.add_tool(
            Tool.from_schema(
                function=tool_fn,
                name=exposed_name,
                description=description,
                json_schema=json_schema,
            )
        )
    return toolset


def _make_readonly_tool_caller(
    *,
    registry: McpRegistry,
    server: McpServerName,
    tool_name: str,
    evidence_sink: dict[str, list[dict[str, Any]]],
    health_sink: dict[str, McpServerHealth],
    latency_sink: dict[str, float],
    on_progress: ProgressReporter | None = None,
    call_counter: list[int] | None = None,
    max_tool_output_chars: int = 6_000,
    redactor: RedactionFilter | None = None,
) -> Callable[..., Awaitable[dict[str, Any]]]:
    active_redactor = redactor or RedactionFilter()

    async def _invoke(**kwargs: Any) -> dict[str, Any]:
        if call_counter is not None:
            call_counter[0] += 1
            step_pct = min(85, 40 + call_counter[0] * 4)
        else:
            step_pct = 55
        if on_progress is not None:
            await on_progress(step_pct, f"Reading {server.value}: {tool_name}...")

        try:
            result = await registry.run_readonly_tool(server, tool_name, kwargs)
        except DomainPolicyError as exc:
            logger.warning("Blocked read-only MCP tool %s:%s: %s", server.value, tool_name, exc)
            return {"error": f"Blocked by server policy: {exc}"}

        health_sink[result.server] = result.health
        latency_sink[result.server] = latency_sink.get(result.server, 0.0) + result.latency_ms
        if result.ok and result.data is not None:
            evidence_sink.setdefault(result.server, []).append(
                {"tool": tool_name, "arguments": kwargs, "output": result.data}
            )
            scrubbed = active_redactor.redact_mapping(result.data)
            return truncate_tool_output(scrubbed, max_tool_output_chars)
        return {
            "error": result.error or f"MCP tool '{server.value}:{tool_name}' failed.",
            "health": result.health.value,
        }

    return _invoke
