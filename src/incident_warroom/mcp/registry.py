"""MCP client manager orchestrating dynamic tool discovery, parallel reads, and write guards."""

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from enum import StrEnum
from typing import Any, Final, Protocol

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.errors import ActionNotPermittedError
from incident_warroom.domain.guards import validate_readonly_sql
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    IncidentEvent,
    McpServerHealth,
    McpToolDescriptor,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.errors import McpServerError, McpToolDiscoveryError
from incident_warroom.mcp.resilience import (
    FailureCutoff,
    McpCallResult,
    ResilienceConfig,
    execute_with_resilience,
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


class McpRegistry:
    """Manages VCS (GitHub/GitLab), optional logs/Sentry/Linear, and optional DB MCPs."""

    def __init__(
        self,
        providers: Mapping[McpServerName, McpProvider] | None = None,
        *,
        policy: AccessPolicy | None = None,
        resilience_config: ResilienceConfig | None = None,
        server_configs: Mapping[McpServerName, ResilienceConfig] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._providers: dict[McpServerName, McpProvider] = dict(providers or {})
        self.policy = policy or AccessPolicy(authorized_approvers=frozenset())
        self._default_config = resilience_config or ResilienceConfig()
        self._server_configs: dict[McpServerName, ResilienceConfig] = dict(server_configs or {})
        self._sleep = sleep
        self._discovered_servers: set[McpServerName] = set()
        self._discovered_tools: dict[tuple[McpServerName, str], McpToolDescriptor] = {}
        self.cutoffs: dict[McpServerName, FailureCutoff] = {
            name: FailureCutoff(
                name.value,
                self._config_for(name),
                clock=clock,
            )
            for name in self._providers
        }

    def _config_for(self, server: McpServerName) -> ResilienceConfig:
        return self._server_configs.get(server, self._default_config)

    async def discover_readonly_tools(self, *, require_tools: bool = True) -> DiscoveredToolset:
        """Discover tools concurrently via `list_tools()` and expose only verified READ tools.

        Raises `McpToolDiscoveryError` when `require_tools=True` and no usable
        read-only tools are discovered across configured servers.
        """
        skipped_servers = [
            server.value for server in OPTIONAL_MCP_SERVERS if server not in self._providers
        ]
        if not self._providers:
            if require_tools:
                raise McpToolDiscoveryError(
                    "registry",
                    "No MCP servers are configured; cannot discover read-only tools.",
                )
            return DiscoveredToolset(skipped_servers=skipped_servers)

        async def _list_one(
            name: McpServerName,
            provider: McpProvider,
        ) -> McpCallResult[list[McpToolDescriptor]]:
            return await execute_with_resilience(
                name.value,
                provider.list_tools,
                config=self._config_for(name),
                cutoff=self.cutoffs[name],
                sleep=self._sleep,
            )

        results = await asyncio.gather(
            *(_list_one(name, provider) for name, provider in self._providers.items())
        )

        readonly_tools: list[McpToolDescriptor] = []
        blocked_write_tools: list[str] = []
        server_health: dict[str, McpServerHealth] = {}
        degraded_servers: list[str] = []

        for name, result in zip(self._providers.keys(), results, strict=True):
            server_health[result.server] = result.health
            if result.health is not McpServerHealth.HEALTHY:
                degraded_servers.append(result.server)
            if not result.ok or result.data is None:
                continue

            self._discovered_servers.add(name)
            for key in [k for k in self._discovered_tools if k[0] is name]:
                del self._discovered_tools[key]

            for descriptor in result.data:
                normalized_key = (name, descriptor.name.strip().lower())
                self._discovered_tools[normalized_key] = descriptor
                if self.policy.classify_discovered_tool(descriptor) is ActionRisk.READ:
                    readonly_tools.append(descriptor)
                else:
                    blocked_write_tools.append(f"{name.value}:{descriptor.name}")

        if require_tools and not readonly_tools:
            raise McpToolDiscoveryError(
                "registry",
                (
                    "No usable read-only MCP tools were discovered across configured servers "
                    f"(degraded={degraded_servers}, blocked_writes={blocked_write_tools})."
                ),
            )

        return DiscoveredToolset(
            readonly_tools=readonly_tools,
            blocked_write_tools=blocked_write_tools,
            server_health=server_health,
            degraded_servers=degraded_servers,
            skipped_servers=skipped_servers,
        )

    async def gather_incident_context(self, event: IncidentEvent) -> AggregatedContext:
        """Query all configured MCP servers concurrently with graceful degradation."""
        skipped_servers = [
            server.value for server in OPTIONAL_MCP_SERVERS if server not in self._providers
        ]
        if not self._providers:
            return AggregatedContext(
                incident_id=event.event_id,
                skipped_servers=skipped_servers,
            )

        async def _fetch_one(
            name: McpServerName,
            provider: McpProvider,
        ) -> McpCallResult[dict[str, Any]]:
            return await execute_with_resilience(
                name.value,
                lambda: provider.fetch_context(event),
                config=self._config_for(name),
                cutoff=self.cutoffs[name],
                sleep=self._sleep,
            )

        results = await asyncio.gather(
            *(_fetch_one(name, provider) for name, provider in self._providers.items())
        )

        evidence: dict[str, dict[str, Any]] = {}
        server_health: dict[str, McpServerHealth] = {}
        degraded_servers: list[str] = []
        latencies_ms: dict[str, float] = {}

        for result in results:
            server_health[result.server] = result.health
            latencies_ms[result.server] = result.latency_ms
            if result.ok and result.data is not None:
                evidence[result.server] = result.data
            if result.health is not McpServerHealth.HEALTHY:
                degraded_servers.append(result.server)

        return AggregatedContext(
            incident_id=event.event_id,
            evidence=evidence,
            server_health=server_health,
            degraded_servers=degraded_servers,
            skipped_servers=skipped_servers,
            latencies_ms=latencies_ms,
        )

    async def run_readonly_tool(
        self,
        server: McpServerName,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> McpCallResult[dict[str, Any]]:
        """Execute a verified read-only MCP tool with discovery, SQL safety, and resilience."""
        normalized_tool = tool_name.strip().lower()
        descriptor = self._discovered_tools.get((server, normalized_tool))

        if server in self._discovered_servers and descriptor is None:
            raise McpToolDiscoveryError(
                server.value,
                f"Tool '{tool_name}' was not advertised by MCP server '{server.value}'.",
            )

        if (
            self.policy.classify_tool(server.value, tool_name, descriptor=descriptor)
            is not ActionRisk.READ
        ):
            raise ActionNotPermittedError(
                reason=(
                    f"Tool '{server.value}:{tool_name}' is not permitted for read-only execution."
                )
            )

        payload = dict(arguments or {})
        if server is McpServerName.DATABASE and "query" in payload:
            validate_readonly_sql(str(payload["query"]))

        provider = self._providers.get(server)
        if provider is None:
            return McpCallResult(
                server=server.value,
                ok=False,
                data=None,
                health=McpServerHealth.UNAVAILABLE,
                error=f"MCP server '{server.value}' is not configured.",
            )

        return await execute_with_resilience(
            server.value,
            lambda: provider.execute_tool(tool_name, payload),
            config=self._config_for(server),
            cutoff=self.cutoffs[server],
            sleep=self._sleep,
        )

    async def execute_approved_action(self, action: ProposedAction) -> dict[str, Any]:
        """Dispatch a pre-authorized, human-approved write action to its target MCP server."""
        if action.status is not ApprovalStatus.APPROVED:
            raise ActionNotPermittedError(
                action_id=action.action_id,
                reason=(
                    f"Cannot execute action '{action.action_id}' in status "
                    f"'{action.status.value}'; Human-in-the-Loop approval is required."
                ),
            )

        self.policy.validate_action_policy(action)
        dispatch_args = self._enforce_branch_safety(action)

        try:
            target = McpServerName(action.target_server.strip().lower())
        except ValueError as exc:
            raise ActionNotPermittedError(
                action_id=action.action_id,
                reason=f"Unsupported target MCP server '{action.target_server}'.",
            ) from exc

        provider = self._providers.get(target)
        if provider is None:
            raise McpServerError(
                target.value,
                f"Target MCP server '{target.value}' is not registered.",
            )

        result = await execute_with_resilience(
            target.value,
            lambda: provider.execute_tool(action.tool_name, dispatch_args),
            config=self._config_for(target),
            cutoff=self.cutoffs[target],
            sleep=self._sleep,
        )
        if not result.ok or result.data is None:
            raise McpServerError(target.value, result.error or "Approved tool execution failed.")
        return result.data

    @staticmethod
    def _enforce_branch_safety(action: ProposedAction) -> dict[str, Any]:
        args = dict(action.arguments)
        if args.get("force_push") or args.get("force"):
            raise ActionNotPermittedError(
                action_id=action.action_id,
                reason="Force-pushing bot branches is strictly forbidden.",
            )

        expected_prefix = f"bot/fix-{action.incident_id}"
        branch = args.get("branch")
        if branch is None:
            args["branch"] = expected_prefix
        elif not isinstance(branch, str) or not branch.startswith(expected_prefix):
            raise ActionNotPermittedError(
                action_id=action.action_id,
                reason=f"Bot branch '{branch}' must use prefix '{expected_prefix}'.",
            )
        return args
