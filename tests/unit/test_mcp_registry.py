"""Unit tests for `McpRegistry` concurrent fan-out, degradation, and write guards."""

import time

import pytest
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations

from incident_warroom.domain.errors import (
    ActionNotPermittedError,
    ProtectedPathError,
    UnsafeQueryError,
)
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    IncidentEvent,
    IncidentSource,
    McpServerHealth,
    McpToolDescriptor,
    ProposedAction,
    build_idempotency_key,
)
from incident_warroom.mcp.clients import LiveMcpClient
from incident_warroom.mcp.errors import McpServerError, McpToolDiscoveryError, McpToolError
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import (
    FaultInjectionRule,
    FaultMode,
    McpProvider,
    McpServerName,
    ResilienceConfig,
)


def _make_event(event_id: str = "inc-42") -> IncidentEvent:
    return IncidentEvent(
        event_id=event_id,
        source=IncidentSource.CHAT,
        title="Checkout returns 500 on discount code",
        summary="Users report 500 error when applying promo code.",
        service="checkout",
        repository="org/checkout",
    )


def _make_pr_action(
    *,
    incident_id: str = "inc-42",
    target_server: str = "github",
    tool_name: str = "create_pull_request",
    status: ApprovalStatus = ApprovalStatus.APPROVED,
    arguments: dict[str, object] | None = None,
) -> ProposedAction:
    args = dict(
        arguments if arguments is not None else {"title": "Fix null check", "files": ["src/app.py"]}
    )
    return ProposedAction(
        action_id="act-pr-1",
        incident_id=incident_id,
        tool_name=tool_name,
        target_server=target_server,
        risk=ActionRisk.WRITE,
        description="Open fix PR",
        arguments=args,
        idempotency_key=build_idempotency_key(
            incident_id=incident_id,
            target_server=target_server,
            tool_name=tool_name,
            arguments=args,
        ),
        status=status,
    )


async def test_parallel_fan_out_runs_concurrently_across_configured_servers() -> None:
    """Multiple MCP providers execute concurrently (wall time tracks max, not sum)."""
    delay = 0.06
    providers: dict[McpServerName, McpProvider] = {
        McpServerName.GITHUB: OfflineFakeMcpServer(
            McpServerName.GITHUB,
            fixture_data={"commits": ["abc1234"]},
            fault_rule=FaultInjectionRule(server=McpServerName.GITHUB, delay_seconds=delay),
        ),
        McpServerName.SERVER_LOGS: OfflineFakeMcpServer(
            McpServerName.SERVER_LOGS,
            fixture_data={"traces": ["tr-99"]},
            fault_rule=FaultInjectionRule(server=McpServerName.SERVER_LOGS, delay_seconds=delay),
        ),
        McpServerName.SENTRY: OfflineFakeMcpServer(
            McpServerName.SENTRY,
            fixture_data={"issues": ["SEN-10"]},
            fault_rule=FaultInjectionRule(server=McpServerName.SENTRY, delay_seconds=delay),
        ),
        McpServerName.DATABASE: OfflineFakeMcpServer(
            McpServerName.DATABASE,
            fixture_data={"views": ["v_order_diagnostics"]},
            fault_rule=FaultInjectionRule(server=McpServerName.DATABASE, delay_seconds=delay),
        ),
    }
    registry = McpRegistry(providers)

    started = time.perf_counter()
    ctx = await registry.gather_incident_context(_make_event())
    elapsed = time.perf_counter() - started

    assert elapsed < delay * 3.0
    assert set(ctx.evidence.keys()) == {"github", "server_logs", "sentry", "database"}
    assert ctx.degraded_servers == []
    assert ctx.skipped_servers == ["linear"]
    assert all(health is McpServerHealth.HEALTHY for health in ctx.server_health.values())


async def test_repo_only_configuration_marks_optional_servers_skipped_not_degraded() -> None:
    """Omitting optional log/tracker/DB MCPs cleanly populates `skipped_servers`."""
    gitlab = OfflineFakeMcpServer(McpServerName.GITLAB, fixture_data={"mrs": ["!12"]})
    registry = McpRegistry({McpServerName.GITLAB: gitlab})

    ctx = await registry.gather_incident_context(_make_event())

    assert ctx.evidence == {"gitlab": {"mrs": ["!12"]}}
    assert ctx.server_health == {"gitlab": McpServerHealth.HEALTHY}
    assert ctx.degraded_servers == []
    assert ctx.skipped_servers == ["server_logs", "sentry", "linear", "database"]


async def test_partial_and_total_outages_degrade_gracefully_without_raising() -> None:
    """Upstream timeouts, 500s, and transient 429s never crash context gathering."""
    config = ResilienceConfig(max_retries=1, failure_threshold=2, base_backoff_seconds=0.0)
    registry = McpRegistry(
        {
            McpServerName.GITHUB: OfflineFakeMcpServer(
                McpServerName.GITHUB,
                fixture_data={"commits": ["def5678"]},
            ),
            McpServerName.DATABASE: OfflineFakeMcpServer(
                McpServerName.DATABASE,
                fault_rule=FaultInjectionRule(
                    server=McpServerName.DATABASE, mode=FaultMode.TIMEOUT
                ),
            ),
            McpServerName.SENTRY: OfflineFakeMcpServer(
                McpServerName.SENTRY,
                fault_rule=FaultInjectionRule(
                    server=McpServerName.SENTRY, mode=FaultMode.SERVER_ERROR_500
                ),
            ),
            McpServerName.LINEAR: OfflineFakeMcpServer(
                McpServerName.LINEAR,
                fixture_data={"issues": ["ENG-7"]},
                fault_rule=FaultInjectionRule(
                    server=McpServerName.LINEAR, mode=FaultMode.RATE_LIMIT_429, fail_times=1
                ),
            ),
        },
        resilience_config=config,
    )

    ctx = await registry.gather_incident_context(_make_event())

    assert ctx.evidence == {"github": {"commits": ["def5678"]}, "linear": {"issues": ["ENG-7"]}}
    assert ctx.server_health["github"] is McpServerHealth.HEALTHY
    assert ctx.server_health["linear"] is McpServerHealth.DEGRADED
    assert ctx.server_health["database"] is McpServerHealth.UNAVAILABLE
    assert ctx.server_health["sentry"] is McpServerHealth.UNAVAILABLE
    assert set(ctx.degraded_servers) == {"database", "sentry", "linear"}
    assert ctx.skipped_servers == ["server_logs"]

    # Second failure trips database & sentry cutoffs; third call short-circuits with CUTOFF_OPEN.
    await registry.gather_incident_context(_make_event("inc-43"))
    third = await registry.gather_incident_context(_make_event("inc-44"))
    assert third.server_health["database"] is McpServerHealth.CUTOFF_OPEN
    assert third.server_health["sentry"] is McpServerHealth.CUTOFF_OPEN
    assert third.evidence["github"] == {"commits": ["def5678"]}

    # Total outage still returns an empty `AggregatedContext` rather than raising.
    all_down = McpRegistry(
        {
            McpServerName.GITHUB: OfflineFakeMcpServer(
                McpServerName.GITHUB,
                fault_rule=FaultInjectionRule(
                    server=McpServerName.GITHUB, mode=FaultMode.SERVER_ERROR_500
                ),
            ),
        },
        resilience_config=ResilienceConfig(max_retries=0, base_backoff_seconds=0.0),
    )
    down_ctx = await all_down.gather_incident_context(_make_event("inc-down"))
    assert down_ctx.evidence == {}
    assert down_ctx.degraded_servers == ["github"]


async def test_run_readonly_tool_enforces_discovery_read_policy_and_sql_guard() -> None:
    """`run_readonly_tool` allows discovered read-only tools and blocks writes/unsafe SQL."""
    db_server = OfflineFakeMcpServer(
        McpServerName.DATABASE,
        fixture_data={"tools": {"run_readonly_query": {"rows": [{"count": 3}]}}},
    )
    registry = McpRegistry({McpServerName.DATABASE: db_server})
    await registry.discover_readonly_tools()

    ok = await registry.run_readonly_tool(
        McpServerName.DATABASE,
        "run_readonly_query",
        {"query": "SELECT COUNT(*) FROM v_order_diagnostics"},
    )
    assert ok.ok is True
    assert ok.data == {"rows": [{"count": 3}]}
    assert len(db_server.tool_calls) == 1

    with pytest.raises(UnsafeQueryError):
        await registry.run_readonly_tool(
            McpServerName.DATABASE,
            "run_readonly_query",
            {"query": "DELETE FROM orders"},
        )
    assert len(db_server.tool_calls) == 1

    # Discovered write tool is blocked from read-only execution.
    with pytest.raises(ActionNotPermittedError):
        await registry.run_readonly_tool(McpServerName.DATABASE, "execute_sql", {})

    # Tool not advertised by the server raises `McpToolDiscoveryError`.
    with pytest.raises(McpToolDiscoveryError):
        await registry.run_readonly_tool(McpServerName.DATABASE, "get_nonexistent", {})


async def test_discover_readonly_tools_filters_writes_and_handles_partial_failure() -> None:
    """Dynamic `list_tools()` filters out write/destructive tools and survives partial outages."""
    registry = McpRegistry(
        {
            McpServerName.GITHUB: OfflineFakeMcpServer(McpServerName.GITHUB),
            McpServerName.DATABASE: OfflineFakeMcpServer(McpServerName.DATABASE),
            McpServerName.SENTRY: OfflineFakeMcpServer(
                McpServerName.SENTRY,
                fault_rule=FaultInjectionRule(
                    server=McpServerName.SENTRY, mode=FaultMode.SERVER_ERROR_500
                ),
            ),
        },
        resilience_config=ResilienceConfig(max_retries=0, base_backoff_seconds=0.0),
    )

    toolset = await registry.discover_readonly_tools()
    readonly_names = {(tool.server, tool.name) for tool in toolset.readonly_tools}

    assert ("github", "get_file_contents") in readonly_names
    assert ("github", "search_code") in readonly_names
    assert ("database", "run_readonly_query") in readonly_names
    assert ("github", "create_pull_request") not in readonly_names
    assert ("github", "delete_branch") not in readonly_names
    assert ("database", "execute_sql") not in readonly_names
    assert set(toolset.blocked_write_tools) == {
        "github:create_pull_request",
        "github:delete_branch",
        "database:execute_sql",
    }
    assert toolset.degraded_servers == ["sentry"]
    assert set(toolset.skipped_servers) == {"server_logs", "linear"}


async def test_discover_readonly_tools_raises_error_when_no_usable_tools_found() -> None:
    """When zero read-only tools are discovered, fail explicitly with `McpToolDiscoveryError`."""
    empty_registry = McpRegistry()
    with pytest.raises(McpToolDiscoveryError):
        await empty_registry.discover_readonly_tools()

    write_only_server = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        tools=[
            McpToolDescriptor(
                server="github",
                name="delete_branch",
                read_only_hint=False,
                destructive_hint=True,
            ),
            McpToolDescriptor(server="github", name="create_pull_request", read_only_hint=False),
        ],
    )
    with pytest.raises(McpToolDiscoveryError):
        await McpRegistry({McpServerName.GITHUB: write_only_server}).discover_readonly_tools()

    no_tools_server = OfflineFakeMcpServer(McpServerName.GITHUB, tools=[])
    with pytest.raises(McpToolDiscoveryError):
        await McpRegistry({McpServerName.GITHUB: no_tools_server}).discover_readonly_tools()

    all_down = McpRegistry(
        {
            McpServerName.GITHUB: OfflineFakeMcpServer(
                McpServerName.GITHUB,
                fault_rule=FaultInjectionRule(
                    server=McpServerName.GITHUB, mode=FaultMode.SERVER_ERROR_500
                ),
            ),
        },
        resilience_config=ResilienceConfig(max_retries=0, base_backoff_seconds=0.0),
    )
    with pytest.raises(McpToolDiscoveryError):
        await all_down.discover_readonly_tools()


async def test_execute_approved_action_enforces_approval_allowlist_paths_and_branch() -> None:
    """Only `APPROVED` PR/MR creations on safe paths and `bot/fix-*` branches execute."""
    github = OfflineFakeMcpServer(McpServerName.GITHUB)
    gitlab = OfflineFakeMcpServer(McpServerName.GITLAB)
    database = OfflineFakeMcpServer(McpServerName.DATABASE)
    registry = McpRegistry(
        {
            McpServerName.GITHUB: github,
            McpServerName.GITLAB: gitlab,
            McpServerName.DATABASE: database,
        }
    )

    # Approved GitHub PR injects deterministic branch prefix when omitted.
    gh_result = await registry.execute_approved_action(_make_pr_action())
    assert gh_result["status"] == "ok"
    assert len(github.tool_calls) == 1
    assert github.tool_calls[0].arguments["branch"] == "bot/fix-inc-42"

    # Approved GitLab MR with valid prefixed branch succeeds.
    gl_action = _make_pr_action(
        target_server="gitlab",
        tool_name="create_merge_request",
        arguments={"files": ["src/pricing.py"], "branch": "bot/fix-inc-42-null-check"},
    )
    gl_result = await registry.execute_approved_action(gl_action)
    assert gl_result["status"] == "ok"
    assert len(gitlab.tool_calls) == 1

    # PENDING and DISMISSED actions are rejected.
    for blocked_status in (ApprovalStatus.PENDING, ApprovalStatus.DISMISSED):
        with pytest.raises(ActionNotPermittedError):
            await registry.execute_approved_action(_make_pr_action(status=blocked_status))

    # Disallowed writes (DB, merge_pull_request) are rejected even when APPROVED.
    with pytest.raises(ActionNotPermittedError):
        await registry.execute_approved_action(
            _make_pr_action(target_server="database", tool_name="execute_sql")
        )
    with pytest.raises(ActionNotPermittedError):
        await registry.execute_approved_action(_make_pr_action(tool_name="merge_pull_request"))

    # Protected CI/CD paths are rejected even when APPROVED.
    with pytest.raises(ProtectedPathError):
        await registry.execute_approved_action(
            _make_pr_action(
                target_server="gitlab",
                tool_name="create_merge_request",
                arguments={"files": [".gitlab-ci.yml"]},
            )
        )

    # Force-push and non-prefixed branches (like `main`) are rejected.
    with pytest.raises(ActionNotPermittedError):
        await registry.execute_approved_action(
            _make_pr_action(arguments={"files": ["src/app.py"], "force_push": True})
        )
    with pytest.raises(ActionNotPermittedError):
        await registry.execute_approved_action(
            _make_pr_action(arguments={"files": ["src/app.py"], "branch": "main"})
        )

    assert len(github.tool_calls) == 1
    assert len(gitlab.tool_calls) == 1
    assert len(database.tool_calls) == 0


def test_live_mcp_client_protocol_conformance_and_result_normalization() -> None:
    """`LiveMcpClient` satisfies `McpProvider` and normalizes MCP v2 `CallToolResult` payloads."""
    client = LiveMcpClient(
        server_name=McpServerName.GITHUB,
        url="https://mcp.example.invalid/github",
        bearer_token="tok-test",
    )
    provider: McpProvider = client
    assert provider.server_name is McpServerName.GITHUB

    structured = CallToolResult(content=[], structured_content={"sha": "abc1234"})
    assert client.normalize_tool_result(structured) == {"sha": "abc1234"}

    json_text = CallToolResult(content=[TextContent(type="text", text='{"ok": true}')])
    assert client.normalize_tool_result(json_text) == {"ok": True}

    plain_text = CallToolResult(content=[TextContent(type="text", text="raw log line")])
    assert client.normalize_tool_result(plain_text) == {"text": "raw log line"}

    tool_err = CallToolResult(
        content=[TextContent(type="text", text="file not found")],
        is_error=True,
    )
    with pytest.raises(McpToolError, match="file not found"):
        client.normalize_tool_result(tool_err)

    server_err = CallToolResult(
        content=[TextContent(type="text", text="HTTP 503 upstream failure")],
        is_error=True,
    )
    with pytest.raises(McpServerError, match="upstream failure"):
        client.normalize_tool_result(server_err)

    sdk_tool = Tool(
        name="search_code",
        description="Search repository source files",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    descriptor = client.normalize_tool_descriptor(sdk_tool)
    assert descriptor.server == "github"
    assert descriptor.name == "search_code"
    assert descriptor.read_only_hint is True
    assert descriptor.destructive_hint is False


async def test_database_sql_guard_checks_non_query_parameter_names() -> None:
    """SQL guard blocks mutating queries passed under `sql`, `statement`, or `command` keys."""
    database = OfflineFakeMcpServer(
        McpServerName.DATABASE,
        tools=[
            McpToolDescriptor(
                server="database",
                name="query_pg",
                read_only_hint=True,
            )
        ],
    )
    registry = McpRegistry({McpServerName.DATABASE: database})
    await registry.discover_readonly_tools()

    for key in ("sql", "statement", "command"):
        with pytest.raises(UnsafeQueryError):
            await registry.run_readonly_tool(
                McpServerName.DATABASE,
                "query_pg",
                {key: "DELETE FROM users WHERE id = 1"},
            )

    safe_result = await registry.run_readonly_tool(
        McpServerName.DATABASE,
        "query_pg",
        {"sql": "SELECT $$safe; literal$$ AS msg FROM v_checkout_errors_summary LIMIT 1"},
    )
    assert safe_result.ok is True
    assert len(database.tool_calls) == 1
