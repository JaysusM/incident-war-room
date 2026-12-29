"""Dependency wiring for MCP providers, ChatOps adapters, and `AppContainer`."""

from dataclasses import dataclass, field
from typing import Any

from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.repo_graph import RepoGraphLoader
from incident_warroom.agent.telemetry import TelemetryTracker
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.container import AppContainer
from incident_warroom.config import ChatAdapterKind, RuntimeMode, Settings
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.clients import LiveMcpClient, StdioMcpClient
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import (
    OFFICIAL_MCP_URLS,
    McpProvider,
    McpServerName,
    ResilienceConfig,
)
from incident_warroom.metrics import MetricsCollector
from incident_warroom.storage.store import SqliteApprovalStore


@dataclass(frozen=True, slots=True)
class _McpServerSpec:
    """Internal connection spec describing one live MCP server entry."""

    server_name: McpServerName
    url: str | None = None
    command: str | None = None
    token: str | None = None
    child_env: dict[str, str] = field(default_factory=dict[str, str])
    extra_headers: dict[str, str] = field(default_factory=dict[str, str])


def _secret_value(secret: Any) -> str | None:
    if secret is None:
        return None
    value = str(secret.get_secret_value()).strip()
    return value or None


def _build_providers(settings: Settings, policy: AccessPolicy) -> dict[McpServerName, McpProvider]:
    """Build offline fake or live HTTP/stdio MCP providers from settings."""
    if settings.warroom_mode is RuntimeMode.OFFLINE:
        return {
            McpServerName.GITHUB: OfflineFakeMcpServer(
                McpServerName.GITHUB,
                fixture_data={"commits": ["abc1234"], "files": ["src/app.py"]},
            ),
            McpServerName.SERVER_LOGS: OfflineFakeMcpServer(
                McpServerName.SERVER_LOGS,
                fixture_data={"traces": ["trace-offline-1"]},
            ),
        }

    github_token = _secret_value(settings.github_token)
    gitlab_token = _secret_value(settings.gitlab_token)
    sentry_token = _secret_value(settings.sentry_auth_token)
    linear_key = _secret_value(settings.linear_api_key)

    github_toolsets = (
        settings.github_mcp_toolsets.strip()
        if settings.github_mcp_toolsets
        and settings.github_mcp_toolsets.strip().lower() not in {"", "all"}
        else None
    )

    specs = (
        _McpServerSpec(
            server_name=McpServerName.GITHUB,
            url=settings.github_mcp_url,
            command=settings.github_mcp_command,
            token=github_token,
            child_env={
                **(
                    {
                        "GITHUB_PERSONAL_ACCESS_TOKEN": github_token,
                        "GITHUB_TOKEN": github_token,
                    }
                    if github_token
                    else {}
                ),
                **({"GITHUB_TOOLSETS": github_toolsets} if github_toolsets else {}),
            },
            extra_headers={"X-MCP-Toolsets": github_toolsets} if github_toolsets else {},
        ),
        _McpServerSpec(
            server_name=McpServerName.GITLAB,
            url=settings.gitlab_mcp_url,
            command=settings.gitlab_mcp_command,
            token=gitlab_token,
            child_env=(
                {
                    "GITLAB_PERSONAL_ACCESS_TOKEN": gitlab_token,
                    "GITLAB_TOKEN": gitlab_token,
                }
                if gitlab_token
                else {}
            ),
        ),
        _McpServerSpec(
            server_name=McpServerName.SERVER_LOGS,
            url=settings.server_logs_mcp_url,
            command=settings.server_logs_mcp_command,
        ),
        _McpServerSpec(
            server_name=McpServerName.SENTRY,
            url=settings.sentry_mcp_url,
            command=settings.sentry_mcp_command,
            token=sentry_token,
            child_env={
                **({"SENTRY_AUTH_TOKEN": sentry_token} if sentry_token else {}),
                **({"SENTRY_ORG": settings.sentry_org} if settings.sentry_org else {}),
            },
        ),
        _McpServerSpec(
            server_name=McpServerName.LINEAR,
            url=settings.linear_mcp_url,
            command=settings.linear_mcp_command,
            token=linear_key,
            child_env={"LINEAR_API_KEY": linear_key} if linear_key else {},
        ),
        _McpServerSpec(
            server_name=McpServerName.DATABASE,
            url=settings.database_mcp_url,
            command=settings.database_mcp_command,
        ),
    )

    providers: dict[McpServerName, McpProvider] = {}
    for spec in specs:
        if spec.url and spec.url.strip():
            providers[spec.server_name] = LiveMcpClient(
                server_name=spec.server_name,
                url=spec.url.strip(),
                bearer_token=spec.token,
                extra_headers=spec.extra_headers,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
        elif spec.command and spec.command.strip():
            providers[spec.server_name] = StdioMcpClient.from_command_line(
                server_name=spec.server_name,
                command_line=spec.command.strip(),
                env=spec.child_env,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
        elif spec.token and spec.server_name in OFFICIAL_MCP_URLS:
            providers[spec.server_name] = LiveMcpClient(
                server_name=spec.server_name,
                url=OFFICIAL_MCP_URLS[spec.server_name],
                bearer_token=spec.token,
                extra_headers=spec.extra_headers,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
    return providers


def _build_adapter(settings: Settings) -> ChatAdapter | None:
    """Build the single active ChatOps adapter for live mode.

    Only one ChatOps channel may be active per deployment so demo or webhook runs
    never cross-post to unrelated bots. Set `CHAT_ADAPTER` to explicitly select
    `telegram`, `discord`, `webhook`, or `none`.
    """
    if settings.warroom_mode is RuntimeMode.OFFLINE:
        return None

    telegram_token = _secret_value(settings.telegram_bot_token)
    discord_token = _secret_value(settings.discord_bot_token)
    webhook_url = (
        settings.webhook_adapter_outbound_url.strip()
        if settings.webhook_adapter_outbound_url and settings.webhook_adapter_outbound_url.strip()
        else None
    )

    configured: dict[ChatAdapterKind, ChatAdapter] = {}
    if telegram_token and settings.telegram_chat_id is not None:
        configured[ChatAdapterKind.TELEGRAM] = TelegramAdapter(
            bot_token=telegram_token,
            chat_id=settings.telegram_chat_id,
        )
    if discord_token and settings.discord_channel_id is not None:
        configured[ChatAdapterKind.DISCORD] = DiscordAdapter(
            bot_token=discord_token,
            channel_id=settings.discord_channel_id,
        )
    if webhook_url is not None:
        configured[ChatAdapterKind.WEBHOOK] = WebhookAdapter(
            outbound_url=webhook_url,
            secret=_secret_value(settings.chat_webhook_secret),
        )

    selected = settings.chat_adapter
    if selected is ChatAdapterKind.NONE:
        return None

    if selected is not None:
        adapter = configured.get(selected)
        if adapter is None:
            required_vars = {
                ChatAdapterKind.TELEGRAM: "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID",
                ChatAdapterKind.DISCORD: "DISCORD_BOT_TOKEN and DISCORD_CHANNEL_ID",
                ChatAdapterKind.WEBHOOK: "WEBHOOK_ADAPTER_OUTBOUND_URL",
            }
            raise ValueError(
                f"CHAT_ADAPTER={selected.value!r} is selected, but required settings are "
                f"missing ({required_vars[selected]})."
            )
        return adapter

    if len(configured) > 1:
        names = ", ".join(kind.value for kind in configured)
        raise ValueError(
            f"Multiple ChatOps adapters are configured ({names}), but only one adapter "
            "may be active at a time. Set CHAT_ADAPTER=telegram|discord|webhook|none "
            "or remove unused adapter credentials."
        )

    return next(iter(configured.values()), None)


def build_default_container(settings: Settings) -> AppContainer:
    """Assemble the default `AppContainer` for offline or live execution."""
    if settings.warroom_mode is RuntimeMode.LIVE:
        settings.apply_llm_api_keys()

    policy = AccessPolicy(authorized_approvers=settings.approver_allowlist)
    store = SqliteApprovalStore(settings.database_path)
    resilience = ResilienceConfig(
        timeout_seconds=settings.mcp_timeout_seconds,
        max_retries=settings.mcp_max_retries,
        failure_threshold=settings.mcp_cutoff_failure_threshold,
        reset_timeout_seconds=settings.mcp_cutoff_reset_seconds,
    )
    registry = McpRegistry(
        _build_providers(settings, policy),
        policy=policy,
        resilience_config=resilience,
    )
    telemetry = TelemetryTracker()
    model_name = "test" if settings.warroom_mode is RuntimeMode.OFFLINE else settings.llm_model
    fallback_models = (
        [] if settings.warroom_mode is RuntimeMode.OFFLINE else settings.fallback_model_list
    )
    repo_graph_loader = (
        RepoGraphLoader(
            graph_path=settings.repo_graph_path,
            cache_ttl_seconds=settings.repo_graph_cache_ttl_seconds,
            max_prompt_chars=settings.repo_graph_max_prompt_chars,
        )
        if settings.repo_graph_enabled
        else None
    )
    orchestrator = TriageOrchestrator(
        model=model_name,
        fallback_models=fallback_models,
        telemetry_tracker=telemetry,
        policy=policy,
        repo_graph_loader=repo_graph_loader,
        max_tool_requests=settings.llm_max_tool_requests,
        max_input_tokens=settings.llm_max_input_tokens,
        max_tool_output_chars=settings.llm_max_tool_output_chars,
        max_llm_retries=settings.llm_max_retries,
        request_timeout_seconds=settings.llm_request_timeout_seconds,
        investigation_timeout_seconds=settings.llm_investigation_timeout_seconds,
    )
    approval_gate = ApprovalGateService(
        policy=policy,
        store=store,
        executor=registry.execute_approved_action,
        action_ttl_seconds=settings.action_ttl_seconds,
    )
    adapter = _build_adapter(settings)
    container = AppContainer(
        settings=settings,
        store=store,
        policy=policy,
        registry=registry,
        orchestrator=orchestrator,
        approval_gate=approval_gate,
        adapter=adapter,
        metrics=MetricsCollector(),
    )
    container.bind_adapter_handlers()
    return container
