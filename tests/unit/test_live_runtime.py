"""Offline tests for live-runtime wiring, dynamic agent tool loops, and adapter lifecycle."""

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import httpx
import mcp
import pytest
from mcp.types import CallToolResult, EmbeddedResource, TextContent, TextResourceContents
from pydantic import SecretStr
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.formatting import format_action_status
from incident_warroom.adapters.memory import MemoryAdapter
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.schemas import (
    AgentInvestigationDraft,
    DraftCitation,
    DraftProposedPullRequest,
)
from incident_warroom.agent.toolset import truncate_tool_output
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.app import build_default_container, create_app
from incident_warroom.api.container import extract_repository_from_text
from incident_warroom.config import ChatAdapterKind, RuntimeMode, Settings
from incident_warroom.domain.errors import ProtectedPathError
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    McpToolDescriptor,
    ProposedAction,
    build_idempotency_key,
)
from incident_warroom.mcp.clients import BaseMcpClient, LiveMcpClient, StdioMcpClient
from incident_warroom.mcp.errors import McpRateLimitError, McpServerError, McpToolError
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import McpServerName


def test_apply_llm_api_keys_bridges_env_without_overwriting_existing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bridges `.env`-loaded LLM keys into `os.environ` while respecting existing exports."""
    monkeypatch.setenv("OPENAI_API_KEY", "shell-openai-key")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_LOCATION", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    settings = Settings(
        openai_api_key=SecretStr("dotenv-openai-key"),
        anthropic_api_key=SecretStr("dotenv-anthropic-key"),
        gemini_api_key=SecretStr("dotenv-gemini-key"),
        google_cloud_project="my-gcp-project",
        google_cloud_location="global",
        google_application_credentials="/tmp/sa.json",
        deepseek_api_key=SecretStr("sk-deepseek-test"),
    )
    settings.apply_llm_api_keys()

    assert os.environ["OPENAI_API_KEY"] == "shell-openai-key"
    assert os.environ["ANTHROPIC_API_KEY"] == "dotenv-anthropic-key"
    assert os.environ["GEMINI_API_KEY"] == "dotenv-gemini-key"
    assert os.environ["GOOGLE_API_KEY"] == "dotenv-gemini-key"
    assert os.environ["GOOGLE_CLOUD_PROJECT"] == "my-gcp-project"
    assert os.environ["GOOGLE_CLOUD_LOCATION"] == "global"
    assert os.environ["GOOGLE_APPLICATION_CREDENTIALS"] == "/tmp/sa.json"
    assert os.environ["DEEPSEEK_API_KEY"] == "sk-deepseek-test"


def test_settings_treats_blank_env_values_as_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Blank `.env` lines parse as `None`, and `CHAT_ADAPTER` normalizes case."""
    monkeypatch.setenv("DISCORD_CHANNEL_ID", "")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "   ")
    monkeypatch.setenv("CHAT_ADAPTER", "   ")

    settings = Settings()

    assert settings.discord_channel_id is None
    assert settings.telegram_chat_id is None
    assert settings.chat_adapter is None

    monkeypatch.setenv("CHAT_ADAPTER", " Webhook ")
    assert Settings().chat_adapter is ChatAdapterKind.WEBHOOK


def test_stdio_mcp_client_parses_command_line_and_merges_env() -> None:
    """Parses shell-style stdio commands and merges child token environment variables."""
    client = StdioMcpClient.from_command_line(
        server_name=McpServerName.GITHUB,
        command_line="npx -y @modelcontextprotocol/server-github",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_test"},
    )
    params = client.build_server_params()
    assert params.command == "npx"
    assert params.args == ["-y", "@modelcontextprotocol/server-github"]
    assert params.env is not None
    assert params.env["GITHUB_PERSONAL_ACCESS_TOKEN"] == "ghp_test"
    assert "PATH" in params.env

    with pytest.raises(ValueError, match="Empty MCP stdio command"):
        StdioMcpClient.from_command_line(server_name=McpServerName.GITHUB, command_line="   ")


async def test_agent_readonly_mcp_tool_loop_grounds_citations_and_blocks_sql_writes() -> None:
    """Agent uses ONLY read-only tools, gets SQL writes blocked, and grounds citations."""
    github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        tools=[
            McpToolDescriptor(
                server="github",
                name="get_file",
                description="Read a file from the repo",
                input_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
                read_only_hint=True,
            ),
            McpToolDescriptor(
                server="github",
                name="create_pull_request",
                description="Open a PR (write)",
                read_only_hint=False,
            ),
        ],
        fixture_data={
            "tools": {
                "get_file": {
                    "commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                    "path": "src/pay.py",
                }
            }
        },
    )
    database = OfflineFakeMcpServer(
        McpServerName.DATABASE,
        tools=[
            McpToolDescriptor(
                server="database",
                name="run_query",
                description="Run a read-only SQL query",
                input_schema={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                },
                read_only_hint=True,
            )
        ],
        fixture_data={
            "tools": {
                "run_query": {"view": "v_order_errors_daily", "rows": [{"count": 42}]},
            }
        },
    )
    registry = McpRegistry({McpServerName.GITHUB: github, McpServerName.DATABASE: database})

    seen_tool_names: list[str] = []
    seen_tool_returns: list[dict[str, Any]] = []

    def _model_fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not seen_tool_names:
            seen_tool_names.extend(t.name for t in info.function_tools)

        # Turn 1: call read-only github file tool + safe DB SELECT + unsafe DB DROP
        if len(messages) == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart("github__get_file", {"path": "src/pay.py"}),
                    ToolCallPart(
                        "database__run_query",
                        {"query": "SELECT count FROM v_order_errors_daily"},
                    ),
                    ToolCallPart(
                        "database__run_query",
                        {"query": "DROP TABLE orders"},
                    ),
                ]
            )

        # Record tool returns from turn 2 request
        for part in messages[-1].parts:
            if getattr(part, "part_kind", None) == "tool-return":
                content: Any = getattr(part, "content", None)
                if isinstance(content, dict):
                    typed_content = cast(dict[object, Any], content)
                    seen_tool_returns.append({str(k): v for k, v in typed_content.items()})

        output_tool = info.output_tools[0].name
        draft = AgentInvestigationDraft(
            root_cause_summary="Null guard missing in src/pay.py (commit a1b2c3d).",
            non_technical_summary="Checkout errors spiked (42 failures) due to a code regression.",
            technical_report="Inspected src/pay.py and v_order_errors_daily; ready for fix PR.",
            confidence=0.91,
            citations=[
                DraftCitation(source="github", identifier="a1b2c3d"),
                DraftCitation(source="database", identifier="v_order_errors_daily"),
                DraftCitation(source="github", identifier="deadbeef999"),
            ],
            proposed_pr=DraftProposedPullRequest(
                target_server="github",
                title="Fix null guard in src/pay.py",
                description="Adds missing null guard.",
                files=["src/pay.py"],
            ),
        )
        return ModelResponse(parts=[ToolCallPart(output_tool, draft.model_dump())])

    orchestrator = TriageOrchestrator(model=FunctionModel(_model_fn))
    event = IncidentEvent(
        event_id="inc-live-1",
        source=IncidentSource.CHAT,
        title="Checkout 500 errors",
        summary="Users seeing 500s on checkout",
        service="checkout",
        repository="acme/checkout",
    )

    progress_updates: list[tuple[int, str]] = []

    async def _capture_progress(percent: int, stage: str) -> None:
        progress_updates.append((percent, stage))

    result = await orchestrator.investigate_with_discovery(
        event,
        registry,
        on_progress=_capture_progress,
    )

    assert progress_updates[0][0] == 15
    assert any(p == 35 for p, _ in progress_updates)
    assert any("Reading github: get_file" in stage for _, stage in progress_updates)
    assert progress_updates[-1][0] == 90

    # Write tool was NEVER exposed to the LLM
    assert "github__get_file" in seen_tool_names
    assert "database__run_query" in seen_tool_names
    assert "github__create_pull_request" not in seen_tool_names

    # Unsafe SQL DROP TABLE was blocked before reaching database MCP
    assert len(database.tool_calls) == 1
    assert database.tool_calls[0].arguments["query"] == "SELECT count FROM v_order_errors_daily"
    assert any("Blocked by server policy" in str(ret.get("error", "")) for ret in seen_tool_returns)

    # Citations from dynamically fetched tool outputs are grounded
    assert [(c.identifier, c.verified) for c in result.report.citations] == [
        ("a1b2c3d", True),
        ("v_order_errors_daily", True),
        ("deadbeef999", False),
    ]
    assert len(result.report.proposed_actions) == 1
    assert result.report.proposed_actions[0].status is ApprovalStatus.PENDING


def test_build_default_container_live_enforces_single_chat_adapter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live mode wires HTTP/stdio MCPs and enforces strictly one active ChatOps adapter."""
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    shared_kwargs: dict[str, Any] = {
        "warroom_mode": RuntimeMode.LIVE,
        "database_path": tmp_path / "live.db",
        "authorized_approvers": "telegram:111,discord:222,webhook:lead-dev",
        "llm_model": "test",
        "openai_api_key": SecretStr("sk-live-test"),
        "github_token": SecretStr("ghp_live_token"),
        "github_mcp_url": "https://mcp.example.com/github",
        "database_mcp_command": "uvx mcp-postgres --readonly",
        "telegram_bot_token": SecretStr("123:tg-token"),
        "telegram_chat_id": 98765,
        "discord_bot_token": SecretStr("dc-token"),
        "discord_channel_id": 54321,
        "webhook_adapter_outbound_url": "https://hooks.example.com/warroom",
    }

    # Ambiguous multi-adapter config without CHAT_ADAPTER is rejected immediately
    with pytest.raises(ValueError, match="Multiple ChatOps adapters are configured"):
        build_default_container(Settings(**shared_kwargs))

    # Explicit CHAT_ADAPTER selects ONLY that adapter and ignores the other tokens
    webhook_container = build_default_container(
        Settings(chat_adapter=ChatAdapterKind.WEBHOOK, **shared_kwargs)
    )
    assert os.environ["OPENAI_API_KEY"] == "sk-live-test"
    assert isinstance(webhook_container.adapter, WebhookAdapter)

    providers = webhook_container.registry._providers  # pyright: ignore[reportPrivateUsage]
    assert isinstance(providers[McpServerName.GITHUB], LiveMcpClient)
    assert isinstance(providers[McpServerName.DATABASE], StdioMcpClient)

    telegram_container = build_default_container(
        Settings(chat_adapter=ChatAdapterKind.TELEGRAM, **shared_kwargs)
    )
    assert isinstance(telegram_container.adapter, TelegramAdapter)

    discord_container = build_default_container(
        Settings(chat_adapter=ChatAdapterKind.DISCORD, **shared_kwargs)
    )
    assert isinstance(discord_container.adapter, DiscordAdapter)

    none_container = build_default_container(
        Settings(chat_adapter=ChatAdapterKind.NONE, **shared_kwargs)
    )
    assert none_container.adapter is None

    # Explicit selection with missing required credentials fails fast
    with pytest.raises(ValueError, match="TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID"):
        build_default_container(
            Settings(
                warroom_mode=RuntimeMode.LIVE,
                database_path=tmp_path / "missing.db",
                llm_model="test",
                chat_adapter=ChatAdapterKind.TELEGRAM,
            )
        )

    # Single configured adapter auto-selects cleanly when CHAT_ADAPTER is unset
    auto_single = build_default_container(
        Settings(
            warroom_mode=RuntimeMode.LIVE,
            database_path=tmp_path / "auto.db",
            llm_model="test",
            telegram_bot_token=SecretStr("123:tg-token"),
            telegram_chat_id=98765,
        )
    )
    assert isinstance(auto_single.adapter, TelegramAdapter)


def test_live_providers_default_to_official_mcp_urls_and_allow_self_hosted_overrides(
    tmp_path: Path,
) -> None:
    """Token-only config defaults to official remote MCPs; custom URL/command overrides them."""
    settings = Settings(
        warroom_mode=RuntimeMode.LIVE,
        database_path=tmp_path / "official.db",
        llm_model="test",
        github_token=SecretStr("ghp_default"),
        gitlab_token=SecretStr("glpat_selfhosted"),
        gitlab_mcp_url="https://gitlab.internal.corp/api/v4/mcp",
        sentry_auth_token=SecretStr("sntrys_default"),
        linear_api_key=SecretStr("lin_api_default"),
    )

    container = build_default_container(settings)
    providers = container.registry._providers  # pyright: ignore[reportPrivateUsage]

    github = providers[McpServerName.GITHUB]
    gitlab = providers[McpServerName.GITLAB]
    sentry = providers[McpServerName.SENTRY]
    linear = providers[McpServerName.LINEAR]

    assert isinstance(github, LiveMcpClient)
    assert github.url == "https://api.githubcopilot.com/mcp/"
    assert github.extra_headers == {"X-MCP-Toolsets": "repos,pull_requests"}
    assert isinstance(gitlab, LiveMcpClient)
    assert gitlab.url == "https://gitlab.internal.corp/api/v4/mcp"
    assert isinstance(sentry, LiveMcpClient)
    assert sentry.url == "https://mcp.sentry.dev/mcp"
    assert isinstance(linear, LiveMcpClient)
    assert linear.url == "https://mcp.linear.app/mcp/readonly"
    assert McpServerName.DATABASE not in providers
    assert McpServerName.SERVER_LOGS not in providers

    # Setting GITHUB_MCP_TOOLSETS="all" disables scoping header cleanly
    unscoped = build_default_container(
        Settings(
            warroom_mode=RuntimeMode.LIVE,
            database_path=tmp_path / "unscoped.db",
            llm_model="test",
            github_token=SecretStr("ghp_default"),
            github_mcp_toolsets="all",
        )
    )
    unscoped_gh = unscoped.registry._providers[McpServerName.GITHUB]  # pyright: ignore[reportPrivateUsage]
    assert isinstance(unscoped_gh, LiveMcpClient)
    assert unscoped_gh.extra_headers == {}


async def test_fastapi_lifespan_starts_stops_adapters_and_updates_tracked_messages(
    tmp_path: Path,
) -> None:
    """FastAPI lifespan starts/stops configured adapters and updates messages on HTTP decision."""
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "lifespan.db",
        authorized_approvers="webhook:alice",
    )
    container = build_default_container(settings)
    memory = MemoryAdapter()
    container.adapter = memory
    app = create_app(settings=settings, container=container)

    assert memory.started is False
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        assert memory.started is True

        inv_resp = await client.post(
            "/investigations",
            json={
                "title": "Checkout 500",
                "summary": "Broken discount code",
                "service": "checkout",
                "repository": "acme/checkout",
            },
        )
        assert inv_resp.status_code == 200
        action_id = inv_resp.json()["pending_action_ids"][0]
        assert len(memory.messages) == 1

        dec_resp = await client.post(
            f"/actions/{action_id}/decision",
            json={"actor": "webhook:alice", "decision": "approve", "platform": "webhook"},
        )
        assert dec_resp.status_code == 200
        assert dec_resp.json()["status"] == "executed"
        published = next(iter(memory.messages.values()))
        assert published.status_updates[-1].status is ApprovalStatus.EXECUTED

    assert memory.started is False


async def test_telegram_in_place_progress_edits_and_replaces_with_final_report(
    tmp_path: Path,
) -> None:
    """`AppContainer` posts a Telegram progress bar, edits it in place, and replaces with report."""

    class _FakeSent:
        def __init__(self, message_id: int) -> None:
            self.message_id = message_id

    class _FakeBot:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []
            self.edits: list[dict[str, Any]] = []

        async def send_message(self, **kwargs: Any) -> _FakeSent:
            self.sent.append(kwargs)
            return _FakeSent(message_id=700 + len(self.sent))

        async def edit_message_text(self, **kwargs: Any) -> None:
            self.edits.append(kwargs)

    fake_bot = _FakeBot()
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "progress.db",
        authorized_approvers="telegram:1",
    )
    container = build_default_container(settings)
    telegram = TelegramAdapter(bot_token="123:stub", chat_id=1, bot=fake_bot)
    container.adapter = telegram
    container.bind_adapter_handlers()

    await telegram.handle_inbound_message(
        message_id="m-progress",
        chat_id="1",
        user_id=1,
        text="Checkout 500 in acme/checkout",
    )

    # Exactly 1 message sent initially (progress bar), then replaced in place with final report
    assert len(fake_bot.sent) == 1
    assert "[█░░░░░░░░░] 10%" in fake_bot.sent[0]["text"]
    assert len(fake_bot.edits) >= 1
    assert fake_bot.edits[-1]["message_id"] == 701
    assert "Non-Technical Summary:" in fake_bot.edits[-1]["text"]
    assert fake_bot.edits[-1]["reply_markup"] is not None


async def test_failed_investigation_preserves_partial_tokens_and_cost_in_chat_and_error(
    tmp_path: Path,
) -> None:
    """Mid-run failure (e.g. request_limit) still reports consumed tokens and USD cost."""

    class _FakeSent:
        def __init__(self, message_id: int) -> None:
            self.message_id = message_id

    class _FakeBot:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []
            self.edits: list[dict[str, Any]] = []

        async def send_message(self, **kwargs: Any) -> _FakeSent:
            self.sent.append(kwargs)
            return _FakeSent(message_id=800 + len(self.sent))

        async def edit_message_text(self, **kwargs: Any) -> None:
            self.edits.append(kwargs)

    github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        tools=[
            McpToolDescriptor(
                server="github",
                name="get_file",
                description="Read a file",
                input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
                read_only_hint=True,
            )
        ],
        fixture_data={"tools": {"get_file": {"content": "hello"}}},
    )
    registry = McpRegistry({McpServerName.GITHUB: github})

    def _looping_model(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart("github__get_file", {"path": "README.md"})])

    fake_bot = _FakeBot()
    settings = Settings(
        warroom_mode=RuntimeMode.LIVE,
        database_path=tmp_path / "fail_cost.db",
        authorized_approvers="telegram:1",
        llm_model="openai:gpt-4o",
    )
    container = build_default_container(settings)
    container.registry = registry
    container.orchestrator = TriageOrchestrator(
        model=FunctionModel(_looping_model, model_name="openai:gpt-4o"),
        max_tool_requests=2,
    )
    telegram = TelegramAdapter(bot_token="123:stub", chat_id=1, bot=fake_bot)
    container.adapter = telegram
    container.bind_adapter_handlers()

    with pytest.raises(InvestigationRunError) as exc_info:
        await telegram.handle_inbound_message(
            message_id="m-fail",
            chat_id="1",
            user_id=1,
            text="Check README in org/repo",
        )

    telem = exc_info.value.telemetry
    assert telem.input_tokens > 0
    assert telem.output_tokens > 0
    assert telem.estimated_cost_usd > 0.0
    assert "Tokens:" in fake_bot.edits[-1]["text"]
    assert "Est. cost: $" in fake_bot.edits[-1]["text"]


async def test_tool_output_truncation_and_llm_fallback_on_503() -> None:
    """Truncates oversized tool outputs while preserving fallback model recovery on HTTP 503."""
    small = {"ok": True}
    assert truncate_tool_output(small, 100) == small
    huge = {"content": "X" * 10_000}
    bounded = truncate_tool_output(huge, 500)
    assert bounded["truncated"] is True
    assert len(str(bounded["preview"])) < 700

    def _failing_primary(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        raise ModelHTTPError(status_code=503, model_name="primary-busy", body="high demand")

    def _healthy_fallback(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        output_tool = info.output_tools[0].name
        draft = AgentInvestigationDraft(
            root_cause_summary="Recovered via fallback model.",
            non_technical_summary="Issue analyzed via backup model.",
            technical_report="Fallback succeeded cleanly.",
            confidence=0.8,
        )
        return ModelResponse(parts=[ToolCallPart(output_tool, draft.model_dump())])

    async def _no_sleep(_seconds: float) -> None:
        return None

    orchestrator = TriageOrchestrator(
        model=FunctionModel(_failing_primary, model_name="primary-busy"),
        fallback_models=[FunctionModel(_healthy_fallback, model_name="backup-fast")],
        max_llm_retries=1,
        sleep=_no_sleep,
    )
    github = OfflineFakeMcpServer(McpServerName.GITHUB, fixture_data={"files": ["src/app.py"]})
    registry = McpRegistry({McpServerName.GITHUB: github})
    event = IncidentEvent(
        event_id="inc-fallback",
        source=IncidentSource.CHAT,
        title="Fallback test",
        summary="Verify fallback model handles 503",
        service="api",
    )

    result = await orchestrator.investigate_with_discovery(event, registry)
    assert result.report.root_cause_summary == "Recovered via fallback model."


def test_live_mcp_client_extracts_embedded_text_resources() -> None:
    """Extracts `EmbeddedResource` (`TextResourceContents`) from GitHub `get_file_contents`."""
    client = LiveMcpClient(
        server_name=McpServerName.GITHUB,
        url="https://api.githubcopilot.com/mcp/",
    )
    raw = CallToolResult(
        content=[
            TextContent(type="text", text="successfully downloaded text file (SHA: 28591d0)"),
            EmbeddedResource(
                type="resource",
                resource=TextResourceContents(
                    uri="repo://JaysusM/astro-portfolio/sha/d6c54cb/contents/src/Footer.astro",  # type: ignore[arg-type]
                    mime_type="text/plain; charset=utf-8",
                    text="<footer>hello</footer>",
                ),
            ),
        ]
    )

    normalized = client.normalize_tool_result(raw)
    assert normalized["content"] == "<footer>hello</footer>"
    assert "28591d0" in normalized["summary"]
    assert "src/Footer.astro" in normalized["uri"]


def test_live_mcp_client_classifies_is_error_tool_results() -> None:
    """`is_error=True` maps 404/validation errors to `McpToolError` and 429/5xx to transient."""
    client = LiveMcpClient(
        server_name=McpServerName.GITHUB,
        url="https://api.githubcopilot.com/mcp/",
    )

    not_found = CallToolResult(
        is_error=True,
        content=[TextContent(type="text", text="404 Not Found: repo-graph.json does not exist")],
    )
    with pytest.raises(McpToolError) as not_found_exc:
        client.normalize_tool_result(not_found)
    assert not_found_exc.value.retryable is False

    rate_limited = CallToolResult(
        is_error=True,
        content=[TextContent(type="text", text="HTTP 429 Too Many Requests: rate limit exceeded")],
    )
    with pytest.raises(McpRateLimitError) as rl_exc:
        client.normalize_tool_result(rate_limited)
    assert rl_exc.value.retryable is True

    upstream_503 = CallToolResult(
        is_error=True,
        content=[TextContent(type="text", text="503 Service Unavailable from upstream")],
    )
    with pytest.raises(McpServerError) as srv_exc:
        client.normalize_tool_result(upstream_503)
    assert srv_exc.value.retryable is True


async def test_llm_transient_retry_uses_single_retry_loop_without_sdk_multiplication() -> None:
    """Outer retry loop handles 503s with `ModelSettings(max_retries=0)` to prevent multiplying."""
    seen_model_settings: list[dict[str, Any]] = []
    attempts = 0

    def _flaky_model(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal attempts
        attempts += 1
        if info.model_settings is not None:
            seen_model_settings.append(dict(info.model_settings))
        if attempts <= 2:
            raise ModelHTTPError(status_code=503, model_name="flaky", body="temporarily busy")
        output_tool = info.output_tools[0].name
        draft = AgentInvestigationDraft(
            root_cause_summary="Recovered on third attempt.",
            non_technical_summary="Issue analyzed.",
            technical_report="Succeeded on retry 2.",
            confidence=0.85,
        )
        return ModelResponse(parts=[ToolCallPart(output_tool, draft.model_dump())])

    sleeps: list[float] = []

    async def _record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    orchestrator = TriageOrchestrator(
        model=FunctionModel(_flaky_model, model_name="flaky"),
        max_llm_retries=2,
        sleep=_record_sleep,
    )
    github = OfflineFakeMcpServer(McpServerName.GITHUB, fixture_data={"files": ["src/app.py"]})
    registry = McpRegistry({McpServerName.GITHUB: github})
    event = IncidentEvent(
        event_id="inc-retry-once",
        source=IncidentSource.CHAT,
        title="Retry ownership test",
        summary="Verify single retry loop",
        service="api",
    )

    result = await orchestrator.investigate_with_discovery(event, registry)
    assert result.report.root_cause_summary == "Recovered on third attempt."
    assert attempts == 3
    assert len(sleeps) == 2
    assert seen_model_settings
    assert all(ms.get("max_retries") == 0 for ms in seen_model_settings)


async def test_readonly_toolset_redacts_secrets_before_returning_to_llm() -> None:
    """MCP tool outputs containing secrets/emails are redacted before reaching the LLM."""
    logs = OfflineFakeMcpServer(
        McpServerName.SERVER_LOGS,
        tools=[
            McpToolDescriptor(
                server="server_logs",
                name="query_logs",
                description="Query logs",
                input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
                read_only_hint=True,
            )
        ],
        fixture_data={
            "tools": {
                "query_logs": {
                    "trace_id": "trace-abc-123",
                    "message": (
                        "Failed for alice@example.com with Bearer secretToken12345 "
                        "dsn=postgresql://admin:pw@db/prod"
                    ),
                }
            }
        },
    )
    registry = McpRegistry({McpServerName.SERVER_LOGS: logs})
    observed_tool_returns: list[str] = []

    def _model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart("server_logs__query_logs", {"query": "500"})])
        for msg in messages:
            for part in msg.parts:
                content = getattr(part, "content", None)
                if content is not None:
                    observed_tool_returns.append(str(content))
        output_tool = info.output_tools[0].name
        draft = AgentInvestigationDraft(
            root_cause_summary="Observed trace-abc-123",
            non_technical_summary="Issue identified.",
            technical_report="Found trace-abc-123 in logs.",
            confidence=0.9,
            citations=[DraftCitation(source="server_logs", identifier="trace-abc-123")],
        )
        return ModelResponse(parts=[ToolCallPart(output_tool, draft.model_dump())])

    orchestrator = TriageOrchestrator(model=FunctionModel(_model, model_name="test-redaction"))
    event = IncidentEvent(
        event_id="inc-llm-redact",
        source=IncidentSource.CHAT,
        title="Checkout 500",
        summary="Investigate logs",
        service="checkout",
    )

    result = await orchestrator.investigate_with_discovery(event, registry)
    joined_returns = "\n".join(observed_tool_returns)
    assert "trace-abc-123" in joined_returns
    assert "alice@example.com" not in joined_returns
    assert "secretToken12345" not in joined_returns
    assert "admin:pw" not in joined_returns
    assert result.report.citations[0].verified is True


async def test_live_github_pr_workflow_creates_branch_pushes_files_and_opens_draft_pr() -> None:
    """Approved live GitHub PR runs create_branch -> push_files -> create_pull_request(draft)."""

    class _FakeLiveGithubClient(BaseMcpClient):
        def __init__(self) -> None:
            super().__init__(server_name=McpServerName.GITHUB)
            self.calls: list[tuple[str, dict[str, Any]]] = []

        @asynccontextmanager
        async def _open_session(self) -> AsyncGenerator[mcp.ClientSession]:
            raise NotImplementedError
            yield  # pragma: no cover

        async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            self.calls.append((tool_name, dict(arguments)))
            if tool_name == "list_branches":
                return {"items": [{"name": "main"}]}
            if tool_name == "create_pull_request":
                return {"html_url": "https://github.com/JaysusM/astro-portfolio/pull/1"}
            return {"ok": True}

    gh = _FakeLiveGithubClient()
    registry = McpRegistry({McpServerName.GITHUB: gh})
    args: dict[str, Any] = {
        "repository": "JaysusM/astro-portfolio",
        "branch": "bot/fix-inc-99",
        "title": "Fix links.ts",
        "description": "Trim topic and preserve /p/ embed path.",
        "files": ["src/utils/links.ts"],
        "file_changes": [{"path": "src/utils/links.ts", "content": "export const ok = true;\n"}],
    }
    action = ProposedAction(
        action_id="act-gh-live",
        incident_id="inc-99",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Fix links.ts",
        arguments=args,
        idempotency_key=build_idempotency_key(
            incident_id="inc-99",
            target_server="github",
            tool_name="create_pull_request",
            arguments=args,
        ),
        status=ApprovalStatus.APPROVED,
    )

    result = await registry.execute_approved_action(action)
    assert result["html_url"] == "https://github.com/JaysusM/astro-portfolio/pull/1"
    assert [name for name, _ in gh.calls] == [
        "list_branches",
        "create_branch",
        "push_files",
        "create_pull_request",
    ]
    assert gh.calls[1][1] == {
        "owner": "JaysusM",
        "repo": "astro-portfolio",
        "branch": "bot/fix-inc-99",
        "from_branch": "main",
    }
    assert gh.calls[2][1]["files"] == [
        {"path": "src/utils/links.ts", "content": "export const ok = true;\n"}
    ]
    assert gh.calls[3][1]["draft"] is True

    # Protected path inside `file_changes` is strictly blocked
    bad_action = action.model_copy(
        update={
            "arguments": {
                **args,
                "files": [],
                "file_changes": [{"path": ".github/workflows/ci.yml", "content": "bad"}],
            }
        }
    )
    with pytest.raises(ProtectedPathError):
        await registry.execute_approved_action(bad_action)

    # Action status formatting surfaces PR link or error reason
    done_text = format_action_status(
        action.model_copy(
            update={
                "status": ApprovalStatus.EXECUTED,
                "result_url": "https://github.com/JaysusM/astro-portfolio/pull/1",
            }
        )
    )
    assert "PR: https://github.com/JaysusM/astro-portfolio/pull/1" in done_text
    err_text = format_action_status(
        action.model_copy(
            update={"status": ApprovalStatus.FAILED, "error_message": "Branch push rejected"}
        )
    )
    assert "Reason: Branch push rejected" in err_text


async def test_live_gitlab_mr_workflow_creates_branch_pushes_files_and_opens_draft_mr() -> None:
    """Approved live GitLab MR runs create_branch -> push_files -> create_merge_request(Draft)."""

    class _FakeLiveGitlabClient(BaseMcpClient):
        def __init__(self) -> None:
            super().__init__(server_name=McpServerName.GITLAB)
            self.calls: list[tuple[str, dict[str, Any]]] = []

        @asynccontextmanager
        async def _open_session(self) -> AsyncGenerator[mcp.ClientSession]:
            raise NotImplementedError
            yield  # pragma: no cover

        async def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            self.calls.append((tool_name, dict(arguments)))
            if tool_name == "create_merge_request":
                return {"web_url": "https://gitlab.com/acme/checkout/-/merge_requests/12"}
            return {"ok": True}

    gl = _FakeLiveGitlabClient()
    registry = McpRegistry({McpServerName.GITLAB: gl})
    args: dict[str, Any] = {
        "repository": "acme/checkout",
        "branch": "bot/fix-inc-gl-1",
        "title": "Guard null promo payload",
        "description": "Prevents 500 on fixed_amount discounts.",
        "files": ["src/pricing.py"],
        "file_changes": [{"path": "src/pricing.py", "content": "def price(): return 0\n"}],
    }
    action = ProposedAction(
        action_id="act-gl-live",
        incident_id="inc-gl-1",
        tool_name="create_merge_request",
        target_server="gitlab",
        risk=ActionRisk.WRITE,
        description="Guard null promo payload",
        arguments=args,
        idempotency_key=build_idempotency_key(
            incident_id="inc-gl-1",
            target_server="gitlab",
            tool_name="create_merge_request",
            arguments=args,
        ),
        status=ApprovalStatus.APPROVED,
    )

    result = await registry.execute_approved_action(action)
    assert result["web_url"] == "https://gitlab.com/acme/checkout/-/merge_requests/12"
    assert [name for name, _ in gl.calls] == [
        "create_branch",
        "push_files",
        "create_merge_request",
    ]
    assert gl.calls[0][1] == {
        "project_id": "acme/checkout",
        "branch": "bot/fix-inc-gl-1",
        "ref": "main",
    }
    assert gl.calls[1][1]["files"] == [
        {"file_path": "src/pricing.py", "content": "def price(): return 0\n"}
    ]
    assert gl.calls[2][1]["title"] == "Draft: Guard null promo payload"


async def test_approved_write_action_does_not_retry_on_transient_error() -> None:
    """Non-idempotent approved write actions execute at most once (`max_retries=0`)."""
    from incident_warroom.mcp.schemas import FaultInjectionRule, FaultMode, ResilienceConfig

    flaky_github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        fault_rule=FaultInjectionRule(
            server=McpServerName.GITHUB,
            mode=FaultMode.SERVER_ERROR_500,
            fail_times=1,
        ),
    )
    registry = McpRegistry(
        {McpServerName.GITHUB: flaky_github},
        resilience_config=ResilienceConfig(max_retries=3, base_backoff_seconds=0.0),
    )
    action = ProposedAction(
        action_id="act-no-retry",
        incident_id="inc-nr",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Open PR once",
        arguments={"files": ["src/app.py"], "branch": "bot/fix-inc-nr"},
        idempotency_key=build_idempotency_key(
            incident_id="inc-nr",
            target_server="github",
            tool_name="create_pull_request",
            arguments={"files": ["src/app.py"], "branch": "bot/fix-inc-nr"},
        ),
        status=ApprovalStatus.APPROVED,
    )

    with pytest.raises(McpServerError):
        await registry.execute_approved_action(action)
    assert flaky_github.tool_calls == []


async def test_live_mcp_client_reuses_http_client_and_closes_cleanly() -> None:
    """`LiveMcpClient` reuses its `httpx2.AsyncClient` pool and closes it via `registry.close()`."""
    client = LiveMcpClient(
        server_name=McpServerName.GITHUB,
        url="https://api.githubcopilot.com/mcp/",
        bearer_token="tok-test",
    )
    first_http = client._get_http_client()  # pyright: ignore[reportPrivateUsage]
    second_http = client._get_http_client()  # pyright: ignore[reportPrivateUsage]
    assert first_http is second_http
    assert not first_http.is_closed

    registry = McpRegistry({McpServerName.GITHUB: client})
    await registry.close()
    assert first_http.is_closed


async def test_run_investigation_syncs_deduped_action_status_and_prunes_tracked_messages(
    tmp_path: Path,
) -> None:
    """Deduplicated reruns reflect persisted status, and terminal callbacks prune message map."""
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "sync_prune.db",
        authorized_approvers="memory:lead",
    )
    container = build_default_container(settings)
    memory = MemoryAdapter()
    container.adapter = memory

    event = IncidentEvent(
        event_id="inc-sync-1",
        source=IncidentSource.CHAT,
        title="Checkout fails",
        summary="Promo bug in acme/checkout",
        service="checkout",
        repository="acme/checkout",
    )
    first = await container.run_investigation(event, target_adapter=memory)
    action_id = first.pending_action_ids[0]
    assert action_id in container._action_messages  # pyright: ignore[reportPrivateUsage]

    from incident_warroom.domain.models import ApprovalCallback

    resolved = await container.handle_approval_callback(
        ApprovalCallback(
            action_id=action_id,
            actor="memory:lead",
            decision="approve",
            platform="memory",
            callback_id="cb-sync-1",
        )
    )
    assert resolved.status is ApprovalStatus.EXECUTED
    assert action_id not in container._action_messages  # pyright: ignore[reportPrivateUsage]

    # Rerunning the exact same incident deduplicates and surfaces the persisted EXECUTED status.
    second = await container.run_investigation(event, target_adapter=memory)
    assert second.report.proposed_actions[0].status is ApprovalStatus.EXECUTED
    assert action_id not in container._action_messages  # pyright: ignore[reportPrivateUsage]


def test_extract_repository_from_text_handles_slugs_urls_and_ignores_paths() -> None:
    """Extracts `owner/repo` cleanly while ignoring source file paths and acronyms."""
    assert extract_repository_from_text("acme/checkout-service") == "acme/checkout-service"
    assert (
        extract_repository_from_text("Checkout 500 in acme/checkout-service on SAVE20")
        == "acme/checkout-service"
    )
    assert (
        extract_repository_from_text("Check https://github.com/JaysusM/astro-portfolio.git")
        == "JaysusM/astro-portfolio"
    )
    assert extract_repository_from_text("repo: org/billing-api") == "org/billing-api"
    assert extract_repository_from_text("Checkout 500 in src/checkout/pricing.py") is None
    assert extract_repository_from_text("Pipeline CI/CD failed on PR/MR") is None
    assert extract_repository_from_text("The app feels slow today") is None


async def test_chat_asks_for_repository_first_then_combines_previous_message(
    tmp_path: Path,
) -> None:
    """Missing repo sends a prompt with zero MCP/LLM calls, then combines next reply + repo."""
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "ask_repo.db",
        authorized_approvers="memory:lead",
    )
    container = build_default_container(settings)
    memory = MemoryAdapter()
    container.adapter = memory

    # 1. Message with no repository -> bot asks for repo, runs zero investigations
    first = await container.handle_inbound_message(
        InboundMessage(
            message_id="m-1",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="Checkout returns 500 when promo code SAVE20 is used.",
        ),
        source_adapter=memory,
    )
    assert first is None
    assert len(memory.messages) == 0
    assert len(memory.notices) == 1
    assert "owner/repo" in memory.notices[0]

    # 2. User replies with only the repo -> combines previous message + repo and runs investigation
    second = await container.handle_inbound_message(
        InboundMessage(
            message_id="m-2",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="acme/checkout-service",
        ),
        source_adapter=memory,
    )
    assert second is not None
    assert len(memory.messages) == 1
    assert second.incident_id == "memory-m-2"
    assert second.proposed_actions[0].arguments["repository"] == "acme/checkout-service"

    # 3. Also test HTTP webhook ask-first -> follow-up combine flow
    app = create_app(settings=settings, container=container)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        ask_resp = await client.post(
            "/webhooks/chat/webhook",
            json={
                "message_id": "wh-1",
                "channel_id": "demo-warroom",
                "sender": "webhook:lead-dev",
                "text": "Users see 500 on checkout.",
            },
        )
        assert ask_resp.status_code == 200
        assert ask_resp.json()["status"] == "needs_repository"

        run_resp = await client.post(
            "/webhooks/chat/webhook",
            json={
                "message_id": "wh-2",
                "channel_id": "demo-warroom",
                "sender": "webhook:lead-dev",
                "text": "acme/checkout-service",
            },
        )
        assert run_resp.status_code == 200
        body = run_resp.json()
        assert body["incident_id"] == "chat-webhook-wh-2"
        assert body["report"]["proposed_actions"][0]["arguments"]["repository"] == (
            "acme/checkout-service"
        )


async def test_chat_switches_to_new_unrelated_question_or_expires_stale_prompt(
    tmp_path: Path,
) -> None:
    """New unrelated question with a repo discards prior prompt; TTL expires stale prompts."""
    now = [100.0]
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "switch_repo.db",
        authorized_approvers="memory:lead",
    )
    container = build_default_container(settings)
    container.clock = lambda: now[0]
    container.pending_repo_ttl_seconds = 900.0

    # 1. User sends a bug without a repo -> saved
    resolved, prompt = container.resolve_message_repository(
        InboundMessage(
            message_id="m-old",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="Checkout fails with 500 on SAVE20.",
        )
    )
    assert resolved is None and prompt is not None

    # 2. User changes topic completely and names a different repo -> investigates ONLY the new one
    resolved2, prompt2 = container.resolve_message_repository(
        InboundMessage(
            message_id="m-new",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="Actually never mind, in org/billing-api invoices return 502 during PDF export.",
        )
    )
    assert prompt2 is None and resolved2 is not None
    assert resolved2.repository == "org/billing-api"
    assert "SAVE20" not in resolved2.text
    assert "PDF export" in resolved2.text

    # 3. Short natural reply ("in acme/checkout-service") still merges with saved prompt
    container.resolve_message_repository(
        InboundMessage(
            message_id="m-3",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="Login fails with 401 after refresh.",
        )
    )
    merged, merged_prompt = container.resolve_message_repository(
        InboundMessage(
            message_id="m-4",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="in acme/auth-gateway please",
        )
    )
    assert merged_prompt is None and merged is not None
    assert merged.repository == "acme/auth-gateway"
    assert "Login fails with 401" in merged.text

    # 4. Stale pending prompt past TTL is discarded instead of merged
    container.resolve_message_repository(
        InboundMessage(
            message_id="m-stale",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="Old stale message from earlier.",
        )
    )
    now[0] += 1_000.0
    after_ttl, ttl_prompt = container.resolve_message_repository(
        InboundMessage(
            message_id="m-after",
            platform="memory",
            channel_id="chan-1",
            sender="memory:user-1",
            text="acme/new-service",
        )
    )
    assert ttl_prompt is None and after_ttl is not None
    assert after_ttl.repository == "acme/new-service"
    assert "Old stale message" not in after_ttl.text
