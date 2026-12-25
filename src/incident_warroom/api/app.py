"""FastAPI application factory, dependency wiring, and investigation/webhook endpoints."""

import json
import logging
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, cast

from fastapi import FastAPI, HTTPException, Request, status

from incident_warroom import __version__
from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.formatting import format_telemetry_footer
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.telemetry import TelemetryTracker
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.schemas import (
    ActionDecisionRequest,
    ChatWebhookRequest,
    HealthResponse,
    InvestigationResponse,
    ManualInvestigationRequest,
)
from incident_warroom.api.webhooks import (
    normalize_chat_webhook,
    normalize_github_webhook,
    normalize_manual_investigation,
    normalize_sentry_webhook,
    verify_hmac_sha256,
)
from incident_warroom.config import ChatAdapterKind, RuntimeMode, Settings, get_settings
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.errors import (
    ActionNotFoundError,
    ActionNotPermittedError,
    InvalidStateTransitionError,
    ProtectedPathError,
    UnauthorizedApproverError,
)
from incident_warroom.domain.models import (
    ApprovalCallback,
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.clients import LiveMcpClient, StdioMcpClient
from incident_warroom.mcp.errors import McpToolDiscoveryError
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import (
    OFFICIAL_MCP_URLS,
    McpProvider,
    McpServerName,
    ResilienceConfig,
)
from incident_warroom.storage.store import SqliteApprovalStore

logger = logging.getLogger(__name__)


def _configure_logging(level_name: str) -> None:
    """Attach a concise console handler to the `incident_warroom` logger if not already set."""
    pkg_logger = logging.getLogger("incident_warroom")
    level = getattr(logging, level_name.upper(), logging.INFO)
    pkg_logger.setLevel(level)
    if not pkg_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)-5s [%(name)s] %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        pkg_logger.addHandler(handler)
        pkg_logger.propagate = False


def _inbound_message_to_event(message: InboundMessage) -> IncidentEvent:
    first_line = message.text.splitlines()[0].strip() if message.text.splitlines() else message.text
    title = (first_line or "Reported incident")[:160]
    return IncidentEvent(
        event_id=f"{message.platform}-{message.message_id}",
        source=IncidentSource.CHAT,
        title=title,
        summary=message.text,
        service=message.repository or "unspecified-service",
        repository=message.repository,
        channel_id=message.channel_id,
        requested_by=message.sender,
        raw_payload=message.model_dump(mode="json"),
        received_at=message.received_at,
    )


@dataclass
class AppContainer:
    """Application dependency container shared across FastAPI routes and ChatOps adapter."""

    settings: Settings
    store: SqliteApprovalStore
    policy: AccessPolicy
    registry: McpRegistry
    orchestrator: TriageOrchestrator
    approval_gate: ApprovalGateService
    adapter: ChatAdapter | None = None
    _initialized: bool = field(default=False, init=False, repr=False)
    _action_messages: dict[str, tuple[ChatAdapter, str]] = field(
        default_factory=dict[str, tuple[ChatAdapter, str]],
        init=False,
        repr=False,
    )

    def bind_adapter_handlers(self) -> None:
        """Bind inbound message and approval handlers onto the configured live adapter."""
        adapter = self.adapter
        if not isinstance(adapter, (TelegramAdapter, DiscordAdapter, WebhookAdapter)):
            return

        async def _on_message(
            msg: InboundMessage,
            *,
            bound_adapter: ChatAdapter = adapter,
        ) -> InvestigationReport:
            return await self.handle_inbound_message(msg, source_adapter=bound_adapter)

        skip_self = adapter if isinstance(adapter, (TelegramAdapter, DiscordAdapter)) else None

        async def _on_approval(
            callback: ApprovalCallback,
            *,
            skip_adapter: ChatAdapter | None = skip_self,
        ) -> ProposedAction:
            return await self.handle_approval_callback(
                callback,
                skip_adapter=skip_adapter,
            )

        adapter.set_handlers(
            on_message=_on_message,
            on_approval=_on_approval,
        )

    async def ensure_initialized(self) -> None:
        """Idempotently initialize SQLite storage via Alembic migrations."""
        if not self._initialized:
            await self.store.initialize()
            self._initialized = True

    async def startup(self) -> None:
        """Initialize persistence and start the configured ChatOps adapter."""
        await self.ensure_initialized()
        self.bind_adapter_handlers()
        if self.adapter is not None:
            await self.adapter.start()
        adapter_name = self.adapter.platform if self.adapter is not None else "none"
        logger.info(
            "Incident Warroom ready (mode=%s, model=%s, adapter=%s)",
            self.settings.warroom_mode.value,
            self.settings.llm_model,
            adapter_name,
        )

    async def shutdown(self) -> None:
        """Gracefully stop the configured ChatOps adapter."""
        if self.adapter is not None:
            await self.adapter.stop()
        logger.info("Incident Warroom stopped.")

    async def handle_inbound_message(
        self,
        message: InboundMessage,
        *,
        source_adapter: ChatAdapter | None = None,
    ) -> InvestigationReport:
        """Investigate an inbound chat message and publish the dual report back to chat."""
        event = _inbound_message_to_event(message)
        response = await self.run_investigation(event, target_adapter=source_adapter)
        return response.report

    async def handle_approval_callback(
        self,
        callback: ApprovalCallback,
        *,
        skip_adapter: ChatAdapter | None = None,
    ) -> ProposedAction:
        """Route an approval decision through `ApprovalGateService` and update tracked message."""
        await self.ensure_initialized()
        logger.info(
            "Approval decision received: action=%s actor=%s decision=%s platform=%s",
            callback.action_id,
            callback.actor,
            callback.decision,
            callback.platform,
        )
        resolved = await self.approval_gate.handle_callback(callback)
        logger.info(
            "Approval resolved: action=%s status=%s",
            resolved.action_id,
            resolved.status.value,
        )
        tracked = self._action_messages.get(resolved.action_id)
        if tracked is not None:
            adapter, message_id = tracked
            if adapter is not skip_adapter:
                await adapter.update_action_status(message_id, resolved)
        return resolved

    async def run_investigation(
        self,
        event: IncidentEvent,
        *,
        target_adapter: ChatAdapter | None = None,
    ) -> InvestigationResponse:
        """Execute read-only MCP investigation -> enqueue pending PRs -> publish report."""
        await self.ensure_initialized()
        logger.info(
            "[%s] 10%% - Starting investigation (source=%s, title=%r)",
            event.event_id,
            event.source.value,
            event.title,
        )

        active_adapter = target_adapter if target_adapter is not None else self.adapter
        progress_message_id: str | None = None
        if isinstance(active_adapter, (TelegramAdapter, DiscordAdapter)):
            try:
                progress_message_id = await active_adapter.start_progress_message(event.title)
            except Exception:
                logger.debug(
                    "[%s] Could not send initial progress message on %s",
                    event.event_id,
                    active_adapter.platform,
                )

        async def _report_progress(percent: int, stage: str) -> None:
            logger.info("[%s] %d%% - %s", event.event_id, percent, stage)
            if progress_message_id is not None and isinstance(
                active_adapter, (TelegramAdapter, DiscordAdapter)
            ):
                await active_adapter.update_progress_message(
                    progress_message_id,
                    percent,
                    stage,
                    title=event.title,
                )

        try:
            if self.settings.warroom_mode is RuntimeMode.LIVE:
                result = await self.orchestrator.investigate_with_discovery(
                    event,
                    self.registry,
                    on_progress=_report_progress,
                )
                server_health: dict[str, McpServerHealth] = dict(result.server_health)
            else:
                await _report_progress(35, "Gathering offline read-only MCP context...")
                context = await self.registry.gather_incident_context(event)
                await _report_progress(75, "Running offline triage...")
                result = await self.orchestrator.triage(event, context)
                server_health = dict(context.server_health)
        except Exception as exc:
            if isinstance(exc, InvestigationRunError):
                telem = exc.telemetry
                footer = format_telemetry_footer(telem)
                logger.error(
                    "[%s] Investigation failed after %.0fms (%d in / %d out, $%.4f): %s",
                    event.event_id,
                    telem.latency_ms,
                    telem.input_tokens,
                    telem.output_tokens,
                    telem.estimated_cost_usd,
                    exc,
                )
                error_text = f"{exc}\n\n{footer}"
            else:
                logger.error("[%s] Investigation failed: %s", event.event_id, exc)
                error_text = str(exc)
            if progress_message_id is not None and isinstance(
                active_adapter, (TelegramAdapter, DiscordAdapter)
            ):
                await active_adapter.fail_progress_message(progress_message_id, error_text)
                exc.add_note("progress_notified")
            raise

        pending_ids: list[str] = []
        for action in result.report.proposed_actions:
            persisted = await self.approval_gate.propose_action(action)
            pending_ids.append(persisted.action_id)

        logger.info(
            "[%s] 100%% - Completed in %.0fms (%d in / %d out, $%.4f, %d proposed action(s))",
            event.event_id,
            result.telemetry.latency_ms,
            result.telemetry.input_tokens,
            result.telemetry.output_tokens,
            result.telemetry.estimated_cost_usd,
            len(pending_ids),
        )

        if active_adapter is not None:
            if isinstance(active_adapter, (TelegramAdapter, DiscordAdapter)):
                message_id = await active_adapter.post_report(
                    result.report,
                    server_health=server_health,
                    telemetry=result.telemetry,
                    replace_message_id=progress_message_id,
                )
            else:
                message_id = await active_adapter.post_report(
                    result.report,
                    server_health=server_health,
                    telemetry=result.telemetry,
                )
            for action_id in pending_ids:
                self._action_messages[action_id] = (active_adapter, message_id)

        return InvestigationResponse(
            incident_id=event.event_id,
            report=result.report,
            server_health=server_health,
            pending_action_ids=pending_ids,
            telemetry=result.telemetry,
        )


def _secret_value(secret: Any) -> str | None:
    if secret is None:
        return None
    value = str(secret.get_secret_value()).strip()
    return value or None


def _build_providers(settings: Settings, policy: AccessPolicy) -> dict[McpServerName, McpProvider]:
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
    github_headers = {"X-MCP-Toolsets": github_toolsets} if github_toolsets else {}

    live_specs: list[
        tuple[
            McpServerName,
            str | None,
            str | None,
            str | None,
            dict[str, str],
            dict[str, str],
        ]
    ] = [
        (
            McpServerName.GITHUB,
            settings.github_mcp_url,
            settings.github_mcp_command,
            github_token,
            {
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
            github_headers,
        ),
        (
            McpServerName.GITLAB,
            settings.gitlab_mcp_url,
            settings.gitlab_mcp_command,
            gitlab_token,
            (
                {
                    "GITLAB_PERSONAL_ACCESS_TOKEN": gitlab_token,
                    "GITLAB_TOKEN": gitlab_token,
                }
                if gitlab_token
                else {}
            ),
            {},
        ),
        (
            McpServerName.SERVER_LOGS,
            settings.server_logs_mcp_url,
            settings.server_logs_mcp_command,
            None,
            {},
            {},
        ),
        (
            McpServerName.SENTRY,
            settings.sentry_mcp_url,
            settings.sentry_mcp_command,
            sentry_token,
            {
                **({"SENTRY_AUTH_TOKEN": sentry_token} if sentry_token else {}),
                **({"SENTRY_ORG": settings.sentry_org} if settings.sentry_org else {}),
            },
            {},
        ),
        (
            McpServerName.LINEAR,
            settings.linear_mcp_url,
            settings.linear_mcp_command,
            linear_key,
            {"LINEAR_API_KEY": linear_key} if linear_key else {},
            {},
        ),
        (
            McpServerName.DATABASE,
            settings.database_mcp_url,
            settings.database_mcp_command,
            None,
            {},
            {},
        ),
    ]

    providers: dict[McpServerName, McpProvider] = {}
    for server_name, url, command, token, child_env, extra_headers in live_specs:
        if url and url.strip():
            providers[server_name] = LiveMcpClient(
                server_name=server_name,
                url=url.strip(),
                bearer_token=token,
                extra_headers=extra_headers,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
        elif command and command.strip():
            providers[server_name] = StdioMcpClient.from_command_line(
                server_name=server_name,
                command_line=command.strip(),
                env=child_env,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
        elif token and server_name in OFFICIAL_MCP_URLS:
            providers[server_name] = LiveMcpClient(
                server_name=server_name,
                url=OFFICIAL_MCP_URLS[server_name],
                bearer_token=token,
                extra_headers=extra_headers,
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
    orchestrator = TriageOrchestrator(
        model=model_name,
        fallback_models=fallback_models,
        telemetry_tracker=telemetry,
        policy=policy,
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
    )
    container.bind_adapter_handlers()
    return container


def _parse_json_dict(body: bytes) -> dict[str, Any]:
    try:
        parsed: Any = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )
    typed_dict = cast(dict[object, Any], parsed)
    return {str(k): v for k, v in typed_dict.items()}


def create_app(
    settings: Settings | None = None,
    *,
    container: AppContainer | None = None,
) -> FastAPI:
    """Create and configure the `incident-warroom` FastAPI application."""
    resolved_settings = settings or (container.settings if container else get_settings())
    _configure_logging(resolved_settings.log_level)
    resolved_container = container or build_default_container(resolved_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        await resolved_container.startup()
        try:
            yield
        finally:
            await resolved_container.shutdown()

    application = FastAPI(
        title="incident-warroom",
        version=__version__,
        description=(
            "Decoupled ChatOps bug-investigation engine with server-side "
            "Human-in-the-Loop approval gates."
        ),
        lifespan=lifespan,
    )
    application.state.container = resolved_container

    async def _run_or_503(event: IncidentEvent) -> InvestigationResponse:
        try:
            return await resolved_container.run_investigation(event)
        except McpToolDiscoveryError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except InvestigationRunError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "error": str(exc),
                    "telemetry": exc.telemetry.model_dump(mode="json"),
                },
            ) from exc

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Return service liveness, version, and active runtime mode."""
        return HealthResponse(
            status="ok",
            service="incident-warroom",
            version=__version__,
            mode=resolved_settings.warroom_mode,
        )

    @application.post(
        "/investigations",
        response_model=InvestigationResponse,
        tags=["investigations"],
    )
    async def create_investigation(payload: ManualInvestigationRequest) -> InvestigationResponse:
        """Run a read-only bug investigation from a direct API request."""
        event = normalize_manual_investigation(payload)
        return await _run_or_503(event)

    @application.post(
        "/webhooks/chat/{platform}",
        response_model=InvestigationResponse,
        tags=["webhooks"],
    )
    async def chat_webhook(platform: str, request: Request) -> InvestigationResponse:
        """Ingest a generic chat webhook (Slack, Teams, Mattermost, or custom URL)."""
        body = await request.body()
        if resolved_settings.chat_webhook_secret is not None:
            sig = request.headers.get("X-Warroom-Signature-256")
            if not verify_hmac_sha256(
                body,
                sig,
                resolved_settings.chat_webhook_secret.get_secret_value(),
                prefix="sha256=",
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid chat webhook signature.",
                )

        parsed = ChatWebhookRequest.model_validate(_parse_json_dict(body))
        _, event = normalize_chat_webhook(platform, parsed)
        return await _run_or_503(event)

    @application.post(
        "/webhooks/github",
        response_model=InvestigationResponse,
        tags=["webhooks"],
    )
    async def github_webhook(request: Request) -> InvestigationResponse:
        """Ingest optional GitHub issue/workflow webhooks with HMAC-SHA256 verification."""
        body = await request.body()
        if resolved_settings.github_webhook_secret is not None:
            sig = request.headers.get("X-Hub-Signature-256")
            if not verify_hmac_sha256(
                body,
                sig,
                resolved_settings.github_webhook_secret.get_secret_value(),
                prefix="sha256=",
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid GitHub webhook signature.",
                )

        payload = _parse_json_dict(body)
        delivery_id = request.headers.get("X-GitHub-Delivery")
        event = normalize_github_webhook(payload, delivery_id=delivery_id)
        return await _run_or_503(event)

    @application.post(
        "/webhooks/sentry",
        response_model=InvestigationResponse,
        tags=["webhooks"],
    )
    async def sentry_webhook(request: Request) -> InvestigationResponse:
        """Ingest optional Sentry issue alert webhooks with HMAC-SHA256 verification."""
        body = await request.body()
        if resolved_settings.sentry_webhook_secret is not None:
            sig = request.headers.get("Sentry-Hook-Signature")
            if not verify_hmac_sha256(
                body,
                sig,
                resolved_settings.sentry_webhook_secret.get_secret_value(),
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Sentry webhook signature.",
                )

        payload = _parse_json_dict(body)
        event = normalize_sentry_webhook(payload)
        return await _run_or_503(event)

    @application.post(
        "/actions/{action_id}/decision",
        response_model=ProposedAction,
        tags=["approvals"],
    )
    async def decide_action(action_id: str, payload: ActionDecisionRequest) -> ProposedAction:
        """Route a Human-in-the-Loop approve/dismiss decision into `ApprovalGateService`."""
        await resolved_container.ensure_initialized()
        callback = ApprovalCallback(
            action_id=action_id,
            actor=payload.actor,
            decision=payload.decision,
            platform=payload.platform,
            callback_id=payload.callback_id or f"cb-{uuid.uuid4().hex[:12]}",
        )
        try:
            return await resolved_container.handle_approval_callback(callback)
        except ActionNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except UnauthorizedApproverError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except (ProtectedPathError, ActionNotPermittedError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except InvalidStateTransitionError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return application


app = create_app()
