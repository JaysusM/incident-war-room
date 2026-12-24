"""FastAPI application factory, dependency wiring, and investigation/webhook endpoints."""

import json
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from incident_warroom import __version__
from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.agent.telemetry import TelemetryTracker, TriageTelemetry
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.webhooks import (
    ActionDecisionRequest,
    ChatWebhookRequest,
    ManualInvestigationRequest,
    normalize_chat_webhook,
    normalize_github_webhook,
    normalize_manual_investigation,
    normalize_sentry_webhook,
    verify_hmac_sha256,
)
from incident_warroom.config import RuntimeMode, Settings, get_settings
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
    IncidentEvent,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.clients import LiveMcpClient
from incident_warroom.mcp.errors import McpToolDiscoveryError
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpProvider, McpRegistry, McpServerName
from incident_warroom.mcp.resilience import ResilienceConfig
from incident_warroom.storage.store import SqliteApprovalStore


class HealthResponse(BaseModel):
    """Liveness response payload for `GET /health`."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"]
    service: str
    version: str
    mode: RuntimeMode


class InvestigationResponse(BaseModel):
    """Structured response returned after running an investigation pipeline."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    report: InvestigationReport
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
    pending_action_ids: list[str] = Field(default_factory=list)
    telemetry: TriageTelemetry


@dataclass
class AppContainer:
    """Application dependency container shared across FastAPI routes."""

    settings: Settings
    store: SqliteApprovalStore
    policy: AccessPolicy
    registry: McpRegistry
    orchestrator: TriageOrchestrator
    approval_gate: ApprovalGateService
    adapter: ChatAdapter | None = None
    _initialized: bool = field(default=False, init=False, repr=False)

    async def ensure_initialized(self) -> None:
        """Idempotently initialize SQLite storage via Alembic migrations."""
        if not self._initialized:
            await self.store.initialize()
            self._initialized = True

    async def run_investigation(self, event: IncidentEvent) -> InvestigationResponse:
        """Execute read-only MCP gather -> triage -> enqueue pending PRs -> publish report."""
        await self.ensure_initialized()
        context = await self.registry.gather_incident_context(event)
        result = await self.orchestrator.triage(event, context)

        pending_ids: list[str] = []
        for action in result.report.proposed_actions:
            persisted = await self.approval_gate.propose_action(action)
            pending_ids.append(persisted.action_id)

        if self.adapter is not None:
            await self.adapter.post_report(
                result.report,
                server_health=context.server_health,
                telemetry=result.telemetry,
            )

        return InvestigationResponse(
            incident_id=event.event_id,
            report=result.report,
            server_health=context.server_health,
            pending_action_ids=pending_ids,
            telemetry=result.telemetry,
        )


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

    providers: dict[McpServerName, McpProvider] = {}
    live_specs: list[tuple[McpServerName, str | None, str | None]] = [
        (
            McpServerName.GITHUB,
            settings.github_mcp_url,
            settings.github_token.get_secret_value() if settings.github_token else None,
        ),
        (
            McpServerName.GITLAB,
            settings.gitlab_mcp_url,
            settings.gitlab_token.get_secret_value() if settings.gitlab_token else None,
        ),
        (McpServerName.SERVER_LOGS, settings.server_logs_mcp_url, None),
        (
            McpServerName.SENTRY,
            settings.sentry_mcp_url,
            settings.sentry_auth_token.get_secret_value() if settings.sentry_auth_token else None,
        ),
        (
            McpServerName.LINEAR,
            settings.linear_mcp_url,
            settings.linear_api_key.get_secret_value() if settings.linear_api_key else None,
        ),
        (McpServerName.DATABASE, settings.database_mcp_url, None),
    ]
    for server_name, url, token in live_specs:
        if url:
            providers[server_name] = LiveMcpClient(
                server_name=server_name,
                url=url,
                bearer_token=token,
                read_timeout_seconds=settings.mcp_timeout_seconds,
                policy=policy,
            )
    return providers


def build_default_container(settings: Settings) -> AppContainer:
    """Assemble the default `AppContainer` for offline or live execution."""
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
    telemetry = TelemetryTracker(
        cost_per_1k_input_usd=settings.llm_cost_per_1k_input_usd,
        cost_per_1k_output_usd=settings.llm_cost_per_1k_output_usd,
    )
    model_name = "test" if settings.warroom_mode is RuntimeMode.OFFLINE else settings.llm_model
    orchestrator = TriageOrchestrator(
        model=model_name,
        telemetry_tracker=telemetry,
        policy=policy,
    )
    approval_gate = ApprovalGateService(
        policy=policy,
        store=store,
        executor=registry.execute_approved_action,
    )
    return AppContainer(
        settings=settings,
        store=store,
        policy=policy,
        registry=registry,
        orchestrator=orchestrator,
        approval_gate=approval_gate,
    )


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
    resolved_container = container or build_default_container(resolved_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        await resolved_container.ensure_initialized()
        yield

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
        try:
            return await resolved_container.run_investigation(event)
        except McpToolDiscoveryError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc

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
        return await resolved_container.run_investigation(event)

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
        return await resolved_container.run_investigation(event)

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
        return await resolved_container.run_investigation(event)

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
            return await resolved_container.approval_gate.handle_callback(callback)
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
