"""HTTP route handlers for health, investigations, signed webhooks, and approvals."""

import hmac
import json
import uuid
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import SecretStr, ValidationError

from incident_warroom import __version__
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.api.container import AppContainer, inbound_message_to_event
from incident_warroom.api.schemas import (
    ActionDecisionRequest,
    ActionReconcileRequest,
    ChatWebhookRequest,
    ExpireStaleActionsResponse,
    HealthResponse,
    InvestigationJobResponse,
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
from incident_warroom.config import RuntimeMode, Settings
from incident_warroom.domain.errors import (
    ActionExpiredError,
    ActionNotFoundError,
    ActionNotPermittedError,
    InvalidStateTransitionError,
    ProtectedPathError,
    UnauthorizedApproverError,
)
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    AuditEntry,
    IncidentEvent,
    ProposedAction,
)
from incident_warroom.mcp.errors import McpToolDiscoveryError
from incident_warroom.metrics import PROMETHEUS_CONTENT_TYPE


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


def _extract_secret(secret: SecretStr | None) -> str | None:
    if secret is None:
        return None
    value = secret.get_secret_value().strip()
    return value or None


async def _read_verified_json(
    request: Request,
    *,
    settings: Settings,
    secret: SecretStr | None,
    secret_env_name: str,
    signature_header: str,
    prefix: str = "",
    error_detail: str,
) -> dict[str, Any]:
    """Read bytes, verify HMAC-SHA256 signature (fail-closed in live mode), and parse JSON."""
    body = await request.body()
    resolved_secret = _extract_secret(secret)
    if resolved_secret is not None:
        signature = request.headers.get(signature_header)
        if not verify_hmac_sha256(body, signature, resolved_secret, prefix=prefix):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=error_detail,
            )
    elif settings.warroom_mode is RuntimeMode.LIVE and not settings.allow_unsigned_webhooks:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"{secret_env_name} must be configured to accept webhooks in live mode.",
        )
    return _parse_json_dict(body)


def build_api_router(container: AppContainer, settings: Settings) -> APIRouter:
    """Create the FastAPI `APIRouter` bound to `container` and `settings`."""
    router = APIRouter()

    def _require_api_auth(request: Request) -> None:
        """Require a valid `Authorization: Bearer` token when configured or in `live` mode."""
        expected = _extract_secret(settings.api_auth_token)
        if expected is None:
            if settings.warroom_mode is RuntimeMode.LIVE:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API_AUTH_TOKEN must be configured in live mode.",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            return

        auth_header = request.headers.get("Authorization", "").strip()
        scheme, _, provided = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not provided.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not hmac.compare_digest(provided.strip(), expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    protected = [Depends(_require_api_auth)]

    async def _run_or_503(event: IncidentEvent) -> InvestigationResponse:
        try:
            return await container.run_investigation(event)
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

    def _wants_async(request: Request, async_param: bool | None) -> bool:
        if async_param is not None:
            return async_param
        prefer = request.headers.get("Prefer", "").lower()
        if "respond-async" in prefer:
            return True
        return settings.webhooks_async_default

    async def _dispatch_investigation(
        event: IncidentEvent,
        *,
        run_async: bool,
    ) -> InvestigationResponse | JSONResponse:
        if run_async:
            await container.ensure_initialized()
            job = container.submit_investigation(event)
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content=job.model_dump(mode="json"),
            )
        return await _run_or_503(event)

    @router.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Return service liveness, version, and active runtime mode."""
        return HealthResponse(
            status="ok",
            service="incident-warroom",
            version=__version__,
            mode=settings.warroom_mode,
        )

    @router.get("/metrics", dependencies=protected, tags=["system"])
    async def metrics() -> PlainTextResponse:
        """Return Prometheus text exposition metrics for investigations, LLM spend, and MCPs."""
        return PlainTextResponse(
            content=container.render_prometheus_metrics(),
            media_type=PROMETHEUS_CONTENT_TYPE,
        )

    @router.post(
        "/investigations",
        response_model=None,
        dependencies=protected,
        tags=["investigations"],
    )
    async def create_investigation(
        payload: ManualInvestigationRequest,
        request: Request,
        async_mode: Annotated[bool | None, Query(alias="async")] = None,
    ) -> InvestigationResponse | JSONResponse:
        """Run a read-only bug investigation synchronously (200) or asynchronously (202)."""
        event = normalize_manual_investigation(payload)
        return await _dispatch_investigation(
            event,
            run_async=_wants_async(request, async_mode),
        )

    @router.get(
        "/investigations/{incident_id}",
        response_model=InvestigationJobResponse,
        dependencies=protected,
        tags=["investigations"],
    )
    async def get_investigation(incident_id: str) -> InvestigationJobResponse:
        """Poll status and completed report for an asynchronous or recent investigation."""
        job = container.get_investigation_job(incident_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation '{incident_id}' was not found.",
            )
        return job

    @router.post(
        "/webhooks/chat/{platform}",
        response_model=None,
        tags=["webhooks"],
    )
    async def chat_webhook(
        platform: str,
        request: Request,
        async_mode: Annotated[bool | None, Query(alias="async")] = None,
    ) -> InvestigationResponse | JSONResponse:
        """Ingest a generic chat webhook (Slack, Teams, Mattermost, or custom URL)."""
        raw = await _read_verified_json(
            request,
            settings=settings,
            secret=settings.chat_webhook_secret,
            secret_env_name="CHAT_WEBHOOK_SECRET",
            signature_header="X-Warroom-Signature-256",
            prefix="sha256=",
            error_detail="Invalid chat webhook signature.",
        )
        try:
            parsed = ChatWebhookRequest.model_validate(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=exc.errors(include_url=False),
            ) from exc
        message, event = normalize_chat_webhook(platform, parsed)
        resolved_message, prompt = container.resolve_message_repository(message)
        if resolved_message is None:
            if container.adapter is not None and prompt is not None:
                await container.adapter.post_notice(prompt)
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "needs_repository", "message": prompt},
            )
        resolved_event = inbound_message_to_event(
            resolved_message,
            event_id_prefix="chat-",
            service=event.service,
            requested_by=event.requested_by,
        )
        return await _dispatch_investigation(
            resolved_event,
            run_async=_wants_async(request, async_mode),
        )

    @router.post(
        "/webhooks/github",
        response_model=None,
        tags=["webhooks"],
    )
    async def github_webhook(
        request: Request,
        async_mode: Annotated[bool | None, Query(alias="async")] = None,
    ) -> InvestigationResponse | JSONResponse:
        """Ingest optional GitHub issue/workflow webhooks with HMAC-SHA256 verification."""
        payload = await _read_verified_json(
            request,
            settings=settings,
            secret=settings.github_webhook_secret,
            secret_env_name="GITHUB_WEBHOOK_SECRET",
            signature_header="X-Hub-Signature-256",
            prefix="sha256=",
            error_detail="Invalid GitHub webhook signature.",
        )
        delivery_id = request.headers.get("X-GitHub-Delivery")
        event = normalize_github_webhook(payload, delivery_id=delivery_id)
        return await _dispatch_investigation(
            event,
            run_async=_wants_async(request, async_mode),
        )

    @router.post(
        "/webhooks/sentry",
        response_model=None,
        tags=["webhooks"],
    )
    async def sentry_webhook(
        request: Request,
        async_mode: Annotated[bool | None, Query(alias="async")] = None,
    ) -> InvestigationResponse | JSONResponse:
        """Ingest optional Sentry issue alert webhooks with HMAC-SHA256 verification."""
        payload = await _read_verified_json(
            request,
            settings=settings,
            secret=settings.sentry_webhook_secret,
            secret_env_name="SENTRY_WEBHOOK_SECRET",
            signature_header="Sentry-Hook-Signature",
            error_detail="Invalid Sentry webhook signature.",
        )
        event = normalize_sentry_webhook(payload)
        return await _dispatch_investigation(
            event,
            run_async=_wants_async(request, async_mode),
        )

    @router.post(
        "/actions/expire-stale",
        response_model=ExpireStaleActionsResponse,
        dependencies=protected,
        tags=["approvals"],
    )
    async def expire_stale_actions() -> ExpireStaleActionsResponse:
        """Sweep pending proposed actions past their TTL into `EXPIRED` status."""
        expired = await container.expire_stale_pending_actions()
        return ExpireStaleActionsResponse(
            expired_count=len(expired),
            expired_action_ids=[a.action_id for a in expired],
        )

    @router.post(
        "/actions/{action_id}/decision",
        response_model=ProposedAction,
        dependencies=protected,
        tags=["approvals"],
    )
    async def decide_action(action_id: str, payload: ActionDecisionRequest) -> ProposedAction:
        """Route a Human-in-the-Loop approve/dismiss decision into `ApprovalGateService`."""
        await container.ensure_initialized()
        callback = ApprovalCallback(
            action_id=action_id,
            actor=payload.actor,
            decision=payload.decision,
            platform=payload.platform,
            callback_id=payload.callback_id or f"cb-{uuid.uuid4().hex[:12]}",
        )
        try:
            return await container.handle_approval_callback(callback)
        except ActionNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except UnauthorizedApproverError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ActionExpiredError as exc:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc)) from exc
        except (ProtectedPathError, ActionNotPermittedError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except InvalidStateTransitionError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @router.post(
        "/actions/{action_id}/reconcile",
        response_model=ProposedAction,
        dependencies=protected,
        tags=["approvals"],
    )
    async def reconcile_action(
        action_id: str,
        payload: ActionReconcileRequest,
    ) -> ProposedAction:
        """Manually reconcile a stale `APPROVED` action (e.g., after a mid-execution crash)."""
        try:
            return await container.reconcile_approved_action(
                action_id,
                actor=payload.actor,
                outcome=payload.outcome,
                result_url=payload.result_url,
                error_message=payload.error_message,
                reason=payload.reason,
            )
        except ActionNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except UnauthorizedApproverError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except InvalidStateTransitionError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @router.get(
        "/actions",
        response_model=list[ProposedAction],
        dependencies=protected,
        tags=["approvals"],
    )
    async def list_actions(
        incident_id: str | None = None,
        action_status: Annotated[ApprovalStatus | None, Query(alias="status")] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> list[ProposedAction]:
        """List recent Human-in-the-Loop proposed actions."""
        await container.ensure_initialized()
        return await container.store.list_actions(
            incident_id=incident_id,
            status=action_status,
            limit=limit,
        )

    @router.get(
        "/actions/{action_id}",
        response_model=ProposedAction,
        dependencies=protected,
        tags=["approvals"],
    )
    async def get_action(action_id: str) -> ProposedAction:
        """Fetch a single proposed action by ID."""
        await container.ensure_initialized()
        action = await container.store.get_action(action_id)
        if action is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Action '{action_id}' not found.",
            )
        return action

    @router.get(
        "/incidents/{incident_id}/audit",
        response_model=list[AuditEntry],
        dependencies=protected,
        tags=["audit"],
    )
    async def list_incident_audit(incident_id: str) -> list[AuditEntry]:
        """Return the chronological immutable audit log for a specific incident."""
        await container.ensure_initialized()
        return await container.store.list_audit_entries(incident_id)

    @router.get(
        "/audit",
        response_model=list[AuditEntry],
        dependencies=protected,
        tags=["audit"],
    )
    async def list_recent_audit(
        incident_id: str | None = None,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[AuditEntry]:
        """Return recent entries from the immutable SQLite audit log."""
        await container.ensure_initialized()
        return await container.store.list_recent_audit(incident_id=incident_id, limit=limit)

    return router
