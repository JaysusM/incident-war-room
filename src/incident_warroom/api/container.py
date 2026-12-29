"""Runtime dependency container coordinating investigations, approvals, and ChatOps."""

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final, Literal

from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.investigation_runner import execute_investigation
from incident_warroom.api.jobs import InvestigationJobTracker
from incident_warroom.api.repo_resolver import (
    ASK_REPOSITORY_PROMPT,
    RepositoryResolver,
    extract_repository_from_text,
    inbound_message_to_event,
)
from incident_warroom.api.schemas import InvestigationJobResponse, InvestigationResponse
from incident_warroom.config import Settings
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.errors import ActionExpiredError, UnauthorizedApproverError
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    IncidentEvent,
    InvestigationReport,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.metrics import MetricsCollector
from incident_warroom.storage.store import SqliteApprovalStore

logger = logging.getLogger(__name__)

_TERMINAL_APPROVAL_STATUSES: Final[frozenset[ApprovalStatus]] = frozenset(
    {
        ApprovalStatus.DISMISSED,
        ApprovalStatus.EXECUTED,
        ApprovalStatus.FAILED,
        ApprovalStatus.EXPIRED,
    }
)
_MAX_TRACKED_ENTRIES: Final[int] = 1_000

__all__ = [
    "ASK_REPOSITORY_PROMPT",
    "AppContainer",
    "extract_repository_from_text",
    "inbound_message_to_event",
]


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
    metrics: MetricsCollector = field(default_factory=MetricsCollector)
    pending_repo_ttl_seconds: float = 900.0
    clock: Callable[[], float] = time.monotonic
    _initialized: bool = field(default=False, init=False, repr=False)
    _init_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _repo_resolver: RepositoryResolver = field(
        default_factory=RepositoryResolver,
        init=False,
        repr=False,
    )
    _jobs: InvestigationJobTracker = field(
        default_factory=InvestigationJobTracker,
        init=False,
        repr=False,
    )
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
        ) -> InvestigationReport | None:
            return await self.handle_inbound_message(msg, source_adapter=bound_adapter)

        skip_self = adapter if isinstance(adapter, (TelegramAdapter, DiscordAdapter)) else None

        async def _on_approval(
            callback: ApprovalCallback,
            *,
            skip_adapter: ChatAdapter | None = skip_self,
        ) -> ProposedAction:
            return await self.handle_approval_callback(callback, skip_adapter=skip_adapter)

        adapter.set_handlers(on_message=_on_message, on_approval=_on_approval)

    async def ensure_initialized(self) -> None:
        """Idempotently initialize SQLite storage via Alembic migrations."""
        if self._initialized:
            return
        async with self._init_lock:
            if not self._initialized:
                await self.store.initialize()
                self._initialized = True

    async def startup(self) -> None:
        """Initialize persistence, expire stale pending actions, check approved, start adapter."""
        await self.ensure_initialized()
        expired = await self.expire_stale_pending_actions()
        if expired:
            logger.info("Expired %d stale PENDING action(s) past TTL on startup.", len(expired))
        stale_approved = await self.store.list_actions(status=ApprovalStatus.APPROVED, limit=50)
        if stale_approved:
            logger.warning(
                "Detected %d action(s) left in APPROVED state from a prior run: %s",
                len(stale_approved),
                ", ".join(a.action_id for a in stale_approved),
            )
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
        """Cancel background jobs, stop the ChatOps adapter, and close MCP transports."""
        await self._jobs.cancel_all()
        if self.adapter is not None:
            await self.adapter.stop()
        await self.registry.close()
        logger.info("Incident Warroom stopped.")

    def resolve_message_repository(
        self,
        message: InboundMessage,
    ) -> tuple[InboundMessage | None, str | None]:
        """Require a repository before investigating; remember the prompt until replied."""
        return self._repo_resolver.resolve(
            message,
            now=self.clock(),
            ttl_seconds=self.pending_repo_ttl_seconds,
        )

    async def handle_inbound_message(
        self,
        message: InboundMessage,
        *,
        source_adapter: ChatAdapter | None = None,
    ) -> InvestigationReport | None:
        """Ask for repository first when missing; otherwise investigate and publish report."""
        resolved, prompt = self.resolve_message_repository(message)
        if resolved is None:
            if source_adapter is not None and prompt is not None:
                await source_adapter.post_notice(prompt)
            return None
        event = inbound_message_to_event(resolved)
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
        try:
            resolved = await self.approval_gate.handle_callback(callback)
        except UnauthorizedApproverError:
            self.metrics.record_action_event("denied")
            raise
        except ActionExpiredError:
            self.metrics.record_action_event("expired")
            self._action_messages.pop(callback.action_id, None)
            raise
        self.metrics.record_action_event(resolved.status.value)
        logger.info(
            "Approval resolved: action=%s status=%s", resolved.action_id, resolved.status.value
        )
        tracked = (
            self._action_messages.pop(resolved.action_id, None)
            if resolved.status in _TERMINAL_APPROVAL_STATUSES
            else self._action_messages.get(resolved.action_id)
        )
        if tracked is not None:
            adapter, message_id = tracked
            if adapter is not skip_adapter:
                await adapter.update_action_status(message_id, resolved)
        return resolved

    async def expire_stale_pending_actions(self, *, limit: int = 200) -> list[ProposedAction]:
        """Sweep pending actions past TTL and record expiration metrics."""
        await self.ensure_initialized()
        expired = await self.approval_gate.expire_stale_pending_actions(limit=limit)
        for action in expired:
            self.metrics.record_action_event("expired")
            self._action_messages.pop(action.action_id, None)
        return expired

    async def reconcile_approved_action(
        self,
        action_id: str,
        *,
        actor: str,
        outcome: Literal["executed", "failed"],
        result_url: str | None = None,
        error_message: str | None = None,
        reason: str = "",
    ) -> ProposedAction:
        """Reconcile a stale `APPROVED` action and update metrics/tracked messages."""
        await self.ensure_initialized()
        try:
            resolved = await self.approval_gate.reconcile_approved_action(
                action_id,
                actor=actor,
                outcome=outcome,
                result_url=result_url,
                error_message=error_message,
                reason=reason,
            )
        except UnauthorizedApproverError:
            self.metrics.record_action_event("denied")
            raise
        self.metrics.record_action_event(f"reconciled_{resolved.status.value}")
        self._action_messages.pop(action_id, None)
        return resolved

    def get_investigation_job(self, incident_id: str) -> InvestigationJobResponse | None:
        """Return the latest recorded status/result for `incident_id`, if known."""
        return self._jobs.get(incident_id)

    def submit_investigation(
        self,
        event: IncidentEvent,
        *,
        target_adapter: ChatAdapter | None = None,
    ) -> InvestigationJobResponse:
        """Queue an asynchronous investigation job idempotently by `event.event_id`."""
        return self._jobs.submit(
            event.event_id,
            lambda: self.run_investigation(event, target_adapter=target_adapter),
        )

    def render_prometheus_metrics(self) -> str:
        """Render Prometheus exposition metrics including live MCP `FailureCutoff` gauges."""
        cutoff_states = {name.value: cutoff.state for name, cutoff in self.registry.cutoffs.items()}
        return self.metrics.render_prometheus(
            cutoff_states=cutoff_states,
            active_background_jobs=self._jobs.active_count,
        )

    async def run_investigation(
        self,
        event: IncidentEvent,
        *,
        target_adapter: ChatAdapter | None = None,
    ) -> InvestigationResponse:
        """Execute read-only MCP investigation -> enqueue pending PRs -> publish report."""
        await self.ensure_initialized()
        active_adapter = target_adapter if target_adapter is not None else self.adapter
        response, published_message_id = await execute_investigation(
            event,
            mode=self.settings.warroom_mode,
            registry=self.registry,
            orchestrator=self.orchestrator,
            approval_gate=self.approval_gate,
            metrics=self.metrics,
            active_adapter=active_adapter,
        )
        if active_adapter is not None and published_message_id is not None:
            for persisted in response.report.proposed_actions:
                if persisted.status is ApprovalStatus.PENDING:
                    while len(self._action_messages) >= _MAX_TRACKED_ENTRIES:
                        oldest_id = next(iter(self._action_messages))
                        del self._action_messages[oldest_id]
                    self._action_messages[persisted.action_id] = (
                        active_adapter,
                        published_message_id,
                    )
        self._jobs.record_completed(response)
        return response
