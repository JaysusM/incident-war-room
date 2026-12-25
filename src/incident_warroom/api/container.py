"""Runtime dependency container coordinating investigations, approvals, and ChatOps."""

import logging
from dataclasses import dataclass, field

from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.formatting import format_telemetry_footer
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.schemas import InvestigationResponse
from incident_warroom.config import RuntimeMode, Settings
from incident_warroom.domain.approval_service import ApprovalGateService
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
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.storage.store import SqliteApprovalStore

logger = logging.getLogger(__name__)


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
