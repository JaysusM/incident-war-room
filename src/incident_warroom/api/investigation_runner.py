"""Single-purpose investigation execution, progress updates, persistence, and publishing."""

import logging

from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.formatting import format_telemetry_footer
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.schemas import InvestigationResponse
from incident_warroom.config import RuntimeMode
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.models import (
    ApprovalStatus,
    IncidentEvent,
    McpServerHealth,
    ProposedAction,
)
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.metrics import MetricsCollector

logger = logging.getLogger(__name__)


async def execute_investigation(
    event: IncidentEvent,
    *,
    mode: RuntimeMode,
    registry: McpRegistry,
    orchestrator: TriageOrchestrator,
    approval_gate: ApprovalGateService,
    metrics: MetricsCollector,
    active_adapter: ChatAdapter | None,
) -> tuple[InvestigationResponse, str | None]:
    """Run read-only MCP triage -> persist proposed actions -> publish report to chat.

    Returns `(InvestigationResponse, published_message_id)`.
    """
    logger.info(
        "[%s] 10%% - Starting investigation (source=%s, title=%r)",
        event.event_id,
        event.source.value,
        event.title,
    )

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
        if mode is RuntimeMode.LIVE:
            result = await orchestrator.investigate_with_discovery(
                event,
                registry,
                on_progress=_report_progress,
            )
            server_health: dict[str, McpServerHealth] = dict(result.server_health)
        else:
            await _report_progress(35, "Gathering offline read-only MCP context...")
            context = await registry.gather_incident_context(event)
            await _report_progress(75, "Running offline triage...")
            result = await orchestrator.triage(event, context)
            server_health = dict(context.server_health)
    except Exception as exc:
        if isinstance(exc, InvestigationRunError):
            telem = exc.telemetry
            metrics.record_investigation(
                source=event.source.value,
                outcome="failed",
                telemetry=telem,
            )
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
            metrics.record_investigation(source=event.source.value, outcome="failed")
            logger.error("[%s] Investigation failed: %s", event.event_id, exc)
            error_text = str(exc)
        if progress_message_id is not None and isinstance(
            active_adapter, (TelegramAdapter, DiscordAdapter)
        ):
            await active_adapter.fail_progress_message(progress_message_id, error_text)
            exc.add_note("progress_notified")
        raise

    persisted_actions: list[ProposedAction] = []
    for action in result.report.proposed_actions:
        persisted = await approval_gate.propose_action(action)
        persisted_actions.append(persisted)
        if persisted.status is ApprovalStatus.PENDING:
            metrics.record_action_event("pending")

    metrics.record_investigation(
        source=event.source.value,
        outcome="completed",
        telemetry=result.telemetry,
        server_health=server_health,
    )

    pending_ids = [action.action_id for action in persisted_actions]
    published_report = result.report.model_copy(update={"proposed_actions": persisted_actions})

    logger.info(
        "[%s] 100%% - Completed in %.0fms (%d in / %d out, $%.4f, %d proposed action(s))",
        event.event_id,
        result.telemetry.latency_ms,
        result.telemetry.input_tokens,
        result.telemetry.output_tokens,
        result.telemetry.estimated_cost_usd,
        len(pending_ids),
    )

    published_message_id: str | None = None
    if active_adapter is not None:
        if isinstance(active_adapter, (TelegramAdapter, DiscordAdapter)):
            published_message_id = await active_adapter.post_report(
                published_report,
                server_health=server_health,
                telemetry=result.telemetry,
                replace_message_id=progress_message_id,
            )
        else:
            published_message_id = await active_adapter.post_report(
                published_report,
                server_health=server_health,
                telemetry=result.telemetry,
            )

    response = InvestigationResponse(
        incident_id=event.event_id,
        report=published_report,
        server_health=server_health,
        pending_action_ids=pending_ids,
        telemetry=result.telemetry,
    )
    return response, published_message_id
