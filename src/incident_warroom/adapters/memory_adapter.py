"""In-memory ChatOps adapter stub for deterministic offline tests and evals."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalCallback, ApprovalHandler, MessageHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import InvestigationReport, McpServerHealth, ProposedAction


class MemoryAdapter:
    """In-memory `ChatAdapter` capturing published reports and simulating button clicks."""

    platform = "memory"

    def __init__(
        self,
        *,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._on_message = on_message
        self._on_approval = on_approval

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Record a rendered report in memory and return a synthetic message ID."""
        raise NotImplementedError

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Update the recorded in-memory message state."""
        raise NotImplementedError

    async def simulate_callback(self, callback: ApprovalCallback) -> ProposedAction:
        """Trigger the registered approval handler during offline tests."""
        raise NotImplementedError

    async def start(self) -> None:
        """Mark the in-memory adapter as started."""
        raise NotImplementedError

    async def stop(self) -> None:
        """Mark the in-memory adapter as stopped."""
        raise NotImplementedError
