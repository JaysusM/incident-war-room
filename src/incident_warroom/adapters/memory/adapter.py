"""In-memory ChatOps adapter for deterministic offline tests and evals."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import format_report
from incident_warroom.adapters.schemas import PublishedMessage
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalCallback,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)


class MemoryAdapter:
    """In-memory `ChatAdapter` capturing published reports and simulating interactions."""

    platform = "memory"

    def __init__(
        self,
        *,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._on_message = on_message
        self._on_approval = on_approval
        self.started = False
        self.messages: dict[str, PublishedMessage] = {}
        self.notices: list[str] = []
        self._counter = 0

    async def post_notice(self, text: str) -> None:
        """Record a plain-text clarification or prompt in memory."""
        self.notices.append(text)

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Record a formatted report in memory and return a synthetic message ID."""
        self._counter += 1
        message_id = f"mem-{self._counter}"
        formatted = format_report(report, server_health=server_health, telemetry=telemetry)
        self.messages[message_id] = PublishedMessage(
            message_id=message_id,
            incident_id=report.incident_id,
            report=report,
            formatted=formatted,
        )
        return message_id

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Append an updated action status to the stored in-memory message."""
        existing = self.messages.get(message_id)
        if existing is None:
            raise KeyError(f"Unknown in-memory message_id: '{message_id}'.")
        self.messages[message_id] = existing.model_copy(
            update={"status_updates": [*existing.status_updates, action]}
        )

    async def simulate_message(self, message: InboundMessage) -> InvestigationReport | None:
        """Invoke the registered `MessageHandler` during offline tests."""
        if self._on_message is None:
            raise RuntimeError("MemoryAdapter has no `on_message` handler configured.")
        return await self._on_message(message)

    async def simulate_callback(self, callback: ApprovalCallback) -> ProposedAction:
        """Invoke the registered `ApprovalHandler` during offline tests."""
        if self._on_approval is None:
            raise RuntimeError("MemoryAdapter has no `on_approval` handler configured.")
        return await self._on_approval(callback)

    async def start(self) -> None:
        """Mark the in-memory adapter as started."""
        self.started = True

    async def stop(self) -> None:
        """Mark the in-memory adapter as stopped."""
        self.started = False
