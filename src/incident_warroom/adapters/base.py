"""Unified `ChatAdapter` protocol decoupling investigation logic from chat platforms."""

from collections.abc import Awaitable, Callable, Mapping
from typing import Protocol

from incident_warroom.agent.schemas import ProgressReporter, TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalCallback,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)

type MessageHandler = Callable[[InboundMessage], Awaitable[InvestigationReport | None]]
type ApprovalHandler = Callable[[ApprovalCallback], Awaitable[ProposedAction]]


class ChatAdapter(Protocol):
    """Platform-agnostic ChatOps delivery and Human-in-the-Loop callback protocol."""

    @property
    def platform(self) -> str:
        """Return the canonical platform identifier (e.g., `discord`, `telegram`, `webhook`)."""
        ...

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Render and publish a dual non-technical/technical report with approval buttons."""
        ...

    async def post_notice(self, text: str) -> None:
        """Send a short plain-text prompt or clarification back to the chat channel."""
        ...

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Update a published message after an action transitions state."""
        ...

    async def start(self) -> None:
        """Start listening for inbound messages and interactive callbacks."""
        ...

    async def stop(self) -> None:
        """Gracefully shut down adapter connections."""
        ...


__all__ = [
    "ApprovalCallback",
    "ApprovalHandler",
    "ChatAdapter",
    "InboundMessage",
    "MessageHandler",
    "ProgressReporter",
]
