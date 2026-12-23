"""Unified `ChatAdapter` protocol decoupling triage logic from chat platforms."""

from collections.abc import Awaitable, Callable, Mapping
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict

from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class ApprovalCallback(BaseModel):
    """Normalized user button interaction emitted by any ChatOps adapter."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    actor: str
    decision: Literal["approve", "dismiss"]
    platform: str
    callback_id: str


type ApprovalHandler = Callable[[ApprovalCallback], Awaitable[ProposedAction]]


class ChatAdapter(Protocol):
    """Platform-agnostic ChatOps delivery and HITL callback protocol."""

    @property
    def platform(self) -> str:
        """Return the canonical platform identifier (e.g., `discord`, `telegram`, `memory`)."""
        ...

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Render and publish an incident brief with HITL action buttons; return message ID."""
        ...

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Update a published message after an action transitions state."""
        ...

    async def start(self) -> None:
        """Start listening for interactive callbacks."""
        ...

    async def stop(self) -> None:
        """Gracefully shut down adapter connections."""
        ...
