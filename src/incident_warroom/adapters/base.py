"""Unified `ChatAdapter` protocol decoupling investigation logic from chat platforms."""

from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class InboundMessage(BaseModel):
    """Normalized bug report / investigation request received from a chat channel."""

    model_config = ConfigDict(frozen=True)

    message_id: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    channel_id: str = Field(min_length=1)
    sender: str = Field(min_length=1)
    text: str = Field(min_length=1)
    repository: str | None = None
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApprovalCallback(BaseModel):
    """Normalized user button interaction emitted by any ChatOps adapter."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    actor: str
    decision: Literal["approve", "dismiss"]
    platform: str
    callback_id: str


type MessageHandler = Callable[[InboundMessage], Awaitable[RcaBrief]]
type ApprovalHandler = Callable[[ApprovalCallback], Awaitable[ProposedAction]]


class ChatAdapter(Protocol):
    """Platform-agnostic ChatOps delivery and HITL callback protocol."""

    @property
    def platform(self) -> str:
        """Return the canonical platform identifier (e.g., `discord`, `telegram`, `webhook`)."""
        ...

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Render and publish a dual non-technical/technical brief with HITL buttons."""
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
