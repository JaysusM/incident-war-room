"""Telegram (`aiogram` v3) ChatOps adapter stub with inline keyboard callbacks."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class TelegramAdapter:
    """Publishes RCA briefs to Telegram with inline `[Approve]` / `[Dismiss]` keyboards.

    Full `aiogram` v3 bot/dispatcher setup and callback routing will be implemented in Phase 4.
    """

    def __init__(
        self,
        *,
        bot_token: str,
        chat_id: int,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._chat_id = chat_id
        self._on_approval = on_approval

    @property
    def platform(self) -> str:
        """Return the canonical Telegram platform identifier."""
        return "telegram"

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send a formatted brief with inline keyboard buttons."""
        raise NotImplementedError("Implemented in Phase 4")

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Telegram message markup to reflect the updated action state."""
        raise NotImplementedError("Implemented in Phase 4")

    async def start(self) -> None:
        """Start Telegram callback polling or webhook handling."""
        raise NotImplementedError("Implemented in Phase 4")

    async def stop(self) -> None:
        """Close the Telegram bot session cleanly."""
        raise NotImplementedError("Implemented in Phase 4")
