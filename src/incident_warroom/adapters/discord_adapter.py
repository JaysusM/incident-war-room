"""Discord (`discord.py`) ChatOps adapter stub with interactive approval buttons."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class DiscordAdapter:
    """Publishes RCA briefs as Discord embeds with `[Approve]` / `[Dismiss]` buttons.

    Full `discord.py` view wiring and callback routing will be implemented in Phase 4.
    """

    def __init__(
        self,
        *,
        bot_token: str,
        channel_id: int,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._channel_id = channel_id
        self._on_approval = on_approval

    @property
    def platform(self) -> str:
        """Return the canonical Discord platform identifier."""
        return "discord"

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send an embed with health badges, cost summary, and action buttons."""
        raise NotImplementedError("Implemented in Phase 4")

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Discord message to reflect the updated action state."""
        raise NotImplementedError("Implemented in Phase 4")

    async def start(self) -> None:
        """Connect the Discord bot client."""
        raise NotImplementedError("Implemented in Phase 4")

    async def stop(self) -> None:
        """Close the Discord bot client cleanly."""
        raise NotImplementedError("Implemented in Phase 4")
