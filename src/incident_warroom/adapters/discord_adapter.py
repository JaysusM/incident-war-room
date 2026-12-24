"""Discord (`discord.py`) ChatOps adapter stub with interactive approval buttons."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import InvestigationReport, McpServerHealth, ProposedAction


class DiscordAdapter:
    """Publishes investigation reports as Discord embeds with `[Approve]` / `[Dismiss]` buttons."""

    platform = "discord"

    def __init__(
        self,
        *,
        bot_token: str,
        channel_id: int,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._channel_id = channel_id
        self._on_message = on_message
        self._on_approval = on_approval

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send an embed with health badges, cost summary, and approval buttons."""
        raise NotImplementedError

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Discord message to reflect the updated action state."""
        raise NotImplementedError

    async def start(self) -> None:
        """Connect the Discord bot client."""
        raise NotImplementedError

    async def stop(self) -> None:
        """Close the Discord bot client cleanly."""
        raise NotImplementedError
