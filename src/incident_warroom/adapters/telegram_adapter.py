"""Telegram (`aiogram` v3) ChatOps adapter stub with inline keyboard callbacks."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import InvestigationReport, McpServerHealth, ProposedAction


class TelegramAdapter:
    """Publishes investigation reports to Telegram with inline approval keyboards."""

    platform = "telegram"

    def __init__(
        self,
        *,
        bot_token: str,
        chat_id: int,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._chat_id = chat_id
        self._on_message = on_message
        self._on_approval = on_approval

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send a formatted investigation report with inline keyboard buttons."""
        raise NotImplementedError

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Telegram message markup to reflect the updated action state."""
        raise NotImplementedError

    async def start(self) -> None:
        """Start Telegram callback polling or webhook handling."""
        raise NotImplementedError

    async def stop(self) -> None:
        """Close the Telegram bot session cleanly."""
        raise NotImplementedError
