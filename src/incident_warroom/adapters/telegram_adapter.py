"""Telegram (`aiogram` v3) ChatOps adapter with inline approval keyboards."""

from collections.abc import Mapping
from typing import Any

from aiogram import Bot
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import (
    TELEGRAM_MESSAGE_LIMIT,
    decode_telegram_callback,
    encode_telegram_callback,
    format_action_status,
    format_report,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)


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
        bot: Any | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._chat_id = chat_id
        self._on_message = on_message
        self._on_approval = on_approval
        self._bot: Any | None = bot

    def build_message_text(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Format report text strictly within Telegram's 4096-character limit."""
        formatted = format_report(
            report,
            server_health=server_health,
            telemetry=telemetry,
            max_length=TELEGRAM_MESSAGE_LIMIT,
        )
        return formatted.plain_text

    def build_inline_keyboard(self, report: InvestigationReport) -> InlineKeyboardMarkup | None:
        """Build inline `[Approve Create PR]` / `[Dismiss]` rows within 64-byte callback limits."""
        pending = [a for a in report.proposed_actions if a.status is ApprovalStatus.PENDING]
        if not pending:
            return None

        rows: list[list[InlineKeyboardButton]] = []
        for action in pending:
            rows.append(
                [
                    InlineKeyboardButton(
                        text="Approve Create PR",
                        callback_data=encode_telegram_callback("approve", action.action_id),
                    ),
                    InlineKeyboardButton(
                        text="Dismiss",
                        callback_data=encode_telegram_callback("dismiss", action.action_id),
                    ),
                ]
            )
        return InlineKeyboardMarkup(inline_keyboard=rows)

    async def handle_inbound_message(
        self,
        *,
        message_id: str,
        chat_id: str,
        user_id: int | str,
        text: str,
        repository: str | None = None,
    ) -> InvestigationReport:
        """Normalize a Telegram message and delegate to `on_message`."""
        if self._on_message is None:
            raise RuntimeError("TelegramAdapter has no `on_message` handler configured.")
        message = InboundMessage(
            message_id=message_id,
            platform=self.platform,
            channel_id=chat_id,
            sender=f"{self.platform}:{user_id}",
            text=text,
            repository=repository,
        )
        return await self._on_message(message)

    async def handle_callback_query(
        self,
        *,
        callback_data: str,
        user_id: int | str,
        callback_id: str,
    ) -> ProposedAction:
        """Decode a Telegram inline button click, normalize actor ID, and route to `on_approval`."""
        if self._on_approval is None:
            raise RuntimeError("TelegramAdapter has no `on_approval` handler configured.")
        decision, action_id = decode_telegram_callback(callback_data)
        callback = ApprovalCallback(
            action_id=action_id,
            actor=f"{self.platform}:{user_id}",
            decision=decision,
            platform=self.platform,
            callback_id=callback_id,
        )
        return await self._on_approval(callback)

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send a formatted investigation report with inline keyboard buttons."""
        bot = self._ensure_bot()
        text = self.build_message_text(report, server_health=server_health, telemetry=telemetry)
        markup = self.build_inline_keyboard(report)
        sent: Any = await bot.send_message(
            chat_id=self._chat_id,
            text=text,
            reply_markup=markup,
        )
        return str(sent.message_id)

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Telegram message markup/status after an action resolves."""
        bot = self._ensure_bot()
        await bot.edit_message_reply_markup(
            chat_id=self._chat_id,
            message_id=int(message_id),
            reply_markup=None,
        )
        await bot.send_message(
            chat_id=self._chat_id,
            text=format_action_status(action),
            reply_to_message_id=int(message_id),
        )

    async def start(self) -> None:
        """Initialize the `aiogram` Bot instance."""
        _ = self._ensure_bot()

    async def stop(self) -> None:
        """Close the Telegram bot HTTP session cleanly."""
        if self._bot is not None:
            await self._bot.session.close()

    def _ensure_bot(self) -> Any:
        if self._bot is None:
            self._bot = Bot(token=self._bot_token)
        return self._bot
