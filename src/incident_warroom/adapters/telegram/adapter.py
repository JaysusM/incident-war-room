"""Telegram (`aiogram` v3) ChatOps adapter with inline approval keyboards and live polling."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Mapping
from typing import Any

from aiogram import Bot
from aiogram.types import BotCommand, InlineKeyboardMarkup

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import (
    TELEGRAM_MESSAGE_LIMIT,
    decode_telegram_callback,
    format_action_status,
    format_progress_message,
)
from incident_warroom.adapters.telegram.handlers import build_telegram_dispatcher
from incident_warroom.adapters.telegram.rendering import (
    build_command_reply,
    build_telegram_inline_keyboard,
    build_telegram_message_text,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalCallback,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)

logger = logging.getLogger(__name__)


class TelegramAdapter:
    """Publishes investigation reports to Telegram and listens for messages/callbacks."""

    platform = "telegram"

    def __init__(
        self,
        *,
        bot_token: str,
        chat_id: int,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        bot: Any | None = None,
        enable_polling: bool | None = None,
    ) -> None:
        self._bot_token = bot_token
        self.chat_id = chat_id
        self._on_message = on_message
        self._on_approval = on_approval
        self._bot: Any | None = bot
        self._enable_polling = (bot is None) if enable_polling is None else enable_polling
        self._dispatcher: Any | None = None
        self._polling_task: asyncio.Task[None] | None = None
        self._last_progress_edit: dict[str, tuple[float, str]] = {}

    def set_handlers(
        self,
        *,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        """Bind or replace message and approval callback handlers."""
        if on_message is not None:
            self._on_message = on_message
        if on_approval is not None:
            self._on_approval = on_approval

    def build_message_text(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Format report text strictly within Telegram's 4096-character limit."""
        return build_telegram_message_text(
            report,
            server_health=server_health,
            telemetry=telemetry,
        )

    def build_inline_keyboard(self, report: InvestigationReport) -> InlineKeyboardMarkup | None:
        """Build inline `[Approve Create PR]` / `[Dismiss]` rows within 64-byte callback limits."""
        return build_telegram_inline_keyboard(report)

    @staticmethod
    def build_command_reply(text: str) -> str | None:
        """Return an immediate static reply for `/start` or `/help`, or `None` for normal text."""
        return build_command_reply(text)

    async def handle_inbound_message(
        self,
        *,
        message_id: str,
        chat_id: str,
        user_id: int | str,
        text: str,
        repository: str | None = None,
    ) -> InvestigationReport | None:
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

    async def start_progress_message(self, title: str) -> str:
        """Send an initial in-place progress message and return its Telegram message ID."""
        bot = self.ensure_bot()
        text = format_progress_message(10, "Starting investigation...", title=title)
        sent: Any = await bot.send_message(chat_id=self.chat_id, text=text)
        msg_id = str(sent.message_id)
        self._last_progress_edit[msg_id] = (time.monotonic(), text)
        return msg_id

    async def update_progress_message(
        self,
        message_id: str,
        percent: int,
        stage: str,
        *,
        title: str | None = None,
    ) -> None:
        """Edit an active progress message in place with light rate-limit throttling."""
        text = format_progress_message(percent, stage, title=title)
        now = time.monotonic()
        last = self._last_progress_edit.get(message_id)
        if last is not None:
            last_ts, last_text = last
            if last_text == text:
                return
            if percent < 90 and (now - last_ts) < 0.4:
                return
        self._last_progress_edit[message_id] = (now, text)
        with contextlib.suppress(Exception):
            await self.ensure_bot().edit_message_text(
                chat_id=self.chat_id,
                message_id=int(message_id),
                text=text,
            )

    async def fail_progress_message(self, message_id: str, error: str) -> None:
        """Replace an active progress message with a concise failure notice."""
        self._last_progress_edit.pop(message_id, None)
        text = f"Investigation could not complete: {error}"
        with contextlib.suppress(Exception):
            await self.ensure_bot().edit_message_text(
                chat_id=self.chat_id,
                message_id=int(message_id),
                text=text[:TELEGRAM_MESSAGE_LIMIT],
            )

    async def post_notice(self, text: str) -> None:
        """Send a concise plain-text clarification or prompt to the Telegram chat."""
        await self.ensure_bot().send_message(
            chat_id=self.chat_id,
            text=text[:TELEGRAM_MESSAGE_LIMIT],
        )

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
        replace_message_id: str | None = None,
    ) -> str:
        """Send (or replace a progress message with) a formatted report and inline buttons."""
        bot = self.ensure_bot()
        text = self.build_message_text(report, server_health=server_health, telemetry=telemetry)
        markup = self.build_inline_keyboard(report)
        if replace_message_id is not None:
            self._last_progress_edit.pop(replace_message_id, None)
            try:
                await bot.edit_message_text(
                    chat_id=self.chat_id,
                    message_id=int(replace_message_id),
                    text=text,
                    reply_markup=markup,
                )
                return replace_message_id
            except Exception:
                logger.debug("Falling back to new Telegram message after edit failure.")
        sent: Any = await bot.send_message(
            chat_id=self.chat_id,
            text=text,
            reply_markup=markup,
        )
        return str(sent.message_id)

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Telegram message markup/status after an action resolves."""
        bot = self.ensure_bot()
        with contextlib.suppress(Exception):
            await bot.edit_message_reply_markup(
                chat_id=self.chat_id,
                message_id=int(message_id),
                reply_markup=None,
            )
        await bot.send_message(
            chat_id=self.chat_id,
            text=format_action_status(action),
            reply_to_message_id=int(message_id),
        )

    async def start(self) -> None:
        """Initialize the `aiogram` Bot and launch background polling when enabled."""
        bot = self.ensure_bot()
        if self._enable_polling and self._polling_task is None:
            with contextlib.suppress(Exception):
                await bot.set_my_commands(
                    [
                        BotCommand(command="start", description="Check bot status and get started"),
                        BotCommand(command="help", description="How to report a bug"),
                    ]
                )
            self._dispatcher = build_telegram_dispatcher(self)
            self._polling_task = asyncio.create_task(
                self._dispatcher.start_polling(bot, handle_signals=False),
                name="telegram-adapter-polling",
            )

    async def stop(self) -> None:
        """Stop background polling and close the Telegram bot HTTP session cleanly."""
        if self._dispatcher is not None and self._polling_task is not None:
            with contextlib.suppress(Exception):
                await self._dispatcher.stop_polling()
        if self._polling_task is not None:
            self._polling_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._polling_task
            self._polling_task = None
        if self._bot is not None:
            await self._bot.session.close()

    def ensure_bot(self) -> Any:
        """Return the lazily initialized `aiogram.Bot` instance."""
        if self._bot is None:
            self._bot = Bot(token=self._bot_token)
        return self._bot
