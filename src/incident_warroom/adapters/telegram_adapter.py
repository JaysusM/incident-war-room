"""Telegram (`aiogram` v3) ChatOps adapter with inline approval keyboards and live polling."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Mapping
from typing import Any

from aiogram import Bot, Dispatcher
from aiogram.types import (
    BotCommand,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import (
    TELEGRAM_MESSAGE_LIMIT,
    decode_telegram_callback,
    encode_telegram_callback,
    format_action_status,
    format_progress_message,
    format_report,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.errors import DomainPolicyError
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)

logger = logging.getLogger(__name__)

WELCOME_MESSAGE = (
    "Incident Warroom is ready. What bug or incident would you like me to investigate?\n\n"
    "Include the repository (e.g. `owner/repo`) and any symptoms or error details. "
    "I will investigate strictly read-only, reply with Non-Technical and Technical reports, "
    "and ask for Human-in-the-Loop approval before opening any Pull Request."
)

HELP_MESSAGE = (
    "How to use Incident Warroom:\n"
    "- Send a message describing the issue and include the repository name (`owner/repo`).\n"
    "- I read the repository (and any connected logs/database views) in read-only mode.\n"
    "- Review the report and click [Approve Create PR] or [Dismiss] on any proposed fix."
)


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
        self._chat_id = chat_id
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

    async def start_progress_message(self, title: str) -> str:
        """Send an initial in-place progress message and return its Telegram message ID."""
        bot = self._ensure_bot()
        text = format_progress_message(10, "Starting investigation...", title=title)
        sent: Any = await bot.send_message(chat_id=self._chat_id, text=text)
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
            await self._ensure_bot().edit_message_text(
                chat_id=self._chat_id,
                message_id=int(message_id),
                text=text,
            )

    async def fail_progress_message(self, message_id: str, error: str) -> None:
        """Replace an active progress message with a concise failure notice."""
        self._last_progress_edit.pop(message_id, None)
        text = f"Investigation could not complete: {error}"
        with contextlib.suppress(Exception):
            await self._ensure_bot().edit_message_text(
                chat_id=self._chat_id,
                message_id=int(message_id),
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
        bot = self._ensure_bot()
        text = self.build_message_text(report, server_health=server_health, telemetry=telemetry)
        markup = self.build_inline_keyboard(report)
        if replace_message_id is not None:
            self._last_progress_edit.pop(replace_message_id, None)
            try:
                await bot.edit_message_text(
                    chat_id=self._chat_id,
                    message_id=int(replace_message_id),
                    text=text,
                    reply_markup=markup,
                )
                return replace_message_id
            except Exception:
                logger.debug("Falling back to new Telegram message after edit failure.")
        sent: Any = await bot.send_message(
            chat_id=self._chat_id,
            text=text,
            reply_markup=markup,
        )
        return str(sent.message_id)

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Telegram message markup/status after an action resolves."""
        bot = self._ensure_bot()
        with contextlib.suppress(Exception):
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

    @staticmethod
    def build_command_reply(text: str) -> str | None:
        """Return an immediate static reply for `/start` or `/help`, or `None` for normal text."""
        stripped = text.strip()
        if not stripped.startswith("/"):
            return None
        command = stripped.split()[0].split("@", 1)[0].lower()
        if command == "/start":
            return WELCOME_MESSAGE
        if command == "/help":
            return HELP_MESSAGE
        return None

    def _build_dispatcher(self) -> Dispatcher:
        dispatcher = Dispatcher()

        @dispatcher.message()
        async def _on_telegram_message(message: Message) -> None:
            if message.chat.id != self._chat_id:
                return
            if not message.text or not message.text.strip():
                return
            if message.from_user is None or message.from_user.is_bot:
                return
            stripped = message.text.strip()
            command_reply = self.build_command_reply(stripped)
            if command_reply is not None:
                await self._ensure_bot().send_message(
                    chat_id=self._chat_id,
                    text=command_reply,
                )
                return

            with contextlib.suppress(Exception):
                await self._ensure_bot().send_chat_action(
                    chat_id=self._chat_id,
                    action="typing",
                )
            try:
                await self.handle_inbound_message(
                    message_id=str(message.message_id),
                    chat_id=str(message.chat.id),
                    user_id=message.from_user.id,
                    text=stripped,
                )
            except Exception as exc:
                logger.exception("Telegram investigation failed for message %s", message.message_id)
                if "progress_notified" not in getattr(exc, "__notes__", ()):
                    await self._ensure_bot().send_message(
                        chat_id=self._chat_id,
                        text=f"Investigation could not complete: {exc}",
                        reply_to_message_id=message.message_id,
                    )

        @dispatcher.callback_query()
        async def _on_telegram_callback(query: CallbackQuery) -> None:
            data = query.data or ""
            if not data.startswith("wr:"):
                return
            try:
                resolved = await self.handle_callback_query(
                    callback_data=data,
                    user_id=query.from_user.id,
                    callback_id=query.id,
                )
            except DomainPolicyError as exc:
                await query.answer(str(exc)[:180], show_alert=True)
                return
            except Exception as exc:
                logger.exception("Telegram approval callback failed for %s", query.id)
                await query.answer(f"Action failed: {exc}"[:180], show_alert=True)
                return

            await query.answer(f"Action {resolved.status.value}")
            if query.message is not None:
                await self.update_action_status(str(query.message.message_id), resolved)

        return dispatcher

    async def start(self) -> None:
        """Initialize the `aiogram` Bot and launch background polling when enabled."""
        bot = self._ensure_bot()
        if self._enable_polling and self._polling_task is None:
            with contextlib.suppress(Exception):
                await bot.set_my_commands(
                    [
                        BotCommand(command="start", description="Check bot status and get started"),
                        BotCommand(command="help", description="How to report a bug"),
                    ]
                )
            self._dispatcher = self._build_dispatcher()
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

    def _ensure_bot(self) -> Any:
        if self._bot is None:
            self._bot = Bot(token=self._bot_token)
        return self._bot
