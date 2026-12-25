"""Telegram (`aiogram` v3) Dispatcher listener wiring for inbound messages and button clicks."""

import contextlib
import logging
from typing import TYPE_CHECKING

from aiogram import Dispatcher
from aiogram.types import CallbackQuery, Message

from incident_warroom.adapters.telegram.rendering import build_command_reply
from incident_warroom.domain.errors import DomainPolicyError

if TYPE_CHECKING:
    from incident_warroom.adapters.telegram.adapter import TelegramAdapter

logger = logging.getLogger(__name__)


def build_telegram_dispatcher(adapter: "TelegramAdapter") -> Dispatcher:
    """Build an `aiogram` `Dispatcher` routing chat messages and `wr:*` callbacks to `adapter`."""
    dispatcher = Dispatcher()

    @dispatcher.message()
    async def _on_telegram_message(message: Message) -> None:
        if message.chat.id != adapter.chat_id:
            return
        if not message.text or not message.text.strip():
            return
        if message.from_user is None or message.from_user.is_bot:
            return
        stripped = message.text.strip()
        command_reply = build_command_reply(stripped)
        if command_reply is not None:
            await adapter.ensure_bot().send_message(
                chat_id=adapter.chat_id,
                text=command_reply,
            )
            return

        with contextlib.suppress(Exception):
            await adapter.ensure_bot().send_chat_action(
                chat_id=adapter.chat_id,
                action="typing",
            )
        try:
            await adapter.handle_inbound_message(
                message_id=str(message.message_id),
                chat_id=str(message.chat.id),
                user_id=message.from_user.id,
                text=stripped,
            )
        except Exception as exc:
            logger.exception("Telegram investigation failed for message %s", message.message_id)
            if "progress_notified" not in getattr(exc, "__notes__", ()):
                await adapter.ensure_bot().send_message(
                    chat_id=adapter.chat_id,
                    text=f"Investigation could not complete: {exc}",
                    reply_to_message_id=message.message_id,
                )

    @dispatcher.callback_query()
    async def _on_telegram_callback(query: CallbackQuery) -> None:
        data = query.data or ""
        if not data.startswith("wr:"):
            return
        try:
            resolved = await adapter.handle_callback_query(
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
            await adapter.update_action_status(str(query.message.message_id), resolved)

    return dispatcher
