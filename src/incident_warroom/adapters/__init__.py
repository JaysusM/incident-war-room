"""Decoupled ChatOps adapter interfaces and platform implementations."""

from incident_warroom.adapters.base import (
    ApprovalCallback,
    ApprovalHandler,
    ChatAdapter,
    InboundMessage,
    MessageHandler,
)
from incident_warroom.adapters.discord_adapter import DiscordAdapter
from incident_warroom.adapters.memory_adapter import MemoryAdapter
from incident_warroom.adapters.telegram_adapter import TelegramAdapter
from incident_warroom.adapters.webhook_adapter import WebhookAdapter

__all__ = [
    "ApprovalCallback",
    "ApprovalHandler",
    "ChatAdapter",
    "DiscordAdapter",
    "InboundMessage",
    "MemoryAdapter",
    "MessageHandler",
    "TelegramAdapter",
    "WebhookAdapter",
]
