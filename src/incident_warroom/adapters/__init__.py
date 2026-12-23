"""Decoupled ChatOps adapter interfaces and platform implementations."""

from incident_warroom.adapters.base import ApprovalCallback, ApprovalHandler, ChatAdapter
from incident_warroom.adapters.discord_adapter import DiscordAdapter
from incident_warroom.adapters.memory_adapter import MemoryAdapter
from incident_warroom.adapters.telegram_adapter import TelegramAdapter

__all__ = [
    "ApprovalCallback",
    "ApprovalHandler",
    "ChatAdapter",
    "DiscordAdapter",
    "MemoryAdapter",
    "TelegramAdapter",
]
