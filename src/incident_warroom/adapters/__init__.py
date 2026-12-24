"""Decoupled ChatOps adapter interfaces, schemas, formatting, and implementations."""

from incident_warroom.adapters.base import (
    ApprovalCallback,
    ApprovalHandler,
    ChatAdapter,
    InboundMessage,
    MessageHandler,
    ProgressReporter,
)
from incident_warroom.adapters.discord_adapter import DiscordAdapter
from incident_warroom.adapters.formatting import (
    HEALTH_BADGES,
    decode_discord_custom_id,
    decode_telegram_callback,
    encode_discord_custom_id,
    encode_telegram_callback,
    format_action_status,
    format_citations,
    format_health_badges,
    format_progress_message,
    format_report,
    format_telemetry_footer,
    truncate_text,
)
from incident_warroom.adapters.memory_adapter import MemoryAdapter
from incident_warroom.adapters.schemas import FormattedReport, PublishedMessage
from incident_warroom.adapters.telegram_adapter import TelegramAdapter
from incident_warroom.adapters.webhook_adapter import WebhookAdapter

__all__ = [
    "HEALTH_BADGES",
    "ApprovalCallback",
    "ApprovalHandler",
    "ChatAdapter",
    "DiscordAdapter",
    "FormattedReport",
    "InboundMessage",
    "MemoryAdapter",
    "MessageHandler",
    "ProgressReporter",
    "PublishedMessage",
    "TelegramAdapter",
    "WebhookAdapter",
    "decode_discord_custom_id",
    "decode_telegram_callback",
    "encode_discord_custom_id",
    "encode_telegram_callback",
    "format_action_status",
    "format_citations",
    "format_health_badges",
    "format_progress_message",
    "format_report",
    "format_telemetry_footer",
    "truncate_text",
]
