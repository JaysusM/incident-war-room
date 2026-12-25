"""Telegram (`aiogram` v3) message, inline keyboard, and command rendering helpers."""

from collections.abc import Mapping

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from incident_warroom.adapters.formatting import (
    TELEGRAM_MESSAGE_LIMIT,
    encode_telegram_callback,
    format_report,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalStatus,
    InvestigationReport,
    McpServerHealth,
)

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


def build_telegram_message_text(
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


def build_telegram_inline_keyboard(report: InvestigationReport) -> InlineKeyboardMarkup | None:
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
