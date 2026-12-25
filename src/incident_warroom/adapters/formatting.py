"""Shared pure formatting helpers and compact callback encoders for ChatOps adapters."""

from collections.abc import Mapping, Sequence
from typing import Final, Literal

from incident_warroom.adapters.schemas import FormattedReport
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    Citation,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)

DISCORD_EMBED_TITLE_LIMIT: Final[int] = 256
DISCORD_EMBED_FIELD_LIMIT: Final[int] = 1024
DISCORD_CUSTOM_ID_LIMIT: Final[int] = 100
TELEGRAM_MESSAGE_LIMIT: Final[int] = 4096
TELEGRAM_CALLBACK_DATA_LIMIT: Final[int] = 64

HEALTH_BADGES: Final[Mapping[McpServerHealth, str]] = {
    McpServerHealth.HEALTHY: "[OK]",
    McpServerHealth.DEGRADED: "[DEGRADED]",
    McpServerHealth.UNAVAILABLE: "[DOWN]",
    McpServerHealth.CUTOFF_OPEN: "[CUTOFF OPEN]",
}


def truncate_text(text: str, max_length: int) -> str:
    """Safely truncate `text` to at most `max_length` characters."""
    if max_length <= 0:
        return ""
    if len(text) <= max_length:
        return text
    if max_length <= 3:
        return text[:max_length]
    return f"{text[: max_length - 3]}..."


def format_health_badges(
    server_health: Mapping[str, McpServerHealth],
    skipped_optional: Sequence[str] = (),
) -> str:
    """Render compact MCP status badges covering configured and optional-skipped servers."""
    parts = [
        f"{server} {HEALTH_BADGES[health]}" for server, health in sorted(server_health.items())
    ]
    parts.extend(f"{server} [OPTIONAL-SKIPPED]" for server in sorted(skipped_optional))
    return " | ".join(parts) if parts else "No MCP servers reported"


def format_citations(citations: Sequence[Citation]) -> str:
    """Render verified vs. unverified citation receipts."""
    if not citations:
        return "None"
    lines: list[str] = []
    for citation in citations:
        badge = "[VERIFIED]" if citation.verified else "[UNVERIFIED]"
        suffix = f" ({citation.url})" if citation.url else ""
        lines.append(f"- {badge} {citation.source}:{citation.identifier}{suffix}")
    return "\n".join(lines)


def format_telemetry_footer(telemetry: TriageTelemetry) -> str:
    """Render latency, token usage, and estimated USD cost footer."""
    return (
        f"Model: {telemetry.model_name} | "
        f"Latency: {telemetry.latency_ms:.1f}ms | "
        f"Tokens: {telemetry.input_tokens} in / {telemetry.output_tokens} out | "
        f"Est. cost: ${telemetry.estimated_cost_usd:.4f}"
    )


def format_action_status(action: ProposedAction) -> str:
    """Format a human-readable action lifecycle status line with PR link or error reason."""
    base = (
        f"Action {action.action_id} ({action.target_server}:{action.tool_name}) -> "
        f"{action.status.value.upper()}"
    )
    if action.result_url:
        return f"{base}\nPR: {action.result_url}"
    if action.error_message:
        return f"{base}\nReason: {truncate_text(action.error_message, 400)}"
    return base


def format_report(
    report: InvestigationReport,
    *,
    server_health: Mapping[str, McpServerHealth],
    telemetry: TriageTelemetry,
    max_length: int | None = None,
) -> FormattedReport:
    """Format a dual Non-Technical + Technical `InvestigationReport` for chat delivery."""
    headline = f"Investigation Report: {report.incident_id} (confidence {report.confidence:.0%})"
    non_technical = report.non_technical_summary.strip() or report.root_cause_summary
    technical = report.technical_report.strip() or report.root_cause_summary
    citations_section = format_citations(report.citations)
    health_badges = format_health_badges(server_health, report.skipped_optional_sources)
    telemetry_footer = format_telemetry_footer(telemetry)

    action_lines = [
        f"- {a.action_id}: {a.target_server}:{a.tool_name} ({a.description}) [{a.status.value}]"
        for a in report.proposed_actions
    ]
    actions_block = "\n".join(action_lines) if action_lines else "None"

    combined = (
        f"{headline}\n\n"
        f"Non-Technical Summary:\n{non_technical}\n\n"
        f"Technical Report:\n{technical}\n\n"
        f"Citations:\n{citations_section}\n\n"
        f"Proposed PR/MR Actions (Human-in-the-Loop approval required):\n{actions_block}\n\n"
        f"MCP Health: {health_badges}\n"
        f"{telemetry_footer}"
    )
    if max_length is not None:
        combined = truncate_text(combined, max_length)

    return FormattedReport(
        headline=headline,
        non_technical_section=non_technical,
        technical_section=technical,
        citations_section=citations_section,
        health_badges=health_badges,
        telemetry_footer=telemetry_footer,
        plain_text=combined,
    )


def format_progress_message(percent: int, stage: str, *, title: str | None = None) -> str:
    """Render a compact ASCII progress bar for in-place chat status updates."""
    clamped = max(0, min(100, percent))
    filled = round(clamped / 10)
    bar = "█" * filled + "░" * (10 - filled)
    header = f"Investigating: {truncate_text(title, 80)}\n" if title else ""
    return f"{header}[{bar}] {clamped}%\n{stage}"


def encode_telegram_callback(decision: Literal["approve", "dismiss"], action_id: str) -> str:
    """Encode a Telegram inline-button callback within Telegram's 64-byte ceiling."""
    code = "a" if decision == "approve" else "d"
    payload = f"wr:{code}:{action_id.strip()}"
    if len(payload.encode("utf-8")) > TELEGRAM_CALLBACK_DATA_LIMIT:
        raise ValueError(
            f"Telegram callback_data exceeds {TELEGRAM_CALLBACK_DATA_LIMIT} bytes: '{payload}'."
        )
    return payload


def decode_telegram_callback(data: str) -> tuple[Literal["approve", "dismiss"], str]:
    """Decode `wr:{a|d}:{action_id}` into `(decision, action_id)`."""
    parts = data.strip().split(":", maxsplit=2)
    if len(parts) != 3 or parts[0] != "wr" or parts[1] not in {"a", "d"} or not parts[2]:
        raise ValueError(f"Invalid Telegram callback_data: '{data}'.")
    decision: Literal["approve", "dismiss"] = "approve" if parts[1] == "a" else "dismiss"
    return decision, parts[2]


def encode_discord_custom_id(decision: Literal["approve", "dismiss"], action_id: str) -> str:
    """Encode a Discord button `custom_id` within Discord's 100-char ceiling."""
    payload = f"warroom:{decision}:{action_id.strip()}"
    if len(payload) > DISCORD_CUSTOM_ID_LIMIT:
        raise ValueError(f"Discord custom_id exceeds {DISCORD_CUSTOM_ID_LIMIT} chars: '{payload}'.")
    return payload


def decode_discord_custom_id(custom_id: str) -> tuple[Literal["approve", "dismiss"], str]:
    """Decode `warroom:{approve|dismiss}:{action_id}` into `(decision, action_id)`."""
    parts = custom_id.strip().split(":", maxsplit=2)
    if (
        len(parts) != 3
        or parts[0] != "warroom"
        or parts[1] not in {"approve", "dismiss"}
        or not parts[2]
    ):
        raise ValueError(f"Invalid Discord custom_id: '{custom_id}'.")
    decision: Literal["approve", "dismiss"] = "approve" if parts[1] == "approve" else "dismiss"
    return decision, parts[2]
