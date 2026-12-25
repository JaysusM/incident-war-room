"""Discord (`discord.py`) embed and interactive button view builders."""

from collections.abc import Mapping

import discord

from incident_warroom.adapters.formatting import (
    DISCORD_EMBED_FIELD_LIMIT,
    DISCORD_EMBED_TITLE_LIMIT,
    encode_discord_custom_id,
    format_report,
    truncate_text,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalStatus,
    InvestigationReport,
    McpServerHealth,
)


def build_discord_embed(
    report: InvestigationReport,
    *,
    server_health: Mapping[str, McpServerHealth],
    telemetry: TriageTelemetry,
) -> discord.Embed:
    """Build a Discord embed respecting title and field character limits."""
    formatted = format_report(report, server_health=server_health, telemetry=telemetry)
    color = discord.Color.orange() if report.degraded_sources else discord.Color.blue()
    embed = discord.Embed(
        title=truncate_text(formatted.headline, DISCORD_EMBED_TITLE_LIMIT),
        description=truncate_text(formatted.non_technical_section, 4096),
        color=color,
    )
    embed.add_field(
        name="Technical Report",
        value=truncate_text(formatted.technical_section, DISCORD_EMBED_FIELD_LIMIT),
        inline=False,
    )
    embed.add_field(
        name="Citations",
        value=truncate_text(formatted.citations_section, DISCORD_EMBED_FIELD_LIMIT),
        inline=False,
    )
    embed.add_field(
        name="MCP Health",
        value=truncate_text(formatted.health_badges, DISCORD_EMBED_FIELD_LIMIT),
        inline=False,
    )
    embed.set_footer(text=truncate_text(formatted.telemetry_footer, 2048))
    return embed


def build_discord_action_view(
    report: InvestigationReport,
    *,
    disabled: bool = False,
) -> discord.ui.View | None:
    """Create `[Approve Create PR]` and `[Dismiss]` buttons for pending actions."""
    pending = [a for a in report.proposed_actions if a.status is ApprovalStatus.PENDING]
    if not pending:
        return None

    view = discord.ui.View(timeout=None)
    for action in pending[:5]:
        view.add_item(
            discord.ui.Button(
                label="Approve Create PR",
                style=discord.ButtonStyle.success,
                custom_id=encode_discord_custom_id("approve", action.action_id),
                disabled=disabled,
            )
        )
        view.add_item(
            discord.ui.Button(
                label="Dismiss",
                style=discord.ButtonStyle.danger,
                custom_id=encode_discord_custom_id("dismiss", action.action_id),
                disabled=disabled,
            )
        )
    return view
