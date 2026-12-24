"""Discord (`discord.py`) ChatOps adapter with embeds and interactive approval buttons."""

from collections.abc import Mapping
from typing import Any

import discord

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import (
    DISCORD_EMBED_FIELD_LIMIT,
    DISCORD_EMBED_TITLE_LIMIT,
    decode_discord_custom_id,
    encode_discord_custom_id,
    format_action_status,
    format_report,
    truncate_text,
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


class DiscordAdapter:
    """Publishes investigation reports as Discord embeds with `[Approve]` / `[Dismiss]` buttons."""

    platform = "discord"

    def __init__(
        self,
        *,
        bot_token: str,
        channel_id: int,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        client: Any | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._channel_id = channel_id
        self._on_message = on_message
        self._on_approval = on_approval
        self._client: Any | None = client

    def build_embed(
        self,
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

    def build_action_view(
        self,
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

    async def handle_inbound_message(
        self,
        *,
        message_id: str,
        channel_id: str,
        author_id: int | str,
        content: str,
        repository: str | None = None,
    ) -> InvestigationReport:
        """Normalize a Discord channel message and delegate to `on_message`."""
        if self._on_message is None:
            raise RuntimeError("DiscordAdapter has no `on_message` handler configured.")
        message = InboundMessage(
            message_id=message_id,
            platform=self.platform,
            channel_id=channel_id,
            sender=f"{self.platform}:{author_id}",
            text=content,
            repository=repository,
        )
        return await self._on_message(message)

    async def handle_component_interaction(
        self,
        *,
        custom_id: str,
        user_id: int | str,
        interaction_id: str,
    ) -> ProposedAction:
        """Decode a Discord button click, normalize actor ID, and route to `on_approval`."""
        if self._on_approval is None:
            raise RuntimeError("DiscordAdapter has no `on_approval` handler configured.")
        decision, action_id = decode_discord_custom_id(custom_id)
        callback = ApprovalCallback(
            action_id=action_id,
            actor=f"{self.platform}:{user_id}",
            decision=decision,
            platform=self.platform,
            callback_id=interaction_id,
        )
        return await self._on_approval(callback)

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Send an embed with health badges, cost summary, and approval buttons."""
        channel = await self._resolve_channel()
        embed = self.build_embed(report, server_health=server_health, telemetry=telemetry)
        view = self.build_action_view(report)
        sent: Any = await channel.send(embed=embed, view=view)
        return str(sent.id)

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Discord message to reflect the resolved action status and remove buttons."""
        channel = await self._resolve_channel()
        message: Any = await channel.fetch_message(int(message_id))
        await message.edit(content=format_action_status(action), view=None)

    async def start(self) -> None:
        """Connect the Discord client if configured."""
        if self._client is None:
            intents = discord.Intents.default()
            intents.message_content = True
            self._client = discord.Client(intents=intents)
        await self._client.login(self._bot_token)

    async def stop(self) -> None:
        """Close the Discord client cleanly."""
        if self._client is not None:
            await self._client.close()

    async def _resolve_channel(self) -> Any:
        if self._client is None:
            raise RuntimeError("DiscordAdapter client is not started.")
        channel: Any = self._client.get_channel(self._channel_id)
        if channel is None:
            channel = await self._client.fetch_channel(self._channel_id)
        return channel
