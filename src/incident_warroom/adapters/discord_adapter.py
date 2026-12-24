"""Discord (`discord.py`) ChatOps adapter with embeds, approval buttons, and gateway listener."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Mapping
from typing import Any, cast

import discord

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import (
    DISCORD_EMBED_FIELD_LIMIT,
    DISCORD_EMBED_TITLE_LIMIT,
    decode_discord_custom_id,
    encode_discord_custom_id,
    format_action_status,
    format_progress_message,
    format_report,
    truncate_text,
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


class DiscordAdapter:
    """Publishes investigation reports as Discord embeds and listens for messages/button clicks."""

    platform = "discord"

    def __init__(
        self,
        *,
        bot_token: str,
        channel_id: int,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        client: Any | None = None,
        enable_gateway: bool | None = None,
    ) -> None:
        self._bot_token = bot_token
        self._channel_id = channel_id
        self._on_message = on_message
        self._on_approval = on_approval
        self._client: Any | None = client
        self._enable_gateway = (client is None) if enable_gateway is None else enable_gateway
        self._gateway_task: asyncio.Task[None] | None = None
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

    async def start_progress_message(self, title: str) -> str:
        """Send an initial in-place progress message and return its Discord message ID."""
        channel = await self._resolve_channel()
        text = format_progress_message(10, "Starting investigation...", title=title)
        sent: Any = await channel.send(content=text)
        msg_id = str(sent.id)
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
        """Edit an active Discord progress message in place."""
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
            channel = await self._resolve_channel()
            message: Any = await channel.fetch_message(int(message_id))
            await message.edit(content=text)

    async def fail_progress_message(self, message_id: str, error: str) -> None:
        """Replace an active Discord progress message with a concise error notice."""
        self._last_progress_edit.pop(message_id, None)
        with contextlib.suppress(Exception):
            channel = await self._resolve_channel()
            message: Any = await channel.fetch_message(int(message_id))
            await message.edit(content=f"Investigation could not complete: {error}", view=None)

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
        replace_message_id: str | None = None,
    ) -> str:
        """Send (or replace a progress message with) an embed and approval buttons."""
        channel = await self._resolve_channel()
        embed = self.build_embed(report, server_health=server_health, telemetry=telemetry)
        view = self.build_action_view(report)
        if replace_message_id is not None:
            self._last_progress_edit.pop(replace_message_id, None)
            try:
                message: Any = await channel.fetch_message(int(replace_message_id))
                await message.edit(content=None, embed=embed, view=view)
                return replace_message_id
            except Exception:
                logger.debug("Falling back to new Discord message after edit failure.")
        sent: Any = await channel.send(embed=embed, view=view)
        return str(sent.id)

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Edit the Discord message to reflect the resolved action status and remove buttons."""
        channel = await self._resolve_channel()
        message: Any = await channel.fetch_message(int(message_id))
        await message.edit(content=format_action_status(action), view=None)

    def _attach_gateway_events(self, client: discord.Client) -> None:
        @client.event
        async def on_message(message: discord.Message) -> None:
            if message.author.bot:
                return
            if message.channel.id != self._channel_id:
                return
            content = message.content.strip()
            if not content:
                return
            try:
                await self.handle_inbound_message(
                    message_id=str(message.id),
                    channel_id=str(message.channel.id),
                    author_id=message.author.id,
                    content=content,
                )
            except Exception as exc:
                logger.exception("Discord investigation failed for message %s", message.id)
                if "progress_notified" not in getattr(exc, "__notes__", ()):
                    await message.channel.send(f"Investigation could not complete: {exc}")

        @client.event
        async def on_interaction(interaction: discord.Interaction) -> None:
            if interaction.type is not discord.InteractionType.component:
                return
            raw_data = interaction.data
            if not isinstance(raw_data, dict):
                return
            typed_data = cast(dict[str, Any], raw_data)
            custom_id = typed_data.get("custom_id")
            if not isinstance(custom_id, str) or not custom_id.startswith("warroom:"):
                return

            await interaction.response.defer(ephemeral=True)
            try:
                resolved = await self.handle_component_interaction(
                    custom_id=custom_id,
                    user_id=interaction.user.id,
                    interaction_id=str(interaction.id),
                )
            except DomainPolicyError as exc:
                await interaction.followup.send(str(exc), ephemeral=True)
                return
            except Exception as exc:
                logger.exception("Discord approval interaction failed for %s", interaction.id)
                await interaction.followup.send(f"Action failed: {exc}", ephemeral=True)
                return

            await interaction.followup.send(format_action_status(resolved), ephemeral=True)
            if interaction.message is not None:
                await self.update_action_status(str(interaction.message.id), resolved)

    async def start(self) -> None:
        """Connect the Discord client and start the gateway listener when enabled."""
        if self._client is None:
            intents = discord.Intents.default()
            intents.message_content = True
            client = discord.Client(intents=intents)
            self._attach_gateway_events(client)
            self._client = client

        if self._enable_gateway:
            if self._gateway_task is None:
                self._gateway_task = asyncio.create_task(
                    self._client.start(self._bot_token),
                    name="discord-adapter-gateway",
                )
            return

        await self._client.login(self._bot_token)

    async def stop(self) -> None:
        """Close the Discord client and stop its gateway task cleanly."""
        if self._client is not None:
            await self._client.close()
        if self._gateway_task is not None:
            self._gateway_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._gateway_task
            self._gateway_task = None

    async def _resolve_channel(self) -> Any:
        if self._client is None:
            raise RuntimeError("DiscordAdapter client is not started.")
        channel: Any = self._client.get_channel(self._channel_id)
        if channel is None:
            channel = await self._client.fetch_channel(self._channel_id)
        return channel
