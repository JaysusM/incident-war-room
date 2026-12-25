"""Discord (`discord.py`) gateway event listener attachment for messages and buttons."""

import logging
from typing import TYPE_CHECKING, Any, cast

import discord

from incident_warroom.adapters.formatting import format_action_status
from incident_warroom.domain.errors import DomainPolicyError

if TYPE_CHECKING:
    from incident_warroom.adapters.discord.adapter import DiscordAdapter

logger = logging.getLogger(__name__)


def attach_discord_gateway_events(adapter: "DiscordAdapter", client: discord.Client) -> None:
    """Attach `on_message` and `on_interaction` handlers onto `client`."""

    @client.event
    async def on_message(message: discord.Message) -> None:
        if message.author.bot:
            return
        if message.channel.id != adapter.channel_id:
            return
        content = message.content.strip()
        if not content:
            return
        try:
            await adapter.handle_inbound_message(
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
            resolved = await adapter.handle_component_interaction(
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
            await adapter.update_action_status(str(interaction.message.id), resolved)
