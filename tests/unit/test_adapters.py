"""Unit tests for Memory, Discord, Telegram, and generic Webhook ChatOps adapters."""

import json
from dataclasses import dataclass, field
from typing import Any

import discord
import httpx
import pytest

from incident_warroom.adapters.discord_adapter import DiscordAdapter
from incident_warroom.adapters.formatting import (
    DISCORD_EMBED_FIELD_LIMIT,
    TELEGRAM_CALLBACK_DATA_LIMIT,
    TELEGRAM_MESSAGE_LIMIT,
)
from incident_warroom.adapters.memory_adapter import MemoryAdapter
from incident_warroom.adapters.telegram_adapter import TelegramAdapter
from incident_warroom.adapters.webhook_adapter import WebhookAdapter
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.api.webhooks import verify_hmac_sha256
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
    build_idempotency_key,
)


def _make_action(action_id: str = "act-abc123") -> ProposedAction:
    return ProposedAction(
        action_id=action_id,
        incident_id="inc-88",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Fix checkout crash",
        arguments={"files": ["src/checkout.py"]},
        idempotency_key=build_idempotency_key(
            incident_id="inc-88",
            target_server="github",
            tool_name="create_pull_request",
            arguments={"files": ["src/checkout.py"]},
        ),
    )


def _make_report(action: ProposedAction | None = None) -> InvestigationReport:
    return InvestigationReport(
        incident_id="inc-88",
        root_cause_summary="Crash in checkout handler",
        non_technical_summary="Checkout failed for promo codes.",
        technical_report="Detail " + ("x" * 1200),
        confidence=0.9,
        proposed_actions=[action or _make_action()],
        skipped_optional_sources=["database"],
    )


def _make_telemetry() -> TriageTelemetry:
    return TriageTelemetry(
        incident_id="inc-88",
        model_name="test",
        latency_ms=25.0,
        input_tokens=500,
        output_tokens=150,
        estimated_cost_usd=0.00275,
    )


async def test_memory_adapter_records_reports_updates_and_callbacks() -> None:
    """`MemoryAdapter` tracks lifecycle, messages, status updates, and simulated callbacks."""
    received_callbacks: list[ApprovalCallback] = []
    report = _make_report()

    async def on_message(msg: InboundMessage) -> InvestigationReport:
        assert msg.text == "bug report"
        return report

    async def on_approval(cb: ApprovalCallback) -> ProposedAction:
        received_callbacks.append(cb)
        return report.proposed_actions[0].model_copy(update={"status": ApprovalStatus.EXECUTED})

    adapter = MemoryAdapter(on_message=on_message, on_approval=on_approval)
    await adapter.start()
    assert adapter.started is True

    msg_report = await adapter.simulate_message(
        InboundMessage(
            message_id="m-1",
            platform="memory",
            channel_id="c-1",
            sender="memory:alice",
            text="bug report",
        )
    )
    assert msg_report == report

    msg_id = await adapter.post_report(
        report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_make_telemetry(),
    )
    resolved = await adapter.simulate_callback(
        ApprovalCallback(
            action_id="act-abc123",
            actor="memory:alice",
            decision="approve",
            platform="memory",
            callback_id="cb-1",
        )
    )
    await adapter.update_action_status(msg_id, resolved)

    assert len(received_callbacks) == 1
    assert adapter.messages[msg_id].status_updates[-1].status is ApprovalStatus.EXECUTED

    await adapter.stop()
    assert adapter.started is False


async def test_discord_adapter_embed_buttons_and_interaction_routing() -> None:
    """`DiscordAdapter` enforces embed limits, builds buttons, and normalizes `discord:{id}`."""
    seen: list[ApprovalCallback] = []
    report = _make_report()

    async def on_approval(cb: ApprovalCallback) -> ProposedAction:
        seen.append(cb)
        return report.proposed_actions[0].model_copy(update={"status": ApprovalStatus.EXECUTED})

    @dataclass
    class FakeDiscordMessage:
        id: int = 999
        edits: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])

        async def edit(self, **kwargs: Any) -> None:
            self.edits.append(kwargs)

    @dataclass
    class FakeDiscordChannel:
        sent: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
        message: FakeDiscordMessage = field(default_factory=FakeDiscordMessage)

        async def send(self, **kwargs: Any) -> FakeDiscordMessage:
            self.sent.append(kwargs)
            return self.message

        async def fetch_message(self, message_id: int) -> FakeDiscordMessage:
            assert message_id == 999
            return self.message

    class FakeDiscordClient:
        def __init__(self, channel: FakeDiscordChannel) -> None:
            self._channel = channel

        def get_channel(self, channel_id: int) -> FakeDiscordChannel:
            assert channel_id == 12345
            return self._channel

    fake_channel = FakeDiscordChannel()
    adapter = DiscordAdapter(
        bot_token="stub-token",
        channel_id=12345,
        on_approval=on_approval,
        client=FakeDiscordClient(fake_channel),
    )

    embed = adapter.build_embed(
        report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_make_telemetry(),
    )
    assert all(len(str(f.value)) <= DISCORD_EMBED_FIELD_LIMIT for f in embed.fields)

    view = adapter.build_action_view(report)
    assert view is not None
    buttons = [item for item in view.children if isinstance(item, discord.ui.Button)]
    assert len(buttons) == 2
    assert buttons[0].custom_id == "warroom:approve:act-abc123"
    assert buttons[1].custom_id == "warroom:dismiss:act-abc123"

    msg_id = await adapter.post_report(
        report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_make_telemetry(),
    )
    assert msg_id == "999"
    assert len(fake_channel.sent) == 1

    resolved = await adapter.handle_component_interaction(
        custom_id="warroom:approve:act-abc123",
        user_id=777,
        interaction_id="ix-1",
    )
    assert seen[0].actor == "discord:777"
    assert seen[0].decision == "approve"
    assert resolved.status is ApprovalStatus.EXECUTED

    await adapter.update_action_status(msg_id, resolved)
    assert len(fake_channel.message.edits) == 1
    assert fake_channel.message.edits[0]["view"] is None


async def test_telegram_adapter_inline_keyboard_and_callback_routing() -> None:
    """`TelegramAdapter` respects 64-byte callback limits and normalizes `telegram:{id}`."""
    seen: list[ApprovalCallback] = []
    report = _make_report()

    async def on_approval(cb: ApprovalCallback) -> ProposedAction:
        seen.append(cb)
        return report.proposed_actions[0].model_copy(update={"status": ApprovalStatus.DISMISSED})

    @dataclass
    class FakeTelegramSent:
        message_id: int = 555

    class FakeTelegramBot:
        def __init__(self) -> None:
            self.sent_calls: list[dict[str, Any]] = []
            self.edited_markups: list[dict[str, Any]] = []

        async def send_message(self, **kwargs: Any) -> FakeTelegramSent:
            self.sent_calls.append(kwargs)
            return FakeTelegramSent()

        async def edit_message_reply_markup(self, **kwargs: Any) -> None:
            self.edited_markups.append(kwargs)

    fake_bot = FakeTelegramBot()
    adapter = TelegramAdapter(
        bot_token="123:stub",
        chat_id=98765,
        on_approval=on_approval,
        bot=fake_bot,
    )

    text = adapter.build_message_text(
        report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_make_telemetry(),
    )
    assert len(text) <= TELEGRAM_MESSAGE_LIMIT

    assert adapter.build_command_reply("/start") is not None
    assert adapter.build_command_reply("/start@warroom_bot") is not None
    assert adapter.build_command_reply("/help") is not None
    assert adapter.build_command_reply("Checkout 500 in org/repo") is None

    markup = adapter.build_inline_keyboard(report)
    assert markup is not None
    buttons = markup.inline_keyboard[0]
    assert buttons[0].callback_data == "wr:a:act-abc123"
    assert buttons[1].callback_data == "wr:d:act-abc123"
    for button in buttons:
        assert button.callback_data is not None
        assert len(button.callback_data.encode("utf-8")) <= TELEGRAM_CALLBACK_DATA_LIMIT

    msg_id = await adapter.post_report(
        report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_make_telemetry(),
    )
    assert msg_id == "555"

    resolved = await adapter.handle_callback_query(
        callback_data="wr:d:act-abc123",
        user_id=4242,
        callback_id="tg-cb-1",
    )
    assert seen[0].actor == "telegram:4242"
    assert seen[0].decision == "dismiss"
    assert resolved.status is ApprovalStatus.DISMISSED

    await adapter.update_action_status(msg_id, resolved)
    assert len(fake_bot.edited_markups) == 1
    assert len(fake_bot.sent_calls) == 2


async def test_webhook_adapter_posts_signed_json_and_normalizes_callbacks() -> None:
    """`WebhookAdapter` delivers HMAC-signed JSON to `outbound_url` and routes callbacks."""
    captured: list[tuple[bytes, dict[str, str]]] = []
    seen_callbacks: list[ApprovalCallback] = []
    report = _make_report()

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.content, dict(request.headers)))
        return httpx.Response(200, json={"message_id": "ext-msg-1"})

    async def on_approval(cb: ApprovalCallback) -> ProposedAction:
        seen_callbacks.append(cb)
        return report.proposed_actions[0].model_copy(update={"status": ApprovalStatus.EXECUTED})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = WebhookAdapter(
            outbound_url="https://hooks.internal.example/warroom",
            secret="outbound-secret",
            on_approval=on_approval,
            http_client=client,
        )

        msg_id = await adapter.post_report(
            report,
            server_health={"github": McpServerHealth.HEALTHY},
            telemetry=_make_telemetry(),
        )
        assert msg_id == "ext-msg-1"

        body, headers = captured[0]
        assert verify_hmac_sha256(
            body,
            headers.get("x-warroom-signature-256"),
            "outbound-secret",
            prefix="sha256=",
        )
        parsed = json.loads(body.decode("utf-8"))
        assert parsed["event"] == "investigation_report"
        assert parsed["incident_id"] == "inc-88"

        resolved = await adapter.receive_callback(
            ApprovalCallback(
                action_id="act-abc123",
                actor="alice",
                decision="approve",
                platform="webhook",
                callback_id="wh-cb-1",
            )
        )
        assert seen_callbacks[0].actor == "webhook:alice"
        await adapter.update_action_status(msg_id, resolved)
        assert len(captured) == 2

    with pytest.raises(RuntimeError, match="on_message"):
        await adapter.receive_message(
            InboundMessage(
                message_id="m-1",
                platform="webhook",
                channel_id="c-1",
                sender="alice",
                text="help",
            )
        )
