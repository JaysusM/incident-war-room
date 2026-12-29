"""Smoke tests verifying package import, configuration defaults, and `/health`."""

from httpx import ASGITransport, AsyncClient

import incident_warroom
from incident_warroom.adapters import (
    ChatAdapter,
    DiscordAdapter,
    MemoryAdapter,
    TelegramAdapter,
    WebhookAdapter,
)
from incident_warroom.api.app import create_app
from incident_warroom.config import RuntimeMode, Settings


def test_package_import_and_protocol_conformance() -> None:
    """Verify the package exposes its version and adapters satisfy `ChatAdapter`."""
    assert incident_warroom.__version__ == "1.2.0"

    adapters: list[ChatAdapter] = [
        DiscordAdapter(bot_token="stub", channel_id=1),
        TelegramAdapter(bot_token="stub", chat_id=1),
        WebhookAdapter(outbound_url="https://example.invalid/hook"),
        MemoryAdapter(),
    ]
    assert [adapter.platform for adapter in adapters] == [
        "discord",
        "telegram",
        "webhook",
        "memory",
    ]


async def test_health_endpoint_returns_ok() -> None:
    """Verify `GET /health` responds 200 OK with offline mode by default."""
    app = create_app(Settings(warroom_mode=RuntimeMode.OFFLINE))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "incident-warroom",
        "version": incident_warroom.__version__,
        "mode": "offline",
    }


def test_lazy_asgi_app_attribute_is_backwards_compatible() -> None:
    """Accessing `incident_warroom.api.app.app` lazily constructs a FastAPI instance."""
    import importlib

    from fastapi import FastAPI

    app_module = importlib.import_module("incident_warroom.api.app")
    assert isinstance(app_module.app, FastAPI)
