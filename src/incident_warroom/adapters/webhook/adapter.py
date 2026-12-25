"""Generic HTTP webhook ChatOps adapter (Slack, Teams, Mattermost, custom URLs)."""

import hashlib
import hmac
import json
import uuid
from collections.abc import Mapping
from typing import Any, cast

import httpx

from incident_warroom.adapters.base import ApprovalHandler, MessageHandler
from incident_warroom.adapters.formatting import format_action_status, format_report
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ApprovalCallback,
    InboundMessage,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)


class WebhookAdapter:
    """Generic HTTP `ChatAdapter` receiving webhooks and posting JSON to an outbound URL.

    Allows plugging in Slack, MS Teams, Mattermost, or internal portals without
    platform-specific SDK lock-in.
    """

    platform = "webhook"

    def __init__(
        self,
        *,
        outbound_url: str,
        secret: str | None = None,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._outbound_url = outbound_url
        self._secret = secret
        self._on_message = on_message
        self._on_approval = on_approval
        self._external_client = http_client
        self._owned_client: httpx.AsyncClient | None = None
        self._timeout_seconds = timeout_seconds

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

    def _headers_for(self, body: bytes) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._secret:
            digest = hmac.new(self._secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Warroom-Signature-256"] = f"sha256={digest}"
        return headers

    def _get_client(self) -> httpx.AsyncClient:
        if self._external_client is not None:
            return self._external_client
        if self._owned_client is None:
            self._owned_client = httpx.AsyncClient(timeout=self._timeout_seconds)
        return self._owned_client

    async def receive_message(self, message: InboundMessage) -> InvestigationReport | None:
        """Forward an inbound webhook chat message to the investigation handler."""
        if self._on_message is None:
            raise RuntimeError("WebhookAdapter has no `on_message` handler configured.")
        return await self._on_message(message)

    async def receive_callback(self, callback: ApprovalCallback) -> ProposedAction:
        """Normalize actor identity and forward an approval decision to `ApprovalHandler`."""
        if self._on_approval is None:
            raise RuntimeError("WebhookAdapter has no `on_approval` handler configured.")
        actor = callback.actor if ":" in callback.actor else f"{self.platform}:{callback.actor}"
        normalized = callback.model_copy(update={"actor": actor, "platform": self.platform})
        return await self._on_approval(normalized)

    async def post_notice(self, text: str) -> None:
        """POST a short clarification or prompt notice to `outbound_url`."""
        payload: dict[str, Any] = {"event": "notice", "text": text}
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        response = await self._get_client().post(
            self._outbound_url,
            content=body,
            headers=self._headers_for(body),
        )
        response.raise_for_status()

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """POST a formatted dual report + action metadata to `outbound_url`."""
        formatted = format_report(report, server_health=server_health, telemetry=telemetry)
        payload: dict[str, Any] = {
            "event": "investigation_report",
            "incident_id": report.incident_id,
            "text": formatted.plain_text,
            "report": report.model_dump(mode="json"),
            "server_health": {k: v.value for k, v in server_health.items()},
            "telemetry": telemetry.model_dump(mode="json"),
            "actions": [
                {
                    "action_id": a.action_id,
                    "tool_name": a.tool_name,
                    "target_server": a.target_server,
                    "description": a.description,
                    "status": a.status.value,
                }
                for a in report.proposed_actions
            ],
        }
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        response = await self._get_client().post(
            self._outbound_url,
            content=body,
            headers=self._headers_for(body),
        )
        response.raise_for_status()
        try:
            data: Any = response.json()
        except ValueError:
            data = None
        if isinstance(data, dict):
            typed_data = cast(dict[object, Any], data)
            msg_id = typed_data.get("message_id") or typed_data.get("id")
            if isinstance(msg_id, str) and msg_id.strip():
                return msg_id.strip()
        return f"wh-{uuid.uuid4().hex[:12]}"

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """POST an action status update payload to `outbound_url`."""
        payload: dict[str, Any] = {
            "event": "action_status_updated",
            "message_id": message_id,
            "text": format_action_status(action),
            "action": action.model_dump(mode="json"),
        }
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        response = await self._get_client().post(
            self._outbound_url,
            content=body,
            headers=self._headers_for(body),
        )
        response.raise_for_status()

    async def start(self) -> None:
        """Ensure the outbound HTTP client is initialized."""
        _ = self._get_client()

    async def stop(self) -> None:
        """Close the owned outbound HTTP client cleanly."""
        if self._owned_client is not None:
            await self._owned_client.aclose()
            self._owned_client = None
