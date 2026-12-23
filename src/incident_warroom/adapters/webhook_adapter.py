"""Generic HTTP webhook ChatOps adapter stub (Slack, Teams, Mattermost, custom URLs)."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler, InboundMessage, MessageHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class WebhookAdapter:
    """Generic HTTP ChatAdapter receiving inbound webhooks and posting to an outbound URL.

    Allows plugging in Slack, MS Teams, Mattermost, or internal portals without
    platform-specific SDK lock-in. Full `httpx` delivery and signature verification
    will be implemented in Phase 4.
    """

    def __init__(
        self,
        *,
        outbound_url: str,
        secret: str | None = None,
        on_message: MessageHandler | None = None,
        on_approval: ApprovalHandler | None = None,
    ) -> None:
        self._outbound_url = outbound_url
        self._secret = secret
        self._on_message = on_message
        self._on_approval = on_approval

    @property
    def platform(self) -> str:
        """Return the canonical generic webhook platform identifier."""
        return "webhook"

    async def receive_message(self, message: InboundMessage) -> RcaBrief:
        """Forward an inbound webhook chat message to the investigation handler."""
        raise NotImplementedError("Implemented in Phase 4")

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """POST a formatted dual report + approval links/actions to `outbound_url`."""
        raise NotImplementedError("Implemented in Phase 4")

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """POST an action status update payload to `outbound_url`."""
        raise NotImplementedError("Implemented in Phase 4")

    async def start(self) -> None:
        """Initialize the outbound HTTP client."""
        raise NotImplementedError("Implemented in Phase 4")

    async def stop(self) -> None:
        """Close the outbound HTTP client cleanly."""
        raise NotImplementedError("Implemented in Phase 4")
