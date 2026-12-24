"""Generic HTTP webhook ChatOps adapter stub (Slack, Teams, Mattermost, custom URLs)."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalHandler, InboundMessage, MessageHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import InvestigationReport, McpServerHealth, ProposedAction


class WebhookAdapter:
    """Generic HTTP ChatAdapter receiving inbound webhooks and posting to an outbound URL.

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
    ) -> None:
        self._outbound_url = outbound_url
        self._secret = secret
        self._on_message = on_message
        self._on_approval = on_approval

    async def receive_message(self, message: InboundMessage) -> InvestigationReport:
        """Forward an inbound webhook chat message to the investigation handler."""
        raise NotImplementedError

    async def post_report(
        self,
        report: InvestigationReport,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """POST a formatted dual report + approval links/actions to `outbound_url`."""
        raise NotImplementedError

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """POST an action status update payload to `outbound_url`."""
        raise NotImplementedError

    async def start(self) -> None:
        """Initialize the outbound HTTP client."""
        raise NotImplementedError

    async def stop(self) -> None:
        """Close the outbound HTTP client cleanly."""
        raise NotImplementedError
