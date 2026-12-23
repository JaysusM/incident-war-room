"""In-memory ChatOps adapter stub for deterministic offline tests and evals."""

from collections.abc import Mapping

from incident_warroom.adapters.base import ApprovalCallback, ApprovalHandler
from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth, ProposedAction, RcaBrief


class MemoryAdapter:
    """In-memory `ChatAdapter` capturing published messages and simulating button clicks.

    Full message recording and callback simulation will be implemented in Phase 4.
    """

    def __init__(self, *, on_approval: ApprovalHandler | None = None) -> None:
        self._on_approval = on_approval

    @property
    def platform(self) -> str:
        """Return the canonical in-memory platform identifier."""
        return "memory"

    async def post_brief(
        self,
        brief: RcaBrief,
        *,
        server_health: Mapping[str, McpServerHealth],
        telemetry: TriageTelemetry,
    ) -> str:
        """Record a rendered brief in memory and return a synthetic message ID."""
        raise NotImplementedError("Implemented in Phase 4")

    async def update_action_status(self, message_id: str, action: ProposedAction) -> None:
        """Update the recorded in-memory message state."""
        raise NotImplementedError("Implemented in Phase 4")

    async def simulate_callback(self, callback: ApprovalCallback) -> ProposedAction:
        """Trigger the registered approval handler during offline tests."""
        raise NotImplementedError("Implemented in Phase 4")

    async def start(self) -> None:
        """Mark the in-memory adapter as started."""
        raise NotImplementedError("Implemented in Phase 4")

    async def stop(self) -> None:
        """Mark the in-memory adapter as stopped."""
        raise NotImplementedError("Implemented in Phase 4")
