"""Pydantic AI triage orchestrator and deterministic citation grounding stubs."""

from pydantic import BaseModel, ConfigDict

from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import Citation, IncidentEvent, RcaBrief
from incident_warroom.mcp.registry import AggregatedContext


class TriageResult(BaseModel):
    """Combined structured RCA brief and observability metrics for a triage run."""

    model_config = ConfigDict(frozen=True)

    brief: RcaBrief
    telemetry: TriageTelemetry


class CitationVerifier:
    """Deterministically verifies that LLM-cited IDs/SHAs exist in raw MCP context.

    Full extraction and grounding logic will be implemented in Phase 3.
    """

    def verify(self, citations: list[Citation], context: AggregatedContext) -> list[Citation]:
        """Mark citations as verified only when backed by evidence in `context`."""
        raise NotImplementedError("Implemented in Phase 3")


class TriageOrchestrator:
    """Runs structured `pydantic-ai` triage with prompt-injection containment.

    Untrusted webhook payloads are strictly isolated as data and can never bypass
    the server-side HITL approval queue. Full implementation lands in Phase 3.
    """

    async def triage(
        self,
        event: IncidentEvent,
        context: AggregatedContext,
    ) -> TriageResult:
        """Produce a grounded `RcaBrief` and telemetry record for `event`."""
        raise NotImplementedError("Implemented in Phase 3")
