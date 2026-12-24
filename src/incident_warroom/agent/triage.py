"""Pydantic AI investigation orchestrator and deterministic citation grounding stubs."""

from pydantic import BaseModel, ConfigDict

from incident_warroom.agent.telemetry import TriageTelemetry
from incident_warroom.domain.models import Citation, IncidentEvent, InvestigationReport
from incident_warroom.mcp.registry import AggregatedContext


class TriageResult(BaseModel):
    """Combined structured investigation report and observability metrics for a run."""

    model_config = ConfigDict(frozen=True)

    report: InvestigationReport
    telemetry: TriageTelemetry


class CitationVerifier:
    """Deterministically verifies that LLM-cited IDs/SHAs exist in raw MCP context."""

    def verify(self, citations: list[Citation], context: AggregatedContext) -> list[Citation]:
        """Mark citations as verified only when backed by evidence in `context`."""
        raise NotImplementedError


class TriageOrchestrator:
    """Runs read-only `pydantic-ai` investigation triage.

    The agent holds zero write tools; untrusted chat, repo, log, and DB payloads
    are strictly isolated as data and can never bypass the server-side
    Human-in-the-Loop approval gate.
    """

    async def triage(
        self,
        event: IncidentEvent,
        context: AggregatedContext,
    ) -> TriageResult:
        """Produce a grounded `InvestigationReport` and telemetry record for `event`."""
        raise NotImplementedError
