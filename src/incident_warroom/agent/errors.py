"""Custom exception types for the read-only investigation agent package."""

from incident_warroom.agent.schemas import TriageTelemetry


class InvestigationRunError(RuntimeError):
    """Raised when an LLM investigation fails mid-run, preserving partial token/cost telemetry."""

    def __init__(self, message: str, *, telemetry: TriageTelemetry) -> None:
        super().__init__(message)
        self.telemetry = telemetry
