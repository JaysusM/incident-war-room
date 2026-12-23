"""Latency, token usage, and estimated USD cost tracking stubs."""

from pydantic import BaseModel, ConfigDict, Field


class TriageTelemetry(BaseModel):
    """Per-incident observability metrics covering LLM usage and MCP latencies."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    model_name: str
    latency_ms: float = Field(ge=0.0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    mcp_latencies_ms: dict[str, float] = Field(default_factory=dict)


class TelemetryTracker:
    """Computes token cost estimates and aggregates run-level latency metrics.

    Full usage extraction from `pydantic-ai` run results will be implemented in Phase 3.
    """

    def __init__(
        self,
        *,
        cost_per_1k_input_usd: float,
        cost_per_1k_output_usd: float,
    ) -> None:
        self._cost_per_1k_input_usd = cost_per_1k_input_usd
        self._cost_per_1k_output_usd = cost_per_1k_output_usd

    def estimate_cost_usd(self, *, input_tokens: int, output_tokens: int) -> float:
        """Calculate estimated USD spend from input and output token counts."""
        raise NotImplementedError("Implemented in Phase 3")

    def build_telemetry(
        self,
        *,
        incident_id: str,
        model_name: str,
        latency_ms: float,
        input_tokens: int,
        output_tokens: int,
        mcp_latencies_ms: dict[str, float] | None = None,
    ) -> TriageTelemetry:
        """Assemble an immutable `TriageTelemetry` record for a completed triage run."""
        raise NotImplementedError("Implemented in Phase 3")
