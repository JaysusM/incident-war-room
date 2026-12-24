"""Latency, token usage, and estimated USD cost tracking."""

from pydantic_ai import RunUsage

from incident_warroom.agent.schemas import TriageTelemetry


class TelemetryTracker:
    """Computes token cost estimates and aggregates run-level latency metrics."""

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
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("Token counts must be non-negative.")
        input_cost = (input_tokens / 1000.0) * self._cost_per_1k_input_usd
        output_cost = (output_tokens / 1000.0) * self._cost_per_1k_output_usd
        return round(input_cost + output_cost, 8)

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
        """Assemble an immutable `TriageTelemetry` record for a completed run."""
        cost = self.estimate_cost_usd(input_tokens=input_tokens, output_tokens=output_tokens)
        return TriageTelemetry(
            incident_id=incident_id,
            model_name=model_name,
            latency_ms=max(0.0, round(latency_ms, 3)),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_cost_usd=cost,
            mcp_latencies_ms=dict(mcp_latencies_ms or {}),
        )

    def from_run_usage(
        self,
        *,
        incident_id: str,
        model_name: str,
        latency_ms: float,
        usage: RunUsage,
        mcp_latencies_ms: dict[str, float] | None = None,
    ) -> TriageTelemetry:
        """Build `TriageTelemetry` directly from a `pydantic-ai` `RunUsage` object."""
        return self.build_telemetry(
            incident_id=incident_id,
            model_name=model_name,
            latency_ms=latency_ms,
            input_tokens=usage.input_tokens or 0,
            output_tokens=usage.output_tokens or 0,
            mcp_latencies_ms=mcp_latencies_ms,
        )
