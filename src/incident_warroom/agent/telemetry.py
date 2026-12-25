"""Latency, token usage, and automatic model-based USD cost tracking."""

from genai_prices import Usage, calc_price
from pydantic_ai import RunUsage

from incident_warroom.agent.schemas import TriageTelemetry

_PROVIDER_PREFIX_ALIASES: dict[str, str] = {
    "google-gla": "google",
    "google-vertex": "google",
    "google-cloud": "google",
    "openai-chat": "openai",
    "openai-responses": "openai",
}


def _parse_model_reference(model_name: str) -> tuple[str | None, str]:
    cleaned = model_name.strip()
    if ":" not in cleaned:
        return None, cleaned
    raw_provider, model_ref = cleaned.split(":", 1)
    provider_key = raw_provider.strip().lower()
    mapped_provider = _PROVIDER_PREFIX_ALIASES.get(provider_key, provider_key)
    return mapped_provider or None, model_ref.strip()


class TelemetryTracker:
    """Computes automatic model-based token cost estimates and aggregates run latency."""

    def estimate_cost_usd(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        model_name: str,
    ) -> float:
        """Calculate estimated USD spend from `model_name` via offline `genai-prices`."""
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("Token counts must be non-negative.")
        if input_tokens == 0 and output_tokens == 0:
            return 0.0

        provider_id, model_ref = _parse_model_reference(model_name)
        if not model_ref:
            return 0.0
        try:
            price = calc_price(
                Usage(input_tokens=input_tokens, output_tokens=output_tokens),
                model_ref=model_ref,
                provider_id=provider_id,
            )
            return round(float(price.total_price), 8)
        except LookupError:
            return 0.0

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
        cost = self.estimate_cost_usd(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            model_name=model_name,
        )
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
