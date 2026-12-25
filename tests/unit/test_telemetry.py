"""Unit tests for `TelemetryTracker` model-based pricing and `RunUsage` extraction."""

import pytest
from pydantic_ai import RunUsage

from incident_warroom.agent.telemetry import TelemetryTracker


def test_telemetry_tracker_calculates_automatic_model_based_pricing() -> None:
    """Automatically computes USD cost from `model_name` via offline `genai-prices`."""
    tracker = TelemetryTracker()

    gpt4o = tracker.from_run_usage(
        incident_id="inc-openai",
        model_name="openai:gpt-4o",
        latency_ms=120.5,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
        mcp_latencies_ms={"github": 12.0, "database": 18.5},
    )
    claude = tracker.from_run_usage(
        incident_id="inc-claude",
        model_name="anthropic:claude-sonnet-4-5",
        latency_ms=140.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )
    gemini = tracker.from_run_usage(
        incident_id="inc-gemini",
        model_name="google-cloud:gemini-2.5-pro",
        latency_ms=95.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )
    deepseek = tracker.from_run_usage(
        incident_id="inc-deepseek",
        model_name="deepseek:deepseek-chat",
        latency_ms=80.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )
    unknown = tracker.from_run_usage(
        incident_id="inc-test",
        model_name="test",
        latency_ms=5.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )

    assert gpt4o.incident_id == "inc-openai"
    assert gpt4o.input_tokens == 1000
    assert gpt4o.output_tokens == 500
    assert gpt4o.mcp_latencies_ms == {"github": 12.0, "database": 18.5}
    assert gpt4o.estimated_cost_usd > 0.0
    assert claude.estimated_cost_usd > 0.0
    assert gemini.estimated_cost_usd > 0.0
    assert deepseek.estimated_cost_usd > 0.0
    assert gpt4o.estimated_cost_usd != gemini.estimated_cost_usd
    assert unknown.estimated_cost_usd == 0.0
    assert (
        tracker.estimate_cost_usd(input_tokens=0, output_tokens=0, model_name="openai:gpt-4o")
        == 0.0
    )


def test_telemetry_tracker_rejects_negative_tokens() -> None:
    """Negative token counts raise `ValueError`."""
    tracker = TelemetryTracker()
    with pytest.raises(ValueError, match="non-negative"):
        tracker.estimate_cost_usd(input_tokens=-1, output_tokens=0, model_name="openai:gpt-4o")
