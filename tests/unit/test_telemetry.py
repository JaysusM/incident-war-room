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
    )
    claude = tracker.from_run_usage(
        incident_id="inc-claude",
        model_name="anthropic:claude-sonnet-4-5",
        latency_ms=140.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )
    gemini = tracker.from_run_usage(
        incident_id="inc-gemini",
        model_name="google-gla:gemini-2.5-pro",
        latency_ms=95.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )
    unknown = tracker.from_run_usage(
        incident_id="inc-test",
        model_name="test",
        latency_ms=5.0,
        usage=RunUsage(input_tokens=1000, output_tokens=500),
    )

    assert gpt4o.estimated_cost_usd > 0.0
    assert claude.estimated_cost_usd > 0.0
    assert gemini.estimated_cost_usd > 0.0
    assert gpt4o.estimated_cost_usd != gemini.estimated_cost_usd
    assert unknown.estimated_cost_usd == 0.0


def test_telemetry_tracker_supports_manual_override_rates_and_builds_record() -> None:
    """Manual per-1k rates override automatic lookup when explicitly configured."""
    tracker = TelemetryTracker(cost_per_1k_input_usd=0.0025, cost_per_1k_output_usd=0.0100)

    assert tracker.estimate_cost_usd(input_tokens=2000, output_tokens=500) == 0.01
    assert tracker.estimate_cost_usd(input_tokens=0, output_tokens=0) == 0.0

    usage = RunUsage(input_tokens=1000, output_tokens=250)
    telemetry = tracker.from_run_usage(
        incident_id="inc-7",
        model_name="test",
        latency_ms=42.5,
        usage=usage,
        mcp_latencies_ms={"github": 12.0, "database": 18.5},
    )
    assert telemetry.incident_id == "inc-7"
    assert telemetry.input_tokens == 1000
    assert telemetry.output_tokens == 250
    assert telemetry.estimated_cost_usd == 0.005
    assert telemetry.latency_ms == 42.5
    assert telemetry.mcp_latencies_ms == {"github": 12.0, "database": 18.5}


def test_telemetry_tracker_rejects_negative_tokens() -> None:
    """Negative token counts raise `ValueError`."""
    tracker = TelemetryTracker()
    with pytest.raises(ValueError, match="non-negative"):
        tracker.estimate_cost_usd(input_tokens=-1, output_tokens=0)
