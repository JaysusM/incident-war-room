"""Unit tests for shared ChatOps report formatting, truncation, and callback encoders."""

import pytest

from incident_warroom.adapters.formatting import (
    TELEGRAM_CALLBACK_DATA_LIMIT,
    TELEGRAM_MESSAGE_LIMIT,
    decode_discord_custom_id,
    decode_telegram_callback,
    encode_discord_custom_id,
    encode_telegram_callback,
    format_action_status,
    format_health_badges,
    format_progress_message,
    format_report,
    truncate_text,
)
from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    Citation,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
    build_idempotency_key,
)


def _sample_report(
    *, long_technical: str = "Null check missing in pricing.py"
) -> InvestigationReport:
    action = ProposedAction(
        action_id="act-1234567890",
        incident_id="inc-77",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Add null check",
        arguments={"files": ["src/pricing.py"]},
        idempotency_key=build_idempotency_key(
            incident_id="inc-77",
            target_server="github",
            tool_name="create_pull_request",
            arguments={"files": ["src/pricing.py"]},
        ),
    )
    return InvestigationReport(
        incident_id="inc-77",
        root_cause_summary="Null dereference in discount handler",
        non_technical_summary="Promo codes failed temporarily during checkout.",
        technical_report=long_technical,
        confidence=0.85,
        citations=[
            Citation(
                source="github",
                identifier="a1b2c3d",
                url="https://github.com/org/repo/commit/a1b2c3d",
                verified=True,
            ),
            Citation(source="sentry", identifier="SEN-999", verified=False),
        ],
        proposed_actions=[action],
        degraded_sources=["sentry"],
        skipped_optional_sources=["database", "linear"],
    )


def _sample_telemetry() -> TriageTelemetry:
    return TriageTelemetry(
        incident_id="inc-77",
        model_name="test",
        latency_ms=42.5,
        input_tokens=1200,
        output_tokens=300,
        estimated_cost_usd=0.006,
    )


def test_format_report_renders_dual_sections_badges_citations_and_footer() -> None:
    """Formats Non-Technical, Technical, verified/unverified citations, health, and telemetry."""
    health = {
        "github": McpServerHealth.HEALTHY,
        "server_logs": McpServerHealth.DEGRADED,
        "sentry": McpServerHealth.UNAVAILABLE,
        "gitlab": McpServerHealth.CUTOFF_OPEN,
    }
    formatted = format_report(
        _sample_report(),
        server_health=health,
        telemetry=_sample_telemetry(),
    )

    assert "Non-Technical Summary:" in formatted.plain_text
    assert "Promo codes failed temporarily during checkout." in formatted.plain_text
    assert "Technical Report:" in formatted.plain_text
    assert "Null check missing in pricing.py" in formatted.plain_text
    assert "[VERIFIED] github:a1b2c3d" in formatted.citations_section
    assert "[UNVERIFIED] sentry:SEN-999" in formatted.citations_section
    assert "github [OK]" in formatted.health_badges
    assert "server_logs [DEGRADED]" in formatted.health_badges
    assert "sentry [DOWN]" in formatted.health_badges
    assert "gitlab [CUTOFF OPEN]" in formatted.health_badges
    assert "database [OPTIONAL-SKIPPED]" in formatted.health_badges
    assert "linear [OPTIONAL-SKIPPED]" in formatted.health_badges
    assert "$0.0060" in formatted.telemetry_footer

    assert format_health_badges({}) == "No MCP servers reported"
    status_line = format_action_status(
        _sample_report().proposed_actions[0].model_copy(update={"status": ApprovalStatus.EXECUTED})
    )
    assert "EXECUTED" in status_line


def test_truncation_and_callback_encoding_enforce_platform_limits() -> None:
    """Truncation respects Telegram 4096-char cap; callback encoders enforce byte/char limits."""
    huge_report = _sample_report(long_technical="X" * 6000)
    formatted = format_report(
        huge_report,
        server_health={"github": McpServerHealth.HEALTHY},
        telemetry=_sample_telemetry(),
        max_length=TELEGRAM_MESSAGE_LIMIT,
    )
    assert len(formatted.plain_text) == TELEGRAM_MESSAGE_LIMIT
    assert formatted.plain_text.endswith("...")
    assert truncate_text("hello", 3) == "hel"
    assert truncate_text("hello", 0) == ""

    tg_approve = encode_telegram_callback("approve", "act-123456")
    tg_dismiss = encode_telegram_callback("dismiss", "act-123456")
    assert len(tg_approve.encode("utf-8")) <= TELEGRAM_CALLBACK_DATA_LIMIT
    assert decode_telegram_callback(tg_approve) == ("approve", "act-123456")
    assert decode_telegram_callback(tg_dismiss) == ("dismiss", "act-123456")

    with pytest.raises(ValueError, match="64 bytes"):
        encode_telegram_callback("approve", "a" * 70)
    with pytest.raises(ValueError, match="Invalid Telegram"):
        decode_telegram_callback("bad:payload")

    dc_approve = encode_discord_custom_id("approve", "act-123456")
    assert decode_discord_custom_id(dc_approve) == ("approve", "act-123456")
    with pytest.raises(ValueError, match="100 chars"):
        encode_discord_custom_id("approve", "a" * 100)
    with pytest.raises(ValueError, match="Invalid Discord"):
        decode_discord_custom_id("invalid")


def test_format_progress_message_renders_clamped_bar_and_stage() -> None:
    """Renders a 10-block progress bar clamped to [0, 100] with optional title."""
    msg = format_progress_message(40, "Reading github: get_file_contents...", title="Checkout 500")
    assert "Investigating: Checkout 500" in msg
    assert "[████░░░░░░] 40%" in msg
    assert "Reading github: get_file_contents..." in msg

    assert "[░░░░░░░░░░] 0%" in format_progress_message(-10, "Starting")
    assert "[██████████] 100%" in format_progress_message(150, "Done")
