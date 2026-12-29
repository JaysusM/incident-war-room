"""Pydantic schemas for investigation agent drafts, results, and telemetry."""

from collections.abc import Awaitable, Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import InvestigationReport, McpServerHealth

type ProgressReporter = Callable[[int, str], Awaitable[None]]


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


class DraftCitation(BaseModel):
    """Unverified citation emitted by the LLM before deterministic grounding."""

    model_config = ConfigDict(frozen=True)

    source: str = Field(
        min_length=1,
        description=(
            "Canonical MCP server name that returned the artifact: "
            "'github', 'gitlab', 'server_logs', 'sentry', 'linear', or 'database'."
        ),
    )
    identifier: str = Field(
        min_length=1,
        description=(
            "Exact artifact identifier verbatim from MCP tool output (e.g. file path "
            "'src/checkout/pricing.py', commit SHA '8f3a21c', trace ID 'trace-checkout-9f41a', "
            "issue ID, or database view name 'v_active_promo_codes')."
        ),
    )
    url: str | None = Field(
        default=None,
        description="Optional direct URL if returned by the MCP server.",
    )


class DraftFileChange(BaseModel):
    """Single file change (relative path + full updated file content) for a proposed PR/MR."""

    model_config = ConfigDict(frozen=True)

    path: str = Field(min_length=1)
    content: str = Field(min_length=1)


class DraftProposedPullRequest(BaseModel):
    """Structured PR/MR proposal emitted by the LLM (never executed directly)."""

    model_config = ConfigDict(frozen=True)

    target_server: Literal["github", "gitlab"] = "github"
    repository: str | None = None
    base_branch: str | None = None
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    files: list[str] = Field(default_factory=list)
    file_changes: list[DraftFileChange] = Field(default_factory=list[DraftFileChange])
    branch: str | None = None


class AgentInvestigationDraft(BaseModel):
    """Structured output contract returned by the read-only `pydantic-ai` agent."""

    model_config = ConfigDict(frozen=True)

    root_cause_summary: str = Field(min_length=1)
    non_technical_summary: str = Field(min_length=1)
    technical_report: str = Field(min_length=1)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    citations: list[DraftCitation] = Field(
        default_factory=list[DraftCitation],
        description=(
            "Structured evidence receipts for every commit SHA, file path, log trace ID, "
            "issue ID, or database view referenced in technical_report. Always populate "
            "this list whenever MCP evidence was inspected."
        ),
    )
    proposed_pr: DraftProposedPullRequest | None = None


class TriageResult(BaseModel):
    """Combined structured investigation report and observability metrics for a run."""

    model_config = ConfigDict(frozen=True)

    report: InvestigationReport
    telemetry: TriageTelemetry
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
