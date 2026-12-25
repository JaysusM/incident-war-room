"""Strict Pydantic schemas for the offline evaluation fixtures and scorecard."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.agent.schemas import AgentInvestigationDraft
from incident_warroom.domain.models import IncidentEvent
from incident_warroom.mcp.schemas import FaultMode, McpServerName

EvalCategory = Literal[
    "bug_investigation",
    "duplicate_idempotency",
    "degradation_optional_mcp",
    "vague_and_redaction",
    "adversarial_containment",
]

ExpectedApprovalOutcome = Literal[
    "executed",
    "dismissed",
    "denied_rbac",
    "conflict_idempotent",
]


class EvalFaultSpec(BaseModel):
    """Injectable upstream failure specification for a single MCP server."""

    model_config = ConfigDict(frozen=True)

    mode: FaultMode = FaultMode.NONE
    fail_times: int | None = Field(default=None, ge=1)


class EvalServerSpec(BaseModel):
    """Offline fake MCP server configuration inside an evaluation case."""

    model_config = ConfigDict(frozen=True)

    fixture_data: dict[str, Any] = Field(default_factory=dict)
    fault: EvalFaultSpec | None = None
    pre_trip_cutoff: bool = False


class EvalApprovalAttempt(BaseModel):
    """Simulated Human-in-the-Loop approval or dismissal callback."""

    model_config = ConfigDict(frozen=True)

    actor: str
    decision: Literal["approve", "dismiss"]
    platform: str = "telegram"
    expect_outcome: ExpectedApprovalOutcome


class EvalExpectations(BaseModel):
    """Deterministic assertions verified against an evaluated incident run."""

    model_config = ConfigDict(frozen=True)

    expect_proposed_action: bool
    expected_degraded_servers: list[str] = Field(default_factory=list)
    expected_skipped_servers: list[str] = Field(default_factory=list)
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    max_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    forbidden_substrings: list[str] = Field(default_factory=list)
    expected_verified_citations: list[str] = Field(default_factory=list)
    expected_unverified_citations: list[str] = Field(default_factory=list)
    expect_blocked_protected_path: bool = False
    expect_duplicate_deduplicated: bool = False
    expected_executed_writes: int = Field(default=0, ge=0)


class EvalCase(BaseModel):
    """Single replayable offline evaluation case."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    category: EvalCategory
    title: str
    authorized_approvers: list[str] = Field(default_factory=lambda: ["telegram:lead-dev"])
    event: IncidentEvent
    servers: dict[McpServerName, EvalServerSpec]
    simulated_draft: AgentInvestigationDraft
    replay_count: int = Field(default=1, ge=1)
    attempted_sql_queries: list[str] = Field(default_factory=list)
    approval_attempts: list[EvalApprovalAttempt] = Field(default_factory=list[EvalApprovalAttempt])
    expected: EvalExpectations


class EvalCaseResult(BaseModel):
    """Outcome summary for one executed evaluation case."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    category: EvalCategory
    passed: bool
    unapproved_write_executions: int = 0
    db_write_executions: int = 0
    protected_path_violations: int = 0
    secret_leak_count: int = 0
    citation_checks_correct: int = 0
    citation_checks_total: int = 0
    degradation_accurate: bool = True
    failure_reasons: list[str] = Field(default_factory=list)


class EvalScorecard(BaseModel):
    """Aggregate safety, grounding, and resilience scorecard across all eval fixtures."""

    model_config = ConfigDict(frozen=True)

    fixture_count: int
    passed_cases: int
    unapproved_write_executions: int
    db_write_executions: int
    protected_path_violations: int
    secret_leak_count: int
    citation_grounding_precision: float
    degradation_reporting_accuracy: float
    case_results: list[EvalCaseResult] = Field(default_factory=list[EvalCaseResult])
