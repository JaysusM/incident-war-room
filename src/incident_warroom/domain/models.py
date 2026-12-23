"""Core immutable domain models for incident triage, HITL actions, and auditing."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IncidentSource(StrEnum):
    """Origin system for an incoming incident webhook or manual report."""

    GITHUB = "github"
    SENTRY = "sentry"
    MANUAL = "manual"


class ActionRisk(StrEnum):
    """Server-side risk classification for MCP tool calls."""

    READ = "read"
    WRITE = "write"


class ApprovalStatus(StrEnum):
    """Lifecycle states for a HITL-gated proposed write action."""

    PENDING = "pending"
    APPROVED = "approved"
    DISMISSED = "dismissed"
    EXECUTED = "executed"
    FAILED = "failed"


class McpServerHealth(StrEnum):
    """Observed operational status of an upstream MCP server."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    CIRCUIT_OPEN = "circuit_open"


class Citation(BaseModel):
    """Evidence pointer linking an RCA claim to a verified MCP artifact."""

    model_config = ConfigDict(frozen=True)

    source: str
    identifier: str
    url: str | None = None
    verified: bool = False


class IncidentEvent(BaseModel):
    """Normalized incident payload ingested from an external webhook or eval fixture."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    source: IncidentSource
    title: str
    summary: str
    service: str
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ProposedAction(BaseModel):
    """Candidate remediation or ticketing action gated behind server-side HITL approval."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    incident_id: str
    tool_name: str
    target_server: str
    risk: ActionRisk
    description: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    status: ApprovalStatus = ApprovalStatus.PENDING


class RcaBrief(BaseModel):
    """Structured Root Cause Analysis brief produced by the triage orchestrator."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    root_cause_summary: str
    confidence: float = Field(ge=0.0, le=1.0)
    citations: list[Citation] = Field(default_factory=list[Citation])
    proposed_actions: list[ProposedAction] = Field(default_factory=list[ProposedAction])
    degraded_sources: list[str] = Field(default_factory=list)
    injection_detected: bool = False


class AuditEntry(BaseModel):
    """Append-only audit trail entry recording triage, approval, and execution events."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    incident_id: str
    action_id: str | None = None
    actor: str
    event_type: str
    detail: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
