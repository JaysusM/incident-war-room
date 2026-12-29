"""Core immutable domain models for investigations, approvals, and auditing."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _require_non_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("Value must not be empty or whitespace-only.")
    return value


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


type NonBlankStr = Annotated[str, AfterValidator(_require_non_blank)]
type UtcDatetime = Annotated[datetime, AfterValidator(_ensure_utc)]


class IncidentSource(StrEnum):
    """Origin channel or webhook system for an incoming investigation job."""

    CHAT = "chat"
    WEBHOOK = "webhook"
    GITHUB = "github"
    SENTRY = "sentry"
    MANUAL = "manual"


class ActionRisk(StrEnum):
    """Server-side risk classification for MCP tool calls."""

    READ = "read"
    WRITE = "write"


class ApprovalStatus(StrEnum):
    """Lifecycle states for a Human-in-the-Loop gated proposed write action."""

    PENDING = "pending"
    APPROVED = "approved"
    DISMISSED = "dismissed"
    EXECUTED = "executed"
    FAILED = "failed"
    EXPIRED = "expired"


class McpServerHealth(StrEnum):
    """Observed operational status of an upstream MCP server."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    CUTOFF_OPEN = "cutoff_open"


class McpToolDescriptor(BaseModel):
    """Tool metadata advertised dynamically by an MCP server via `tools/list`."""

    model_config = ConfigDict(frozen=True)

    server: NonBlankStr
    name: NonBlankStr
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None


VALID_APPROVAL_TRANSITIONS: Final[Mapping[ApprovalStatus, frozenset[ApprovalStatus]]] = {
    ApprovalStatus.PENDING: frozenset(
        {ApprovalStatus.APPROVED, ApprovalStatus.DISMISSED, ApprovalStatus.EXPIRED}
    ),
    ApprovalStatus.APPROVED: frozenset({ApprovalStatus.EXECUTED, ApprovalStatus.FAILED}),
    ApprovalStatus.DISMISSED: frozenset(),
    ApprovalStatus.EXECUTED: frozenset(),
    ApprovalStatus.FAILED: frozenset(),
    ApprovalStatus.EXPIRED: frozenset(),
}


def is_valid_transition(current: ApprovalStatus, target: ApprovalStatus) -> bool:
    """Return whether transitioning from `current` to `target` is permitted."""
    return target in VALID_APPROVAL_TRANSITIONS[current]


def build_idempotency_key(
    *,
    incident_id: str,
    target_server: str,
    tool_name: str,
    arguments: Mapping[str, Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 idempotency key for a proposed action."""
    canonical_payload = json.dumps(
        {
            "incident_id": incident_id.strip(),
            "target_server": target_server.strip().lower(),
            "tool_name": tool_name.strip().lower(),
            "arguments": dict(arguments or {}),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


class InboundMessage(BaseModel):
    """Normalized bug report / investigation request received from a chat channel."""

    model_config = ConfigDict(frozen=True)

    message_id: NonBlankStr
    platform: NonBlankStr
    channel_id: NonBlankStr
    sender: NonBlankStr
    text: NonBlankStr
    repository: str | None = None
    received_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))


class ApprovalCallback(BaseModel):
    """Normalized user button interaction emitted by any ChatOps adapter."""

    model_config = ConfigDict(frozen=True)

    action_id: NonBlankStr
    actor: NonBlankStr
    decision: Literal["approve", "dismiss"]
    platform: NonBlankStr
    callback_id: NonBlankStr


class Citation(BaseModel):
    """Evidence receipt linking a report claim to a verified MCP artifact."""

    model_config = ConfigDict(frozen=True)

    source: NonBlankStr
    identifier: NonBlankStr
    url: str | None = None
    verified: bool = False


class IncidentEvent(BaseModel):
    """Normalized investigation request from a chat message, webhook, or eval fixture."""

    model_config = ConfigDict(frozen=True)

    event_id: NonBlankStr
    source: IncidentSource
    title: NonBlankStr
    summary: str
    service: NonBlankStr
    repository: str | None = None
    channel_id: str | None = None
    requested_by: str | None = None
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    received_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))


class ProposedAction(BaseModel):
    """Candidate write action (e.g. create PR/MR) gated behind Human-in-the-Loop approval."""

    model_config = ConfigDict(frozen=True)

    action_id: NonBlankStr
    incident_id: NonBlankStr
    tool_name: NonBlankStr
    target_server: NonBlankStr
    risk: ActionRisk
    description: NonBlankStr
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: NonBlankStr
    status: ApprovalStatus = ApprovalStatus.PENDING
    result_url: str | None = None
    error_message: str | None = None
    expires_at: UtcDatetime | None = None


class InvestigationReport(BaseModel):
    """Structured investigation report with non-technical and technical summaries."""

    model_config = ConfigDict(frozen=True)

    incident_id: NonBlankStr
    root_cause_summary: NonBlankStr
    non_technical_summary: str = ""
    technical_report: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    citations: list[Citation] = Field(default_factory=list[Citation])
    proposed_actions: list[ProposedAction] = Field(default_factory=list[ProposedAction])
    degraded_sources: list[str] = Field(default_factory=list)
    skipped_optional_sources: list[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Append-only audit trail entry recording investigation, approval, and execution events."""

    model_config = ConfigDict(frozen=True)

    entry_id: NonBlankStr
    incident_id: NonBlankStr
    action_id: str | None = None
    actor: NonBlankStr
    event_type: NonBlankStr
    detail: dict[str, Any] = Field(default_factory=dict)
    recorded_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))


class PolicyDecision(BaseModel):
    """Outcome of evaluating an action or actor against server-side policy."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    requires_human_approval: bool
    reason: str
