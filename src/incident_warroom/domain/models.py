"""Core immutable domain models for incident triage, HITL actions, and auditing."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator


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
    """Lifecycle states for a HITL-gated proposed write action."""

    PENDING = "pending"
    APPROVED = "approved"
    DISMISSED = "dismissed"
    EXECUTED = "executed"
    FAILED = "failed"


VALID_APPROVAL_TRANSITIONS: Final[Mapping[ApprovalStatus, frozenset[ApprovalStatus]]] = {
    ApprovalStatus.PENDING: frozenset({ApprovalStatus.APPROVED, ApprovalStatus.DISMISSED}),
    ApprovalStatus.APPROVED: frozenset({ApprovalStatus.EXECUTED, ApprovalStatus.FAILED}),
    ApprovalStatus.DISMISSED: frozenset(),
    ApprovalStatus.EXECUTED: frozenset(),
    ApprovalStatus.FAILED: frozenset(),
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


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_non_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("Value must not be empty or whitespace-only.")
    return value


class McpServerHealth(StrEnum):
    """Observed operational status of an upstream MCP server."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    CIRCUIT_OPEN = "circuit_open"


class Citation(BaseModel):
    """Evidence pointer linking an RCA claim to a verified MCP artifact."""

    model_config = ConfigDict(frozen=True)

    source: str = Field(min_length=1)
    identifier: str = Field(min_length=1)
    url: str | None = None
    verified: bool = False

    @field_validator("source", "identifier")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        return _require_non_blank(value)


class IncidentEvent(BaseModel):
    """Normalized investigation request from a chat message, webhook, or eval fixture."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(min_length=1)
    source: IncidentSource
    title: str = Field(min_length=1)
    summary: str
    service: str = Field(min_length=1)
    repository: str | None = None
    channel_id: str | None = None
    requested_by: str | None = None
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("event_id", "title", "service")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        return _require_non_blank(value)

    @field_validator("received_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class ProposedAction(BaseModel):
    """Candidate write action (e.g. create PR/MR) gated behind server-side HITL approval."""

    model_config = ConfigDict(frozen=True)

    action_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    target_server: str = Field(min_length=1)
    risk: ActionRisk
    description: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=1)
    status: ApprovalStatus = ApprovalStatus.PENDING

    @field_validator(
        "action_id",
        "incident_id",
        "tool_name",
        "target_server",
        "description",
        "idempotency_key",
    )
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        return _require_non_blank(value)


class RcaBrief(BaseModel):
    """Structured investigation report with non-technical and technical summaries."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(min_length=1)
    root_cause_summary: str = Field(min_length=1)
    non_technical_summary: str = ""
    technical_report: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    citations: list[Citation] = Field(default_factory=list[Citation])
    proposed_actions: list[ProposedAction] = Field(default_factory=list[ProposedAction])
    degraded_sources: list[str] = Field(default_factory=list)
    skipped_optional_sources: list[str] = Field(default_factory=list)
    injection_detected: bool = False

    @field_validator("incident_id", "root_cause_summary")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        return _require_non_blank(value)


class AuditEntry(BaseModel):
    """Append-only audit trail entry recording triage, approval, and execution events."""

    model_config = ConfigDict(frozen=True)

    entry_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    action_id: str | None = None
    actor: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    detail: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("entry_id", "incident_id", "actor", "event_type")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        return _require_non_blank(value)

    @field_validator("recorded_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
