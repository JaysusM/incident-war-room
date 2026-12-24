"""Core domain models, server-side access policy, and Human-in-the-Loop approval gate."""

from incident_warroom.domain.approval_service import ActionExecutor, ApprovalGateService
from incident_warroom.domain.errors import (
    ActionNotFoundError,
    ActionNotPermittedError,
    DomainPolicyError,
    InvalidStateTransitionError,
    ProtectedPathError,
    UnauthorizedApproverError,
    UnsafeQueryError,
)
from incident_warroom.domain.guards import (
    PROTECTED_PATH_PATTERNS,
    validate_pr_paths,
    validate_readonly_sql,
)
from incident_warroom.domain.models import (
    VALID_APPROVAL_TRANSITIONS,
    ActionRisk,
    ApprovalCallback,
    ApprovalStatus,
    AuditEntry,
    Citation,
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
    build_idempotency_key,
    is_valid_transition,
)
from incident_warroom.domain.policy import (
    DEFAULT_ALLOWED_WRITE_TOOLS,
    DEFAULT_READ_ONLY_TOOLS,
    AccessPolicy,
    PolicyDecision,
)

__all__ = [
    "DEFAULT_ALLOWED_WRITE_TOOLS",
    "DEFAULT_READ_ONLY_TOOLS",
    "PROTECTED_PATH_PATTERNS",
    "VALID_APPROVAL_TRANSITIONS",
    "AccessPolicy",
    "ActionExecutor",
    "ActionNotFoundError",
    "ActionNotPermittedError",
    "ActionRisk",
    "ApprovalCallback",
    "ApprovalGateService",
    "ApprovalStatus",
    "AuditEntry",
    "Citation",
    "DomainPolicyError",
    "InboundMessage",
    "IncidentEvent",
    "IncidentSource",
    "InvalidStateTransitionError",
    "InvestigationReport",
    "McpServerHealth",
    "PolicyDecision",
    "ProposedAction",
    "ProtectedPathError",
    "UnauthorizedApproverError",
    "UnsafeQueryError",
    "build_idempotency_key",
    "is_valid_transition",
    "validate_pr_paths",
    "validate_readonly_sql",
]
