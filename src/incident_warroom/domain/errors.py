"""Typed domain and security policy exceptions."""

from datetime import datetime

from incident_warroom.domain.models import ApprovalStatus


class DomainPolicyError(Exception):
    """Base error for server-side domain policy and Human-in-the-Loop gate violations."""


class UnsafeQueryError(DomainPolicyError):
    """Raised when a SQL statement violates the client-side read-only SQL guard."""


class ProtectedPathError(DomainPolicyError):
    """Raised when a proposed PR/MR attempts to modify CI/CD, infra, or secret files."""

    def __init__(self, path: str, reason: str = "") -> None:
        self.path = path
        self.reason = reason or f"Modifying protected path '{path}' is forbidden in bot PRs/MRs."
        super().__init__(self.reason)


class ActionNotPermittedError(DomainPolicyError):
    """Raised when an action violates tool allowlists or policy rules."""

    def __init__(self, *, action_id: str | None = None, reason: str = "") -> None:
        self.action_id = action_id
        self.reason = reason or "Action is not permitted by server-side policy."
        super().__init__(self.reason)


class UnauthorizedApproverError(DomainPolicyError):
    """Raised when an actor outside `AUTHORIZED_APPROVERS` attempts an approval/dismissal."""

    def __init__(self, *, actor: str, action_id: str | None = None, reason: str = "") -> None:
        self.actor = actor
        self.action_id = action_id
        self.reason = reason or f"Actor '{actor}' is not authorized to approve or dismiss actions."
        super().__init__(self.reason)


class ActionNotFoundError(DomainPolicyError):
    """Raised when a referenced `ProposedAction` does not exist in the store."""

    def __init__(self, action_id: str) -> None:
        self.action_id = action_id
        super().__init__(f"Proposed action '{action_id}' was not found.")


class ActionExpiredError(DomainPolicyError):
    """Raised when a pending `ProposedAction` has passed its expiration TTL."""

    def __init__(self, *, action_id: str, expires_at: datetime | None = None) -> None:
        self.action_id = action_id
        self.expires_at = expires_at
        suffix = f" at {expires_at.isoformat()}" if expires_at is not None else ""
        super().__init__(
            f"Proposed action '{action_id}' expired{suffix} and can no longer be used."
        )


class InvalidStateTransitionError(DomainPolicyError):
    """Raised when an action state transition violates the FSM or fails CAS."""

    def __init__(
        self,
        *,
        action_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        current_status: ApprovalStatus | None = None,
    ) -> None:
        self.action_id = action_id
        self.expected_status = expected_status
        self.new_status = new_status
        self.current_status = current_status
        actual = current_status.value if current_status is not None else "unknown"
        super().__init__(
            f"Cannot transition action '{action_id}' from {expected_status.value} "
            f"to {new_status.value} (current status: {actual})."
        )
