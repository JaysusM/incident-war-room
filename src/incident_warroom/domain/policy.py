"""Server-side READ vs. WRITE policy and RBAC allowlist enforcement stubs."""

from pydantic import BaseModel, ConfigDict

from incident_warroom.domain.models import ActionRisk, ProposedAction


class PolicyDecision(BaseModel):
    """Outcome of evaluating an action or actor against server-side policy."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    requires_hitl: bool
    reason: str


class AccessPolicy:
    """Enforces the READ/WRITE execution boundary and `AUTHORIZED_APPROVERS` RBAC.

    Full classification tables, deny-by-default rules, and approval authorization
    checks will be implemented in Phase 1.
    """

    def __init__(self, authorized_approvers: frozenset[str]) -> None:
        self._authorized_approvers = authorized_approvers

    @property
    def authorized_approvers(self) -> frozenset[str]:
        """Return the configured allowlist of authorized human approvers."""
        return self._authorized_approvers

    def classify_tool(self, server: str, tool_name: str) -> ActionRisk:
        """Classify a `(server, tool_name)` pair as READ or WRITE (deny-by-default)."""
        raise NotImplementedError("Implemented in Phase 1")

    def is_authorized_approver(self, actor: str) -> bool:
        """Return whether `actor` belongs to the `AUTHORIZED_APPROVERS` allowlist."""
        raise NotImplementedError("Implemented in Phase 1")

    def evaluate_action(self, action: ProposedAction, actor: str | None = None) -> PolicyDecision:
        """Evaluate whether an action may execute directly or requires HITL approval."""
        raise NotImplementedError("Implemented in Phase 1")
