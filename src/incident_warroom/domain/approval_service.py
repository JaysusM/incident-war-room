"""Authoritative server-side HITL approval gate coordinating policy, store, and execution."""

import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Literal, Protocol

from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    AuditEntry,
    ProposedAction,
)
from incident_warroom.domain.policy import (
    AccessPolicy,
    ActionNotFoundError,
    UnauthorizedApproverError,
)
from incident_warroom.storage.store import ApprovalStore

type ActionExecutor = Callable[[ProposedAction], Awaitable[dict[str, Any]]]


class DecisionCallback(Protocol):
    """Structural contract matching `adapters.base.ApprovalCallback` without upward imports."""

    @property
    def action_id(self) -> str: ...

    @property
    def actor(self) -> str: ...

    @property
    def decision(self) -> Literal["approve", "dismiss"]: ...

    @property
    def platform(self) -> str: ...

    @property
    def callback_id(self) -> str: ...


class ApprovalGateService:
    """Single server-side HITL gate shared by FastAPI routes and ChatOps adapters.

    Enforces:
    - Server-side `READ`/`WRITE` risk classification on proposal ingestion.
    - `AUTHORIZED_APPROVERS` RBAC verification before any state transition.
    - Atomic SQLite CAS transitions preventing double-approve or double-execute races.
    - Full append-only audit logging across proposals, denials, approvals, and outcomes.
    """

    def __init__(
        self,
        *,
        policy: AccessPolicy,
        store: ApprovalStore,
        executor: ActionExecutor,
    ) -> None:
        self._policy = policy
        self._store = store
        self._executor = executor

    async def propose_action(self, action: ProposedAction) -> ProposedAction:
        """Enforce server-side risk classification and enqueue an action as `PENDING`."""
        server_risk = self._policy.classify_tool(action.target_server, action.tool_name)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )
        normalized = action.model_copy(
            update={
                "risk": effective_risk,
                "status": ApprovalStatus.PENDING,
            }
        )
        return await self._store.enqueue_action(normalized)

    async def approve(
        self,
        action_id: str,
        *,
        actor: str,
        metadata: dict[str, Any] | None = None,
    ) -> ProposedAction:
        """Authorize, transition `PENDING -> APPROVED`, execute, and finalize state."""
        action = await self._store.get_action(action_id)
        if action is None:
            raise ActionNotFoundError(action_id)

        decision = self._policy.evaluate_action(action, actor=actor)
        if not decision.allowed:
            await self._record_denial(
                action=action,
                actor=actor,
                event_type="approval_denied",
                reason=decision.reason,
                metadata=metadata,
            )
            raise UnauthorizedApproverError(
                actor=actor,
                action_id=action_id,
                reason=decision.reason,
            )

        approved = await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            actor=actor,
            detail=metadata,
        )

        try:
            execution_result = await self._executor(approved)
        except Exception as exc:
            return await self._store.transition_action(
                action_id,
                expected_status=ApprovalStatus.APPROVED,
                new_status=ApprovalStatus.FAILED,
                actor=actor,
                detail={
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                },
            )

        return await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.EXECUTED,
            actor=actor,
            detail={"result": execution_result},
        )

    async def dismiss(
        self,
        action_id: str,
        *,
        actor: str,
        metadata: dict[str, Any] | None = None,
    ) -> ProposedAction:
        """Authorize and transition `PENDING -> DISMISSED` without executing the tool."""
        action = await self._store.get_action(action_id)
        if action is None:
            raise ActionNotFoundError(action_id)

        if not self._policy.is_authorized_approver(actor):
            reason = f"Actor '{actor}' is not in AUTHORIZED_APPROVERS."
            await self._record_denial(
                action=action,
                actor=actor,
                event_type="dismissal_denied",
                reason=reason,
                metadata=metadata,
            )
            raise UnauthorizedApproverError(
                actor=actor,
                action_id=action_id,
                reason=reason,
            )

        return await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.DISMISSED,
            actor=actor,
            detail=metadata,
        )

    async def handle_callback(self, callback: DecisionCallback) -> ProposedAction:
        """Route a platform-agnostic ChatOps callback into the HITL gate."""
        metadata: dict[str, Any] = {
            "platform": callback.platform,
            "callback_id": callback.callback_id,
        }
        if callback.decision == "approve":
            return await self.approve(
                callback.action_id,
                actor=callback.actor,
                metadata=metadata,
            )
        return await self.dismiss(
            callback.action_id,
            actor=callback.actor,
            metadata=metadata,
        )

    async def _record_denial(
        self,
        *,
        action: ProposedAction,
        actor: str,
        event_type: str,
        reason: str,
        metadata: dict[str, Any] | None,
    ) -> None:
        detail: dict[str, Any] = {"reason": reason}
        if metadata:
            detail.update(metadata)
        await self._store.append_audit(
            AuditEntry(
                entry_id=f"aud-{uuid.uuid4().hex}",
                incident_id=action.incident_id,
                action_id=action.action_id,
                actor=actor,
                event_type=event_type,
                detail=detail,
            )
        )
