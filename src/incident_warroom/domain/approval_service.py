"""Server-side Human-in-the-Loop approval gate coordinating policy, store, and execution."""

import contextlib
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from incident_warroom.domain.errors import (
    ActionExpiredError,
    ActionNotFoundError,
    DomainPolicyError,
    InvalidStateTransitionError,
    UnauthorizedApproverError,
)
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalCallback,
    ApprovalStatus,
    AuditEntry,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.storage.store import ApprovalStore

type ActionExecutor = Callable[[ProposedAction], Awaitable[dict[str, Any]]]


class ApprovalGateService:
    """Single server-side Human-in-the-Loop gate shared by FastAPI routes and ChatOps adapters.

    Enforces:
    - Server-side `READ`/`WRITE` risk classification and write-allowlist/path validation.
    - `AUTHORIZED_APPROVERS` RBAC verification before any state transition.
    - Pending action expiration (TTL) and authorized stale-`APPROVED` crash reconciliation.
    - Atomic SQLite CAS transitions preventing double-approve or double-execute races.
    - Full append-only audit logging across proposals, denials, approvals, and outcomes.
    """

    def __init__(
        self,
        *,
        policy: AccessPolicy,
        store: ApprovalStore,
        executor: ActionExecutor,
        action_ttl_seconds: float = 86_400.0,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._policy = policy
        self._store = store
        self._executor = executor
        self._action_ttl_seconds = max(0.0, action_ttl_seconds)
        self._clock = clock

    def _now(self) -> datetime:
        current = self._clock()
        return current.replace(tzinfo=UTC) if current.tzinfo is None else current.astimezone(UTC)

    async def _enforce_not_expired(self, action: ProposedAction, *, attempted_by: str) -> None:
        """Raise `ActionExpiredError` if `action` is already expired or past its TTL."""
        if action.status is ApprovalStatus.EXPIRED:
            raise ActionExpiredError(action_id=action.action_id, expires_at=action.expires_at)
        if action.status is not ApprovalStatus.PENDING or action.expires_at is None:
            return
        now = self._now()
        if now < action.expires_at:
            return
        with contextlib.suppress(InvalidStateTransitionError):
            await self._store.transition_action(
                action.action_id,
                expected_status=ApprovalStatus.PENDING,
                new_status=ApprovalStatus.EXPIRED,
                actor="system:ttl",
                detail={
                    "reason": "Action exceeded pending TTL.",
                    "expires_at": action.expires_at.isoformat(),
                    "expired_at": now.isoformat(),
                    "attempted_by": attempted_by,
                },
            )
        raise ActionExpiredError(action_id=action.action_id, expires_at=action.expires_at)

    async def propose_action(self, action: ProposedAction) -> ProposedAction:
        """Validate policy/paths, enforce server-side risk & TTL, and enqueue as `PENDING`."""
        server_risk = self._policy.classify_tool(action.target_server, action.tool_name)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )
        expires_at = action.expires_at
        if expires_at is None and self._action_ttl_seconds > 0.0:
            expires_at = self._now() + timedelta(seconds=self._action_ttl_seconds)
        normalized = action.model_copy(
            update={
                "risk": effective_risk,
                "status": ApprovalStatus.PENDING,
                "expires_at": expires_at,
            }
        )
        self._policy.validate_action_policy(normalized)
        return await self._store.enqueue_action(normalized)

    async def approve(
        self,
        action_id: str,
        *,
        actor: str,
        metadata: dict[str, Any] | None = None,
    ) -> ProposedAction:
        """Validate policy, RBAC & TTL, transition `PENDING -> APPROVED`, execute, and finalize."""
        action = await self._store.get_action(action_id)
        if action is None:
            raise ActionNotFoundError(action_id)

        try:
            self._policy.validate_action_policy(action)
        except DomainPolicyError as exc:
            await self._record_denial(
                action=action,
                actor=actor,
                event_type="approval_denied",
                reason=str(exc),
                metadata=metadata,
            )
            raise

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

        await self._enforce_not_expired(action, attempted_by=actor)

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
                detail={"error": str(exc), "error_type": type(exc).__name__},
                error_message=str(exc),
            )

        raw_url = (
            execution_result.get("html_url")
            or execution_result.get("pr_url")
            or execution_result.get("web_url")
            or execution_result.get("url")
        )
        result_url = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else None
        return await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.EXECUTED,
            actor=actor,
            detail={"result": execution_result},
            result_url=result_url,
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
            raise UnauthorizedApproverError(actor=actor, action_id=action_id, reason=reason)

        await self._enforce_not_expired(action, attempted_by=actor)

        return await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.DISMISSED,
            actor=actor,
            detail=metadata,
        )

    async def expire_stale_pending_actions(self, *, limit: int = 200) -> list[ProposedAction]:
        """Sweep pending actions past `expires_at` and transition them to `EXPIRED`."""
        now = self._now()
        pending = await self._store.list_actions(status=ApprovalStatus.PENDING, limit=limit)
        expired: list[ProposedAction] = []
        for action in pending:
            if action.expires_at is None or now < action.expires_at:
                continue
            try:
                updated = await self._store.transition_action(
                    action.action_id,
                    expected_status=ApprovalStatus.PENDING,
                    new_status=ApprovalStatus.EXPIRED,
                    actor="system:ttl",
                    detail={
                        "reason": "Pending action exceeded TTL during background sweep.",
                        "expires_at": action.expires_at.isoformat(),
                        "expired_at": now.isoformat(),
                    },
                )
            except InvalidStateTransitionError:
                continue
            expired.append(updated)
        return expired

    async def reconcile_approved_action(
        self,
        action_id: str,
        *,
        actor: str,
        outcome: Literal["executed", "failed"],
        result_url: str | None = None,
        error_message: str | None = None,
        reason: str = "",
    ) -> ProposedAction:
        """Manually reconcile an action left in `APPROVED` (e.g. after a mid-execution crash)."""
        action = await self._store.get_action(action_id)
        if action is None:
            raise ActionNotFoundError(action_id)

        if not self._policy.is_authorized_approver(actor):
            denial_reason = f"Actor '{actor}' is not in AUTHORIZED_APPROVERS."
            await self._record_denial(
                action=action,
                actor=actor,
                event_type="reconcile_denied",
                reason=denial_reason,
                metadata={"outcome": outcome},
            )
            raise UnauthorizedApproverError(
                actor=actor,
                action_id=action_id,
                reason=denial_reason,
            )

        target_status = ApprovalStatus.EXECUTED if outcome == "executed" else ApprovalStatus.FAILED
        clean_url = result_url.strip() if result_url and result_url.strip() else None
        clean_err = error_message.strip() if error_message and error_message.strip() else None
        detail: dict[str, Any] = {
            "reconciled": True,
            "reason": reason.strip() or f"Reconciled stale APPROVED action as {outcome}.",
        }
        if clean_url is not None:
            detail["result_url"] = clean_url
        if clean_err is not None:
            detail["error"] = clean_err

        return await self._store.transition_action(
            action_id,
            expected_status=ApprovalStatus.APPROVED,
            new_status=target_status,
            actor=actor,
            detail=detail,
            result_url=clean_url if target_status is ApprovalStatus.EXECUTED else None,
            error_message=(
                clean_err or detail["reason"] if target_status is ApprovalStatus.FAILED else None
            ),
        )

    async def handle_callback(self, callback: ApprovalCallback) -> ProposedAction:
        """Route a platform-agnostic ChatOps callback into the Human-in-the-Loop gate."""
        metadata: dict[str, Any] = {
            "platform": callback.platform,
            "callback_id": callback.callback_id,
        }
        if callback.decision == "approve":
            return await self.approve(callback.action_id, actor=callback.actor, metadata=metadata)
        return await self.dismiss(callback.action_id, actor=callback.actor, metadata=metadata)

    async def _record_denial(
        self,
        *,
        action: ProposedAction,
        actor: str,
        event_type: str,
        reason: str,
        metadata: dict[str, Any] | None,
    ) -> None:
        detail: dict[str, Any] = {"reason": reason, **(metadata or {})}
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
