"""Composed approval & audit store facade delegating to per-entity repositories."""

from pathlib import Path
from typing import Any, Protocol

from incident_warroom.domain.models import ApprovalStatus, AuditEntry, ProposedAction
from incident_warroom.storage.approvals import SqliteActionStore
from incident_warroom.storage.audit import SqliteAuditStore
from incident_warroom.storage.database import SqliteDatabase


class ApprovalStore(Protocol):
    """Unified persistence contract combining proposed-action and audit repositories."""

    async def initialize(self) -> None:
        """Apply database migrations and prepare storage."""
        ...

    async def enqueue_action(self, action: ProposedAction) -> ProposedAction:
        """Persist a proposed action idempotently by `idempotency_key`."""
        ...

    async def get_action(self, action_id: str) -> ProposedAction | None:
        """Fetch a proposed action by its identifier."""
        ...

    async def transition_action(
        self,
        action_id: str,
        *,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        actor: str,
        detail: dict[str, Any] | None = None,
        result_url: str | None = None,
        error_message: str | None = None,
    ) -> ProposedAction:
        """Atomically transition an action state via compare-and-swap semantics."""
        ...

    async def append_audit(self, entry: AuditEntry) -> None:
        """Append an immutable entry to the audit log."""
        ...

    async def list_audit_entries(self, incident_id: str) -> list[AuditEntry]:
        """Return audit entries for an incident ordered chronologically."""
        ...

    async def list_actions(
        self,
        *,
        incident_id: str | None = None,
        status: ApprovalStatus | None = None,
        limit: int = 50,
    ) -> list[ProposedAction]:
        """List recent proposed actions, optionally filtered by incident or status."""
        ...

    async def list_recent_audit(
        self,
        *,
        incident_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEntry]:
        """List recent immutable audit entries newest-first."""
        ...


class SqliteApprovalStore:
    """Thin facade composing `SqliteDatabase`, `SqliteActionStore`, and `SqliteAuditStore`."""

    def __init__(self, db_path: Path | str) -> None:
        self.db = SqliteDatabase(db_path)
        self.db_path = self.db.db_path
        self.audit = SqliteAuditStore(self.db)
        self.actions = SqliteActionStore(self.db, self.audit)

    async def initialize(self) -> None:
        """Run Alembic migrations forward to `head` and enable SQLite WAL mode."""
        await self.db.initialize()

    async def enqueue_action(self, action: ProposedAction) -> ProposedAction:
        """Delegate idempotent action enqueue to `SqliteActionStore`."""
        return await self.actions.enqueue(action)

    async def get_action(self, action_id: str) -> ProposedAction | None:
        """Delegate action lookup to `SqliteActionStore`."""
        return await self.actions.get(action_id)

    async def transition_action(
        self,
        action_id: str,
        *,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        actor: str,
        detail: dict[str, Any] | None = None,
        result_url: str | None = None,
        error_message: str | None = None,
    ) -> ProposedAction:
        """Delegate atomic CAS transition to `SqliteActionStore`."""
        return await self.actions.transition(
            action_id,
            expected_status=expected_status,
            new_status=new_status,
            actor=actor,
            detail=detail,
            result_url=result_url,
            error_message=error_message,
        )

    async def append_audit(self, entry: AuditEntry) -> None:
        """Delegate append-only audit write to `SqliteAuditStore`."""
        await self.audit.append(entry)

    async def list_audit_entries(self, incident_id: str) -> list[AuditEntry]:
        """Delegate chronological audit query to `SqliteAuditStore`."""
        return await self.audit.list_by_incident(incident_id)

    async def list_actions(
        self,
        *,
        incident_id: str | None = None,
        status: ApprovalStatus | None = None,
        limit: int = 50,
    ) -> list[ProposedAction]:
        """List recent proposed actions, optionally filtered by `incident_id` or `status`."""
        return await self.actions.list_recent(
            incident_id=incident_id,
            status=status,
            limit=limit,
        )

    async def list_recent_audit(
        self,
        *,
        incident_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEntry]:
        """List recent immutable audit entries newest-first."""
        return await self.audit.list_recent(incident_id=incident_id, limit=limit)
