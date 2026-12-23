"""Async SQLite approval queue, idempotency guard, and append-only audit log stubs."""

from pathlib import Path
from typing import Protocol

from incident_warroom.domain.models import ApprovalStatus, AuditEntry, ProposedAction


class ApprovalStore(Protocol):
    """Persistence contract for HITL actions, idempotent transitions, and audit logs."""

    async def initialize(self) -> None:
        """Create schema tables and pragmas if not already present."""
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
    ) -> ProposedAction:
        """Atomically transition an action state via compare-and-swap semantics."""
        ...

    async def append_audit(self, entry: AuditEntry) -> None:
        """Append an immutable entry to the audit log."""
        ...

    async def list_audit_entries(self, incident_id: str) -> list[AuditEntry]:
        """Return audit entries for an incident ordered chronologically."""
        ...


class SqliteApprovalStore:
    """`aiosqlite`-backed implementation of `ApprovalStore`.

    Full DDL, WAL mode configuration, CAS transition guarantees, and immutable
    audit triggers/queries will be implemented in Phase 1.
    """

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    @property
    def db_path(self) -> Path:
        """Return the configured SQLite database file path."""
        return self._db_path

    async def initialize(self) -> None:
        """Initialize SQLite schema tables and indexes."""
        raise NotImplementedError("Implemented in Phase 1")

    async def enqueue_action(self, action: ProposedAction) -> ProposedAction:
        """Insert a pending action or return the existing row on duplicate key."""
        raise NotImplementedError("Implemented in Phase 1")

    async def get_action(self, action_id: str) -> ProposedAction | None:
        """Retrieve an action record by ID."""
        raise NotImplementedError("Implemented in Phase 1")

    async def transition_action(
        self,
        action_id: str,
        *,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        actor: str,
    ) -> ProposedAction:
        """Atomically advance an action status and record an audit event."""
        raise NotImplementedError("Implemented in Phase 1")

    async def append_audit(self, entry: AuditEntry) -> None:
        """Insert an append-only audit log entry."""
        raise NotImplementedError("Implemented in Phase 1")

    async def list_audit_entries(self, incident_id: str) -> list[AuditEntry]:
        """Query all audit entries associated with `incident_id`."""
        raise NotImplementedError("Implemented in Phase 1")
