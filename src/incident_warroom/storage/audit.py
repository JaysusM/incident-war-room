"""Audit log entity repository (append-only, trigger-protected in SQLite)."""

import json
from datetime import datetime
from typing import Protocol

import aiosqlite
from sqlalchemy import insert, select

from incident_warroom.domain.models import AuditEntry
from incident_warroom.storage.database import SqliteDatabase
from incident_warroom.storage.schema import audit_log


class AuditStore(Protocol):
    """Persistence contract for immutable audit log entries."""

    async def append(self, entry: AuditEntry) -> None:
        """Append an immutable entry to the audit log."""
        ...

    async def list_by_incident(self, incident_id: str) -> list[AuditEntry]:
        """Return audit entries for `incident_id` ordered chronologically."""
        ...


class SqliteAuditStore:
    """SQLite repository for the append-only `audit_log` entity."""

    def __init__(self, db: SqliteDatabase) -> None:
        self._db = db

    async def insert_on(self, conn: aiosqlite.Connection, entry: AuditEntry) -> None:
        """Insert an audit row within an existing transaction on `conn`."""
        detail_json = json.dumps(entry.detail, sort_keys=True, separators=(",", ":"), default=str)
        stmt = insert(audit_log).values(
            entry_id=entry.entry_id,
            incident_id=entry.incident_id,
            action_id=entry.action_id,
            actor=entry.actor,
            event_type=entry.event_type,
            detail_json=detail_json,
            recorded_at=entry.recorded_at.isoformat(),
        )
        await self._db.execute(conn, stmt)

    async def append(self, entry: AuditEntry) -> None:
        """Insert an append-only audit entry in its own transaction."""
        async with self._db.transaction() as conn:
            await self.insert_on(conn, entry)

    async def list_by_incident(self, incident_id: str) -> list[AuditEntry]:
        """Query all audit entries associated with `incident_id` chronologically."""
        stmt = (
            select(audit_log)
            .where(audit_log.c.incident_id == incident_id)
            .order_by(audit_log.c.seq.asc())
        )
        async with self._db.connection() as conn:
            rows = await (await self._db.execute(conn, stmt)).fetchall()
            return [self._row_to_entry(row) for row in rows]

    async def list_recent(
        self,
        *,
        incident_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEntry]:
        """Query recent immutable audit entries newest-first, optionally filtered by incident."""
        bounded = max(1, min(limit, 500))
        stmt = select(audit_log)
        if incident_id is not None and incident_id.strip():
            stmt = stmt.where(audit_log.c.incident_id == incident_id.strip())
        stmt = stmt.order_by(audit_log.c.seq.desc()).limit(bounded)
        async with self._db.connection() as conn:
            rows = await (await self._db.execute(conn, stmt)).fetchall()
            return [self._row_to_entry(row) for row in rows]

    @staticmethod
    def _row_to_entry(row: aiosqlite.Row) -> AuditEntry:
        raw_action_id = row["action_id"]
        return AuditEntry(
            entry_id=str(row["entry_id"]),
            incident_id=str(row["incident_id"]),
            action_id=None if raw_action_id is None else str(raw_action_id),
            actor=str(row["actor"]),
            event_type=str(row["event_type"]),
            detail=SqliteDatabase.parse_json_object(
                str(row["detail_json"]), field_name="detail_json"
            ),
            recorded_at=datetime.fromisoformat(str(row["recorded_at"])),
        )
