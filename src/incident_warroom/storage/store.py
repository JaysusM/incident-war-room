"""Async SQLite approval queue, idempotency guard, and append-only audit log."""

import asyncio
import json
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, cast

import aiosqlite

from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    AuditEntry,
    ProposedAction,
    is_valid_transition,
)
from incident_warroom.domain.policy import ActionNotFoundError, InvalidStateTransitionError

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS proposed_actions (
        action_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        target_server TEXT NOT NULL,
        risk TEXT NOT NULL,
        description TEXT NOT NULL,
        arguments_json TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_proposed_actions_incident
        ON proposed_actions (incident_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id TEXT NOT NULL UNIQUE,
        incident_id TEXT NOT NULL,
        action_id TEXT,
        actor TEXT NOT NULL,
        event_type TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_audit_log_incident_seq
        ON audit_log (incident_id, seq)
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
    BEFORE UPDATE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
    BEFORE DELETE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is immutable');
    END
    """,
)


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
        detail: dict[str, Any] | None = None,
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

    Provides WAL mode persistence, idempotent `enqueue_action`, atomic
    compare-and-swap (`BEGIN IMMEDIATE`) status transitions, and trigger-enforced
    immutability on `audit_log`.
    """

    def __init__(self, db_path: Path | str) -> None:
        self._raw_path = str(db_path)
        self._db_path = Path(db_path)
        self._is_memory = self._raw_path == ":memory:"
        self._write_lock = asyncio.Lock()
        self._memory_conn: aiosqlite.Connection | None = None

    @property
    def db_path(self) -> Path:
        """Return the configured SQLite database file path."""
        return self._db_path

    async def close(self) -> None:
        """Close any persistent in-memory SQLite connection."""
        if self._memory_conn is not None:
            await self._memory_conn.close()
            self._memory_conn = None

    @asynccontextmanager
    async def _connection(self) -> AsyncGenerator[aiosqlite.Connection]:
        if self._is_memory:
            if self._memory_conn is None:
                conn = await aiosqlite.connect(":memory:", isolation_level=None)
                conn.row_factory = aiosqlite.Row
                await conn.execute("PRAGMA foreign_keys = ON")
                self._memory_conn = conn
            yield self._memory_conn
            return

        conn = await aiosqlite.connect(self._db_path, isolation_level=None)
        conn.row_factory = aiosqlite.Row
        try:
            await conn.execute("PRAGMA foreign_keys = ON")
            await conn.execute("PRAGMA busy_timeout = 5000")
            yield conn
        finally:
            await conn.close()

    async def initialize(self) -> None:
        """Initialize SQLite schema tables, indexes, and immutability triggers."""
        if not self._is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        async with self._write_lock, self._connection() as conn:
            if not self._is_memory:
                await conn.execute("PRAGMA journal_mode = WAL")
            await conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _SCHEMA_STATEMENTS:
                    await conn.execute(statement)
                await conn.execute("COMMIT")
            except Exception:
                await conn.execute("ROLLBACK")
                raise

    async def enqueue_action(self, action: ProposedAction) -> ProposedAction:
        """Insert a pending action or return the existing row on duplicate key."""
        now_iso = datetime.now(UTC).isoformat()
        args_json = json.dumps(action.arguments, sort_keys=True, separators=(",", ":"))

        async with self._write_lock, self._connection() as conn:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = await conn.execute(
                    """
                    INSERT OR IGNORE INTO proposed_actions (
                        action_id,
                        incident_id,
                        tool_name,
                        target_server,
                        risk,
                        description,
                        arguments_json,
                        idempotency_key,
                        status,
                        created_at,
                        updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        action.action_id,
                        action.incident_id,
                        action.tool_name,
                        action.target_server,
                        action.risk.value,
                        action.description,
                        args_json,
                        action.idempotency_key,
                        action.status.value,
                        now_iso,
                        now_iso,
                    ),
                )

                if cursor.rowcount == 1:
                    await self._insert_audit_row(
                        conn,
                        AuditEntry(
                            entry_id=f"aud-{uuid.uuid4().hex}",
                            incident_id=action.incident_id,
                            action_id=action.action_id,
                            actor="system:store",
                            event_type="action_enqueued",
                            detail={
                                "tool_name": action.tool_name,
                                "target_server": action.target_server,
                                "risk": action.risk.value,
                                "status": action.status.value,
                                "idempotency_key": action.idempotency_key,
                            },
                        ),
                    )

                row = await self._fetch_action_row_by_key(conn, action.idempotency_key)
                if row is None:
                    row = await self._fetch_action_row_by_id(conn, action.action_id)
                if row is None:
                    raise RuntimeError(
                        f"Failed to retrieve action '{action.action_id}' after enqueue."
                    )

                await conn.execute("COMMIT")
                return self._row_to_action(row)
            except Exception:
                await conn.execute("ROLLBACK")
                raise

    async def get_action(self, action_id: str) -> ProposedAction | None:
        """Retrieve an action record by ID."""
        async with self._connection() as conn:
            row = await self._fetch_action_row_by_id(conn, action_id)
            return None if row is None else self._row_to_action(row)

    async def transition_action(
        self,
        action_id: str,
        *,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        actor: str,
        detail: dict[str, Any] | None = None,
    ) -> ProposedAction:
        """Atomically advance an action status and record an audit event."""
        now_iso = datetime.now(UTC).isoformat()

        async with self._write_lock, self._connection() as conn:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                existing = await self._fetch_action_row_by_id(conn, action_id)
                if existing is None:
                    await conn.execute("ROLLBACK")
                    raise ActionNotFoundError(action_id)

                current_status = ApprovalStatus(str(existing["status"]))
                if not is_valid_transition(expected_status, new_status):
                    await conn.execute("ROLLBACK")
                    raise InvalidStateTransitionError(
                        action_id=action_id,
                        expected_status=expected_status,
                        new_status=new_status,
                        current_status=current_status,
                    )

                cursor = await conn.execute(
                    """
                    UPDATE proposed_actions
                    SET status = ?, updated_at = ?
                    WHERE action_id = ? AND status = ?
                    """,
                    (new_status.value, now_iso, action_id, expected_status.value),
                )
                if cursor.rowcount != 1:
                    await conn.execute("ROLLBACK")
                    raise InvalidStateTransitionError(
                        action_id=action_id,
                        expected_status=expected_status,
                        new_status=new_status,
                        current_status=current_status,
                    )

                updated_row = await self._fetch_action_row_by_id(conn, action_id)
                if updated_row is None:
                    raise ActionNotFoundError(action_id)
                updated_action = self._row_to_action(updated_row)

                audit_detail: dict[str, Any] = {
                    "from_status": expected_status.value,
                    "to_status": new_status.value,
                }
                if detail:
                    audit_detail.update(detail)

                await self._insert_audit_row(
                    conn,
                    AuditEntry(
                        entry_id=f"aud-{uuid.uuid4().hex}",
                        incident_id=updated_action.incident_id,
                        action_id=updated_action.action_id,
                        actor=actor,
                        event_type=f"action_{new_status.value}",
                        detail=audit_detail,
                    ),
                )

                await conn.execute("COMMIT")
                return updated_action
            except (ActionNotFoundError, InvalidStateTransitionError):
                raise
            except Exception:
                await conn.execute("ROLLBACK")
                raise

    async def append_audit(self, entry: AuditEntry) -> None:
        """Insert an append-only audit log entry."""
        async with self._write_lock, self._connection() as conn:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                await self._insert_audit_row(conn, entry)
                await conn.execute("COMMIT")
            except Exception:
                await conn.execute("ROLLBACK")
                raise

    async def list_audit_entries(self, incident_id: str) -> list[AuditEntry]:
        """Query all audit entries associated with `incident_id` chronologically."""
        async with self._connection() as conn:
            cursor = await conn.execute(
                """
                SELECT
                    entry_id,
                    incident_id,
                    action_id,
                    actor,
                    event_type,
                    detail_json,
                    recorded_at
                FROM audit_log
                WHERE incident_id = ?
                ORDER BY seq ASC
                """,
                (incident_id,),
            )
            rows = await cursor.fetchall()
            return [self._row_to_audit(row) for row in rows]

    @staticmethod
    async def _fetch_action_row_by_id(
        conn: aiosqlite.Connection,
        action_id: str,
    ) -> aiosqlite.Row | None:
        cursor = await conn.execute(
            """
            SELECT
                action_id,
                incident_id,
                tool_name,
                target_server,
                risk,
                description,
                arguments_json,
                idempotency_key,
                status
            FROM proposed_actions
            WHERE action_id = ?
            """,
            (action_id,),
        )
        return await cursor.fetchone()

    @staticmethod
    async def _fetch_action_row_by_key(
        conn: aiosqlite.Connection,
        idempotency_key: str,
    ) -> aiosqlite.Row | None:
        cursor = await conn.execute(
            """
            SELECT
                action_id,
                incident_id,
                tool_name,
                target_server,
                risk,
                description,
                arguments_json,
                idempotency_key,
                status
            FROM proposed_actions
            WHERE idempotency_key = ?
            """,
            (idempotency_key,),
        )
        return await cursor.fetchone()

    @staticmethod
    async def _insert_audit_row(conn: aiosqlite.Connection, entry: AuditEntry) -> None:
        detail_json = json.dumps(entry.detail, sort_keys=True, separators=(",", ":"), default=str)
        await conn.execute(
            """
            INSERT INTO audit_log (
                entry_id,
                incident_id,
                action_id,
                actor,
                event_type,
                detail_json,
                recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.entry_id,
                entry.incident_id,
                entry.action_id,
                entry.actor,
                entry.event_type,
                detail_json,
                entry.recorded_at.isoformat(),
            ),
        )

    @staticmethod
    def _parse_json_object(raw: str, *, field_name: str) -> dict[str, Any]:
        loaded: Any = json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError(f"Corrupted {field_name} payload in SQLite row.")
        typed_map = cast(dict[object, Any], loaded)
        return {str(key): value for key, value in typed_map.items()}

    @classmethod
    def _row_to_action(cls, row: aiosqlite.Row) -> ProposedAction:
        parsed_args = cls._parse_json_object(
            str(row["arguments_json"]),
            field_name="arguments_json",
        )
        return ProposedAction(
            action_id=str(row["action_id"]),
            incident_id=str(row["incident_id"]),
            tool_name=str(row["tool_name"]),
            target_server=str(row["target_server"]),
            risk=ActionRisk(str(row["risk"])),
            description=str(row["description"]),
            arguments=parsed_args,
            idempotency_key=str(row["idempotency_key"]),
            status=ApprovalStatus(str(row["status"])),
        )

    @classmethod
    def _row_to_audit(cls, row: aiosqlite.Row) -> AuditEntry:
        parsed_detail = cls._parse_json_object(
            str(row["detail_json"]),
            field_name="detail_json",
        )
        raw_action_id = row["action_id"]
        return AuditEntry(
            entry_id=str(row["entry_id"]),
            incident_id=str(row["incident_id"]),
            action_id=None if raw_action_id is None else str(raw_action_id),
            actor=str(row["actor"]),
            event_type=str(row["event_type"]),
            detail=parsed_detail,
            recorded_at=datetime.fromisoformat(str(row["recorded_at"])),
        )
