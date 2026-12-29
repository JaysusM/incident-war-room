"""Proposed action / approval queue entity repository with atomic CAS transitions."""

import json
import uuid
from datetime import UTC, datetime
from typing import Any, Protocol

import aiosqlite
from sqlalchemy import select, update
from sqlalchemy.dialects import sqlite

from incident_warroom.domain.errors import ActionNotFoundError, InvalidStateTransitionError
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    AuditEntry,
    ProposedAction,
    is_valid_transition,
)
from incident_warroom.storage.audit import SqliteAuditStore
from incident_warroom.storage.database import SqliteDatabase
from incident_warroom.storage.schema import proposed_actions


class ActionStore(Protocol):
    """Persistence contract for Human-in-the-Loop proposed actions."""

    async def enqueue(self, action: ProposedAction) -> ProposedAction:
        """Persist a proposed action idempotently by `idempotency_key`."""
        ...

    async def get(self, action_id: str) -> ProposedAction | None:
        """Fetch a proposed action by its identifier."""
        ...

    async def transition(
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


class SqliteActionStore:
    """SQLite repository for `proposed_actions` paired with transactional auditing."""

    def __init__(self, db: SqliteDatabase, audit: SqliteAuditStore) -> None:
        self._db = db
        self._audit = audit

    async def enqueue(self, action: ProposedAction) -> ProposedAction:
        """Insert a pending action or return the existing row on duplicate key."""
        now_iso = datetime.now(UTC).isoformat()
        args_json = json.dumps(action.arguments, sort_keys=True, separators=(",", ":"))
        insert_stmt = (
            sqlite.insert(proposed_actions)
            .values(
                action_id=action.action_id,
                incident_id=action.incident_id,
                tool_name=action.tool_name,
                target_server=action.target_server,
                risk=action.risk.value,
                description=action.description,
                arguments_json=args_json,
                idempotency_key=action.idempotency_key,
                status=action.status.value,
                result_url=action.result_url,
                error_message=action.error_message,
                expires_at=None if action.expires_at is None else action.expires_at.isoformat(),
                created_at=now_iso,
                updated_at=now_iso,
            )
            .on_conflict_do_nothing()
        )

        async with self._db.transaction() as conn:
            cursor = await self._db.execute(conn, insert_stmt)
            if cursor.rowcount == 1:
                await self._audit.insert_on(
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

            row = await self._fetch_by_key(conn, action.idempotency_key)
            if row is None:
                row = await self._fetch_by_id(conn, action.action_id)
            if row is None:
                raise RuntimeError(f"Failed to retrieve action '{action.action_id}' after enqueue.")
            return self._row_to_action(row)

    async def get(self, action_id: str) -> ProposedAction | None:
        """Retrieve an action record by ID."""
        async with self._db.connection() as conn:
            row = await self._fetch_by_id(conn, action_id)
            return None if row is None else self._row_to_action(row)

    async def list_recent(
        self,
        *,
        incident_id: str | None = None,
        status: ApprovalStatus | None = None,
        limit: int = 50,
    ) -> list[ProposedAction]:
        """List recent proposed actions ordered newest-first, optionally filtered."""
        bounded = max(1, min(limit, 200))
        stmt = select(proposed_actions)
        if incident_id is not None and incident_id.strip():
            stmt = stmt.where(proposed_actions.c.incident_id == incident_id.strip())
        if status is not None:
            stmt = stmt.where(proposed_actions.c.status == status.value)
        stmt = stmt.order_by(proposed_actions.c.updated_at.desc()).limit(bounded)
        async with self._db.connection() as conn:
            rows = await (await self._db.execute(conn, stmt)).fetchall()
            return [self._row_to_action(row) for row in rows]

    async def transition(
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
        """Atomically advance an action status and record an audit event."""
        now_iso = datetime.now(UTC).isoformat()

        async with self._db.transaction() as conn:
            existing = await self._fetch_by_id(conn, action_id)
            if existing is None:
                raise ActionNotFoundError(action_id)

            current_status = ApprovalStatus(str(existing["status"]))
            if not is_valid_transition(expected_status, new_status):
                raise InvalidStateTransitionError(
                    action_id=action_id,
                    expected_status=expected_status,
                    new_status=new_status,
                    current_status=current_status,
                )

            update_values: dict[str, Any] = {
                "status": new_status.value,
                "updated_at": now_iso,
            }
            if result_url is not None:
                update_values["result_url"] = result_url
            if error_message is not None:
                update_values["error_message"] = error_message

            cas_stmt = (
                update(proposed_actions)
                .where(
                    proposed_actions.c.action_id == action_id,
                    proposed_actions.c.status == expected_status.value,
                )
                .values(**update_values)
            )
            cursor = await self._db.execute(conn, cas_stmt)
            if cursor.rowcount != 1:
                raise InvalidStateTransitionError(
                    action_id=action_id,
                    expected_status=expected_status,
                    new_status=new_status,
                    current_status=current_status,
                )

            updated_row = await self._fetch_by_id(conn, action_id)
            if updated_row is None:
                raise ActionNotFoundError(action_id)
            updated_action = self._row_to_action(updated_row)

            await self._audit.insert_on(
                conn,
                AuditEntry(
                    entry_id=f"aud-{uuid.uuid4().hex}",
                    incident_id=updated_action.incident_id,
                    action_id=updated_action.action_id,
                    actor=actor,
                    event_type=f"action_{new_status.value}",
                    detail={
                        "from_status": expected_status.value,
                        "to_status": new_status.value,
                        **(detail or {}),
                    },
                ),
            )
            return updated_action

    async def _fetch_by_id(
        self,
        conn: aiosqlite.Connection,
        action_id: str,
    ) -> aiosqlite.Row | None:
        stmt = select(proposed_actions).where(proposed_actions.c.action_id == action_id)
        return await (await self._db.execute(conn, stmt)).fetchone()

    async def _fetch_by_key(
        self,
        conn: aiosqlite.Connection,
        idempotency_key: str,
    ) -> aiosqlite.Row | None:
        stmt = select(proposed_actions).where(proposed_actions.c.idempotency_key == idempotency_key)
        return await (await self._db.execute(conn, stmt)).fetchone()

    @staticmethod
    def _row_to_action(row: aiosqlite.Row) -> ProposedAction:
        raw_result_url = row["result_url"]
        raw_error_message = row["error_message"]
        raw_expires_at = row["expires_at"]
        return ProposedAction(
            action_id=str(row["action_id"]),
            incident_id=str(row["incident_id"]),
            tool_name=str(row["tool_name"]),
            target_server=str(row["target_server"]),
            risk=ActionRisk(str(row["risk"])),
            description=str(row["description"]),
            arguments=SqliteDatabase.parse_json_object(
                str(row["arguments_json"]), field_name="arguments_json"
            ),
            idempotency_key=str(row["idempotency_key"]),
            status=ApprovalStatus(str(row["status"])),
            result_url=None if raw_result_url is None else str(raw_result_url),
            error_message=None if raw_error_message is None else str(raw_error_message),
            expires_at=None
            if raw_expires_at is None
            else datetime.fromisoformat(str(raw_expires_at)),
        )
