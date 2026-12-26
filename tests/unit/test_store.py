"""Unit tests for `SqliteApprovalStore` idempotency, CAS transitions, and immutable audit log."""

import asyncio
import sqlite3
from pathlib import Path

import aiosqlite
import pytest

from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    AuditEntry,
    ProposedAction,
    build_idempotency_key,
)
from incident_warroom.domain.policy import ActionNotFoundError, InvalidStateTransitionError
from incident_warroom.storage.migrator import downgrade_database, upgrade_database
from incident_warroom.storage.store import SqliteApprovalStore


def _make_action(
    *,
    action_id: str = "act-1",
    incident_id: str = "inc-1",
    sha: str = "deadbeef",
) -> ProposedAction:
    return ProposedAction(
        action_id=action_id,
        incident_id=incident_id,
        tool_name="create_revert_pr",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Revert offending commit",
        arguments={"sha": sha},
        idempotency_key=build_idempotency_key(
            incident_id=incident_id,
            target_server="github",
            tool_name="create_revert_pr",
            arguments={"sha": sha},
        ),
    )


async def test_initialize_is_idempotent_and_enables_wal(tmp_path: Path) -> None:
    """Repeated `initialize()` calls across restarts preserve state and WAL mode."""
    db_file = tmp_path / "nested" / "warroom.db"
    store_a = SqliteApprovalStore(db_file)
    await store_a.initialize()
    await store_a.initialize()

    action = _make_action()
    await store_a.enqueue_action(action)

    store_b = SqliteApprovalStore(db_file)
    await store_b.initialize()
    loaded = await store_b.get_action(action.action_id)
    assert loaded == action

    async with aiosqlite.connect(db_file) as conn:
        cursor = await conn.execute("PRAGMA journal_mode")
        row = await cursor.fetchone()
    assert row is not None
    assert str(row[0]).lower() == "wal"


async def test_enqueue_action_deduplicates_by_idempotency_key(tmp_path: Path) -> None:
    """Duplicate `idempotency_key` submissions return the existing row without duplication."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()

    first = _make_action(action_id="act-first")
    duplicate = _make_action(action_id="act-second")
    assert first.idempotency_key == duplicate.idempotency_key

    saved_first = await store.enqueue_action(first)
    saved_duplicate = await store.enqueue_action(duplicate)

    assert saved_first.action_id == "act-first"
    assert saved_duplicate == saved_first
    assert await store.get_action("act-second") is None

    entries = await store.list_audit_entries(first.incident_id)
    assert [entry.event_type for entry in entries] == ["action_enqueued"]


async def test_concurrent_approval_cas_succeeds_exactly_once(tmp_path: Path) -> None:
    """Concurrent `PENDING -> APPROVED` races allow exactly one winner."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    action = await store.enqueue_action(_make_action())

    async def attempt(actor_idx: int) -> ProposedAction:
        return await store.transition_action(
            action.action_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            actor=f"discord:oncall-{actor_idx}",
        )

    results = await asyncio.gather(*(attempt(i) for i in range(10)), return_exceptions=True)

    winners = [r for r in results if isinstance(r, ProposedAction)]
    conflicts = [r for r in results if isinstance(r, InvalidStateTransitionError)]

    assert len(winners) == 1
    assert winners[0].status is ApprovalStatus.APPROVED
    assert len(conflicts) == 9

    entries = await store.list_audit_entries(action.incident_id)
    assert [entry.event_type for entry in entries] == ["action_enqueued", "action_approved"]


async def test_illegal_state_transitions_fail_atomically(tmp_path: Path) -> None:
    """Illegal transitions leave stored state and audit log unchanged."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()

    with pytest.raises(ActionNotFoundError):
        await store.transition_action(
            "act-missing",
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            actor="discord:oncall-1",
        )

    dismissed_action = await store.enqueue_action(_make_action(action_id="act-dismiss", sha="111"))
    await store.transition_action(
        dismissed_action.action_id,
        expected_status=ApprovalStatus.PENDING,
        new_status=ApprovalStatus.DISMISSED,
        actor="discord:oncall-1",
    )

    with pytest.raises(InvalidStateTransitionError) as exc_info:
        await store.transition_action(
            dismissed_action.action_id,
            expected_status=ApprovalStatus.DISMISSED,
            new_status=ApprovalStatus.APPROVED,
            actor="discord:oncall-1",
        )
    assert exc_info.value.current_status is ApprovalStatus.DISMISSED

    executed_action = await store.enqueue_action(_make_action(action_id="act-exec", sha="222"))
    await store.transition_action(
        executed_action.action_id,
        expected_status=ApprovalStatus.PENDING,
        new_status=ApprovalStatus.APPROVED,
        actor="discord:oncall-1",
    )
    await store.transition_action(
        executed_action.action_id,
        expected_status=ApprovalStatus.APPROVED,
        new_status=ApprovalStatus.EXECUTED,
        actor="discord:oncall-1",
    )

    with pytest.raises(InvalidStateTransitionError):
        await store.transition_action(
            executed_action.action_id,
            expected_status=ApprovalStatus.EXECUTED,
            new_status=ApprovalStatus.APPROVED,
            actor="discord:oncall-1",
        )

    assert (await store.get_action(dismissed_action.action_id)) is not None
    reloaded_dismissed = await store.get_action(dismissed_action.action_id)
    reloaded_executed = await store.get_action(executed_action.action_id)
    assert reloaded_dismissed is not None and reloaded_dismissed.status is ApprovalStatus.DISMISSED
    assert reloaded_executed is not None and reloaded_executed.status is ApprovalStatus.EXECUTED


async def test_audit_log_immutability_triggers_block_update_and_delete(tmp_path: Path) -> None:
    """SQLite triggers reject raw UPDATE and DELETE statements against `audit_log`."""
    db_file = tmp_path / "warroom.db"
    store = SqliteApprovalStore(db_file)
    await store.initialize()

    entry = AuditEntry(
        entry_id="aud-immutable-1",
        incident_id="inc-audit",
        action_id=None,
        actor="system:triage",
        event_type="triage_completed",
        detail={"confidence": 0.92},
    )
    await store.append_audit(entry)

    entries = await store.list_audit_entries("inc-audit")
    assert len(entries) == 1
    assert entries[0].entry_id == "aud-immutable-1"
    assert entries[0].detail == {"confidence": 0.92}

    async with aiosqlite.connect(db_file) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="audit_log is immutable"):
            await conn.execute(
                "UPDATE audit_log SET actor = 'attacker' WHERE entry_id = ?",
                ("aud-immutable-1",),
            )
        with pytest.raises(sqlite3.IntegrityError, match="audit_log is immutable"):
            await conn.execute(
                "DELETE FROM audit_log WHERE entry_id = ?",
                ("aud-immutable-1",),
            )

    after = await store.list_audit_entries("inc-audit")
    assert len(after) == 1
    assert after[0].actor == "system:triage"


async def test_alembic_migrations_upgrade_and_downgrade_roundtrip(tmp_path: Path) -> None:
    """Migrations move cleanly forward (`head`), backward (`base`), and forward again."""
    db_file = tmp_path / "migrated.db"

    upgrade_database(db_file, revision="head")
    async with aiosqlite.connect(db_file) as conn:
        tables = {
            str(row[0])
            for row in await (
                await conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            ).fetchall()
        }
        triggers = {
            str(row[0])
            for row in await (
                await conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
            ).fetchall()
        }
    assert {"proposed_actions", "audit_log", "alembic_version"}.issubset(tables)
    assert {"trg_audit_log_no_update", "trg_audit_log_no_delete"}.issubset(triggers)

    downgrade_database(db_file, revision="base")
    async with aiosqlite.connect(db_file) as conn:
        tables_after_down = {
            str(row[0])
            for row in await (
                await conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            ).fetchall()
        }
        triggers_after_down = {
            str(row[0])
            for row in await (
                await conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
            ).fetchall()
        }
    assert "proposed_actions" not in tables_after_down
    assert "audit_log" not in tables_after_down
    assert triggers_after_down == set()

    upgrade_database(db_file, revision="head")
    store = SqliteApprovalStore(db_file)
    saved = await store.enqueue_action(_make_action(action_id="act-after-reupgrade"))
    assert await store.get_action(saved.action_id) == saved

    await store.transition_action(
        saved.action_id,
        expected_status=ApprovalStatus.PENDING,
        new_status=ApprovalStatus.APPROVED,
        actor="discord:oncall-1",
    )
    await store.transition_action(
        saved.action_id,
        expected_status=ApprovalStatus.APPROVED,
        new_status=ApprovalStatus.EXECUTED,
        actor="discord:oncall-1",
        result_url="https://github.com/org/repo/pull/7",
    )
    reloaded = await store.get_action(saved.action_id)
    assert reloaded is not None
    assert reloaded.result_url == "https://github.com/org/repo/pull/7"


async def test_entity_repositories_work_independently(tmp_path: Path) -> None:
    """`SqliteAuditStore` and `SqliteActionStore` compose cleanly over a shared `SqliteDatabase`."""
    from incident_warroom.storage import SqliteActionStore, SqliteAuditStore, SqliteDatabase

    db = SqliteDatabase(tmp_path / "entities.db")
    await db.initialize()

    audit_repo = SqliteAuditStore(db)
    action_repo = SqliteActionStore(db, audit_repo)

    action = await action_repo.enqueue(_make_action(action_id="act-entity-1", incident_id="inc-e1"))
    assert await action_repo.get(action.action_id) == action

    entries = await audit_repo.list_by_incident("inc-e1")
    assert [entry.event_type for entry in entries] == ["action_enqueued"]


async def test_list_actions_status_filter_and_migrations_dir_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`list_actions(status=...)` filters accurately and `WARROOM_MIGRATIONS_DIR` overrides path."""
    from incident_warroom.storage.migrator import resolve_migrations_dir

    custom_dir = tmp_path / "custom_migrations"
    monkeypatch.setenv("WARROOM_MIGRATIONS_DIR", str(custom_dir))
    assert resolve_migrations_dir() == custom_dir
    monkeypatch.delenv("WARROOM_MIGRATIONS_DIR")

    store = SqliteApprovalStore(tmp_path / "status_filter.db")
    await store.initialize()
    pending = await store.enqueue_action(_make_action(action_id="act-p", sha="aaa"))
    approved = await store.enqueue_action(_make_action(action_id="act-a", sha="bbb"))
    await store.transition_action(
        approved.action_id,
        expected_status=ApprovalStatus.PENDING,
        new_status=ApprovalStatus.APPROVED,
        actor="discord:lead",
    )

    only_approved = await store.list_actions(status=ApprovalStatus.APPROVED)
    assert [a.action_id for a in only_approved] == [approved.action_id]
    only_pending = await store.list_actions(status=ApprovalStatus.PENDING)
    assert [a.action_id for a in only_pending] == [pending.action_id]
