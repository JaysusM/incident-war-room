"""Unit tests for `ApprovalGateService` coordinating policy, store, and executor."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from incident_warroom.adapters.base import ApprovalCallback, ApprovalHandler
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.errors import ActionExpiredError
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    ProposedAction,
    build_idempotency_key,
)
from incident_warroom.domain.policy import (
    AccessPolicy,
    ActionNotPermittedError,
    InvalidStateTransitionError,
    ProtectedPathError,
    UnauthorizedApproverError,
)
from incident_warroom.storage.store import SqliteApprovalStore


def _make_action(
    *,
    action_id: str = "act-100",
    incident_id: str = "inc-100",
    risk: ActionRisk = ActionRisk.WRITE,
    status: ApprovalStatus = ApprovalStatus.PENDING,
) -> ProposedAction:
    return ProposedAction(
        action_id=action_id,
        incident_id=incident_id,
        tool_name="create_pull_request",
        target_server="github",
        risk=risk,
        description="Open fix PR for commit abc1234",
        arguments={"sha": "abc1234"},
        idempotency_key=build_idempotency_key(
            incident_id=incident_id,
            target_server="github",
            tool_name="create_pull_request",
            arguments={"sha": "abc1234"},
        ),
        status=status,
    )


async def test_propose_action_forces_server_risk_and_pending_status(tmp_path: Path) -> None:
    """`propose_action` overrides spoofed READ risk or pre-approved status."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()

    async def executor(action: ProposedAction) -> dict[str, Any]:
        return {"ok": True, "action_id": action.action_id}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )

    spoofed = _make_action(risk=ActionRisk.READ, status=ApprovalStatus.APPROVED)
    persisted = await service.propose_action(spoofed)

    assert persisted.risk is ActionRisk.WRITE
    assert persisted.status is ApprovalStatus.PENDING


async def test_unauthorized_approve_is_denied_and_audited(tmp_path: Path) -> None:
    """Unauthorized actor cannot approve, leaves action PENDING, and writes `approval_denied`."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    executed_actions: list[str] = []

    async def executor(action: ProposedAction) -> dict[str, Any]:
        executed_actions.append(action.action_id)
        return {"pr_number": 42}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )
    action = await service.propose_action(_make_action())

    with pytest.raises(UnauthorizedApproverError):
        await service.approve(action.action_id, actor="discord:mallory")

    assert executed_actions == []
    reloaded = await store.get_action(action.action_id)
    assert reloaded is not None and reloaded.status is ApprovalStatus.PENDING

    audit = await store.list_audit_entries(action.incident_id)
    assert [entry.event_type for entry in audit] == ["action_enqueued", "approval_denied"]
    assert audit[-1].actor == "discord:mallory"


async def test_authorized_approve_executes_and_records_full_audit_trail(tmp_path: Path) -> None:
    """Authorized approval transitions PENDING -> APPROVED -> EXECUTED with full audit log."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    seen_statuses: list[ApprovalStatus] = []

    async def executor(action: ProposedAction) -> dict[str, Any]:
        seen_statuses.append(action.status)
        return {"pr_url": "https://github.com/org/repo/pull/99"}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )
    action = await service.propose_action(_make_action())

    result = await service.approve(action.action_id, actor="discord:alice")

    assert result.status is ApprovalStatus.EXECUTED
    assert result.result_url == "https://github.com/org/repo/pull/99"
    assert seen_statuses == [ApprovalStatus.APPROVED]

    reloaded = await store.get_action(action.action_id)
    assert reloaded is not None
    assert reloaded.status is ApprovalStatus.EXECUTED
    assert reloaded.result_url == "https://github.com/org/repo/pull/99"
    assert reloaded.error_message is None

    audit = await store.list_audit_entries(action.incident_id)
    assert [entry.event_type for entry in audit] == [
        "action_enqueued",
        "action_approved",
        "action_executed",
    ]
    assert audit[-1].detail["result"] == {"pr_url": "https://github.com/org/repo/pull/99"}


async def test_executor_failure_transitions_to_failed_status(tmp_path: Path) -> None:
    """When the executor raises, the action transitions APPROVED -> FAILED and logs error detail."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()

    async def failing_executor(action: ProposedAction) -> dict[str, Any]:
        _ = action
        raise RuntimeError("GitHub MCP returned HTTP 500")

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=failing_executor,
    )
    action = await service.propose_action(_make_action())

    result = await service.approve(action.action_id, actor="discord:alice")

    assert result.status is ApprovalStatus.FAILED
    assert result.error_message == "GitHub MCP returned HTTP 500"

    reloaded = await store.get_action(action.action_id)
    assert reloaded is not None
    assert reloaded.status is ApprovalStatus.FAILED
    assert reloaded.error_message == "GitHub MCP returned HTTP 500"
    assert reloaded.result_url is None
    audit = await store.list_audit_entries(action.incident_id)
    assert [entry.event_type for entry in audit] == [
        "action_enqueued",
        "action_approved",
        "action_failed",
    ]
    assert audit[-1].detail["error_type"] == "RuntimeError"
    assert "HTTP 500" in str(audit[-1].detail["error"])


async def test_authorized_dismiss_never_invokes_executor(tmp_path: Path) -> None:
    """Dismissal transitions PENDING -> DISMISSED and skips execution."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    called = False

    async def executor(action: ProposedAction) -> dict[str, Any]:
        nonlocal called
        _ = action
        called = True
        return {}

    service = ApprovalGateService(
        policy=AccessPolicy(["telegram:bob"]),
        store=store,
        executor=executor,
    )
    action = await service.propose_action(_make_action())

    with pytest.raises(UnauthorizedApproverError):
        await service.dismiss(action.action_id, actor="telegram:intruder")

    dismissed = await service.dismiss(action.action_id, actor="telegram:bob")
    assert dismissed.status is ApprovalStatus.DISMISSED
    assert called is False

    audit = await store.list_audit_entries(action.incident_id)
    assert [entry.event_type for entry in audit] == [
        "action_enqueued",
        "dismissal_denied",
        "action_dismissed",
    ]


async def test_concurrent_authorized_approvals_execute_only_once(tmp_path: Path) -> None:
    """Racing authorized approvers trigger the executor exactly once."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    execution_count = 0

    async def executor(action: ProposedAction) -> dict[str, Any]:
        nonlocal execution_count
        await asyncio.sleep(0.01)
        execution_count += 1
        return {"executed": action.action_id}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice", "discord:bob"]),
        store=store,
        executor=executor,
    )
    action = await service.propose_action(_make_action())

    outcomes = await asyncio.gather(
        service.approve(action.action_id, actor="discord:alice"),
        service.approve(action.action_id, actor="discord:bob"),
        service.approve(action.action_id, actor="discord:alice"),
        return_exceptions=True,
    )

    executed = [o for o in outcomes if isinstance(o, ProposedAction)]
    conflicts = [o for o in outcomes if isinstance(o, InvalidStateTransitionError)]

    assert len(executed) == 1
    assert executed[0].status is ApprovalStatus.EXECUTED
    assert len(conflicts) == 2
    assert execution_count == 1


async def test_handle_callback_conforms_to_approval_handler_protocol(tmp_path: Path) -> None:
    """`handle_callback` satisfies `adapters.base.ApprovalHandler` and preserves metadata."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()

    async def executor(action: ProposedAction) -> dict[str, Any]:
        return {"ok": True, "tool": action.tool_name}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )
    handler: ApprovalHandler = service.handle_callback
    action = await service.propose_action(_make_action())

    callback = ApprovalCallback(
        action_id=action.action_id,
        actor="discord:alice",
        decision="approve",
        platform="discord",
        callback_id="cb-99",
    )
    result = await handler(callback)
    assert result.status is ApprovalStatus.EXECUTED

    audit = await store.list_audit_entries(action.incident_id)
    approved_entry = next(e for e in audit if e.event_type == "action_approved")
    assert approved_entry.detail["platform"] == "discord"
    assert approved_entry.detail["callback_id"] == "cb-99"


async def test_policy_denial_raises_specific_error_not_unauthorized(tmp_path: Path) -> None:
    """Authorized approvers get `ProtectedPathError` / `ActionNotPermittedError`, not RBAC error."""
    store = SqliteApprovalStore(tmp_path / "warroom.db")
    await store.initialize()
    executed: list[str] = []

    async def executor(action: ProposedAction) -> dict[str, Any]:
        executed.append(action.action_id)
        return {"ok": True}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )

    ci_pr = ProposedAction(
        action_id="act-ci",
        incident_id="inc-sec",
        tool_name="create_merge_request",
        target_server="gitlab",
        risk=ActionRisk.WRITE,
        description="Edit CI config",
        arguments={"files": [".gitlab-ci.yml"]},
        idempotency_key=build_idempotency_key(
            incident_id="inc-sec",
            target_server="gitlab",
            tool_name="create_merge_request",
            arguments={"files": [".gitlab-ci.yml"]},
        ),
    )
    with pytest.raises(ProtectedPathError):
        await service.propose_action(ci_pr)

    # Even if inserted directly into storage, `approve()` blocks with `ProtectedPathError`.
    await store.enqueue_action(ci_pr)
    with pytest.raises(ProtectedPathError):
        await service.approve(ci_pr.action_id, actor="discord:alice")

    merge_action = ProposedAction(
        action_id="act-merge",
        incident_id="inc-sec",
        tool_name="merge_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Auto-merge PR",
        arguments={"pr_number": 7},
        idempotency_key=build_idempotency_key(
            incident_id="inc-sec",
            target_server="github",
            tool_name="merge_pull_request",
            arguments={"pr_number": 7},
        ),
    )
    with pytest.raises(ActionNotPermittedError):
        await service.propose_action(merge_action)

    await store.enqueue_action(merge_action)
    with pytest.raises(ActionNotPermittedError):
        await service.approve(merge_action.action_id, actor="discord:alice")

    assert executed == []
    audit = await store.list_audit_entries("inc-sec")
    assert [e.event_type for e in audit].count("approval_denied") == 2


async def test_pending_action_expires_past_ttl_on_decision_and_sweep(tmp_path: Path) -> None:
    """Expired `PENDING` actions reject approve/dismiss with `ActionExpiredError` and sweep."""
    store = SqliteApprovalStore(tmp_path / "ttl.db")
    await store.initialize()
    executed: list[str] = []
    now = [datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)]

    async def executor(action: ProposedAction) -> dict[str, Any]:
        executed.append(action.action_id)
        return {"ok": True}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
        action_ttl_seconds=300.0,
        clock=lambda: now[0],
    )

    first = await service.propose_action(_make_action(action_id="act-ttl-1", incident_id="inc-t1"))
    assert first.expires_at == now[0] + timedelta(seconds=300)

    # Advance past TTL -> approve transitions PENDING -> EXPIRED and executes zero writes.
    now[0] += timedelta(seconds=301)
    with pytest.raises(ActionExpiredError):
        await service.approve(first.action_id, actor="discord:alice")
    assert executed == []

    reloaded = await store.get_action(first.action_id)
    assert reloaded is not None and reloaded.status is ApprovalStatus.EXPIRED
    audit = await store.list_audit_entries("inc-t1")
    assert [e.event_type for e in audit] == ["action_enqueued", "action_expired"]

    # Enqueue two more actions: expire one, keep the other fresh, and sweep.
    stale = await service.propose_action(_make_action(action_id="act-ttl-2", incident_id="inc-t2"))
    now[0] += timedelta(seconds=250)
    fresh = await service.propose_action(_make_action(action_id="act-ttl-3", incident_id="inc-t3"))
    now[0] += timedelta(seconds=100)

    swept = await service.expire_stale_pending_actions()
    assert [a.action_id for a in swept] == [stale.action_id]
    fresh_reloaded = await store.get_action(fresh.action_id)
    assert fresh_reloaded is not None and fresh_reloaded.status is ApprovalStatus.PENDING


async def test_reconcile_approved_action_enforces_rbac_and_cas(tmp_path: Path) -> None:
    """Authorized operator can reconcile stale `APPROVED` actions; unauthorized actors are 403."""
    store = SqliteApprovalStore(tmp_path / "reconcile.db")
    await store.initialize()

    async def executor(action: ProposedAction) -> dict[str, Any]:
        return {"ok": True, "id": action.action_id}

    service = ApprovalGateService(
        policy=AccessPolicy(["discord:alice"]),
        store=store,
        executor=executor,
    )
    action = await service.propose_action(_make_action(action_id="act-stuck", incident_id="inc-r1"))

    # Simulate a crash right after transitioning PENDING -> APPROVED.
    await store.transition_action(
        action.action_id,
        expected_status=ApprovalStatus.PENDING,
        new_status=ApprovalStatus.APPROVED,
        actor="discord:alice",
    )

    with pytest.raises(UnauthorizedApproverError):
        await service.reconcile_approved_action(
            action.action_id,
            actor="discord:mallory",
            outcome="failed",
            reason="Unauthorized attempt",
        )

    reconciled = await service.reconcile_approved_action(
        action.action_id,
        actor="discord:alice",
        outcome="executed",
        result_url="https://github.com/org/repo/pull/55",
        reason="Verified PR was created before container restart",
    )
    assert reconciled.status is ApprovalStatus.EXECUTED
    assert reconciled.result_url == "https://github.com/org/repo/pull/55"

    # Reconciling a terminal action fails with InvalidStateTransitionError.
    with pytest.raises(InvalidStateTransitionError):
        await service.reconcile_approved_action(
            action.action_id,
            actor="discord:alice",
            outcome="failed",
        )

    audit = await store.list_audit_entries("inc-r1")
    assert [e.event_type for e in audit] == [
        "action_enqueued",
        "action_approved",
        "reconcile_denied",
        "action_executed",
    ]
    assert audit[-1].detail["reconciled"] is True
