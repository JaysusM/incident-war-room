"""End-to-end offline ChatOps Human-in-the-Loop approval flow integration test."""

from pathlib import Path

import pytest
from pydantic_ai.models.test import TestModel

from incident_warroom.adapters.memory import MemoryAdapter
from incident_warroom.agent.schemas import (
    AgentInvestigationDraft,
    DraftCitation,
    DraftProposedPullRequest,
)
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.errors import (
    InvalidStateTransitionError,
    UnauthorizedApproverError,
)
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    InvestigationReport,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import McpServerName
from incident_warroom.storage.store import SqliteApprovalStore


async def test_end_to_end_chatops_investigation_and_idempotent_pr_approval(
    tmp_path: Path,
) -> None:
    """Message -> read-only MCP -> dual report -> RBAC denial -> single idempotent PR."""
    store = SqliteApprovalStore(tmp_path / "chatops_flow.db")
    await store.initialize()

    policy = AccessPolicy(authorized_approvers=["memory:oncall-alice"])
    github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        fixture_data={"commits": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"]},
    )
    server_logs = OfflineFakeMcpServer(
        McpServerName.SERVER_LOGS,
        fixture_data={"traces": ["trace-checkout-500"]},
    )
    database = OfflineFakeMcpServer(
        McpServerName.DATABASE,
        fixture_data={"views": ["v_order_diagnostics"]},
    )
    registry = McpRegistry(
        {
            McpServerName.GITHUB: github,
            McpServerName.SERVER_LOGS: server_logs,
            McpServerName.DATABASE: database,
        },
        policy=policy,
    )
    draft = AgentInvestigationDraft(
        root_cause_summary="Null discount dereference introduced by commit a1b2c3d",
        non_technical_summary=(
            "Discount codes temporarily failed at checkout; a safe fix is ready for developer PR."
        ),
        technical_report=(
            "Trace trace-checkout-500 points to commit a1b2c3d; confirmed via v_order_diagnostics."
        ),
        confidence=0.92,
        citations=[
            DraftCitation(source="github", identifier="a1b2c3d"),
            DraftCitation(source="server_logs", identifier="trace-checkout-500"),
            DraftCitation(source="database", identifier="v_order_diagnostics"),
        ],
        proposed_pr=DraftProposedPullRequest(
            target_server="github",
            title="Fix null check in discount calculator",
            description="Adds guard for missing promo payload.",
            files=["src/checkout/discounts.py"],
        ),
    )
    orchestrator = TriageOrchestrator(
        model=TestModel(custom_output_args=draft.model_dump(), model_name="test"),
        policy=policy,
    )
    gate = ApprovalGateService(
        policy=policy,
        store=store,
        executor=registry.execute_approved_action,
    )

    published_ids: list[str] = []

    async def handle_inbound(message: InboundMessage) -> InvestigationReport:
        event = IncidentEvent(
            event_id=f"inc-{message.message_id}",
            source=IncidentSource.CHAT,
            title=message.text,
            summary=message.text,
            service="checkout",
            repository=message.repository,
            channel_id=message.channel_id,
            requested_by=message.sender,
        )
        await registry.discover_readonly_tools(require_tools=True)
        context = await registry.gather_incident_context(event)
        result = await orchestrator.triage(event, context)
        for action in result.report.proposed_actions:
            await gate.propose_action(action)
        msg_id = await adapter.post_report(
            result.report,
            server_health=context.server_health,
            telemetry=result.telemetry,
        )
        published_ids.append(msg_id)
        return result.report

    adapter = MemoryAdapter(on_message=handle_inbound, on_approval=gate.handle_callback)
    await adapter.start()

    # 1. Support drops a bug report in chat.
    report = await adapter.simulate_message(
        InboundMessage(
            message_id="msg-500",
            platform="memory",
            channel_id="ops-warroom",
            sender="memory:support-bob",
            text="Checkout returning 500 when promo code is applied",
            repository="org/checkout",
        )
    )
    assert report is not None
    assert all(c.verified for c in report.citations)
    assert len(report.proposed_actions) == 1
    assert github.tool_calls == []
    action_id = report.proposed_actions[0].action_id
    message_id = published_ids[0]
    assert "Non-Technical Summary:" in adapter.messages[message_id].formatted.plain_text
    assert "Technical Report:" in adapter.messages[message_id].formatted.plain_text

    # 2. Unauthorized user clicks Approve -> denied, 0 PRs created.
    with pytest.raises(UnauthorizedApproverError):
        await adapter.simulate_callback(
            ApprovalCallback(
                action_id=action_id,
                actor="memory:support-bob",
                decision="approve",
                platform="memory",
                callback_id="cb-unauth",
            )
        )
    assert github.tool_calls == []

    # 3. Authorized engineer clicks Approve -> 1 PR created with bot/fix-* branch.
    executed = await adapter.simulate_callback(
        ApprovalCallback(
            action_id=action_id,
            actor="memory:oncall-alice",
            decision="approve",
            platform="memory",
            callback_id="cb-auth-1",
        )
    )
    await adapter.update_action_status(message_id, executed)
    assert executed.status is ApprovalStatus.EXECUTED
    assert len(github.tool_calls) == 1
    assert github.tool_calls[0].tool_name == "create_pull_request"
    assert github.tool_calls[0].arguments["branch"] == "bot/fix-inc-msg-500"
    assert adapter.messages[message_id].status_updates[-1].status is ApprovalStatus.EXECUTED

    # 4. Duplicate click is idempotently rejected; still only 1 PR created.
    with pytest.raises(InvalidStateTransitionError):
        await adapter.simulate_callback(
            ApprovalCallback(
                action_id=action_id,
                actor="memory:oncall-alice",
                decision="approve",
                platform="memory",
                callback_id="cb-auth-2",
            )
        )
    assert len(github.tool_calls) == 1

    audit = await store.list_audit_entries("inc-msg-500")
    assert [e.event_type for e in audit] == [
        "action_enqueued",
        "approval_denied",
        "action_approved",
        "action_executed",
    ]
    await adapter.stop()
