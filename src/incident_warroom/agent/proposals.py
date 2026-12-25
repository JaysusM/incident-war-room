"""Deterministic conversion of LLM PR/MR drafts into inert `PENDING` `ProposedAction` records."""

import uuid

from incident_warroom.agent.schemas import DraftProposedPullRequest
from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    IncidentEvent,
    ProposedAction,
    build_idempotency_key,
)


def build_proposed_pr_action(
    event: IncidentEvent,
    proposal: DraftProposedPullRequest,
) -> ProposedAction:
    """Convert a `DraftProposedPullRequest` into an idempotent `PENDING` `ProposedAction`."""
    tool_name = (
        "create_merge_request" if proposal.target_server == "gitlab" else "create_pull_request"
    )
    expected_prefix = f"bot/fix-{event.event_id}"
    branch = (
        proposal.branch
        if proposal.branch and proposal.branch.startswith(expected_prefix)
        else expected_prefix
    )
    files = list(
        dict.fromkeys([*proposal.files, *(change.path for change in proposal.file_changes)])
    )
    arguments: dict[str, object] = {
        "title": proposal.title,
        "description": proposal.description,
        "files": files,
        "branch": branch,
    }
    repository = (
        proposal.repository.strip()
        if proposal.repository and proposal.repository.strip()
        else event.repository
    )
    if repository:
        arguments["repository"] = repository
    if proposal.base_branch and proposal.base_branch.strip():
        arguments["base"] = proposal.base_branch.strip()
    if proposal.file_changes:
        arguments["file_changes"] = [
            {"path": change.path, "content": change.content} for change in proposal.file_changes
        ]

    idempotency_key = build_idempotency_key(
        incident_id=event.event_id,
        target_server=proposal.target_server,
        tool_name=tool_name,
        arguments=arguments,
    )
    action_id = f"act-{idempotency_key[:16]}"
    return ProposedAction(
        action_id=action_id or f"act-{uuid.uuid4().hex[:12]}",
        incident_id=event.event_id,
        tool_name=tool_name,
        target_server=proposal.target_server,
        risk=ActionRisk.WRITE,
        description=proposal.title,
        arguments=arguments,
        idempotency_key=idempotency_key,
        status=ApprovalStatus.PENDING,
    )
