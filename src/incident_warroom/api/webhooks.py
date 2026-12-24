"""Webhook HMAC-SHA256 verification and payload normalization to `IncidentEvent`."""

import hashlib
import hmac
import uuid
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import (
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    NonBlankStr,
)


class ManualInvestigationRequest(BaseModel):
    """Direct API request triggering a read-only bug investigation."""

    model_config = ConfigDict(frozen=True)

    event_id: str | None = None
    title: NonBlankStr
    summary: str = ""
    service: NonBlankStr
    repository: str | None = None
    requested_by: str | None = None


class ChatWebhookRequest(BaseModel):
    """Generic inbound chat webhook payload (Slack, Teams, Mattermost, internal portal)."""

    model_config = ConfigDict(frozen=True)

    message_id: NonBlankStr
    channel_id: NonBlankStr
    sender: NonBlankStr
    text: NonBlankStr
    service: str = "general"
    repository: str | None = None


class ActionDecisionRequest(BaseModel):
    """HTTP approval or dismissal decision routed into `ApprovalGateService`."""

    model_config = ConfigDict(frozen=True)

    actor: NonBlankStr
    decision: Literal["approve", "dismiss"]
    platform: str = Field(default="api", min_length=1)
    callback_id: str | None = None


def verify_hmac_sha256(
    body: bytes,
    signature: str | None,
    secret: str,
    *,
    prefix: str = "",
) -> bool:
    """Verify an HMAC-SHA256 webhook signature in constant time."""
    if not signature:
        return False
    expected_hex = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    expected = f"{prefix}{expected_hex}"
    return hmac.compare_digest(signature.strip(), expected)


def normalize_manual_investigation(payload: ManualInvestigationRequest) -> IncidentEvent:
    """Convert a manual API request into an `IncidentEvent`."""
    event_id = (
        payload.event_id.strip()
        if payload.event_id and payload.event_id.strip()
        else f"man-{uuid.uuid4().hex[:12]}"
    )
    return IncidentEvent(
        event_id=event_id,
        source=IncidentSource.MANUAL,
        title=payload.title,
        summary=payload.summary or payload.title,
        service=payload.service,
        repository=payload.repository,
        requested_by=payload.requested_by,
        raw_payload=payload.model_dump(),
    )


def normalize_chat_webhook(
    platform: str,
    payload: ChatWebhookRequest,
) -> tuple[InboundMessage, IncidentEvent]:
    """Normalize a generic chat webhook into an `InboundMessage` and `IncidentEvent`."""
    clean_platform = platform.strip().lower() or "webhook"
    message = InboundMessage(
        message_id=payload.message_id,
        platform=clean_platform,
        channel_id=payload.channel_id,
        sender=payload.sender,
        text=payload.text,
        repository=payload.repository,
    )
    first_line = payload.text.strip().splitlines()[0][:120]
    event = IncidentEvent(
        event_id=f"chat-{clean_platform}-{payload.message_id}",
        source=IncidentSource.CHAT,
        title=first_line,
        summary=payload.text,
        service=payload.service.strip() or "general",
        repository=payload.repository,
        channel_id=payload.channel_id,
        requested_by=f"{clean_platform}:{payload.sender}",
        raw_payload=payload.model_dump(),
    )
    return message, event


def normalize_github_webhook(
    payload: dict[str, Any],
    *,
    delivery_id: str | None = None,
) -> IncidentEvent:
    """Normalize a GitHub issue, workflow, or deployment webhook into an `IncidentEvent`."""
    repo_obj = payload.get("repository")
    repo_dict = cast(dict[str, Any], repo_obj) if isinstance(repo_obj, dict) else {}
    repo_name = str(repo_dict.get("full_name") or repo_dict.get("name") or "unknown-repo")

    issue_obj = payload.get("issue")
    issue_dict = cast(dict[str, Any], issue_obj) if isinstance(issue_obj, dict) else {}
    workflow_obj = payload.get("workflow_run")
    workflow_dict = cast(dict[str, Any], workflow_obj) if isinstance(workflow_obj, dict) else {}

    title = str(
        issue_dict.get("title")
        or workflow_dict.get("name")
        or payload.get("action")
        or f"GitHub event on {repo_name}"
    )
    summary = str(issue_dict.get("body") or workflow_dict.get("conclusion") or title)
    raw_id = delivery_id or issue_dict.get("id") or workflow_dict.get("id") or uuid.uuid4().hex[:12]

    return IncidentEvent(
        event_id=f"gh-{raw_id}",
        source=IncidentSource.GITHUB,
        title=title,
        summary=summary,
        service=str(repo_dict.get("name") or repo_name),
        repository=repo_name,
        raw_payload=payload,
    )


def normalize_sentry_webhook(payload: dict[str, Any]) -> IncidentEvent:
    """Normalize a Sentry issue alert webhook into an `IncidentEvent`."""
    data_obj = payload.get("data")
    data_dict = cast(dict[str, Any], data_obj) if isinstance(data_obj, dict) else {}
    issue_obj = data_dict.get("issue") or payload.get("issue")
    issue_dict = cast(dict[str, Any], issue_obj) if isinstance(issue_obj, dict) else {}

    issue_id = str(issue_dict.get("id") or payload.get("event_id") or uuid.uuid4().hex[:12])
    title = str(issue_dict.get("title") or payload.get("message") or f"Sentry issue {issue_id}")
    culprit = str(issue_dict.get("culprit") or payload.get("culprit") or "")
    project_obj = issue_dict.get("project")
    if isinstance(project_obj, dict):
        project_dict = cast(dict[str, Any], project_obj)
        service = str(project_dict.get("slug") or project_dict.get("name") or "sentry-service")
    else:
        service = str(project_obj or payload.get("project") or "sentry-service")

    return IncidentEvent(
        event_id=f"sentry-{issue_id}",
        source=IncidentSource.SENTRY,
        title=title,
        summary=f"{title} ({culprit})" if culprit else title,
        service=service,
        raw_payload=payload,
    )
