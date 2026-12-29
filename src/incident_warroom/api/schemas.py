"""HTTP request and response Pydantic schemas for the FastAPI layer."""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.config import RuntimeMode
from incident_warroom.domain.models import (
    InvestigationReport,
    McpServerHealth,
    NonBlankStr,
    UtcDatetime,
)


class HealthResponse(BaseModel):
    """Liveness response payload for `GET /health`."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"]
    service: str
    version: str
    mode: RuntimeMode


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


class ActionReconcileRequest(BaseModel):
    """Authorized operator request reconciling a stale `APPROVED` action after a crash."""

    model_config = ConfigDict(frozen=True)

    actor: NonBlankStr
    outcome: Literal["executed", "failed"]
    result_url: str | None = None
    error_message: str | None = None
    reason: str = ""


class ExpireStaleActionsResponse(BaseModel):
    """Summary returned when sweeping expired `PENDING` actions."""

    model_config = ConfigDict(frozen=True)

    expired_count: int
    expired_action_ids: list[str] = Field(default_factory=list)


class InvestigationResponse(BaseModel):
    """Structured response returned after running an investigation pipeline."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    report: InvestigationReport
    server_health: dict[str, McpServerHealth] = Field(default_factory=dict)
    pending_action_ids: list[str] = Field(default_factory=list)
    telemetry: TriageTelemetry


class InvestigationJobStatus(StrEnum):
    """Lifecycle states for an asynchronously queued investigation job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class InvestigationJobResponse(BaseModel):
    """Status record for async `202 Accepted` webhook jobs and `GET /investigations/{id}`."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    status: InvestigationJobStatus
    poll_url: str
    created_at: UtcDatetime
    completed_at: UtcDatetime | None = None
    result: InvestigationResponse | None = None
    error: str | None = None
