"""Pydantic view models and records used by ChatOps adapters."""

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import InvestigationReport, ProposedAction


class FormattedReport(BaseModel):
    """Platform-neutral formatted sections of an `InvestigationReport`."""

    model_config = ConfigDict(frozen=True)

    headline: str
    non_technical_section: str
    technical_section: str
    citations_section: str
    health_badges: str
    telemetry_footer: str
    plain_text: str


class PublishedMessage(BaseModel):
    """In-memory record of a report published through `MemoryAdapter`."""

    model_config = ConfigDict(frozen=True)

    message_id: str
    incident_id: str
    report: InvestigationReport
    formatted: FormattedReport
    status_updates: list[ProposedAction] = Field(default_factory=list[ProposedAction])
