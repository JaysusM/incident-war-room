"""FastAPI application factory and webhook route stubs."""

from typing import Any, Literal

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict

from incident_warroom import __version__
from incident_warroom.config import RuntimeMode, Settings, get_settings


class HealthResponse(BaseModel):
    """Liveness response payload for `GET /health`."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"]
    service: str
    version: str
    mode: RuntimeMode


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the `incident-warroom` FastAPI application."""
    resolved_settings = settings or get_settings()
    application = FastAPI(
        title="incident-warroom",
        version=__version__,
        description=(
            "Decoupled ChatOps bug-investigation engine with server-side "
            "Human-in-the-Loop approval gates."
        ),
    )

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Return service liveness, version, and active runtime mode."""
        return HealthResponse(
            status="ok",
            service="incident-warroom",
            version=__version__,
            mode=resolved_settings.warroom_mode,
        )

    @application.post("/webhooks/github", tags=["webhooks"])
    async def github_webhook(payload: dict[str, Any]) -> dict[str, str]:
        """Ingest GitHub incident/deployment webhooks."""
        _ = payload
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="GitHub webhook ingestion is not implemented yet.",
        )

    @application.post("/webhooks/sentry", tags=["webhooks"])
    async def sentry_webhook(payload: dict[str, Any]) -> dict[str, str]:
        """Ingest Sentry issue alert webhooks."""
        _ = payload
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Sentry webhook ingestion is not implemented yet.",
        )

    return application


app = create_app()
