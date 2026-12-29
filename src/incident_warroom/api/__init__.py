"""FastAPI application factory, container wiring, schemas, and webhook routes."""

from typing import TYPE_CHECKING, Any

from incident_warroom.api.app import create_app
from incident_warroom.api.container import AppContainer
from incident_warroom.api.schemas import (
    ActionDecisionRequest,
    ActionReconcileRequest,
    ChatWebhookRequest,
    ExpireStaleActionsResponse,
    HealthResponse,
    InvestigationJobResponse,
    InvestigationJobStatus,
    InvestigationResponse,
    ManualInvestigationRequest,
)
from incident_warroom.api.webhooks import verify_hmac_sha256
from incident_warroom.api.wiring import build_default_container

if TYPE_CHECKING:
    from fastapi import FastAPI

    app: FastAPI

__all__ = [
    "ActionDecisionRequest",
    "ActionReconcileRequest",
    "AppContainer",
    "ChatWebhookRequest",
    "ExpireStaleActionsResponse",
    "HealthResponse",
    "InvestigationJobResponse",
    "InvestigationJobStatus",
    "InvestigationResponse",
    "ManualInvestigationRequest",
    "app",
    "build_default_container",
    "create_app",
    "verify_hmac_sha256",
]


def __getattr__(name: str) -> Any:
    """Lazily forward `app` without triggering container construction on package import."""
    if name == "app":
        import importlib

        app_module = importlib.import_module("incident_warroom.api.app")
        return app_module.app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
