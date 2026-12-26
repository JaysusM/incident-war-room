"""FastAPI application factory and ASGI entrypoint for `incident-warroom`."""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from fastapi import FastAPI

from incident_warroom import __version__
from incident_warroom.api.container import AppContainer
from incident_warroom.api.routes import build_api_router
from incident_warroom.api.wiring import build_default_container
from incident_warroom.config import Settings, get_settings

if TYPE_CHECKING:
    app: FastAPI

__all__ = [
    "AppContainer",
    "app",
    "build_default_container",
    "create_app",
]


def _configure_logging(level_name: str) -> None:
    """Attach a concise console handler to the `incident_warroom` logger if not already set."""
    pkg_logger = logging.getLogger("incident_warroom")
    level = getattr(logging, level_name.upper(), logging.INFO)
    pkg_logger.setLevel(level)
    if not pkg_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)-5s [%(name)s] %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        pkg_logger.addHandler(handler)
        pkg_logger.propagate = False


def create_app(
    settings: Settings | None = None,
    *,
    container: AppContainer | None = None,
) -> FastAPI:
    """Create and configure the `incident-warroom` FastAPI application."""
    resolved_settings = settings or (container.settings if container else get_settings())
    _configure_logging(resolved_settings.log_level)
    resolved_container = container or build_default_container(resolved_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        await resolved_container.startup()
        try:
            yield
        finally:
            await resolved_container.shutdown()

    application = FastAPI(
        title="incident-warroom",
        version=__version__,
        description=(
            "Decoupled ChatOps bug-investigation engine with server-side "
            "Human-in-the-Loop approval gates."
        ),
        lifespan=lifespan,
    )
    application.state.container = resolved_container
    application.include_router(build_api_router(resolved_container, resolved_settings))
    return application


_default_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """Lazily instantiate the default ASGI `app` to avoid import-time side effects."""
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
