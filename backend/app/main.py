"""FastAPI application (Phase 01 skeleton: health only, no business logic)."""

from __future__ import annotations

import logging

from fastapi import FastAPI

from app.core.config import Settings, load_settings
from app.core.guards import RequestGuardMiddleware
from app.core.logging import configure_logging

log = logging.getLogger("dsp.backend")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    development = settings.environment == "development"
    app = FastAPI(
        title="DevSecOps Platform API",
        version="0.1.0",
        # OpenAPI UI disabled outside development (SECURITY section 6).
        docs_url="/api/docs" if development else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if development else None,
    )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "backend"}

    app.add_middleware(
        RequestGuardMiddleware,
        allowed_hosts=settings.allowed_hosts,
        allowed_origins=settings.allowed_origins,
    )
    return app


def build() -> FastAPI:
    """Uvicorn factory entry point (``--factory app.main:build``)."""
    configure_logging()
    application = create_app()
    log.info("backend started")
    return application
