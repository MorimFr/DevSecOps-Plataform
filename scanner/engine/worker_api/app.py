"""Worker API (Phase 01 skeleton): authenticated health only.

``/livez`` is unauthenticated and returns no data: Docker uses it for the container health check,
so the health-check process never needs the secret. ``/health`` requires the shared secret.
"""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Response, status

WORKSPACES = Path("/workspaces")


def create_app(secret: str) -> FastAPI:
    expected = f"Bearer {secret}".encode()
    app = FastAPI(title="DSP scanner worker", docs_url=None, redoc_url=None, openapi_url=None)

    def require_auth(authorization: str | None) -> None:
        provided = (authorization or "").encode()
        if not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")

    @app.get("/livez", status_code=status.HTTP_204_NO_CONTENT)
    def livez() -> Response:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/health")
    def health(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, object]:
        require_auth(authorization)
        return {
            "status": "ok",
            "service": "scanner",
            "workspaces_mounted": WORKSPACES.is_dir(),
        }

    return app
