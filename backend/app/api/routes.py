"""Browser-facing API (Phase 02 scope) and the internal SonarQube gate endpoint.

Every ``/api/*`` request has already passed the peer guard (frontend only) and the ADR-024
request guards before it reaches these handlers.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse

from app.analyses.manager import AnalysisManager, ApiError
from app.api.multipart import MultipartError, single_file
from app.core.config import OAUTH_PROVIDERS, Settings
from app.core.ratelimit import RateLimiter
from app.egress.gateway import EgressGateway
from app.internal.http import InternalHttpError
from app.internal.scanner import ScannerError
from app.sonar.gate import SonarGate
from dsp_common.contracts import (
    AdapterInfo,
    AnalysisResults,
    AnalysisView,
    CreateAnalysisRequest,
    UploadAccepted,
)

log = logging.getLogger("dsp.backend.api")


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError) -> JSONResponse:
        body: dict[str, Any] = {"error": exc.code}
        if exc.detail:
            body["detail"] = exc.detail
        return JSONResponse(body, status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Field locations only: request content (possibly source text) is never echoed.
        fields = [".".join(str(p) for p in e.get("loc", ())) for e in exc.errors()][:10]
        return JSONResponse({"error": "INVALID_REQUEST", "fields": fields}, status_code=422)


def build_router(
    settings: Settings,
    manager: AnalysisManager,
    gate: SonarGate | None,
    gateway: EgressGateway | None,
    limiter: RateLimiter,
) -> APIRouter:
    router = APIRouter()

    def limit(key: str) -> None:
        if not limiter.allow(key):
            raise ApiError(429, "RATE_LIMITED")

    @router.get("/livez")
    async def livez() -> dict[str, object]:
        return {
            "status": "ok",
            "sonar": gate.snapshot() if gate is not None else None,
            "ready": manager.ready,
        }

    @router.get("/internal/sonar-gate")
    async def sonar_gate() -> Response:
        # 204 opens /sonarqube/ in nginx (auth_request); 403 keeps it closed (503 page).
        return Response(status_code=204 if gate is not None and gate.is_open() else 403)

    @router.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "backend"}

    @router.get("/api/config")
    async def config() -> dict[str, object]:
        return {
            "public_origin": settings.public_origin,
            # The native UI lives on its own origin (ADR-028 option C), never under /sonarqube/
            # of the platform origin.
            "sonarqube_url": settings.sonar_public_url,
            "oauth_redirect_uris": {p: settings.oauth_redirect_uri(p) for p in OAUTH_PROVIDERS},
            "retention_seconds": settings.retention_seconds,
            "test_mode": settings.test_mode,
        }

    @router.get("/api/status")
    async def status() -> dict[str, object]:
        active = manager.active()
        return {
            "ready": manager.ready,
            "active_analysis": active.id if active else None,
            "sonarqube": gate.snapshot() if gate is not None else None,
            "cleanup": manager.cleanup_summary(),
        }

    @router.get("/api/scanners")
    async def scanners() -> list[AdapterInfo]:
        return manager.adapters

    @router.post("/api/analyses", status_code=202)
    async def create_analysis(req: CreateAnalysisRequest) -> AnalysisView:
        limit("analyses")
        return manager.view(await manager.create(req))

    @router.get("/api/analyses")
    async def list_analyses() -> list[AnalysisView]:
        return [manager.view(a) for a in manager.analyses.values() if not a.purging]

    @router.get("/api/analyses/{analysis_id}")
    async def get_analysis(analysis_id: str) -> AnalysisView:
        return manager.view(manager.get(analysis_id))

    @router.get("/api/analyses/{analysis_id}/results")
    async def get_results(analysis_id: str) -> AnalysisResults:
        return manager.results(analysis_id)

    @router.get("/api/analyses/{analysis_id}/events")
    async def events(analysis_id: str) -> StreamingResponse:
        manager.get(analysis_id)
        stream = manager.events(analysis_id)
        first = await anext(stream)

        async def body() -> AsyncIterator[str]:
            yield first
            async for event in stream:
                yield event

        return StreamingResponse(
            body(),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    @router.post("/api/analyses/{analysis_id}/cancel")
    async def cancel(analysis_id: str) -> AnalysisView:
        limit("actions")
        return manager.view(await manager.cancel(analysis_id))

    @router.post("/api/analyses/{analysis_id}/discard", status_code=204)
    async def discard(analysis_id: str) -> Response:
        limit("actions")
        outcome = await manager.discard(analysis_id)
        if outcome.complete:
            # Results dropped, SonarQube artefacts and scanner workspace confirmed removed.
            return Response(status_code=204)
        # Results are gone, but the cleanup is not confirmed yet: say so explicitly.
        return JSONResponse(
            {"cleanup": outcome.label, "pending": list(outcome.pending)}, status_code=202
        )

    @router.post("/api/uploads", status_code=201)
    async def upload(request: Request) -> UploadAccepted:
        limit("uploads")
        upload_id = secrets.token_hex(16)
        content_type = request.headers.get("content-type", "")
        try:
            stream = single_file(request.stream(), content_type, settings.upload_max_bytes)
            size = await manager.scanner.put_upload(upload_id, stream)
        except MultipartError as exc:
            await _forget_upload(manager, upload_id)
            raise ApiError(exc.status, exc.code) from exc
        except ScannerError as exc:
            await _forget_upload(manager, upload_id)
            raise ApiError(413 if exc.status == 413 else 502, exc.code) from exc
        except InternalHttpError as exc:
            await _forget_upload(manager, upload_id)
            raise ApiError(502, "SCANNER_UNAVAILABLE") from exc
        manager.register_upload(upload_id)
        log.info("upload %s accepted (%d bytes)", upload_id, size)
        return UploadAccepted(upload_id=upload_id, bytes=size)

    if settings.test_mode and gateway is not None:

        @router.get("/api/test/egress")
        async def egress_snapshot() -> dict[str, object]:
            # Test overlay only (DSP_TEST_MODE=1): gateway state for ST-NET checks.
            return gateway.snapshot()

    return router


async def _forget_upload(manager: AnalysisManager, upload_id: str) -> None:
    try:
        await manager.scanner.delete_upload(upload_id)
    except (ScannerError, InternalHttpError):
        log.info("upload %s cleanup left to the scanner's expiry", upload_id)
