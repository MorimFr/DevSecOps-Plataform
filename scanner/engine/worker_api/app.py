"""Scanner Worker API (ARCHITECTURE section 3.1, ADR-027).

Two independent checks guard every endpoint except ``/livez``:

1. **Network identity.** The TCP peer address must be the backend's (resolved through Docker
   DNS). Tool processes run inside the scanner, so their connections come from loopback or the
   scanner's own address and are refused before any header is read.
2. **Bearer secret.** ``Authorization: Bearer <secret>``, checked against the SHA-256 verifier.
   The scanner never holds the secret itself.

``/livez`` answers only loopback callers (the container health check) and returns no data.
Request bodies are capped (``Content-Length`` required) except for the upload stream, which the
upload store caps while it writes.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from dsp_common.contracts import (
    AdapterInfo,
    JobRequest,
    JobResults,
    JobStatus,
    LocalSourceList,
    ScanRequest,
    UploadAccepted,
    VulnDbInfo,
    VulnDbUpdateRequest,
    WorkerHealth,
)
from dsp_common.netid import PeerIdentity, is_loopback
from engine.jobs import JobError, JobManager
from engine.process_security import verify_bearer
from engine.uploads import UploadError, UploadStore
from engine.vulndb import VulnDbError
from engine.workspace import WorkspaceWipeError

log = logging.getLogger("dsp.scanner.api")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

MAINTENANCE_INTERVAL = 5.0


async def _plain(send: Send, code: int, error: str) -> None:
    body = f'{{"error":"{error}"}}'.encode()
    await send(
        {
            "type": "http.response.start",
            "status": code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class WorkerGuard:
    """Pure ASGI guard: peer identity, bearer verifier and body cap, before any routing."""

    def __init__(self, app: ASGIApp, peers: PeerIdentity, verifier: bytes, max_body: int) -> None:
        self.app = app
        self.peers = peers
        self.verifier = verifier
        self.max_body = max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        client = scope.get("client")
        peer = client[0] if client else None
        if path == "/livez":
            if scope["method"] == "GET" and is_loopback(peer):
                await self.app(scope, receive, send)
            else:
                await _plain(send, 404, "NOT_FOUND")
            return
        if not await self.peers.matches(peer):
            log.warning("refused worker API request from a non-backend peer")
            await _plain(send, 403, "PEER_NOT_ALLOWED")
            return
        headers = {k.lower(): v for k, v in scope["headers"]}
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        if not verify_bearer(authorization, self.verifier):
            log.warning("refused worker API request with an invalid bearer")
            await _plain(send, 401, "UNAUTHORIZED")
            return
        if scope["method"] in ("POST", "PUT", "PATCH") and not path.startswith("/uploads/"):
            raw_length = headers.get(b"content-length")
            if raw_length is None:
                await _plain(send, 411, "LENGTH_REQUIRED")
                return
            try:
                length = int(raw_length)
            except ValueError:
                await _plain(send, 400, "INVALID_LENGTH")
                return
            if length > self.max_body:
                await _plain(send, 413, "BODY_TOO_LARGE")
                return
        await self.app(scope, receive, send)


def create_app(
    manager: JobManager,
    uploads: UploadStore,
    peers: PeerIdentity,
    verifier: bytes,
    adapters: list[AdapterInfo],
    max_body: int,
    startup_sweep: bool = True,
) -> ASGIApp:
    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if startup_sweep:
            # Startup reconciliation (FR-ANL-11): nothing from a previous run survives. A
            # leftover that cannot be removed is reported (health) and blocks new jobs.
            try:
                removed = await asyncio.to_thread(manager.workspaces.wipe_all)
                log.info("startup sweep removed %d workspace entr(ies)", removed)
            except WorkspaceWipeError as exc:
                log.error("startup sweep incomplete: %s; new jobs refused until removed", exc)
        task = asyncio.create_task(_maintenance(manager, uploads))
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await manager.purge_all()

    app = FastAPI(
        title="DSP scanner worker",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.exception_handler(JobError)
    async def job_error(_: Request, exc: JobError) -> JSONResponse:
        return JSONResponse({"error": exc.code, "detail": str(exc)}, status_code=exc.status_code)

    @app.exception_handler(WorkspaceWipeError)
    async def wipe_error(_: Request, exc: WorkspaceWipeError) -> JSONResponse:
        # Never report a purge as done without evidence: 500 and the backend retries.
        log.error("workspace wipe not confirmed: %s", exc)
        return JSONResponse({"error": exc.code, "residual": exc.residual}, status_code=500)

    @app.exception_handler(UploadError)
    async def upload_error(_: Request, exc: UploadError) -> JSONResponse:
        return JSONResponse({"error": exc.code, "detail": str(exc)}, status_code=exc.status_code)

    @app.exception_handler(VulnDbError)
    async def vulndb_error(_: Request, exc: VulnDbError) -> JSONResponse:
        return JSONResponse({"error": exc.code[:200]}, status_code=502)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo request content back (it may be source text).
        fields = [".".join(str(p) for p in e.get("loc", ())) for e in exc.errors()][:10]
        return JSONResponse({"error": "INVALID_REQUEST", "fields": fields}, status_code=422)

    @app.get("/livez", status_code=status.HTTP_204_NO_CONTENT)
    async def livez() -> Response:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/health")
    async def health() -> WorkerHealth:
        return manager.health()

    @app.get("/local-sources")
    async def local_sources() -> LocalSourceList:
        return LocalSourceList(aliases=manager.local_sources())

    @app.get("/adapters")
    async def list_adapters() -> list[AdapterInfo]:
        return adapters

    @app.post("/jobs", status_code=status.HTTP_202_ACCEPTED)
    async def create_job(req: JobRequest) -> JobStatus:
        return await manager.create(req)

    @app.get("/jobs/{job_id}")
    async def job_status(job_id: str) -> JobStatus:
        return manager.status(job_id)

    @app.post("/jobs/{job_id}/scan", status_code=status.HTTP_202_ACCEPTED)
    async def start_scan(job_id: str, req: ScanRequest | None = None) -> JobStatus:
        return await manager.scan(job_id, req)

    @app.post("/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str) -> JobStatus:
        return await manager.cancel(job_id)

    @app.get("/jobs/{job_id}/results")
    async def job_results(job_id: str) -> JobResults:
        return manager.results(job_id)

    @app.post("/jobs/{job_id}/purge", status_code=status.HTTP_204_NO_CONTENT)
    async def purge_job(job_id: str) -> Response:
        await manager.purge(job_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/vulndb")
    async def vulndb_info() -> VulnDbInfo:
        return manager.store.info()

    @app.post("/vulndb/update")
    async def vulndb_update(req: VulnDbUpdateRequest) -> VulnDbInfo:
        return await manager.update_vulndb(req)

    @app.post("/purge-all")
    async def purge_all() -> dict[str, int]:
        return {"purged": await manager.purge_all()}

    @app.put("/uploads/{upload_id}", status_code=status.HTTP_201_CREATED)
    async def put_upload(upload_id: str, request: Request) -> UploadAccepted:
        size = await uploads.receive(upload_id, request.stream())
        return UploadAccepted(upload_id=upload_id, bytes=size)

    @app.delete("/uploads/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_upload(upload_id: str) -> Response:
        uploads.discard(upload_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return WorkerGuard(app, peers, verifier, max_body)


async def _maintenance(manager: JobManager, uploads: UploadStore) -> None:
    """Reap zombies the event loop does not wait for, and expire unused uploads."""
    from engine.sandbox import procs

    while True:
        await asyncio.sleep(MAINTENANCE_INTERVAL)
        try:
            procs.reap_zombies(exclude=manager.runner.active)
            uploads.expire()
            if manager.residual_count():
                removed = await asyncio.to_thread(manager.wipe_residuals)
                log.warning("maintenance removed %d residual workspace entr(ies)", removed)
        except WorkspaceWipeError as exc:
            log.error("residual workspace still present: %s", exc)
        except Exception:  # noqa: BLE001 - maintenance must never stop
            log.warning("maintenance pass failed")
