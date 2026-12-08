"""Sessions, source providers and local sources (Phase 04, ARCHITECTURE section 4.4).

* ``POST /api/session`` creates the session cookie, or keeps the live one; ``DELETE
  /api/session`` drops the session and every credential it holds.
* ``GET /api/providers``: which providers are configured and connected (never a token).
* ``POST /api/providers/{p}/login`` returns the authorization URL; the browser navigates there.
  Only on the canonical origin (``http://127.0.0.1:<port>``, the registered redirect URI's), or
  the session cookie would not come back with the callback.
* ``GET /api/providers/{p}/callback``: the identity provider's redirect. It completes the flow
  once and answers with a 303 to a fixed SPA route, ``/#/sources?provider=<p>&result=connected``
  or ``...&error=<CODE>``. Nothing from the query is echoed; the access log has no query string.
* ``POST /api/providers/{p}/pat`` and ``POST /api/providers/{p}/disconnect``.
* Listings (GET, with the session's token): GitHub repositories and branches; Azure DevOps
  organizations, repositories and branches. Names are validated before they are returned.
* ``GET /api/sources/local``: the aliases of the operator's read-only mounts, from the scanner.

Provider failures are stable codes (``ProviderError``), never the provider's text.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Final
from urllib.parse import parse_qsl

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from app.analyses.manager import ApiError
from app.core.config import OAUTH_PROVIDERS, Settings
from app.core.guards import STATE_KEY
from app.core.ratelimit import RateLimiter
from app.internal.http import InternalHttpError
from app.internal.scanner import ScannerClient, ScannerError
from app.providers.common import ProviderError
from app.providers.service import ProviderService
from app.sessions.store import Session, SessionStore, clear_cookie_header, cookie_header
from dsp_common.contracts import LocalSourceList, ProviderPatRequest

log = logging.getLogger("dsp.backend.providers")

MAX_CALLBACK_QUERY: Final = 8192
_CODE_RE: Final = re.compile(r"^[A-Z][A-Z_]{1,47}$")


def request_session(request: Request) -> Session | None:
    """The session the request guard found for the cookie (or None)."""
    value = request.scope.get("state", {}).get(STATE_KEY)
    return value if isinstance(value, Session) else None


def _require(request: Request) -> Session:
    session = request_session(request)
    if session is None:
        raise ApiError(403, "SESSION_REQUIRED")
    return session


def _known(pid: str) -> str:
    if pid not in OAUTH_PROVIDERS:
        raise ApiError(404, "UNKNOWN_PROVIDER")
    return pid


def _api_error(exc: ProviderError) -> ApiError:
    return ApiError(exc.status, exc.code)


def callback_location(pid: str, error: str | None) -> str:
    """The fixed SPA route the callback redirects to (no user-controlled part)."""
    if error is None:
        return f"/#/sources?provider={pid}&result=connected"
    code = error if _CODE_RE.match(error) else "OAUTH_FAILED"
    return f"/#/sources?provider={pid}&error={code}"


def build_provider_router(
    settings: Settings,
    providers: ProviderService,
    sessions: SessionStore,
    scanner: ScannerClient,
    limiter: RateLimiter,
) -> APIRouter:
    router = APIRouter()

    def limit(key: str) -> None:
        if not limiter.allow(key):
            raise ApiError(429, "RATE_LIMITED")

    # ------------------------------------------------------------------ session
    @router.post("/api/session")
    async def create_session(request: Request) -> JSONResponse:
        session = request_session(request)
        created = session is None
        if session is None:
            limit("auth")
            session = sessions.create()
        resp = JSONResponse(
            {"active": True, "providers": providers.status(session)},
            status_code=201 if created else 200,
        )
        if created:
            resp.headers["set-cookie"] = cookie_header(session.id)
        return resp

    @router.delete("/api/session", status_code=204)
    async def drop_session(request: Request) -> Response:
        session = request_session(request)
        if session is not None:
            sessions.drop(session.id)
        resp = Response(status_code=204)
        resp.headers["set-cookie"] = clear_cookie_header()
        return resp

    # ------------------------------------------------------------------ providers
    @router.get("/api/providers")
    async def provider_status(request: Request) -> dict[str, object]:
        session = request_session(request)
        return {"session": session is not None, "providers": providers.status(session)}

    @router.post("/api/providers/{pid}/login")
    async def login(pid: str, request: Request) -> dict[str, str]:
        session = _require(request)
        _known(pid)
        limit("auth")
        if request.headers.get("host") != settings.public_origin.removeprefix("http://"):
            # The redirect URI is registered on the canonical origin: a session started on
            # another host name would not receive its cookie back with the callback.
            raise ApiError(400, "CANONICAL_ORIGIN_REQUIRED")
        try:
            url = await providers.login(session, pid)
        except ProviderError as exc:
            raise _api_error(exc) from exc
        return {"authorization_url": url}

    @router.get("/api/providers/{pid}/callback")
    async def callback(pid: str, request: Request) -> Response:
        _known(pid)
        session = request_session(request)
        raw = request.scope.get("query_string", b"")
        error: str | None = None
        pairs: list[tuple[str, str]] = []
        try:
            if len(raw) > MAX_CALLBACK_QUERY:
                raise ProviderError(400, "OAUTH_CALLBACK_INVALID")
            try:
                pairs = parse_qsl(raw.decode("ascii"), keep_blank_values=True, max_num_fields=8)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ProviderError(400, "OAUTH_CALLBACK_INVALID") from exc
            query = providers.check_callback_query(pid, pairs)
            if session is None:
                raise ProviderError(400, "OAUTH_STATE_INVALID")
            await providers.callback(session, pid, query)
        except ProviderError as exc:
            error = exc.code
        except Exception as exc:  # noqa: BLE001 - provider library failure: a fixed code, no text
            log.warning("oauth callback for %s failed (%s)", pid, type(exc).__name__)
            error = "OAUTH_FAILED"
        if error is not None:
            if session is not None:
                # Single use, whatever the outcome (an error or a malformed callback included).
                for value in {value for name, value in pairs if name == "state"}:
                    sessions.take_pending(session, pid, value)
            log.info("oauth callback for %s refused: %s", pid, error)
        resp = Response(status_code=303)
        resp.headers["location"] = callback_location(pid, error)
        if error is None and session is not None:
            # Session fixation: the ID was rotated when the flow completed.
            resp.headers["set-cookie"] = cookie_header(session.id)
        return resp

    @router.post("/api/providers/{pid}/pat", status_code=204)
    async def store_pat(pid: str, body: ProviderPatRequest, request: Request) -> Response:
        session = _require(request)
        _known(pid)
        limit("auth")
        try:
            await providers.pat(session, pid, body.token, body.organization)
        except ProviderError as exc:
            raise _api_error(exc) from exc
        return Response(status_code=204)

    @router.post("/api/providers/{pid}/disconnect")
    async def disconnect(pid: str, request: Request) -> dict[str, bool]:
        session = _require(request)
        _known(pid)
        try:
            return {"disconnected": providers.disconnect(session, pid)}
        except ProviderError as exc:
            raise _api_error(exc) from exc

    # ------------------------------------------------------------------ listings
    async def listing(request: Request, pid: str, method: str, *args: str) -> Any:
        limit("listings")
        try:
            return await providers.call(request_session(request), pid, method, *args)
        except ProviderError as exc:
            raise _api_error(exc) from exc

    @router.get("/api/providers/github/repositories")
    async def github_repositories(request: Request) -> dict[str, object]:
        repos, skipped = await listing(request, "github", "repositories")
        return {"repositories": repos, "skipped": skipped}

    @router.get("/api/providers/github/repositories/{owner}/{repo}/branches")
    async def github_branches(owner: str, repo: str, request: Request) -> dict[str, object]:
        names, skipped = await listing(request, "github", "branches", owner, repo)
        return {"branches": names, "skipped": skipped}

    @router.get("/api/providers/azure-devops/organizations")
    async def ado_organizations(request: Request) -> dict[str, object]:
        return {"organizations": await listing(request, "azure-devops", "organizations")}

    @router.get("/api/providers/azure-devops/organizations/{organization}/repositories")
    async def ado_repositories(organization: str, request: Request) -> dict[str, object]:
        repos, skipped = await listing(request, "azure-devops", "repositories", organization)
        return {"repositories": repos, "skipped": skipped}

    @router.get(
        "/api/providers/azure-devops/organizations/{organization}/projects/{project}"
        "/repositories/{repository}/branches"
    )
    async def ado_branches(
        organization: str, project: str, repository: str, request: Request
    ) -> dict[str, object]:
        names, skipped = await listing(
            request, "azure-devops", "branches", organization, project, repository
        )
        return {"branches": names, "skipped": skipped}

    # ------------------------------------------------------------------ local sources
    @router.get("/api/sources/local")
    async def local_sources() -> LocalSourceList:
        try:
            return await scanner.local_sources()
        except (ScannerError, InternalHttpError) as exc:
            raise ApiError(502, "SCANNER_UNAVAILABLE") from exc

    return router
