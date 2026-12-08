"""Request guards per route class (ADR-024).

Pure ASGI middleware, so it runs before routing and before any body is read.

Phase 04: every state-changing request also needs a live session (``dsp_session`` cookie,
``SameSite=Lax``), except ``POST /api/session``, which creates it (still under the custom
header and ``Origin`` checks). The session is handed to the route in ``scope["state"]``.
"""

from __future__ import annotations

import json
import re
from typing import Final

from app.core.asgi import ASGIApp, Message, Receive, Scope, Send
from app.sessions.store import SessionStore, session_id_from_cookie

WRITE_METHODS: Final = frozenset({"POST", "PUT", "PATCH", "DELETE"})
CUSTOM_HEADER: Final = b"x-dsp-request"
UPLOAD_PATH: Final = "/api/uploads"
SESSION_PATH: Final = "/api/session"
STATE_KEY: Final = "dsp_session"
OAUTH_CALLBACK: Final = re.compile(r"^/api/providers/(github|azure-devops)/callback$")
READ_FETCH_SITES: Final = frozenset({"same-origin", "none"})

# API responses are data, never documents: nothing may render, frame or embed them.
SECURITY_HEADERS: Final[tuple[tuple[bytes, bytes], ...]] = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; sandbox"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
)
# Protected by network identity only (core/peers.py); browsers cannot reach them.
UNGUARDED_PATHS: Final = frozenset({"/livez", "/internal/sonar-gate"})


def _media_type(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def evaluate(
    method: str,
    path: str,
    headers: dict[str, str],
    allowed_hosts: frozenset[str],
    allowed_origins: frozenset[str],
) -> tuple[int, str] | None:
    """Return ``(status, reason)`` when the request must be refused, else ``None``.

    ``headers`` keys are lower-case. Pure function, unit-tested in isolation.
    """
    if headers.get("host", "") not in allowed_hosts:
        return 400, "host_not_allowed"

    fetch_site = headers.get("sec-fetch-site")
    method = method.upper()

    if method in WRITE_METHODS:
        if headers.get("x-dsp-request") != "1":
            return 403, "missing_custom_header"
        if headers.get("origin") not in allowed_origins:
            return 403, "origin_not_allowed"
        if fetch_site is not None and fetch_site != "same-origin":
            return 403, "cross_site"
        media = _media_type(headers.get("content-type", ""))
        if path == UPLOAD_PATH and method == "POST":
            if media != "multipart/form-data":
                return 415, "upload_requires_multipart"
        elif media != "application/json":
            return 415, "json_required"
        return None

    if OAUTH_CALLBACK.match(path):
        # Top-level navigation from the identity provider: protected by state + PKCE.
        return None
    if fetch_site is not None and fetch_site not in READ_FETCH_SITES:
        return 403, "cross_site"
    return None


class RequestGuardMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        allowed_hosts: frozenset[str],
        allowed_origins: frozenset[str],
        sessions: SessionStore | None = None,
    ) -> None:
        self.app = app
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins
        self.sessions = sessions

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in UNGUARDED_PATHS:
            await self.app(scope, receive, send)
            return

        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            # A duplicated security header is treated as invalid by keeping a sentinel value.
            headers[name] = "\x00dup" if name in headers else raw_value.decode("latin-1")

        refusal = evaluate(
            scope["method"], scope["path"], headers, self.allowed_hosts, self.allowed_origins
        )
        if refusal is None and self.sessions is not None:
            session = self.sessions.get(session_id_from_cookie(headers.get("cookie")))
            scope.setdefault("state", {})[STATE_KEY] = session
            write = scope["method"].upper() in WRITE_METHODS
            if write and session is None and scope["path"] != SESSION_PATH:
                refusal = (403, "session_required")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", []))
                names = {name.lower() for name, _ in existing}
                existing.extend(h for h in SECURITY_HEADERS if h[0] not in names)
                message["headers"] = existing
            await send(message)

        if refusal is None:
            await self.app(scope, receive, send_with_headers)
            return

        status, reason = refusal
        body = json.dumps({"error": reason}).encode()
        await send_with_headers(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
