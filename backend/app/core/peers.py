"""Source restriction by network identity (ADR-027, T-25, ST-NET-11).

Every container drops ``NET_RAW``/``NET_ADMIN``, so none can forge its source address: the TCP
peer address identifies the calling container. Request headers (``Host``, ``Origin``,
``X-Forwarded-For``, ``X-DSP-Request``...) play no part here.

| Path | Allowed peer |
|---|---|
| ``/livez`` | loopback only (container health check) |
| ``/internal/sonar-gate`` | the frontend (nginx ``auth_request``) |
| ``/api/*`` | the frontend (the only way a browser reaches the backend) |
| anything else | nobody (404) |

The scanner and SonarQube share the ``core`` network with the backend and can open TCP
connections to it, but their requests are refused before routing.
"""

from __future__ import annotations

import json
import logging
from typing import Final

from app.core.asgi import ASGIApp, Receive, Scope, Send
from dsp_common.netid import PeerIdentity, is_loopback

log = logging.getLogger("dsp.backend.peers")

LIVEZ: Final = "/livez"
SONAR_GATE: Final = "/internal/sonar-gate"


async def refuse(send: Send, status: int, error: str) -> None:
    body = json.dumps({"error": error}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
                (b"x-content-type-options", b"nosniff"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class PeerGuardMiddleware:
    def __init__(self, app: ASGIApp, frontend: PeerIdentity) -> None:
        self.app = app
        self.frontend = frontend

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        client = scope.get("client")
        peer = client[0] if client else None
        if path == LIVEZ:
            allowed = is_loopback(peer)
        elif path == SONAR_GATE or path.startswith("/api/"):
            allowed = await self.frontend.matches(peer)
        else:
            await refuse(send, 404, "not_found")
            return
        if not allowed:
            log.warning("refused %s from a peer that is not allowed for this path", path[:64])
            await refuse(send, 403, "peer_not_allowed")
            return
        await self.app(scope, receive, send)
