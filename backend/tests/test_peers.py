"""Peer guard unit checks (ADR-027) beyond the HTTP-level tests in test_api.py."""

from __future__ import annotations

from typing import Any

import pytest

from app.core.peers import PeerGuardMiddleware
from dsp_common.netid import PeerIdentity


async def resolver(name: str) -> frozenset[str]:
    return frozenset({"10.30.0.2"}) if name == "frontend" else frozenset()


async def call(path: str, client: Any, scope_type: str = "http") -> int:
    reached: list[bool] = []
    sent: list[dict[str, Any]] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        reached.append(True)

    async def receive() -> dict[str, Any]:
        return {"type": "http.request"}

    async def send(message: Any) -> None:
        sent.append(message)

    guard = PeerGuardMiddleware(app, PeerIdentity(["frontend"], resolver=resolver))
    await guard({"type": scope_type, "path": path, "client": client}, receive, send)
    if reached:
        return 0
    return int(sent[0]["status"])


@pytest.mark.anyio
async def test_paths_and_peers() -> None:
    assert await call("/api/x", ("10.30.0.2", 1)) == 0
    assert await call("/api/x", ("10.30.0.3", 1)) == 403
    assert await call("/api/x", None) == 403
    assert await call("/livez", ("127.0.0.1", 1)) == 0
    assert await call("/livez", ("10.30.0.2", 1)) == 403
    assert await call("/internal/sonar-gate", ("10.30.0.2", 1)) == 0
    assert await call("/docs", ("10.30.0.2", 1)) == 404
    assert await call("/x", None, scope_type="lifespan") == 0
