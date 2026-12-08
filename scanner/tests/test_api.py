"""Worker API guard and endpoints (ADR-027, ST-NET-11 at unit level, ST-ISO-SECRET)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from dsp_common.netid import PeerIdentity
from engine.adapters.registry import AdapterRegistry
from engine.jobs import JobManager
from engine.uploads import UploadStore
from engine.worker_api import app as app_module
from engine.worker_api.app import create_app
from tests.conftest import BACKEND_IP, SECRET

AUTH = {"Authorization": f"Bearer {SECRET}"}
JOB = "0a" * 16


async def resolver(name: str) -> frozenset[str]:
    return frozenset({BACKEND_IP}) if name == "backend" else frozenset()


def build(manager: JobManager, uploads: UploadStore, registry: AdapterRegistry) -> Any:
    from tests.conftest import VERIFIER

    return create_app(
        manager,
        uploads,
        PeerIdentity(["backend"], resolver=resolver),
        VERIFIER,
        registry.describe(),
        max_body=4096,
    )


@pytest.fixture
async def app(
    manager: JobManager, uploads: UploadStore, registry: AdapterRegistry
) -> AsyncIterator[Any]:
    yield build(manager, uploads, registry)
    await manager.purge_all()


def client(app: Any, peer: str = BACKEND_IP) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 40000))
    return httpx.AsyncClient(transport=transport, base_url="http://scanner:8080")


@pytest.mark.anyio
@pytest.mark.parametrize("peer", ["127.0.0.1", "::1"])
async def test_livez_loopback_only(app: Any, peer: str) -> None:
    async with client(app, peer) as c:
        resp = await c.get("/livez")
    assert resp.status_code == 204
    assert resp.content == b""


@pytest.mark.anyio
async def test_livez_refused_from_network(app: Any) -> None:
    async with client(app) as c:
        assert (await c.get("/livez")).status_code == 404
    async with client(app, "127.0.0.1") as c:
        assert (await c.post("/livez")).status_code == 404


@pytest.mark.anyio
@pytest.mark.parametrize("peer", ["127.0.0.1", "10.20.0.9", "172.30.0.2", "::1"])
async def test_non_backend_peers_are_refused_even_with_the_secret(app: Any, peer: str) -> None:
    # A tool process inside the scanner connects from loopback or the scanner's address. Even
    # holding the secret, or forging headers, it is refused before authentication.
    forged = {**AUTH, "Host": "backend", "X-Forwarded-For": BACKEND_IP, "X-Real-IP": BACKEND_IP,
              "Origin": "http://127.0.0.1:3000", "X-DSP-Request": "1"}  # fmt: skip
    async with client(app, peer) as c:
        for method, path in [("GET", "/health"), ("POST", "/purge-all"), ("GET", "/adapters")]:
            resp = await c.request(method, path, headers=forged)
            assert resp.status_code == 403, (peer, path)
            assert resp.json() == {"error": "PEER_NOT_ALLOWED"}


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer nope"}, {"Authorization": SECRET},
     {"Authorization": f"Bearer {'w' * 63}"}],
)  # fmt: skip
async def test_backend_peer_needs_the_bearer(app: Any, headers: dict[str, str]) -> None:
    async with client(app) as c:
        resp = await c.get("/health", headers=headers)
    assert resp.status_code == 401


@pytest.mark.anyio
async def test_health_and_adapters(app: Any, manager: JobManager) -> None:
    async with client(app) as c:
        health = (await c.get("/health", headers=AUTH)).json()
        adapters = (await c.get("/adapters", headers=AUTH)).json()
        assert (await c.get("/openapi.json", headers=AUTH)).status_code == 404
        assert (await c.get("/docs", headers=AUTH)).status_code == 404
    assert health["instance_id"] == manager.instance_id
    assert health["active_job"] is None
    assert health["test_mode"] is True
    assert [a["id"] for a in adapters] == ["fake-alpha", "fake-beta", "fake-gamma"]


@pytest.mark.anyio
async def test_body_limits(app: Any) -> None:
    async with client(app) as c:
        big = await c.post("/jobs", headers=AUTH, content=b"{" + b" " * 5000 + b"}")
        assert big.status_code == 413

        async def stream() -> AsyncIterator[bytes]:
            yield b"{}"

        chunked = await c.post("/jobs", headers=AUTH, content=stream())
        assert chunked.status_code == 411


@pytest.mark.anyio
async def test_validation_errors_do_not_echo_content(app: Any) -> None:
    body = {"job_id": JOB, "source": {"kind": "synthetic", "files": [
        {"path": "a.py", "content": "SENSITIVE-SOURCE-TEXT", "repeat": 0}]},
        "tools": [{"id": "fake-alpha"}]}  # fmt: skip
    async with client(app) as c:
        resp = await c.post("/jobs", headers=AUTH, json=body)
    assert resp.status_code == 422
    assert "SENSITIVE-SOURCE-TEXT" not in resp.text
    assert resp.json()["error"] == "INVALID_REQUEST"


@pytest.mark.anyio
async def test_job_flow_over_http(app: Any) -> None:
    body = {
        "job_id": JOB,
        "source": {"kind": "synthetic", "files": [{"path": "a.py", "content": "DSP-FAKE-FINDING"}]},
        "tools": [{"id": "fake-alpha"}, {"id": "fake-gamma", "scenario": "fail"}],
    }
    async with client(app) as c:
        created = await c.post("/jobs", headers=AUTH, json=body)
        assert created.status_code == 202
        busy = await c.post("/jobs", headers=AUTH, json={**body, "job_id": "0b" * 16})
        assert busy.status_code == 409
        assert busy.json()["error"] == "SCANNER_BUSY"
        async with asyncio.timeout(20):
            while (await c.get(f"/jobs/{JOB}", headers=AUTH)).json()["phase"] != "ACQUIRED":
                await asyncio.sleep(0.05)
        early = await c.get(f"/jobs/{JOB}/results", headers=AUTH)
        assert early.status_code == 409
        assert (await c.post(f"/jobs/{JOB}/scan", headers=AUTH)).status_code == 202
        async with asyncio.timeout(20):
            while (await c.get(f"/jobs/{JOB}", headers=AUTH)).json()["phase"] != "DONE":
                await asyncio.sleep(0.05)
        results = (await c.get(f"/jobs/{JOB}/results", headers=AUTH)).json()
        assert [t["status"] for t in results["tools"]] == ["SUCCEEDED", "FAILED"]
        assert len(results["findings"]) == 1
        assert (await c.post(f"/jobs/{JOB}/cancel", headers=AUTH)).json()["phase"] == "DONE"
        assert (await c.post(f"/jobs/{JOB}/purge", headers=AUTH)).status_code == 204
        assert (await c.get(f"/jobs/{JOB}", headers=AUTH)).status_code == 404
        assert (await c.post("/purge-all", headers=AUTH)).json() == {"purged": 0}


@pytest.mark.anyio
async def test_uploads_over_http(app: Any, uploads: UploadStore) -> None:
    upload_id = "0c" * 16
    async with client(app) as c:
        ok = await c.put(f"/uploads/{upload_id}", headers=AUTH, content=b"PK" * 10)
        assert ok.status_code == 201
        assert ok.json() == {"upload_id": upload_id, "bytes": 20}
        again = await c.put(f"/uploads/{upload_id}", headers=AUTH, content=b"x")
        assert again.status_code == 409
        too_big = await c.put(
            f"/uploads/{'0d' * 16}", headers=AUTH, content=b"x" * (uploads.max_bytes + 1)
        )
        assert too_big.status_code == 413
        assert too_big.json()["error"] == "UPLOAD_TOO_LARGE"
        assert (await c.delete(f"/uploads/{upload_id}", headers=AUTH)).status_code == 204
    assert not uploads.exists(upload_id)


@pytest.mark.anyio
async def test_lifespan_sweeps_and_purges(
    manager: JobManager, uploads: UploadStore, registry: AdapterRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    stale = manager.workspaces.root / ("0e" * 16)
    stale.mkdir()
    monkeypatch.setattr(app_module, "MAINTENANCE_INTERVAL", 0.01)
    app = build(manager, uploads, registry)
    messages: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    await messages.put({"type": "lifespan.startup"})
    sent: list[str] = []

    async def receive() -> dict[str, Any]:
        return await messages.get()

    async def send(message: dict[str, Any]) -> None:
        sent.append(message["type"])

    task = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
    async with asyncio.timeout(5):
        while "lifespan.startup.complete" not in sent:
            await asyncio.sleep(0.01)
    assert not stale.exists(), "startup sweep must remove leftovers of a previous run"
    await asyncio.sleep(0.05)  # let the maintenance loop run a few passes
    await messages.put({"type": "lifespan.shutdown"})
    await asyncio.wait_for(task, 5)
    assert "lifespan.shutdown.complete" in sent
    assert manager.health().active_job is None


@pytest.mark.anyio
async def test_unconfirmed_purge_answers_500(
    app: Any, manager: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine import workspace as workspace_module

    manager.workspaces.create(JOB)
    monkeypatch.setattr(workspace_module.shutil, "rmtree", lambda *_a, **_k: None)
    async with client(app) as c:
        resp = await c.post(f"/jobs/{JOB}/purge", headers=AUTH)
        assert resp.status_code == 500
        assert resp.json()["error"] == "WORKSPACE_WIPE_FAILED"
        health = (await c.get("/health", headers=AUTH)).json()
        assert health["residual_workspaces"] == 1
        assert health["sandbox_abi"] >= 3
