"""HTTP surface: peer guard (ST-NET-11), ADR-024 guards (ST-WEB-01..05), routes, uploads."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from app.analyses.manager import AnalysisManager
from app.core.ratelimit import RateLimiter
from app.main import Components, create_app, default_limiter
from dsp_common.netid import PeerIdentity
from tests.conftest import (
    FRONTEND_IP,
    SCANNER_IP,
    FakeClock,
    FakeScanner,
    FakeSonarCleaner,
    settings,
)

HOST = "127.0.0.1:3000"
WRITE = {
    "Host": HOST,
    "Origin": "http://127.0.0.1:3000",
    "X-DSP-Request": "1",
    "Sec-Fetch-Site": "same-origin",
}
BODY = {"source": {"kind": "synthetic", "files": [{"path": "a.py", "content": "x"}]}}


async def frontend_only(name: str) -> frozenset[str]:
    return frozenset({FRONTEND_IP}) if name == "frontend" else frozenset()


class OpenGate:
    open = True

    def is_open(self) -> bool:
        return self.open

    def snapshot(self) -> dict[str, object]:
        return {"state": "ready" if self.open else "failed", "open": self.open}


@pytest.fixture
async def stack(scanner: FakeScanner, clock: FakeClock) -> AsyncIterator[dict[str, Any]]:
    cfg = settings(upload_max_bytes=1024)
    manager = AnalysisManager(cfg, scanner, None, clock)  # type: ignore[arg-type]
    await manager.reconcile()
    gate = OpenGate()
    components = Components(
        manager=manager,
        gate=gate,  # type: ignore[arg-type]
        gateway=None,
        frontend=PeerIdentity(["frontend"], resolver=frontend_only),
        limiter=default_limiter(),
        run_background=False,
    )
    app = create_app(cfg, components)
    sid = components.sessions.create().id
    yield {"app": app, "manager": manager, "gate": gate, "components": components, "sid": sid}
    await manager.shutdown()


def client(stack: dict[str, Any], peer: str = FRONTEND_IP) -> httpx.AsyncClient:
    """A client holding the stack's session cookie (Phase 04: every write needs a session)."""
    transport = httpx.ASGITransport(app=stack["app"], client=(peer, 50000))
    cookies = {"dsp_session": stack["sid"]} if "sid" in stack else None
    return httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000", cookies=cookies)


@pytest.mark.anyio
@pytest.mark.parametrize("peer", [SCANNER_IP, "10.50.0.4", "127.0.0.1", "::1"])
async def test_api_refused_to_non_frontend_peers(stack: dict[str, Any], peer: str) -> None:
    # ST-NET-11: forged Host, Origin, Sec-Fetch-Site and X-DSP-Request change nothing.
    forged = {**WRITE, "X-Forwarded-For": FRONTEND_IP, "X-Real-IP": FRONTEND_IP,
              "Content-Type": "application/json"}  # fmt: skip
    async with client(stack, peer) as c:
        targets = [("GET", "/api/health"), ("POST", "/api/analyses"), ("GET", "/api/analyses"),
                   ("GET", "/internal/sonar-gate")]  # fmt: skip
        for method, path in targets:
            resp = await c.request(method, path, headers=forged, json=BODY)
            assert resp.status_code == 403, (peer, path)
            assert resp.json() == {"error": "peer_not_allowed"}
    assert stack["manager"].analyses == {}


@pytest.mark.anyio
async def test_livez_is_loopback_only(stack: dict[str, Any]) -> None:
    async with client(stack, "127.0.0.1") as c:
        data = (await c.get("/livez")).json()
    assert data["ready"] is True
    assert data["sonar"]["open"] is True
    async with client(stack) as c:
        assert (await c.get("/livez", headers={"Host": HOST})).status_code == 403


@pytest.mark.anyio
async def test_unknown_paths_are_404(stack: dict[str, Any]) -> None:
    async with client(stack) as c:
        assert (await c.get("/", headers={"Host": HOST})).status_code == 404
        assert (await c.get("/internal/other", headers={"Host": HOST})).status_code == 404


@pytest.mark.anyio
async def test_sonar_gate_endpoint(stack: dict[str, Any]) -> None:
    async with client(stack) as c:
        # nginx subrequests carry no browser headers: the gate needs no Host allowlist match.
        assert (await c.get("/internal/sonar-gate")).status_code == 204
        stack["gate"].open = False
        assert (await c.get("/internal/sonar-gate")).status_code == 403


@pytest.mark.anyio
async def test_host_allowlist_and_security_headers(stack: dict[str, Any]) -> None:
    async with client(stack) as c:
        assert (await c.get("/api/health", headers={"Host": "evil.example"})).status_code == 400
        resp = await c.get("/api/health", headers={"Host": HOST})
    assert resp.status_code == 200
    for name, value in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "same-origin"),
    ]:
        assert resp.headers[name] == value
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert "access-control-allow-origin" not in resp.headers


@pytest.mark.anyio
async def test_config_follows_the_public_port(scanner: FakeScanner, clock: FakeClock) -> None:
    cfg = settings(public_port=3100)
    manager = AnalysisManager(cfg, scanner, None, clock)  # type: ignore[arg-type]
    components = Components(manager, None, None, PeerIdentity(["frontend"], resolver=frontend_only),
                            RateLimiter(), run_background=False)  # fmt: skip
    app = create_app(cfg, components)
    transport = httpx.ASGITransport(app=app, client=(FRONTEND_IP, 1))
    async with httpx.AsyncClient(transport=transport, base_url="http://x") as c:
        assert (await c.get("/api/config", headers={"Host": HOST})).status_code == 400
        data = (await c.get("/api/config", headers={"Host": "localhost:3100"})).json()
        gate = await c.get("/internal/sonar-gate")
    assert data["public_origin"] == "http://127.0.0.1:3100"
    assert data["sonarqube_url"] == "http://sonar.localhost:3100/sonarqube/"
    assert "sonarqube_path" not in data
    assert data["oauth_redirect_uris"]["github"] == (
        "http://127.0.0.1:3100/api/providers/github/callback"
    )
    assert gate.status_code == 403, "no gate object: closed"


@pytest.mark.anyio
async def test_analysis_flow_over_http(stack: dict[str, Any]) -> None:
    async with client(stack) as c:
        created = await c.post("/api/analyses", headers=WRITE, json=BODY)
        assert created.status_code == 202, created.text
        analysis_id = created.json()["id"]
        async with asyncio.timeout(10):
            while True:
                view = (await c.get(f"/api/analyses/{analysis_id}", headers={"Host": HOST})).json()
                if view["state"] == "COMPLETED":
                    break
                await asyncio.sleep(0.02)
        assert view["retention_seconds_left"] == 3600
        listing = (await c.get("/api/analyses", headers={"Host": HOST})).json()
        assert [a["id"] for a in listing] == [analysis_id]
        results = await c.get(f"/api/analyses/{analysis_id}/results", headers={"Host": HOST})
        assert results.json()["state"] == "COMPLETED"
        scanners = (await c.get("/api/scanners", headers={"Host": HOST})).json()
        assert [s["id"] for s in scanners] == ["fake-alpha", "fake-beta"]
        status = (await c.get("/api/status", headers={"Host": HOST})).json()
        assert status["active_analysis"] is None
        cancel = await c.post(f"/api/analyses/{analysis_id}/cancel", headers=WRITE, json={})
        assert cancel.json()["state"] == "COMPLETED"
        discard = await c.post(f"/api/analyses/{analysis_id}/discard", headers=WRITE, json={})
        assert discard.status_code == 204
        gone = await c.get(f"/api/analyses/{analysis_id}", headers={"Host": HOST})
        assert gone.status_code == 404


@pytest.mark.anyio
async def test_sonarqube_origin_never_reaches_the_api(stack: dict[str, Any]) -> None:  # ADR-028
    async with client(stack) as c:
        host = await c.get("/api/config", headers={"Host": "sonar.localhost:3000"})
        assert host.status_code == 400
        origin = await c.post(
            "/api/analyses", headers={**WRITE, "Origin": "http://sonar.localhost:3000"}, json=BODY
        )
        assert origin.status_code == 403


@pytest.mark.anyio
async def test_unconfirmed_discard_is_202_then_410(
    scanner: FakeScanner, clock: FakeClock
) -> None:  # review 3.1
    cfg = settings()
    sonar = FakeSonarCleaner(down=True)
    manager = AnalysisManager(cfg, scanner, None, clock, sonar)  # type: ignore[arg-type]
    await manager.reconcile()
    components = Components(manager, OpenGate(), None,  # type: ignore[arg-type]
                            PeerIdentity(["frontend"], resolver=frontend_only),
                            default_limiter(), run_background=False)  # fmt: skip
    app = create_app(cfg, components)
    stack = {"app": app, "sid": components.sessions.create().id}
    try:
        async with client(stack) as c:
            created = await c.post("/api/analyses", headers=WRITE, json=BODY)
            analysis_id = created.json()["id"]
            async with asyncio.timeout(10):
                while (await c.get(f"/api/analyses/{analysis_id}", headers={"Host": HOST})).json()[
                    "state"
                ] != "COMPLETED":
                    await asyncio.sleep(0.02)
            discard = await c.post(f"/api/analyses/{analysis_id}/discard", headers=WRITE, json={})
            assert discard.status_code == 202
            assert discard.json() == {"cleanup": "PENDING", "pending": ["sonarqube"]}
            gone = await c.get(f"/api/analyses/{analysis_id}", headers={"Host": HOST})
            assert gone.status_code == 410
            assert gone.json()["error"] == "ANALYSIS_DISCARDED"
            status = (await c.get("/api/status", headers={"Host": HOST})).json()
            assert status["cleanup"]["pending"] == 1
            sonar.down = False
            await sonar.retry()
            assert sonar.removed == [analysis_id]
            status = (await c.get("/api/status", headers={"Host": HOST})).json()
            assert status["cleanup"]["pending"] == 0
    finally:
        await manager.shutdown()


@pytest.mark.anyio
async def test_write_guards(stack: dict[str, Any]) -> None:  # ST-WEB-02/03
    async with client(stack) as c:
        no_header = {k: v for k, v in WRITE.items() if k != "X-DSP-Request"}
        assert (await c.post("/api/analyses", headers=no_header, json=BODY)).status_code == 403
        cross = {**WRITE, "Origin": "http://evil.example"}
        assert (await c.post("/api/analyses", headers=cross, json=BODY)).status_code == 403
        text = await c.post("/api/analyses", headers={**WRITE, "Content-Type": "text/plain"},
                            content=b"{}")  # fmt: skip
        assert text.status_code == 415
    assert stack["manager"].analyses == {}


@pytest.mark.anyio
async def test_conflicts_and_validation(stack: dict[str, Any], scanner: FakeScanner) -> None:
    scanner.hold_acquiring = asyncio.Event()
    async with client(stack) as c:
        assert (await c.post("/api/analyses", headers=WRITE, json=BODY)).status_code == 202
        busy = await c.post("/api/analyses", headers=WRITE, json=BODY)
        assert busy.status_code == 409
        assert busy.json()["error"] == "ANALYSIS_ACTIVE"
        bad = {"source": {"kind": "synthetic", "files": [{"path": "a", "content": "SECRET-TEXT",
                                                          "repeat": 0}]}}  # fmt: skip
        invalid = await c.post("/api/analyses", headers=WRITE, json=bad)
        assert invalid.status_code == 422
        assert "SECRET-TEXT" not in invalid.text
        assert (await c.get("/api/analyses/" + "f" * 32, headers={"Host": HOST})).status_code == 404
    scanner.hold_acquiring.set()


@pytest.mark.anyio
async def test_rate_limit(stack: dict[str, Any], scanner: FakeScanner) -> None:
    scanner.hold_acquiring = asyncio.Event()
    async with client(stack) as c:
        codes = [
            (await c.post("/api/analyses", headers=WRITE, json=BODY)).status_code for _ in range(8)
        ]
    assert codes[0] == 202
    assert 429 in codes
    scanner.hold_acquiring.set()


def multipart(payload: bytes, name: str = "file", boundary: str = "XyZ") -> bytes:
    return (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; '
            f'filename="../../evil.zip"\r\nContent-Type: application/zip\r\n\r\n'
        ).encode()
        + payload
        + f"\r\n--{boundary}--\r\n".encode()
    )


@pytest.mark.anyio
async def test_uploads(stack: dict[str, Any], scanner: FakeScanner) -> None:  # ST-WEB-04/05
    upload_headers = {**WRITE, "Content-Type": "multipart/form-data; boundary=XyZ"}
    async with client(stack) as c:
        ok = await c.post("/api/uploads", headers=upload_headers, content=multipart(b"x" * 1024))
        assert ok.status_code == 201, ok.text
        upload_id = ok.json()["upload_id"]
        assert ok.json()["bytes"] == 1024
        assert scanner.uploads[upload_id] == b"x" * 1024
        assert upload_id in stack["manager"].uploads
        over = await c.post("/api/uploads", headers=upload_headers, content=multipart(b"x" * 1025))
        assert over.status_code == 413
        assert over.json()["error"] == "UPLOAD_TOO_LARGE"
        cross = {**upload_headers}
        del cross["X-DSP-Request"]
        assert (await c.post("/api/uploads", headers=cross,
                             content=multipart(b"x"))).status_code == 403  # fmt: skip
        json_upload = await c.post("/api/uploads", headers=WRITE, json={})
        assert json_upload.status_code == 415
        wrong_field = await c.post("/api/uploads", headers=upload_headers,
                                   content=multipart(b"x", name="other"))  # fmt: skip
        assert wrong_field.json()["error"] == "MULTIPART_FILE_FIELD_REQUIRED"
        created = await c.post(
            "/api/analyses", headers=WRITE,
            json={"source": {"kind": "upload", "upload_id": upload_id}},
        )  # fmt: skip
        assert created.status_code == 202
    assert len(scanner.deleted_uploads) == 2


@pytest.mark.anyio
async def test_upload_scanner_errors(stack: dict[str, Any], scanner: FakeScanner) -> None:
    headers = {**WRITE, "Content-Type": "multipart/form-data; boundary=XyZ"}
    scanner.upload_status = 413
    async with client(stack) as c:
        resp = await c.post("/api/uploads", headers=headers, content=multipart(b"x"))
    assert resp.status_code == 413
    scanner.upload_status = 409
    async with client(stack) as c:
        resp = await c.post("/api/uploads", headers=headers, content=multipart(b"x"))
    assert resp.status_code == 502
