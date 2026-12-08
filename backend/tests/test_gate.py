"""SonarQube gate (correction 1.1): closed by default, opens only after a verified pass, closes
on restart, failure, re-creation and staleness. Also the dsp-* sweep."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.sonar import admin
from app.sonar.bootstrap import BootstrapError, Response, SonarClient
from app.sonar.gate import SonarGate
from tests.test_sonar_bootstrap import NEW, FakeSonar


@dataclass
class Instance(FakeSonar):
    status: str = "UP"
    server_id: str = "id-1"
    projects: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)
    broken: bool = False
    delete_status: int | None = None  # forced status of api/projects/delete
    lying_delete: bool = False  # 204 without deleting
    paths: list[str] = field(default_factory=list)

    def handle(
        self, method: str, path: str, auth: tuple[str, str] | None, params: dict[str, str] | None
    ) -> Response:
        if self.broken:
            raise OSError("connection refused")
        self.paths.append(path)
        params = params or {}
        if path == "api/system/status":
            return Response(200, json.dumps({"status": self.status, "id": self.server_id}).encode())
        is_admin = auth == ("admin", self.password)
        if path == "api/projects/search" and is_admin:
            body = {"components": [{"key": k} for k in self.projects]}
            return Response(200, json.dumps(body).encode())
        if path == "api/projects/delete" and is_admin:
            if self.delete_status is not None:
                return Response(self.delete_status, b"")
            if params["project"] not in self.projects:
                return Response(404, b"")
            if not self.lying_delete:
                self.projects.remove(params["project"])
            return Response(204, b"")
        if path == "api/projects/create" and is_admin:
            assert params["visibility"] == "public"
            self.projects.append(params["project"])
            return Response(200, b"{}")
        if path == "api/user_tokens/generate" and is_admin:
            assert params["type"] == "PROJECT_ANALYSIS_TOKEN"
            self.tokens.append(params["name"])
            return Response(200, b'{"token": "synthetic"}')
        if path == "api/user_tokens/search" and is_admin:
            body = {"userTokens": [{"name": n} for n in self.tokens]}
            return Response(200, json.dumps(body).encode())
        if path == "api/user_tokens/revoke" and is_admin:
            if params["name"] not in self.tokens:
                return Response(404, b"")
            self.tokens.remove(params["name"])
            return Response(204, b"")
        return super().handle(method, path, auth, params)


class Mono:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def sonar(monkeypatch: pytest.MonkeyPatch) -> Instance:
    instance = Instance()

    def request(
        self: SonarClient, method: str, path: str, *, auth: Any = None, params: Any = None
    ) -> Response:
        return instance.handle(method, path, auth, params)

    monkeypatch.setattr(SonarClient, "request", request)
    return instance


def gate(mono: Mono) -> SonarGate:
    return SonarGate(SonarClient("http://sonarqube:9000/sonarqube"), NEW, reverify_seconds=300,
                     poll_seconds=5, monotonic=mono)  # fmt: skip


@pytest.mark.anyio
async def test_closed_until_bootstrapped_then_open(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    assert not g.is_open(), "closed by default"
    sonar.status = "STARTING"
    await g.tick()
    assert g.state == "unavailable" and not g.is_open()
    assert sonar.password == "admin", "nothing touched before UP"
    sonar.status = "UP"
    sonar.projects = ["dsp-old", "other-project"]
    sonar.tokens = ["dsp-old", "personal"]
    await g.tick()
    assert g.state == "ready" and g.is_open()
    assert sonar.password == NEW
    assert sonar.projects == ["other-project"] and sonar.tokens == ["personal"], "startup sweep"
    assert g.snapshot() == {"state": "ready", "open": True, "failures": 0,
                            "cleanup_pending": 0, "cleanup_failed": 0}  # fmt: skip


@pytest.mark.anyio
async def test_restart_closes_and_reverifies(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    assert g.is_open()
    sonar.status = "STARTING"
    await g.tick()
    assert not g.is_open()
    # The instance came back with a fresh database (default password again, new server id).
    sonar.status, sonar.server_id, sonar.password = "UP", "id-2", "admin"
    await g.tick()
    assert g.is_open()
    assert sonar.password == NEW


@pytest.mark.anyio
async def test_new_server_id_while_ready_forces_a_pass(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    sonar.server_id = "id-9"
    sonar.password = "someone-else"
    await g.tick()
    assert g.state == "failed" and not g.is_open()


@pytest.mark.anyio
async def test_failed_verification_keeps_it_closed_with_backoff(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    sonar.env_settings["sonar.telemetry.enable"] = "true"
    await g.tick()
    assert g.state == "failed" and not g.is_open()
    assert g.failures == 1
    calls = len(sonar.calls)
    mono.t += 1
    await g.tick()
    assert len(sonar.calls) == calls, "no retry before the backoff elapsed"
    sonar.env_settings["sonar.telemetry.enable"] = "false"
    mono.t += 10
    await g.tick()
    assert g.is_open()


@pytest.mark.anyio
async def test_periodic_reverification(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    sonar.settings["sonar.forceAuthentication"] = "true"
    mono.t += 4
    await g.tick()
    assert g.is_open(), "not due yet"
    # Someone changes a setting behind the platform's back: the next pass repairs it.
    mono.t += 301
    await g.tick()
    assert g.is_open()
    assert sonar.settings["sonar.forceAuthentication"] == "false"


@pytest.mark.anyio
async def test_stale_poll_closes_the_gate(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    mono.t += 16
    assert not g.is_open(), "no successful poll for 3 intervals"
    sonar.broken = True
    await g.tick()
    assert g.state == "unavailable"


A = "a" * 32
B = "b" * 32


@pytest.mark.anyio
async def test_cleanup_is_confirmed_and_idempotent(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    await g.create_probe(A)
    assert sonar.projects == ["dsp-" + A] and sonar.tokens == ["dsp-" + A]
    assert await g.cleanup_analysis(A) is True
    assert sonar.projects == [] and sonar.tokens == []
    assert g.pending == {} and g.is_open()
    assert await g.cleanup_analysis(A) is True  # idempotent (404s, confirmed absent)


@pytest.mark.anyio
async def test_cleanup_while_unavailable_stays_pending_and_reconciles(sonar: Instance) -> None:
    mono = Mono()
    live: set[str] = {B}
    g = SonarGate(SonarClient("http://sonarqube:9000/sonarqube"), NEW, poll_seconds=5,
                  monotonic=mono, keep=lambda: live)  # fmt: skip
    with pytest.raises(BootstrapError):
        await g.create_probe(A)
    await g.tick()
    await g.create_probe(A)
    await g.create_probe(B)
    sonar.status = "STARTING"  # SonarQube restarts / becomes unavailable
    await g.tick()
    assert await g.cleanup_analysis(A) is False
    assert g.is_pending(A) and not g.is_open()
    assert "dsp-" + A in sonar.projects, "nothing could be deleted while unavailable"
    sonar.status = "UP"
    mono.t += 5
    await g.tick()
    # Re-verified, swept (B is live and kept) and the registry confirmed: then open.
    assert sonar.projects == ["dsp-" + B] and sonar.tokens == ["dsp-" + B]
    assert g.pending == {} and g.is_open()


@pytest.mark.anyio
async def test_gate_stays_closed_while_a_cleanup_is_pending(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    await g.create_probe(A)
    sonar.delete_status = 500
    assert await g.cleanup_analysis(A) is False
    assert not g.is_open(), "a discarded project must not be browsable while it still exists"
    assert g.snapshot()["cleanup_pending"] == 1
    # Backoff: no retry before 2 s.
    seen = len(sonar.paths)
    mono.t += 1
    await g.tick()
    assert "api/projects/delete" not in sonar.paths[seen:]
    # Repeated failures: reported as failed, still retried, gate still closed.
    for _ in range(12):
        mono.t += 61
        await g.tick()
    assert g.has_failed(A) and g.snapshot()["cleanup_failed"] == 1 and not g.is_open()
    sonar.delete_status = None
    mono.t += 61
    await g.tick()
    assert g.pending == {} and g.is_open()
    assert sonar.projects == []


@pytest.mark.anyio
async def test_unconfirmed_delete_is_not_success(sonar: Instance) -> None:
    mono = Mono()
    g = gate(mono)
    await g.tick()
    await g.create_probe(A)
    sonar.lying_delete = True  # 204, but the project is still listed
    assert await g.cleanup_analysis(A) is False
    assert g.is_pending(A)
    sonar.lying_delete = False
    mono.t += 3
    await g.tick()
    assert not g.is_pending(A)


@pytest.mark.anyio
async def test_backend_restart_sweeps_everything_not_live(sonar: Instance) -> None:
    # A new backend process has no analyses and an empty registry: the sweep removes all.
    sonar.projects = ["dsp-" + A, "customer"]
    sonar.tokens = ["dsp-" + A]
    g = gate(Mono())
    await g.tick()
    assert sonar.projects == ["customer"] and sonar.tokens == []
    assert g.is_open()


@pytest.mark.anyio
async def test_failed_sweep_keeps_the_gate_closed(sonar: Instance) -> None:
    mono = Mono()
    sonar.projects = ["dsp-" + A]
    sonar.delete_status = 500
    g = gate(mono)
    await g.tick()
    assert g.state == "failed" and not g.is_open()
    assert g.last_report is not None and "sweep" in str(g.last_report["error"])
    sonar.delete_status = None
    mono.t += 6
    await g.tick()
    assert g.is_open() and sonar.projects == []


def test_admin_refuses_foreign_artefacts(sonar: Instance) -> None:
    client = SonarClient("http://sonarqube:9000/sonarqube")
    with pytest.raises(BootstrapError):
        admin.delete_project(client, "admin", "customer-project")
    with pytest.raises(BootstrapError):
        admin.revoke_token(client, "admin", "personal")


def test_sweep_reports_search_failures(sonar: Instance) -> None:
    client = SonarClient("http://sonarqube:9000/sonarqube")
    with pytest.raises(BootstrapError):
        admin.sweep(client, "wrong-password")
