"""Phase 03 orchestration with scripted fakes: SonarQube project/token lifecycle, Compute Engine
follow-up, collection and failure classification (FT-SQ-*), and the vulnerability DB maintenance
window (FT-TRIVY-DB-*). Synthetic data only."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest

import app.analyses.manager as manager_module
from app.analyses.manager import ApiError
from app.egress.gateway import EgressGateway
from dsp_common.contracts import (
    AdapterInfo,
    AnalysisState,
    Category,
    FindingKind,
    Severity,
    ToolStatus,
    VulnDbInfo,
)
from dsp_common.netid import PeerIdentity
from tests.conftest import FakeClock, FakeScanner, FakeSonarCleaner
from tests.test_manager import _no_dns, finished, make, request

S = ToolStatus
SONAR = AdapterInfo(
    id="sonarqube",
    display_name="SonarQube",
    version="26.12",
    categories=[Category.QUALITY, Category.SAST],
    default_timeout_seconds=60,
)
TRIVY = AdapterInfo(id="trivy", display_name="Trivy", version="0.70.0",
                    categories=[Category.SCA], default_timeout_seconds=60)  # fmt: skip
ISSUE: dict[str, object] = {
    "key": "AZsynthetic-issue-1",
    "rule": "pythonsecurity:S3649",
    "type": "VULNERABILITY",
    "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
    "severity": "CRITICAL",
    "component": "{p}:app/db.py",
    "textRange": {"startLine": 12, "endLine": 12},
    "message": "Change this code to not construct SQL queries from user data.",
    "tags": ["cwe"],
}
HOTSPOT: dict[str, object] = {
    "key": "AZsynthetic-hotspot-1",
    "ruleKey": "python:S5332",
    "vulnerabilityProbability": "LOW",
    "securityCategory": "encrypt-data",
    "component": "{p}:app/client.py",
    "line": 4,
    "message": "Make sure that using clear-text protocols is safe here.",
}


@pytest.fixture(autouse=True)
def fast_poll(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manager_module, "SONAR_CE_POLL", 0)


def with_sonar(scanner: FakeScanner, task: str | None = "AZsynthetic-task") -> FakeScanner:
    scanner.extra_adapters = [SONAR]
    if task is not None:
        scanner.metadata = {"sonarqube": {"ce_task": task}}
    return scanner


@pytest.mark.anyio
async def test_sonar_project_token_and_results(scanner: FakeScanner, clock: FakeClock) -> None:
    sonar = FakeSonarCleaner(
        issues=[ISSUE], hotspots=[HOTSPOT], task_states=["PENDING", "IN_PROGRESS"]
    )
    sonar.summary = {"server_version": "26.12.0.1", "quality_gate": "ERROR",
                     "measures": {"ncloc": "42"}}  # fmt: skip
    manager = await make(with_sonar(scanner), clock, cleanup=sonar)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.COMPLETED
    # The project and its token exist only for this analysis; the token reaches the scanner in
    # the scan request body, is revoked right after the scan, and is never kept or logged.
    assert sonar.prepared == [a.id]
    sent = scanner.scan_requests[0]
    assert sent is not None and sent.sonar is not None
    assert sent.sonar.project_key == f"dsp-{a.id}"
    assert sonar.revoked == [(a.id, sent.sonar.token)]
    assert a.sonar_token is None
    assert sent.sonar.token not in " ".join(a.timeline)
    assert sonar.status_calls == 3, "Compute Engine followed until SUCCESS"
    results = manager.results(a.id)
    assert results.sonarqube is not None
    assert results.sonarqube.quality_gate == "ERROR"
    assert (results.sonarqube.project_url or "").startswith(
        "http://sonar.localhost:3000/sonarqube/"
    )
    by_kind = {f.kind: f for f in results.findings if f.sources[0].tool == "sonarqube"}
    vuln = by_kind[FindingKind.VULNERABILITY]
    assert vuln.severity is Severity.HIGH
    assert vuln.location.path == "app/db.py" and vuln.location.start_line == 12
    assert vuln.sources[0].tool_version == "26.12.0.1"
    url = vuln.sources[0].url
    assert url is not None and url.startswith(
        "http://sonar.localhost:3000/sonarqube/project/issues"
    )
    hotspot = by_kind[FindingKind.SECURITY_HOTSPOT]
    assert hotspot.severity is Severity.LOW and hotspot.location.start_line == 4
    assert results.sonarqube.counts == {"VULNERABILITY": 1, "SECURITY_HOTSPOT": 1}
    assert next(t for t in results.tools if t.id == "sonarqube").findings == 2


@pytest.mark.anyio
@pytest.mark.parametrize("final", ["FAILED", "CANCELED", "HTTP_404"])
async def test_compute_engine_failure_is_a_tool_failure(
    scanner: FakeScanner, clock: FakeClock, final: str
) -> None:
    sonar = FakeSonarCleaner(task_final=final, issues=[ISSUE])
    manager = await make(with_sonar(scanner), clock, cleanup=sonar)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.PARTIAL
    tool = next(t for t in a.tools if t.id == "sonarqube")
    assert tool.status is S.FAILED and final in (tool.reason or "")
    assert not [f for f in a.findings if f.sources[0].tool_rule_id == ISSUE["rule"]]
    assert sonar.revoked, "the token is revoked whatever the outcome"
    results = manager.results(a.id)
    assert any(line.lower().startswith("sonarqube failed") for line in results.limitations)
    assert all(r.level.value == "UNAVAILABLE" for r in results.coverage if r.tool == "sonarqube")


@pytest.mark.anyio
async def test_compute_engine_timeout_cancels_the_task(
    scanner: FakeScanner, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager_module, "SONAR_CE_TIMEOUT", 30)
    sonar = FakeSonarCleaner(task_final="IN_PROGRESS", on_status=lambda: clock.advance(20))
    manager = await make(with_sonar(scanner), clock, cleanup=sonar)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.PARTIAL
    tool = next(t for t in a.tools if t.id == "sonarqube")
    assert tool.status is S.TIMED_OUT
    assert sonar.cancelled_tasks == ["AZsynthetic-task"]


@pytest.mark.anyio
async def test_sonarqube_unavailable_does_not_stop_other_tools(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    sonar = FakeSonarCleaner(down=True)
    scanner.outcome = {"sonarqube": S.FAILED}  # what the adapter reports without a target
    manager = await make(with_sonar(scanner, task=None), clock, cleanup=sonar)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.PARTIAL
    assert scanner.scan_requests[0] is not None and scanner.scan_requests[0].sonar is None
    assert sonar.prepared == [] and sonar.revoked == []
    assert any("sonarqube unavailable" in e for e in a.timeline)
    assert {t.id: t.status for t in a.tools}["fake-alpha"] is S.SUCCEEDED


@pytest.mark.anyio
async def test_project_creation_failure_runs_without_sonarqube(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    sonar = FakeSonarCleaner(prepare_error=True)
    scanner.outcome = {"sonarqube": S.FAILED}
    manager = await make(with_sonar(scanner, task=None), clock, cleanup=sonar)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.PARTIAL
    assert scanner.scan_requests[0] is not None and scanner.scan_requests[0].sonar is None
    assert any("sonarqube project not created (OSError)" in e for e in a.timeline)


@pytest.mark.anyio
async def test_collection_failure_is_reported(
    scanner: FakeScanner, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    sonar = FakeSonarCleaner(collect_error=True)
    manager = await make(with_sonar(scanner), clock, cleanup=sonar)
    a = await manager.create(request())
    with caplog.at_level(logging.WARNING, logger="dsp.backend.analyses"):
        assert await finished(manager, a.id) is AnalysisState.PARTIAL
    tool = next(t for t in a.tools if t.id == "sonarqube")
    assert tool.status is S.FAILED and "could not be fetched" in (tool.reason or "")
    # Diagnosable from the timeline and the operator log: the exception type, never its text.
    assert any("sonarqube results not fetched (OSError)" in e for e in a.timeline)
    logged = [r.getMessage() for r in caplog.records]
    assert any("sonarqube results could not be fetched (OSError)" in m for m in logged), logged
    assert not any("sonarqube down" in m for m in logged)


@pytest.mark.anyio
async def test_cancel_during_scan_revokes_the_token(scanner: FakeScanner, clock: FakeClock) -> None:
    sonar = FakeSonarCleaner()
    scanner.scan_polls = 10_000
    manager = await make(with_sonar(scanner), clock, cleanup=sonar)
    a = await manager.create(request())
    async with asyncio.timeout(5):
        while not scanner.scan_requests:
            await asyncio.sleep(0.01)
    await manager.cancel(a.id)
    assert await finished(manager, a.id) is AnalysisState.CANCELLED
    assert [r[0] for r in sonar.revoked] == [a.id]
    assert a.sonar_token is None


@pytest.mark.anyio
async def test_stale_vulnerability_db_is_a_limitation(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    scanner.extra_adapters = [TRIVY]
    scanner.vulndb = VulnDbInfo(present=True, schema_version=2, age_hours=200.0, stale=True)
    manager = await make(scanner, clock)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.COMPLETED
    results = manager.results(a.id)
    assert results.vulnerability_db is not None and results.vulnerability_db.stale
    assert any("vulnerability DB is stale" in line for line in results.limitations)


# ------------------------------------------------------------------ maintenance window
def gateway_for(holder: list[Any]) -> EgressGateway:
    return EgressGateway(PeerIdentity(["scanner"], resolver=_no_dns),
                         lambda: holder[0].blocks_egress())  # fmt: skip


async def maintenance_done(manager: Any) -> dict[str, object]:
    async with asyncio.timeout(5):
        while manager.maintenance:
            await asyncio.sleep(0.01)
    return dict(manager.maintenance_status())


@pytest.mark.anyio
async def test_vulnerability_db_update_window(scanner: FakeScanner, clock: FakeClock) -> None:
    holder: list[Any] = []
    gateway = gateway_for(holder)
    scanner.vulndb_gate = asyncio.Event()
    manager = await make(scanner, clock, gateway=gateway)
    holder.append(manager)
    status = await manager.start_vulnerability_db_update()
    assert status["running"] is True
    async with asyncio.timeout(5):
        while not scanner.vulndb_updates:
            await asyncio.sleep(0.01)
    window = gateway.window
    assert window is not None and window.purpose == "maintenance"
    assert window.destinations == frozenset(
        {"mirror.gcr.io", "ghcr.io", "pkg-containers.githubusercontent.com"}
    )
    assert scanner.vulndb_updates[0].egress.token == window.token
    # No analysis and no second update while the window is open.
    with pytest.raises(ApiError) as exc:
        await manager.create(request())
    assert exc.value.code == "MAINTENANCE_IN_PROGRESS"
    with pytest.raises(ApiError) as exc:
        await manager.start_vulnerability_db_update()
    assert exc.value.code == "MAINTENANCE_IN_PROGRESS"
    scanner.vulndb_gate.set()
    last = await maintenance_done(manager)
    assert last["result"] == "UPDATED" and last["running"] is False
    assert gateway.window is None and gateway.open_tunnels == 0
    info = await manager.vulnerability_db()
    assert info.present and not info.stale


@pytest.mark.anyio
async def test_vulnerability_db_update_failure_closes_the_window(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    holder: list[Any] = []
    gateway = gateway_for(holder)
    scanner.vulndb_error = "FETCH_FAILED"
    manager = await make(scanner, clock, gateway=gateway)
    holder.append(manager)
    await manager.start_vulnerability_db_update()
    last = await maintenance_done(manager)
    assert last["result"] == "FAILED" and last["error"] == "FETCH_FAILED"
    assert gateway.window is None


@pytest.mark.anyio
async def test_vulnerability_db_update_refusals(scanner: FakeScanner, clock: FakeClock) -> None:
    without_gateway = await make(FakeScanner(), clock)
    with pytest.raises(ApiError) as exc:
        await without_gateway.start_vulnerability_db_update()
    assert exc.value.code == "EGRESS_UNAVAILABLE"
    holder: list[Any] = []
    scanner.scan_polls = 10_000
    manager = await make(scanner, clock, gateway=gateway_for(holder))
    holder.append(manager)
    a = await manager.create(request())
    with pytest.raises(ApiError) as exc:
        await manager.start_vulnerability_db_update()
    assert exc.value.code == "ANALYSIS_ACTIVE"
    await manager.cancel(a.id)
    await finished(manager, a.id)
