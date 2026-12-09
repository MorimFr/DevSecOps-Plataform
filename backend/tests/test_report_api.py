"""Result query and export API, and the export lifecycle (Phase 05).

* routes, validation and headers (``no-store``, attachment, the API's sandbox CSP);
* exports never race with the purge: a lease is refused while purging, a purge aborts a stream
  in progress and kills a PDF child, nothing outlives the analysis (FR-EXP-05, T-31);
* exports are generated on demand and write no file (FR-EXP-05);
* the PDF child process: real subprocess, killed on request, cannot write files.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.analyses.manager import AnalysisManager, ApiError
from app.main import Components, create_app, default_limiter
from app.reporting import pdf as pdf_module
from app.reporting.pdf import PdfError, PdfJob, child_environment
from app.reporting.service import ExportCancelledError, ReportService
from dsp_common.contracts import AnalysisState
from dsp_common.export_schemas import report_schema
from dsp_common.netid import PeerIdentity
from tests.conftest import FRONTEND_IP, FakeClock, FakeScanner, settings
from tests.report_fixtures import ANALYSIS_ID, SONAR_LINK, make_findings, retained
from tests.schema_validator import Validator
from tests.test_api import HOST, frontend_only

GET = {"Host": HOST, "Sec-Fetch-Site": "same-origin"}


@pytest.fixture
def manager(scanner: FakeScanner, clock: FakeClock) -> AnalysisManager:
    m = AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]
    m.ready = True
    return m


@pytest.fixture
async def api(manager: AnalysisManager) -> AsyncIterator[httpx.AsyncClient]:
    components = Components(
        manager=manager,
        gate=None,
        gateway=None,
        frontend=PeerIdentity(["frontend"], resolver=frontend_only),
        limiter=default_limiter(),
        run_background=False,
    )
    app = create_app(manager.settings, components)
    transport = httpx.ASGITransport(app=app, client=(FRONTEND_IP, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        yield c
    await manager.shutdown()


# ------------------------------------------------------------------ query routes
@pytest.mark.anyio
async def test_summary_findings_and_tool_routes(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:  # FR-RES-03/04, FR-COV-02/03
    retained(manager, findings=make_findings(120))
    summary = await api.get(f"/api/analyses/{ANALYSIS_ID}/summary", headers=GET)
    assert summary.status_code == 200, summary.text
    body = summary.json()
    assert body["analysis"]["state"] == "PARTIAL" and body["analysis"]["complete"] is False
    assert body["limitations"] and body["coverage"] and body["summary"]["total"] == 120
    assert body["sonarqube_url"] == "http://sonar.localhost:3100/sonarqube/dashboard"
    assert body["retention_seconds_left"] == 3595 and "findings" not in body
    assert summary.headers["cache-control"] == "no-store"

    page = await api.get(
        f"/api/analyses/{ANALYSIS_ID}/findings",
        params=[("severity", "critical"), ("severity", "high"), ("tool", "semgrep"),
                ("sort", "path"), ("order", "desc"), ("limit", "5"), ("offset", "2")],
        headers=GET,
    )  # fmt: skip
    assert page.status_code == 200, page.text
    data = page.json()
    assert data["total"] == len([1 for i in range(120) if i % 5 == 0 and i % 5 in (0, 1)])
    assert len(data["items"]) == 5 and data["offset"] == 2 and data["descending"] is True
    assert {i["severity"] for i in data["items"]} <= {"critical", "high"}
    assert data["summary"]["total"] == data["total"]
    # The live API keeps the SonarQube links (the native UI is reachable while retained).
    sonar = await api.get(f"/api/analyses/{ANALYSIS_ID}/findings",
                          params={"tool": "sonarqube", "limit": 1}, headers=GET)  # fmt: skip
    assert sonar.json()["items"][0]["sources"][0]["url"] == SONAR_LINK

    bad_queries: list[dict[str, str]] = [
        {"severity": "severe"}, {"limit": "0"}, {"limit": "501"}, {"sort": "random"},
        {"order": "up"}, {"cwe": "79"}, {"tool": "Bad Tool"}, {"q": "x" * 201},
    ]  # fmt: skip
    for bad in bad_queries:
        refused = await api.get(f"/api/analyses/{ANALYSIS_ID}/findings", params=bad, headers=GET)
        assert refused.status_code == 422, bad
        assert "severe" not in refused.text and "x" * 50 not in refused.text  # input not echoed

    tool = await api.get(f"/api/analyses/{ANALYSIS_ID}/tools/checkov", headers=GET)
    assert tool.status_code == 200
    assert tool.json()["tool"]["status"] == "TIMED_OUT"
    assert tool.json()["coverage"][0]["level"] == "UNAVAILABLE"
    assert tool.json()["summary"]["total"] == 24
    missing = await api.get(f"/api/analyses/{ANALYSIS_ID}/tools/nosuchtool", headers=GET)
    assert missing.status_code == 404 and missing.json()["error"] == "TOOL_NOT_FOUND"
    unknown = await api.get(f"/api/analyses/{'0' * 32}/summary", headers=GET)
    assert unknown.status_code == 404


@pytest.mark.anyio
async def test_results_of_an_unfinished_analysis_are_refused(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:
    a = retained(manager)
    a.state = AnalysisState.SCANNING
    for path in ("summary", "findings", "tools/semgrep", "export/json"):
        r = await api.get(f"/api/analyses/{ANALYSIS_ID}/{path}", headers=GET)
        assert r.status_code == 409 and r.json()["error"] == "ANALYSIS_NOT_FINISHED", path


@pytest.mark.anyio
async def test_published_schema_route(api: httpx.AsyncClient) -> None:
    r = await api.get("/api/report-schema/v1", headers=GET)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/schema+json")
    assert r.json() == report_schema()


# ------------------------------------------------------------------ export routes
@pytest.mark.anyio
async def test_exports_are_consistent_streamed_and_not_cached(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:  # FR-EXP-01..05, export consistency
    retained(manager, findings=make_findings(40))
    out: dict[str, httpx.Response] = {}
    for fmt, lang in (("json", "en"), ("html", "pt-BR"), ("pdf", "en")):
        r = await api.get(f"/api/analyses/{ANALYSIS_ID}/export/{fmt}", params={"lang": lang},
                          headers=GET)  # fmt: skip
        assert r.status_code == 200, (fmt, r.text[:200])
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "sandbox" in r.headers["content-security-policy"]
        assert r.headers["content-disposition"].startswith('attachment; filename="dsp-report-')
        out[fmt] = r
    assert out["json"].headers["content-type"] == "application/json"
    assert out["html"].headers["content-type"] == "text/html; charset=utf-8"
    assert out["pdf"].headers["content-type"] == "application/pdf"
    assert out["pdf"].content.startswith(b"%PDF-")
    document = json.loads(out["json"].content)
    Validator(report_schema()).validate(document)
    html = out["html"].text
    # Same analysis, same classification, same counts and the same findings in every format.
    assert document["analysis"]["id"] in html and "PARCIAL (PARTIAL)" in html
    assert f"Achados ({document['summary']['total']})" in html
    for finding in document["findings"]:
        assert finding["title"] in html
    assert len(document["limitations"]) > 0
    assert f"Limitações ({len(document['limitations'])})" in html

    bad = await api.get(f"/api/analyses/{ANALYSIS_ID}/export/xml", headers=GET)
    assert bad.status_code == 422
    lang = await api.get(f"/api/analyses/{ANALYSIS_ID}/export/html", params={"lang": "fr"},
                         headers=GET)  # fmt: skip
    assert lang.status_code == 422


@pytest.mark.anyio
async def test_export_of_a_discarded_analysis_is_410(
    api: httpx.AsyncClient, manager: AnalysisManager, scanner: FakeScanner
) -> None:  # blocked while PURGING
    from tests.conftest import FakeSonarCleaner

    manager.sonar = FakeSonarCleaner(down=True)  # the cleanup stays pending: PURGING
    retained(manager)
    await manager.purge(ANALYSIS_ID, "discarded")
    for fmt in ("json", "html", "pdf"):
        r = await api.get(f"/api/analyses/{ANALYSIS_ID}/export/{fmt}", headers=GET)
        assert r.status_code == 410 and r.json()["error"] == "ANALYSIS_DISCARDED"
    assert (await api.get(f"/api/analyses/{ANALYSIS_ID}/summary", headers=GET)).status_code == 410


@pytest.mark.anyio
async def test_export_rate_limit_and_concurrency(manager: AnalysisManager) -> None:
    retained(manager)
    service = ReportService(manager, manager.clock)
    held = [await service.export(ANALYSIS_ID, "json", "en") for _ in range(4)]
    with pytest.raises(ApiError) as busy:
        await service.export(ANALYSIS_ID, "html", "en")
    assert busy.value.status == 429 and busy.value.code == "EXPORT_BUSY"
    for export in held:
        async for _ in export.body:
            pass
    assert service.active == 0 and manager.exports == {}
    with pytest.raises(ApiError) as language:
        await service.export(ANALYSIS_ID, "json", "fr")
    assert language.value.code == "UNSUPPORTED_LANGUAGE"


# ------------------------------------------------------------------ lifecycle races
@pytest.mark.anyio
@pytest.mark.parametrize("fmt", ["json", "html"])
async def test_purge_aborts_a_stream_in_progress(manager: AnalysisManager, fmt: str) -> None:
    retained(manager, findings=make_findings(3000))
    service = ReportService(manager, manager.clock)
    export = await service.export(ANALYSIS_ID, fmt, "en")  # type: ignore[arg-type]
    first = await anext(export.body)
    assert first
    outcome = await manager.purge(ANALYSIS_ID, "discarded")
    assert outcome is not None
    with pytest.raises(ExportCancelledError):
        async for _ in export.body:
            pass
    assert service.active == 0 and manager.exports == {}
    with pytest.raises(ApiError) as gone:
        await service.export(ANALYSIS_ID, fmt, "en")  # type: ignore[arg-type]
    assert gone.value.status in (404, 410)


@pytest.mark.anyio
async def test_purge_kills_a_pdf_that_is_rendering(manager: AnalysisManager) -> None:
    retained(manager, findings=make_findings(4000))
    service = ReportService(manager, manager.clock)
    jobs: list[PdfJob] = []
    real_start = PdfJob.start

    async def recording_start(html: bytes) -> PdfJob:
        job = await real_start(html)
        jobs.append(job)
        return job

    pdf_module_start = PdfJob.start
    PdfJob.start = recording_start  # type: ignore[method-assign]
    try:
        task = asyncio.create_task(service.export(ANALYSIS_ID, "pdf", "en"))
        async with asyncio.timeout(30):
            while not jobs:
                await asyncio.sleep(0.05)
        await manager.purge(ANALYSIS_ID, "discarded")
        with pytest.raises(ApiError) as gone:
            await task
    finally:
        PdfJob.start = pdf_module_start  # type: ignore[method-assign]
    assert gone.value.status == 410
    assert jobs[0].killed and jobs[0].proc.returncode is not None
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_client_gone_kills_the_pdf_child(manager: AnalysisManager) -> None:
    retained(manager, findings=make_findings(30))
    service = ReportService(manager, manager.clock)
    export = await service.export(ANALYSIS_ID, "pdf", "en")
    first = await anext(export.body)
    assert first.startswith(b"%PDF-")
    await export.body.aclose()  # type: ignore[attr-defined]
    assert service.active == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_purge_while_the_pdf_child_starts_kills_it(manager: AnalysisManager) -> None:
    """The purge lands after the child exists but before the export registered its kill
    callback (``PdfJob.start`` still writing the HTML): the child must die all the same."""
    retained(manager, findings=make_findings(2000))
    service = ReportService(manager, manager.clock)
    jobs: list[PdfJob] = []
    real_start = PdfJob.start

    async def start_then_purge(html: bytes) -> PdfJob:
        job = await real_start(html)
        jobs.append(job)
        await manager.purge(ANALYSIS_ID, "discarded")  # before start() returns to the export
        return job

    PdfJob.start = start_then_purge  # type: ignore[method-assign]
    try:
        async with asyncio.timeout(10):  # far less than the render: the child is not awaited
            with pytest.raises(ApiError) as gone:
                await service.export(ANALYSIS_ID, "pdf", "en")
    finally:
        PdfJob.start = real_start  # type: ignore[method-assign]
    assert gone.value.status == 410
    assert jobs[0].killed and jobs[0].proc.returncode is not None
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_client_gone_before_the_first_byte_kills_the_pdf_child(
    manager: AnalysisManager,
) -> None:
    """A client that leaves while the PDF is still being laid out (no byte sent yet) frees the
    PDF slot at once instead of holding it until the render or the timeout ends."""
    retained(manager, findings=make_findings(4000))
    service = ReportService(manager, manager.clock)
    jobs: list[PdfJob] = []
    real_start = PdfJob.start

    async def recording_start(html: bytes) -> PdfJob:
        job = await real_start(html)
        jobs.append(job)
        return job

    async def disconnected() -> bool:
        return bool(jobs)  # the client is gone as soon as the child runs

    PdfJob.start = recording_start  # type: ignore[method-assign]
    try:
        async with asyncio.timeout(10):  # far less than a 4000-finding render
            with pytest.raises(ApiError) as gone:
                await service.export(ANALYSIS_ID, "pdf", "en", disconnected=disconnected)
    finally:
        PdfJob.start = real_start  # type: ignore[method-assign]
    assert gone.value.code == "EXPORT_CANCELLED"
    assert jobs[0].killed and jobs[0].proc.returncode is not None
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_an_export_does_not_extend_retention(manager: AnalysisManager) -> None:
    a = retained(manager)
    expires = a.retention_expires_at
    service = ReportService(manager, manager.clock)
    export = await service.export(ANALYSIS_ID, "json", "en")
    assert a.retention_expires_at == expires
    clock = manager.clock
    assert isinstance(clock, FakeClock)
    clock.advance(4000)
    assert await manager.expire_due() == [ANALYSIS_ID]
    with pytest.raises(ExportCancelledError):
        async for _ in export.body:
            pass


@pytest.mark.anyio
async def test_exports_write_no_file(manager: AnalysisManager) -> None:  # FR-EXP-05
    """Every file opened for writing by this process during three exports is recorded (audit
    hook); the PDF child cannot write any (``RLIMIT_FSIZE`` 0, next test)."""
    retained(manager, findings=make_findings(50))
    service = ReportService(manager, manager.clock)
    writes: list[str] = []
    active = True

    def hook(event: str, args: tuple[Any, ...]) -> None:
        # A path opened for writing; pipes (file descriptors) and /dev/null are not files.
        if not active or event != "open" or not isinstance(args[0], str | bytes | Path):
            return
        path = os.fsdecode(args[0])
        mode, flags = args[1], args[2] if len(args) > 2 else 0
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
            isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        )
        if writing and path != os.devnull:
            writes.append(path)

    sys.addaudithook(hook)
    try:
        for fmt in ("json", "html", "pdf"):
            export = await service.export(ANALYSIS_ID, fmt, "en")  # type: ignore[arg-type]
            async for _ in export.body:
                pass
    finally:
        active = False
    assert writes == []


def test_pdf_child_cannot_write_files(tmp_path: Path) -> None:
    target = tmp_path / "leak.pdf"
    script = f"f = open({str(target)!r}, 'wb'); f.write(b'x' * 10); f.flush()"
    result = subprocess.run(  # noqa: S603 - fixed interpreter and script
        [sys.executable, "-c", script], preexec_fn=pdf_module._limits,
        capture_output=True, timeout=30, check=False,
    )  # fmt: skip
    assert result.returncode != 0 and b"File too large" in result.stderr
    assert not target.exists() or target.stat().st_size == 0


def test_child_environment_is_an_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DSP_SECRET_SOMETHING", "do-not-pass")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    env = child_environment()
    assert "DSP_SECRET_SOMETHING" not in env and "HTTPS_PROXY" not in env
    assert set(env) <= {"PATH", "LANG", "HOME", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
                        "PYTHONHASHSEED", "PYTHONPATH", "VIRTUAL_ENV"}  # fmt: skip
    assert "app" in os.listdir(env["PYTHONPATH"].split(os.pathsep)[0])


@pytest.mark.anyio
async def test_pdf_job_failures() -> None:
    broken = await PdfJob.start(b"\xff\xfe not utf-8")
    with pytest.raises(PdfError) as failed:
        await broken.first_chunk()
    assert failed.value.code == "EXPORT_FAILED"
    slow = await PdfJob.start(b"<p>x</p>" * 20000)
    with pytest.raises(PdfError) as timed_out:
        await slow.first_chunk(timeout=0.01)
    assert timed_out.value.code == "EXPORT_TIMEOUT" and slow.proc.returncode is not None
    with pytest.raises(PdfError) as too_large:
        await PdfJob.start(b"x" * (pdf_module.MAX_HTML_BYTES + 1))
    assert too_large.value.code == "EXPORT_TOO_LARGE"


@pytest.mark.anyio
async def test_a_killed_child_fails_the_stream() -> None:
    job = await PdfJob.start(b"<!DOCTYPE html><p>synthetic</p>")
    first = await job.first_chunk()
    assert first.startswith(b"%PDF-")
    job.kill()
    with pytest.raises(PdfError):
        async for _ in job.rest():
            pass


def test_pdf_worker_main_reads_stdin_and_writes_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from app.reporting import pdf_worker

    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"<p>synthetic</p>")))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out))
    assert pdf_worker.main() == 0
    assert out.getvalue().startswith(b"%PDF-")
    monkeypatch.setattr(pdf_worker, "MAX_INPUT", 4)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"<p>too large</p>")))
    assert pdf_worker.main() == 3
