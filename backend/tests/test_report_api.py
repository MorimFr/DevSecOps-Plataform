"""Result query and export API, and the export lifecycle (Phase 05).

* routes, validation and headers (``no-store``, attachment, the API's sandbox CSP); the findings
  route really filters, sorts and pages (exact pages, checked against an independent oracle)
  and serves only ``https://`` references (ST-XSS-04); the HTML export served by the route
  states the tool versions, the source and the vulnerability database (FR-EXP-04, FR-RES-07);
* export limits (ADR-035 item 8): the route's ``exports`` rate-limit bucket (20 per minute, burst
  10), at most four exports at a time, of which one PDF (during the layout too);
* exports never race with the purge: a lease is refused while purging, a purge aborts a stream
  in progress and kills a PDF child, nothing outlives the analysis (FR-EXP-05, T-31);
* a client that goes away kills the PDF child at once, whether the stream is closed or the
  server cancels the task iterating it (Starlette's disconnect listener);
* exports are generated on demand and write no file (FR-EXP-05): the API process opens no path
  for writing during an export, the PDF child's ``/proc`` files included;
* the PDF child process as ``PdfJob.start`` really starts it: through ``choom`` and ``prlimit``
  (exact command), which ``exec`` in place, so Python starts with OOM score 1000 and every
  rlimit already set, before any of its own code runs; own session, allowlisted environment;
  killed on request; cannot write data into a file; the production command fetches nothing
  (ST-XSS-03);
* the wrappers fail closed: a missing ``choom``, a ``prlimit`` that does not ``exec`` and a
  refused spawn all fail the export (500 ``EXPORT_FAILED``, no PDF, no child left, the slot and
  the lease released);
* the export lease can kill the child from its spawn, before any input is sent: a purge during
  the start SIGKILLs it at once (no further input, 410), a lease already cancelled at the spawn
  gets no input at all, and a start cancelled while the input is being sent kills the child;
* the child also confines itself (OOM score and rlimits) before any third-party module or
  renderer library is loaded (WeasyPrint is imported only afterwards) and before it reads any
  input, and fails closed (WeasyPrint never imported, nothing read, non-zero exit, the export
  fails) if it cannot; ``pdf_worker.main`` only reads, renders and writes; ``PdfJob.start``
  passes no ``preexec_fn``: no Python code runs in the child between fork and exec.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import importlib.abc
import importlib.machinery
import io
import json
import os
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import unicodedata
from collections.abc import AsyncIterator, Callable
from html import unescape
from pathlib import Path
from typing import Any, Final

import httpx
import pytest
from fastapi import FastAPI

from app import main as app_main
from app.analyses.manager import AnalysisManager, ApiError
from app.core.ratelimit import RateLimiter
from app.main import Components, create_app, default_limiter
from app.reporting import pdf as pdf_module
from app.reporting import pdf_child, pdf_worker
from app.reporting.html import PDF_MAX_FINDINGS
from app.reporting.i18n import EN, PT_BR
from app.reporting.pdf import PdfError, PdfJob, child_command, child_environment
from app.reporting.service import ExportCancelledError, ReportService
from dsp_common.contracts import AnalysisState, Finding, Severity, SourceSpec, VulnDbInfo
from dsp_common.export_schemas import report_schema
from dsp_common.netid import PeerIdentity
from tests.conftest import FRONTEND_IP, FakeClock, FakeScanner, settings
from tests.report_fixtures import (
    ANALYSIS_ID,
    REPORT_ADAPTERS,
    SEVERITIES,
    SONAR_LINK,
    make_findings,
    retained,
)
from tests.schema_validator import Validator
from tests.test_api import HOST, frontend_only

GET = {"Host": HOST, "Sec-Fetch-Site": "same-origin"}
CANARY_ENV: Final = "DSP_REPORT_TEST_CANARY"
CANARY_VALUE: Final = "synthetic-canary-that-must-not-reach-the-pdf-child"

# Letters, digits, punctuation and symbols of many left-to-right scripts, nearly all of them in
# the DejaVu fonts: text cycling through them makes the PDF embed large font subsets.
GLYPH_RANGES: Final = (
    (0xA1, 0x2FF), (0x370, 0x52F), (0x531, 0x58A), (0x10A0, 0x10FF), (0x1401, 0x169C),
    (0x1D00, 0x1DBF), (0x1E00, 0x1FFF), (0x2010, 0x2BFF), (0x2C60, 0x2C7F), (0x2D30, 0x2D7F),
    (0xA640, 0xA69F), (0xA720, 0xA7FF),
)  # fmt: skip
GLYPHS: Final = "".join(
    chr(c)
    for first, last in GLYPH_RANGES
    for c in range(first, last + 1)
    if chr(c).isprintable() and unicodedata.category(chr(c))[0] in "LNPS"
)

# The limits the PDF child must run under (soft == hard), as ``resource.getrlimit`` gives them.
CONFINED: Final = {
    "FSIZE": [0, 0], "CORE": [0, 0], "CPU": [150, 150], "NOFILE": [256, 256],
    "AS": [4 * 1024**3, 4 * 1024**3],
}  # fmt: skip

# The steps of ``confine()``, in its order: the OOM score, then each limit.
CONFINE_STEPS: Final = ("oom_score_adj", *CONFINED)
# The renderer: WeasyPrint and the third-party libraries it loads. None of them may be loaded
# before the child is confined; the probe's positive control shows they are loaded afterwards.
RENDERER: Final = frozenset({
    "weasyprint", "pydyf", "tinycss2", "cssselect2", "tinyhtml5", "html5lib", "fontTools",
    "cffi", "_cffi_backend", "PIL", "pyphen", "brotli", "webencodings",
})  # fmt: skip
# What the child may have loaded besides the standard library when it confines itself: the
# platform's own packages (``app.reporting.pdf``, its parents, ``dsp_common``), its entry point
# running as ``__main__`` and the probe (``sitecustomize``).
BEFORE_CONFINE: Final = frozenset({"__main__", "app", "dsp_common", "sitecustomize"})
# The native libraries of the renderer (WeasyPrint loads Pango, HarfBuzz, fontconfig and FreeType
# through cffi; Cairo is listed too): none may be mapped before the child is confined.
RENDERER_LIBRARIES: Final = ("libfontconfig", "libpango", "libharfbuzz", "libcairo", "libfreetype")
# The production command, written out (not computed from ``pdf.py``): ``choom`` sets the OOM
# score and ``exec``s ``prlimit``, which sets the rlimits and ``exec``s Python, without ``/`` on
# its ``sys.path`` (``-P``).
PRODUCTION_COMMAND: Final = (
    "/usr/bin/choom", "-n", "1000", "--",
    "/usr/bin/prlimit", "--fsize=0", "--core=0", "--cpu=150", "--nofile=256",
    "--as=4294967296", "--",
    sys.executable, "-P", "-m", "app.reporting.pdf_child",
)  # fmt: skip
# The Python part of that command, run without the wrappers to watch ``confine()`` at work.
PDF_CHILD: Final = PRODUCTION_COMMAND[-4:]
# ``/proc/<pid>/limits`` labels of the limits in :data:`CONFINED`.
LIMIT_LABELS: Final = {
    "FSIZE": "Max file size", "CORE": "Max core file size", "CPU": "Max cpu time",
    "NOFILE": "Max open files", "AS": "Max address space",
}  # fmt: skip

# A ``sitecustomize`` for the real child entry point (``python -P -m app.reporting.pdf_child``):
# Python imports it before the entry point runs. It records, without changing what they do,
# each step of ``confine()`` (the open of ``/proc/self/oom_score_adj``, each ``setrlimit``) and
# each read of ``sys.stdin`` (replaced by a recorder: the first read returns a small document,
# later reads EOF). Each record is a snapshot taken at that moment, before the step runs: the
# rlimits, the OOM score, every loaded module outside the standard library and the file name of
# every shared library mapped into the process (``/proc/self/maps``: native code that ``ctypes``
# or ``cffi`` loads is no module). The whole record is printed on stderr as one ``PROBE {json}``
# line when the interpreter exits (``atexit``: also after an uncaught error), with the modules
# and libraries loaded at exit. ``REFUSE`` names one step to refuse as the kernel or CPython
# would (``PermissionError`` for the OOM score, ``ValueError`` for a limit), or ``None``.
CHILD_PROBE: Final = """
import atexit, builtins, json, os, resource, sys

NAMES = ("FSIZE", "CORE", "CPU", "NOFILE", "AS")
BY_VALUE = {getattr(resource, "RLIMIT_" + name): name for name in NAMES}
REFUSE = None
record = {"confine": [], "reads": []}

def outside_stdlib():
    std = sys.stdlib_module_names
    return sorted(m for m in list(sys.modules) if m.partition(".")[0] not in std)

def read_proc(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        chunks = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)

def libraries():
    paths = (line.split(None, 5)[5] for line in read_proc("/proc/self/maps").splitlines()
             if len(line.split(None, 5)) == 6)
    return sorted({p.rsplit(b"/", 1)[-1].decode() for p in paths if b".so" in p})

def snapshot():
    limits = {name: list(resource.getrlimit(getattr(resource, "RLIMIT_" + name)))
              for name in NAMES}
    oom = read_proc("/proc/self/oom_score_adj").decode("ascii").strip()
    return {"limits": limits, "oom": oom, "modules": outside_stdlib(), "libraries": libraries()}

real_open = builtins.open
real_setrlimit = resource.setrlimit

def probe_open(file, *args, **kwargs):
    if file == "/proc/self/oom_score_adj":
        record["confine"].append(dict(snapshot(), step="oom_score_adj"))
        if REFUSE == "oom_score_adj":
            raise PermissionError(13, "synthetic refusal", file)
    return real_open(file, *args, **kwargs)

def probe_setrlimit(which, limits):
    name = BY_VALUE.get(which, str(which))
    record["confine"].append(dict(snapshot(), step=name, value=list(limits)))
    if REFUSE == name:
        raise ValueError("synthetic refusal")
    return real_setrlimit(which, limits)

class RecordingBuffer:
    def read(self, size=-1):
        record["reads"].append(dict(snapshot(), size=size))
        return b"<!DOCTYPE html><p>synthetic</p>" if len(record["reads"]) == 1 else b""

class RecordingStdin:
    buffer = RecordingBuffer()

def report():
    record["at_exit"] = outside_stdlib()
    record["libraries_at_exit"] = libraries()
    print("PROBE " + json.dumps(record), file=sys.stderr, flush=True)

builtins.open = probe_open
resource.setrlimit = probe_setrlimit
sys.stdin = RecordingStdin()
atexit.register(report)
"""


def tops(modules: list[str]) -> set[str]:
    """The top-level packages of module names."""
    return {m.partition(".")[0] for m in modules}


def renderer_libraries(libraries: list[str]) -> list[str]:
    """The libraries of :data:`RENDERER_LIBRARIES` among mapped library file names."""
    return [name for name in libraries if name.startswith(RENDERER_LIBRARIES)]


def group_alive(pgid: int) -> bool:
    """Whether any process is left in process group ``pgid`` (signal 0 probes, sends nothing)."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def pipe_unread(fd: int) -> int:
    """Bytes written into a pipe and not read yet (``FIONREAD``, on either end of the pipe)."""
    unread: int = struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0" * 4))[0]
    return unread


def first_on_path(directory: Path, env: dict[str, str]) -> dict[str, str]:
    """``env`` with ``directory`` first on ``PYTHONPATH`` (its ``sitecustomize`` is imported)."""
    return env | {"PYTHONPATH": os.pathsep.join((str(directory), env["PYTHONPATH"]))}


def run_child_probe(
    directory: Path, refuse: str | None = None
) -> tuple[int, bytes, bytes, dict[str, Any]]:
    """Run the child's real entry point with the Python command ``PdfJob.start`` runs after the
    wrappers (:data:`PDF_CHILD`, the tail of :func:`child_command`), the child environment and
    ``cwd=/``, but without ``choom`` and ``prlimit``, so ``confine()`` starts from this process's
    own (unconfined) score and limits; :data:`CHILD_PROBE` is its ``sitecustomize``: exit code,
    stdout, stderr and the parsed record."""
    assert list(PDF_CHILD) == child_command()[-len(PDF_CHILD) :]
    script = CHILD_PROBE.replace("REFUSE = None", f"REFUSE = {refuse!r}")
    assert (script != CHILD_PROBE) == (refuse is not None)
    (directory / "sitecustomize.py").write_text(script, encoding="utf-8")
    result = subprocess.run(  # noqa: S603 - fixed interpreter and module
        PDF_CHILD, env=first_on_path(directory, child_environment()), cwd="/",
        stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False,
    )  # fmt: skip
    records = [line for line in result.stderr.splitlines() if line.startswith(b"PROBE ")]
    assert len(records) == 1, result.stderr[-2000:]
    probe: dict[str, Any] = json.loads(records[0].removeprefix(b"PROBE "))
    return result.returncode, result.stdout, result.stderr, probe


def gate_pdf_children(monkeypatch: pytest.MonkeyPatch, directory: Path) -> Path:
    """Every PDF child ``PdfJob.start`` spawns from now on blocks in its ``sitecustomize``, which
    Python imports before the entry point runs (so before the child confines itself or reads
    anything), until the returned FIFO is opened for writing (:func:`open_gate`)."""
    gate = directory / "gate"
    os.mkfifo(gate, 0o600)
    (directory / "sitecustomize.py").write_text(
        f"import os\nos.close(os.open({str(gate)!r}, os.O_RDONLY))  # blocks: no writer yet\n",
        encoding="utf-8",
    )
    real_environment = pdf_module.child_environment
    monkeypatch.setattr(
        pdf_module, "child_environment", lambda: first_on_path(directory, real_environment())
    )
    return gate


async def open_gate(gate: Path) -> None:
    """Let a child blocked by :func:`gate_pdf_children` go on. Opening the write end without
    blocking succeeds only while a reader is in the FIFO's ``open`` (``ENXIO`` otherwise): it is
    retried until the child is there, so success also shows the child was held at the gate."""
    async with asyncio.timeout(60):
        while True:
            try:
                os.close(os.open(gate, os.O_WRONLY | os.O_NONBLOCK))
                return
            except OSError as exc:
                if exc.errno != errno.ENXIO:
                    raise
                await asyncio.sleep(0.01)


def spy_pdf_spawns(
    monkeypatch: pytest.MonkeyPatch, events: list[tuple[Any, ...]] | None = None
) -> list[asyncio.subprocess.Process]:
    """Every process ``asyncio.create_subprocess_exec`` starts from now on (the PDF children),
    with each write to its stdin recorded in ``events`` as ``("stdin", size)``."""
    spawned: list[asyncio.subprocess.Process] = []
    real_exec = asyncio.create_subprocess_exec

    async def spying_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        proc = await real_exec(*args, **kwargs)
        spawned.append(proc)
        if events is not None and proc.stdin is not None:
            events.append(("spawn", proc.pid))
            real_write = proc.stdin.write

            def recording_write(data: bytes) -> None:
                events.append(("stdin", len(data)))
                real_write(data)

            proc.stdin.write = recording_write  # type: ignore[method-assign]
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spying_exec)
    return spawned


def pdf_child_processes() -> list[int]:
    """PIDs of every live process in ``/proc`` whose command line runs the PDF child."""
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            with contextlib.suppress(OSError):  # gone meanwhile
                if b"app.reporting.pdf_child" in (entry / "cmdline").read_bytes():
                    found.append(int(entry.name))
    return found


class FrozenTime:
    """The rate limiter's monotonic clock, moved only by the test (no refill while it runs)."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class ConnectionRecorder:
    """A TCP listener on 127.0.0.1 that accepts and records every connection made to it."""

    def __init__(self) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.server.settimeout(0.05)
        self.port: int = self.server.getsockname()[1]
        self.accepted: list[tuple[str, int]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self.server.accept()
            except TimeoutError:
                continue
            self.accepted.append(peer)
            conn.close()

    def __enter__(self) -> ConnectionRecorder:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join(5)
        self.server.setblocking(False)
        try:
            while True:  # whatever reached the backlog after the thread stopped counts too
                conn, peer = self.server.accept()
                self.accepted.append(peer)
                conn.close()
        except BlockingIOError:
            pass
        finally:
            self.server.close()


def glyph_text(start: int, length: int) -> str:
    """``length`` characters of :data:`GLYPHS` from ``start``, in words of eight (lines wrap)."""
    chars = "".join(GLYPHS[(start + i) % len(GLYPHS)] for i in range(length))
    return " ".join(chars[i : i + 8] for i in range(0, length, 8))[:length]


def glyph_findings(count: int) -> list[Finding]:
    """Findings whose title, description (regular font) and rule ID (bold) cycle through
    thousands of distinct glyphs: a short layout, but a PDF several times larger than the pipe
    and the stream buffer between the child and the API, so the child is still blocked writing
    it when the client leaves after the first chunk."""
    out: list[Finding] = []
    for k, f in enumerate(make_findings(count, unique_rules=count)):
        rule = glyph_text(k * 1100 + 7000, 250)
        source = f.sources[0].model_copy(update={"tool_rule_id": rule})
        title, description = glyph_text(k * 1100, 500), glyph_text(k * 1100 + 250, 600)
        out.append(
            f.model_copy(update={"title": title, "description": description, "sources": [source]})
        )
    return out


def mixed_findings(count: int) -> list[Finding]:
    """``make_findings`` with the severity independent of the tool: every tool has every
    severity, so a severity filter visibly changes a tool's count."""
    return [
        f.model_copy(update={"severity": SEVERITIES[(i // 5) % len(SEVERITIES)]})
        for i, f in enumerate(make_findings(count))
    ]


OnSpawn = Callable[[PdfJob], None] | None


def record_pdf_jobs(monkeypatch: pytest.MonkeyPatch) -> list[PdfJob]:
    """Every ``PdfJob`` the exports start from now on (the real child, only recorded; the
    caller's ``on_spawn`` is handed on unchanged)."""
    jobs: list[PdfJob] = []
    real_start = PdfJob.start

    async def recording_start(html: bytes, on_spawn: OnSpawn = None) -> PdfJob:
        job = await real_start(html, on_spawn=on_spawn)
        jobs.append(job)
        return job

    monkeypatch.setattr(PdfJob, "start", recording_start)
    return jobs


def record_pdf_inputs(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """The print HTML of every ``PdfJob`` the exports start from now on (recorded, then handed to
    the real child with the caller's ``on_spawn``)."""
    inputs: list[bytes] = []
    real_start = PdfJob.start

    async def recording_start(html: bytes, on_spawn: OnSpawn = None) -> PdfJob:
        inputs.append(html)
        return await real_start(html, on_spawn=on_spawn)

    monkeypatch.setattr(PdfJob, "start", recording_start)
    return inputs


def spy_group_kills(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[tuple[int, int, float]], Callable[[int, int], None]]:
    """Every ``os.killpg`` call in this process from now on (``pdf.py`` uses the global ``os``
    module, so the tests' own signal-0 probes are recorded too: copy the list before probing), as
    ``(pgid, signal, monotonic time)``, then done; and the real ``killpg`` (for cleanups, which
    the spy must not record)."""
    sent: list[tuple[int, int, float]] = []
    real_killpg = os.killpg

    def spy_killpg(pgid: int, sig: int) -> None:
        sent.append((pgid, sig, time.monotonic()))
        real_killpg(pgid, sig)

    monkeypatch.setattr(pdf_module.os, "killpg", spy_killpg)
    return sent, real_killpg


def build_app_with_service(
    manager: AnalysisManager, limiter: RateLimiter, monkeypatch: pytest.MonkeyPatch
) -> tuple[FastAPI, ReportService]:
    """The ``api`` app (:func:`build_app`), with the ``ReportService`` its export routes use."""
    made: list[ReportService] = []

    class RecordedService(ReportService):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(app_main, "ReportService", RecordedService)
    app = build_app(manager, limiter)
    [service] = made
    return app, service


async def reap(job: PdfJob) -> int:
    """Cleanup: kill the child through ``PdfJob.kill`` and directly (should a regression leave it
    outside its own process group), then wait for it. Never a test's evidence of the kill."""
    job.kill()
    with contextlib.suppress(ProcessLookupError):
        job.proc.kill()
    return await job.proc.wait()


def build_app(manager: AnalysisManager, limiter: RateLimiter) -> FastAPI:
    components = Components(
        manager=manager,
        gate=None,
        gateway=None,
        frontend=PeerIdentity(["frontend"], resolver=frontend_only),
        limiter=limiter,
        run_background=False,
    )
    return create_app(manager.settings, components)


def proc_limits(pid: int) -> dict[str, tuple[str, str]]:
    """``/proc/<pid>/limits`` as ``{"Max file size": (soft, hard), ...}``."""
    rows = Path(f"/proc/{pid}/limits").read_text(encoding="ascii").splitlines()[1:]
    matches = (re.match(r"(Max [a-z ]+?)\s{2,}(\S+)\s+(\S+)", row) for row in rows)
    return {m[1]: (m[2], m[3]) for m in matches if m}


def cell_text(fragment: str) -> str:
    """The text of an HTML fragment: tags dropped, entities decoded, whitespace collapsed."""
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def definitions_after(page: str, marker: str) -> list[tuple[str, str]]:
    """The ``dt``/``dd`` pairs, as text, of the first definition list after ``marker``."""
    rest = page[page.index(marker) :]
    block = rest[rest.index("<dl") : rest.index("</dl>")]
    pairs = re.findall(r"<dt>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", block, re.S)
    return [(cell_text(dt), cell_text(dd)) for dt, dd in pairs]


def tool_versions(page: str) -> dict[str, str]:
    """``{tool ID: version cell}`` from the rows of an HTML export's tools table."""
    rest = page[page.index('<section id="tools">') :]
    table = rest[: rest.index("</table>")]
    versions: dict[str, str] = {}
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        if cells:
            tool_id = re.search(r'<span class="mono muted">([^<]+)</span>', cells[0])
            assert tool_id is not None, row
            versions[tool_id[1]] = cell_text(cells[2])
    return versions


@pytest.fixture
def manager(scanner: FakeScanner, clock: FakeClock) -> AnalysisManager:
    m = AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]
    m.ready = True
    return m


@pytest.fixture
def limiter_time() -> FrozenTime:
    return FrozenTime()


@pytest.fixture
def limiter(limiter_time: FrozenTime) -> RateLimiter:
    """The limiter the ``api`` app uses: the production buckets and rates, on a clock the test
    moves (a test can read every bucket's tokens)."""
    limiter = default_limiter()
    for bucket in limiter.buckets.values():
        bucket.clock = limiter_time
        bucket.updated = limiter_time()
    return limiter


@pytest.fixture
async def api(manager: AnalysisManager, limiter: RateLimiter) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=build_app(manager, limiter), client=(FRONTEND_IP, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        yield c
    await manager.shutdown()


# ------------------------------------------------------------------ query routes
@pytest.mark.anyio
async def test_summary_and_tool_routes(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:  # FR-RES-03, FR-COV-02/03
    retained(manager, findings=make_findings(120))
    summary = await api.get(f"/api/analyses/{ANALYSIS_ID}/summary", headers=GET)
    assert summary.status_code == 200, summary.text
    body = summary.json()
    assert body["analysis"]["state"] == "PARTIAL" and body["analysis"]["complete"] is False
    assert body["limitations"] and body["coverage"] and body["summary"]["total"] == 120
    assert body["sonarqube_url"] == "http://sonar.localhost:3100/sonarqube/dashboard"
    assert body["retention_seconds_left"] == 3595 and "findings" not in body
    assert summary.headers["cache-control"] == "no-store"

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
async def test_findings_route_filters_sorts_and_pages(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:  # FR-RES-04, ADR-035 item 2
    """Through the route, against an oracle computed here from the fixture: the severity and tool
    filters both apply (each changes the count), ``sort``/``order`` give the exact expected
    sequence, ``offset``/``limit`` the exact slice, and consecutive pages neither overlap nor
    miss a finding. Paths are unique in the fixture, so the path order is total."""
    findings = mixed_findings(125)
    retained(manager, findings=findings)
    url = f"/api/analyses/{ANALYSIS_ID}/findings"

    async def page(*params: tuple[str, str]) -> dict[str, Any]:
        r = await api.get(url, params=list(params), headers=GET)
        assert r.status_code == 200, r.text
        result: dict[str, Any] = r.json()
        return result

    semgrep = [f for f in findings if f.sources[0].tool == "semgrep"]
    severe = [f for f in semgrep if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    assert len(semgrep) == 25 and len(severe) == 10  # the severity filter is visible
    assert len({f.location.path for f in severe}) == len(severe)
    ascending = [f.id for f in sorted(severe, key=lambda f: f.location.path)]
    descending = ascending[::-1]

    filters = (("severity", "critical"), ("severity", "high"), ("tool", "semgrep"))
    by_path = (("sort", "path"), ("limit", "5"), ("offset", "2"))
    desc = await page(*filters, *by_path, ("order", "desc"))
    assert desc["total"] == 10 and desc["summary"]["total"] == 10
    assert desc["summary"]["by_severity"] == {
        "critical": 5, "high": 5, "medium": 0, "low": 0, "info": 0,
    }  # fmt: skip
    assert desc["summary"]["by_tool"] == {"semgrep": 10}
    assert [i["id"] for i in desc["items"]] == descending[2:7]
    assert {i["severity"] for i in desc["items"]} <= {"critical", "high"}
    assert desc["sort"] == "path" and desc["descending"] is True
    assert desc["offset"] == 2 and desc["limit"] == 5
    asc = await page(*filters, *by_path, ("order", "asc"))
    assert [i["id"] for i in asc["items"]] == ascending[2:7] != descending[2:7]
    assert asc["descending"] is False

    assert (await page(("tool", "semgrep"), ("limit", "1")))["total"] == 25
    assert (await page(("severity", "critical"), ("limit", "1")))["total"] == 25
    default = await page(*filters)  # severity order, the most severe first
    assert [i["severity"] for i in default["items"]] == ["critical"] * 5 + ["high"] * 5
    assert default["sort"] == "severity" and default["descending"] is False

    seen: list[str] = []
    for offset in range(0, 12, 3):
        chunk = await page(*filters, ("sort", "path"), ("order", "desc"), ("limit", "3"),
                           ("offset", str(offset)))  # fmt: skip
        assert chunk["total"] == 10 and len(chunk["items"]) == min(3, 10 - offset)
        seen.extend(i["id"] for i in chunk["items"])
    assert seen == descending  # in order, no overlap, nothing missed
    beyond = await page(*filters, ("offset", "10"))
    assert beyond["total"] == 10 and beyond["items"] == []

    # The live API keeps the SonarQube links (the native UI is reachable while retained).
    sonar = await api.get(url, params={"tool": "sonarqube", "limit": 1}, headers=GET)
    assert sonar.json()["items"][0]["sources"][0]["url"] == SONAR_LINK

    bad_queries: list[dict[str, str]] = [
        {"severity": "severe"}, {"limit": "0"}, {"limit": "501"}, {"sort": "random"},
        {"order": "up"}, {"cwe": "79"}, {"tool": "Bad Tool"}, {"q": "x" * 201},
    ]  # fmt: skip
    for bad in bad_queries:
        refused = await api.get(url, params=bad, headers=GET)
        assert refused.status_code == 422, bad
        assert "severe" not in refused.text and "x" * 50 not in refused.text  # input not echoed


@pytest.mark.anyio
async def test_findings_route_serves_only_https_references(
    api: httpx.AsyncClient, manager: AnalysisManager
) -> None:  # ST-XSS-04
    """References as the finding contract accepts them (up to eight strings, any scheme), put
    into the manager directly, not through ``make_finding`` (which already filters them):
    ``javascript:``, ``data:``, ``http:``, ``vbscript:``, ``ftp:``, protocol-relative, a leading
    space, mixed-case schemes (``JaVaScRiPt:``, ``DATA:``, ``HTTPS://``: the rule is the literal
    ``https://`` prefix) and duplicates. The route returns exactly the ``https://`` links of each
    finding, in order and once; the stored findings keep theirs (precondition: the filter is
    the API's, applied to each response, and does not alter the retained results)."""
    hostile_a = [
        "javascript:alert(document.cookie)",
        "https://cwe.mitre.org/data/definitions/79.html",
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "http://insecure.invalid/advisory",
        "vbscript:msgbox(1)",
        "JaVaScRiPt:alert(2)",
        "HTTPS://mixed-case.invalid/advisory",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-10001",
    ]
    hostile_b = [
        "vbScript:msgbox(2)",
        " https://leading-space.invalid/x",
        "https://example.invalid/a",
        "DATA:text/html,<b>x</b>",
        "https://example.invalid/a",
        "ftp://files.invalid/x",
        "//protocol-relative.invalid/x",
        "Javascript:alert(3)",
    ]
    kept = {
        0: ["https://cwe.mitre.org/data/definitions/79.html",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-10001"],
        1: ["https://example.invalid/a"],
    }  # fmt: skip
    findings = [
        Finding.model_validate(f.model_dump() | {"references": (hostile_a, hostile_b)[i % 2]})
        for i, f in enumerate(make_findings(10))
    ]
    retained(manager, findings=findings)
    assert [f.references for f in manager.analyses[ANALYSIS_ID].findings] == [
        (hostile_a, hostile_b)[i % 2] for i in range(10)
    ]  # the contract accepted them all: only the API stands between them and the client
    expected = {f.id: kept[i % 2] for i, f in enumerate(findings)}

    r = await api.get(f"/api/analyses/{ANALYSIS_ID}/findings", params={"limit": 100}, headers=GET)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert len(items) == 10
    assert {i["id"]: i["references"] for i in items} == expected
    lowered = r.text.lower()
    for needle in ("javascript:", "vbscript:", "data:text", "http://insecure", "ftp://",
                   "//protocol-relative", "leading-space", "mixed-case"):  # fmt: skip
        assert needle not in lowered, needle
    assert [f.references for f in manager.analyses[ANALYSIS_ID].findings] == [
        (hostile_a, hostile_b)[i % 2] for i in range(10)
    ]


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
async def test_html_export_route_carries_versions_source_and_vulnerability_db(
    api: httpx.AsyncClient, manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch
) -> None:  # FR-EXP-04, FR-RES-07
    """The HTML export served by the route (``en`` and ``pt-BR``) for the retained analysis
    states, as text in its tables and definition lists: each tool's version, in that tool's
    row; the source descriptor (kind, URL, reference, history scan); and the whole
    vulnerability-database block, in order: schema version, database date, download time,
    digest, age and staleness. The PDF export of the same route (both languages, a PDF served)
    lays out a print HTML, captured on its way to the child, that states the same values in the
    same places. The JSON export of the same route carries the same values. The deep content
    checks (fallbacks) are in ``test_reporting.py``."""
    pdf_inputs = record_pdf_inputs(monkeypatch)
    source = SourceSpec(
        kind="git", url="https://github.com/octo/repo.git", ref="release/2026.12", history=True
    )
    a = retained(manager, findings=make_findings(10), source=source)
    vulndb = VulnDbInfo(
        present=True,
        schema_version=2,
        updated_at="2026-12-07T18:00:00+00:00",
        downloaded_at="2026-12-08T06:30:00+00:00",
        age_hours=20.5,
        stale=True,
        digest="sha256:" + "0123456789abcdef" * 4,
    )
    a.vulnerability_db = vulndb
    versions = {adapter.id: adapter.version for adapter in REPORT_ADAPTERS}
    url = f"/api/analyses/{ANALYSIS_ID}/export"

    for lang, words in (("en", EN), ("pt-BR", PT_BR)):
        r = await api.get(f"{url}/html", params={"lang": lang}, headers=GET)
        assert r.status_code == 200, r.text[:200]
        assert 'class="print"' not in r.text  # the screen layout
        printed = await api.get(f"{url}/pdf", params={"lang": lang}, headers=GET)
        assert printed.status_code == 200, printed.text[:200]
        assert printed.content.startswith(b"%PDF-"), lang
        print_html = pdf_inputs.pop().decode("utf-8")
        assert pdf_inputs == [] and 'class="print"' in print_html  # one child, print layout
        for page in (r.text, print_html):
            assert tool_versions(page) == versions, lang
            assert definitions_after(page, '<section id="analysis">')[:4] == [
                (words["source"], words["source.git"]),
                ("URL", "https://github.com/octo/repo.git"),
                (words["ref"], "release/2026.12"),
                (words["history_scan"], words["yes"]),
            ], lang
            assert definitions_after(page, f"<h3>{words['vulndb']}</h3>") == [
                (words["vulndb_schema"], "2"),
                (words["vulndb_updated"], "2026-12-07T18:00:00+00:00"),
                (words["vulndb_downloaded"], "2026-12-08T06:30:00+00:00"),
                (words["vulndb_digest"], "sha256:" + "0123456789abcdef" * 4),
                (words["vulndb_age"], "20.5"),
                (words["vulndb_stale"], words["yes"]),
            ], lang

    r = await api.get(f"{url}/json", headers=GET)
    assert r.status_code == 200, r.text[:200]
    document = r.json()
    assert {t["id"]: t["version"] for t in document["tools"]} == versions
    assert {k: document["source"][k] for k in ("kind", "url", "ref", "history")} == {
        "kind": "git", "url": "https://github.com/octo/repo.git", "ref": "release/2026.12",
        "history": True,
    }  # fmt: skip
    assert document["vulnerability_db"] == vulndb.model_dump(mode="json")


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


# ------------------------------------------------------------------ export limits
@pytest.mark.anyio
async def test_export_route_rate_limit(
    api: httpx.AsyncClient,
    manager: AnalysisManager,
    limiter: RateLimiter,
    limiter_time: FrozenTime,
) -> None:  # ADR-035 item 8
    """The export route draws on the production limiter's ``exports`` bucket (20 per minute,
    burst 10), shared by every format: with the clock held, ten exports are served, the next
    one gets 429 ``RATE_LIMITED`` before any export starts (no lease, no PDF child), and the
    bucket refills at exactly one token per 3 s: none 2 s after it ran dry, one (and only one)
    at exactly 3 s, none 2.999 s after that token was taken, one again 4 s after it.

    Which bucket: the limiter the app uses is read directly. The ten exports take exactly ten
    tokens from ``exports`` and none from any other bucket (``auth`` has the same rate and
    burst, so the 429s alone would not tell them apart); neither the refused exports nor the
    query route take any.

    ``TokenBucket`` refills ``elapsed * per_minute / 60`` tokens and serves a request when at
    least one is there, and rates are whole tokens per minute: a token at 3 s needs at least
    20 per minute, none at 2.999 s needs fewer than 20.007, so only 20 fits (19 gives none at
    3 s, 21 gives one at 2.999 s). The 3 s step is exact in floating point (``3 * (20 / 60)``
    and ``2 * (20 / 60) + 20 / 60`` both round to 1.0)."""
    full = {key: bucket.capacity for key, bucket in limiter.buckets.items()}

    def tokens() -> dict[str, float]:
        return {key: bucket.tokens for key, bucket in limiter.buckets.items()}

    assert tokens() == full and full["exports"] == full["auth"] == 10
    assert limiter.buckets["exports"].refill_per_second == limiter.buckets["auth"].refill_per_second
    retained(manager, findings=make_findings(5))
    url = f"/api/analyses/{ANALYSIS_ID}/export"
    for n in range(10):
        r = await api.get(f"{url}/{('json', 'html')[n % 2]}", headers=GET)
        assert r.status_code == 200, (n, r.text[:200])
        assert tokens() == full | {"exports": 10 - (n + 1)}, n  # only the export bucket
    for fmt in ("pdf", "json", "html"):
        refused = await api.get(f"{url}/{fmt}", headers=GET)
        assert refused.status_code == 429 and refused.json()["error"] == "RATE_LIMITED", fmt
    assert manager.exports == {}
    assert tokens() == full | {"exports": 0}

    async def status_at(now: float) -> int:
        limiter_time.now = now
        r = await api.get(f"{url}/json", headers=GET)
        assert r.status_code in (200, 429), r.text[:200]
        if r.status_code == 429:
            assert r.json()["error"] == "RATE_LIMITED"
        return r.status_code

    assert await status_at(2.0) == 429  # 2/3 of a token
    assert await status_at(3.0) == 200  # exactly one token, 3 s after the bucket ran dry
    assert await status_at(3.0) == 429  # and only one
    assert await status_at(3.0 + 2.999) == 429  # just short of the next one
    assert await status_at(3.0 + 4.0) == 200
    # The queries do not draw on the export bucket.
    drawn = tokens()
    assert (await api.get(f"/api/analyses/{ANALYSIS_ID}/summary", headers=GET)).status_code == 200
    assert tokens() == drawn == full | {"exports": drawn["exports"]}  # no other bucket, ever


@pytest.mark.anyio
async def test_at_most_four_exports_at_a_time(manager: AnalysisManager) -> None:  # ADR-035 #8
    """Four open exports make a fifth one (any format) wait: 429 ``EXPORT_BUSY`` with no lease
    taken. Once the four are drained, an export is accepted again."""
    retained(manager)
    service = ReportService(manager, manager.clock)
    held = [await service.export(ANALYSIS_ID, "json", "en") for _ in range(4)]
    with pytest.raises(ApiError) as busy:
        await service.export(ANALYSIS_ID, "html", "en")
    assert busy.value.status == 429 and busy.value.code == "EXPORT_BUSY"
    assert len(manager.exports[ANALYSIS_ID]) == 4
    for export in held:
        async for _ in export.body:
            pass
    assert service.active == 0 and manager.exports == {}
    again = await service.export(ANALYSIS_ID, "html", "en")
    assert b"".join([chunk async for chunk in again.body]).startswith(b"<!DOCTYPE html>")
    assert service.active == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_one_pdf_export_at_a_time(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch
) -> None:  # ADR-035 item 8
    """The PDF slot is held for the whole export, the layout included.

    During the layout: while the first PDF export is still inside ``service.export`` (its
    child running, laying out ``PDF_MAX_FINDINGS`` (10,000) findings, the most a PDF lists, no
    PDF byte yet, before and after the checks), a second PDF export gets 429 ``EXPORT_BUSY``
    and starts no second child, and a JSON export is still served. Its client leaving frees the
    slot: the export ends with ``EXPORT_CANCELLED``, which it reports only when the child was
    killed before writing its first PDF byte, and the child died of SIGKILL (it was not
    awaited); no lease is left. The export ends within 5 s of the client leaving (the route
    polls every 0.5 s), measured from the disconnect signal.

    Timings: in the dev image, a layout of 10,000 findings (``PdfJob.start`` to the first PDF
    byte) was measured at 16 to 18 s in one series of runs and 28.5 to 30 s in another, on a
    host running other test suites at the same time. The 10 s bounds below are hang guards; the
    5 s bound after the disconnect also catches a kill that waits seconds after the client left,
    which the hang guards would miss on a fast host.

    After the first chunk: while one PDF export is open (first bytes read, body not drained), a
    second PDF export gets 429 ``EXPORT_BUSY`` before any lease or child exists, a JSON export
    is still served, and the PDF slot is free again once the first stream is closed."""
    count = PDF_MAX_FINDINGS
    a = retained(manager, findings=make_findings(count))
    jobs = record_pdf_jobs(monkeypatch)
    service = ReportService(manager, manager.clock)
    client_left = asyncio.Event()

    async def disconnected() -> bool:
        return client_left.is_set()

    laying_out = asyncio.create_task(
        service.export(ANALYSIS_ID, "pdf", "en", disconnected=disconnected)
    )
    try:
        async with asyncio.timeout(30):
            while not jobs:
                await asyncio.sleep(0.05)
        layout = jobs[0]
        assert not laying_out.done() and layout.proc.returncode is None  # no PDF byte yet
        assert service.active_pdf == 1 and len(manager.exports[ANALYSIS_ID]) == 1
        async with asyncio.timeout(10):  # hang guard (a second layout would take 16 s or more)
            with pytest.raises(ApiError) as busy_in_layout:
                await service.export(ANALYSIS_ID, "pdf", "pt-BR")
        assert busy_in_layout.value.status == 429 and busy_in_layout.value.code == "EXPORT_BUSY"
        assert len(jobs) == 1 and len(manager.exports[ANALYSIS_ID]) == 1
        served = await service.export(ANALYSIS_ID, "json", "en")
        served_body = b"".join([chunk async for chunk in served.body])
        assert len(json.loads(served_body)["findings"]) == count
        assert service.active_pdf == 1 and len(manager.exports[ANALYSIS_ID]) == 1
        assert not laying_out.done() and layout.proc.returncode is None  # all during the layout
        client_left.set()
        left_at = time.monotonic()
        async with asyncio.timeout(10):  # hang guard, under the shortest layout measured
            with pytest.raises(ApiError) as left:
                await laying_out
        after_leaving = time.monotonic() - left_at
        # Killed before its first PDF byte (EXPORT_CANCELLED), so its layout was not awaited.
        assert left.value.code == "EXPORT_CANCELLED"
        assert after_leaving < 5, after_leaving
        assert layout.proc.returncode == -signal.SIGKILL
        assert layout.killed  # by the export (the cleanup below kills too)
    finally:
        laying_out.cancel()
        await asyncio.gather(laying_out, return_exceptions=True)
        for job in jobs:
            await reap(job)
    assert left.value.code == "EXPORT_CANCELLED"
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}

    a.findings = make_findings(30)
    jobs.clear()
    held = await service.export(ANALYSIS_ID, "pdf", "en")
    assert (await anext(held.body)).startswith(b"%PDF-")
    assert service.active_pdf == 1 and len(jobs) == 1
    with pytest.raises(ApiError) as busy:
        await service.export(ANALYSIS_ID, "pdf", "pt-BR")
    assert busy.value.status == 429 and busy.value.code == "EXPORT_BUSY"
    assert len(jobs) == 1 and len(manager.exports[ANALYSIS_ID]) == 1

    document = await service.export(ANALYSIS_ID, "json", "en")
    body = b"".join([chunk async for chunk in document.body])
    assert json.loads(body)["analysis"]["id"] == ANALYSIS_ID
    assert service.active_pdf == 1 and len(manager.exports[ANALYSIS_ID]) == 1

    await held.body.aclose()  # type: ignore[attr-defined]
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}
    again = await service.export(ANALYSIS_ID, "pdf", "pt-BR")
    assert b"".join([chunk async for chunk in again.body]).startswith(b"%PDF-")
    assert len(jobs) == 2 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_an_export_in_an_unsupported_language_is_refused(manager: AnalysisManager) -> None:
    retained(manager)
    service = ReportService(manager, manager.clock)
    with pytest.raises(ApiError) as language:
        await service.export(ANALYSIS_ID, "json", "fr")
    assert language.value.status == 400 and language.value.code == "UNSUPPORTED_LANGUAGE"
    assert service.active == 0 and manager.exports == {}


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
    """The purge lands while the child lays out 4000 findings (its input sent, no PDF byte yet):
    the purge itself kills the child (``PdfJob.kill`` called before ``purge()`` returns), the
    child dies of SIGKILL, the export ends with 410 and the slot and the lease are released."""
    retained(manager, findings=make_findings(4000))
    service = ReportService(manager, manager.clock)
    jobs: list[PdfJob] = []
    real_start = PdfJob.start

    async def recording_start(html: bytes, on_spawn: OnSpawn = None) -> PdfJob:
        job = await real_start(html, on_spawn=on_spawn)
        jobs.append(job)
        return job

    pdf_module_start = PdfJob.start
    PdfJob.start = recording_start  # type: ignore[method-assign]
    try:
        task = asyncio.create_task(service.export(ANALYSIS_ID, "pdf", "en"))
        async with asyncio.timeout(30):
            while not jobs:
                await asyncio.sleep(0.05)
        assert not task.done() and jobs[0].proc.returncode is None and not jobs[0].killed
        await manager.purge(ANALYSIS_ID, "discarded")
        assert jobs[0].killed  # by the purge, before it returned
        with pytest.raises(ApiError) as gone:
            await task
    finally:
        PdfJob.start = pdf_module_start  # type: ignore[method-assign]
    assert gone.value.status == 410
    assert jobs[0].proc.returncode == -signal.SIGKILL
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_client_gone_kills_the_pdf_child(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client takes the first chunk and stops reading: the rest of the PDF does not fit in
    the pipe and the stream buffer, so the child stays blocked writing (precondition, 1 s). When
    the stream is closed, the child is killed at once (before ``aclose()`` returns, not when the
    stream is garbage-collected) through its process group: every signal ``PdfJob.kill`` sends
    is SIGKILL to the child's own group (``killpg`` spied; the group ID is the child's PID and
    not ours). The child dies of SIGKILL and no process is left in that group. The worker has
    no grandchildren, so the group signal is proven by the spy, not by a surviving process."""
    retained(manager, findings=glyph_findings(24))
    jobs = record_pdf_jobs(monkeypatch)
    group_signals: list[tuple[int, int]] = []
    real_killpg = os.killpg

    def spy_killpg(pgid: int, sig: int) -> None:
        group_signals.append((pgid, sig))
        real_killpg(pgid, sig)

    monkeypatch.setattr(pdf_module.os, "killpg", spy_killpg)
    service = ReportService(manager, manager.clock)
    export = await service.export(ANALYSIS_ID, "pdf", "en")
    first = await anext(export.body)
    assert first.startswith(b"%PDF-") and len(jobs) == 1
    job = jobs[0]
    try:
        await asyncio.sleep(1.0)
        assert job.proc.returncode is None and not job.killed  # still writing, not done
        group = os.getpgid(job.proc.pid)
        assert group == job.proc.pid != os.getpgid(0) and group_signals == []
        await export.body.aclose()  # type: ignore[attr-defined]
        assert job.killed
        sent = list(group_signals)  # before the cleanup below signals anything
        assert sent and set(sent) == {(group, signal.SIGKILL)}
        assert await asyncio.wait_for(job.proc.wait(), 10) == -signal.SIGKILL
        assert not group_alive(group)  # before the cleanup below kills anything
    finally:
        await reap(job)
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_server_cancelling_the_stream_kills_the_pdf_child(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """How the server really stops a download: the real route and Starlette's
    ``StreamingResponse`` under the ASGI spec version Uvicorn's HTTP protocols announce (2.3),
    whose disconnect listener cancels the task iterating the body. The client leaves right after
    the first PDF bytes; the child, still writing, is SIGKILLed before the app returns; the client
    never receives a completed body; the lease and the PDF slot are released (the next PDF
    export is served)."""
    a = retained(manager, findings=glyph_findings(24))
    jobs = record_pdf_jobs(monkeypatch)
    app = build_app(manager, default_limiter())
    path = f"/api/analyses/{ANALYSIS_ID}/export/pdf"
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"lang=en",
        "root_path": "",
        "headers": [(b"host", HOST.encode()), (b"sec-fetch-site", b"same-origin")],
        "client": (FRONTEND_IP, 50000),
        "server": ("127.0.0.1", 3000),
    }
    gone = asyncio.Event()
    requested = False
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        nonlocal requested
        if not requested:
            requested = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if message["type"] == "http.response.body" and message.get("body"):
            gone.set()  # the client leaves once the first bytes reached it

    try:
        async with asyncio.timeout(120):
            await app(scope, receive, send)
        assert len(jobs) == 1 and jobs[0].killed  # during the cancellation, not later
        assert await asyncio.wait_for(jobs[0].proc.wait(), 10) == -signal.SIGKILL
    finally:
        for job in jobs:
            await reap(job)
    assert sent[0]["type"] == "http.response.start" and sent[0]["status"] == 200
    bodies = [m for m in sent[1:] if m["type"] == "http.response.body"]
    assert bodies and bodies[0]["body"].startswith(b"%PDF-")
    assert all(m.get("more_body") is True for m in bodies)  # never presented as complete
    assert manager.exports == {}

    a.findings = make_findings(5)
    transport = httpx.ASGITransport(app=app, client=(FRONTEND_IP, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        again = await c.get(path, headers=GET)
    assert again.status_code == 200 and again.content.startswith(b"%PDF-")
    assert len(jobs) == 2 and manager.exports == {}


@pytest.mark.anyio
async def test_purge_while_the_pdf_child_starts_kills_it(manager: AnalysisManager) -> None:
    """The purge lands once ``PdfJob.start`` has sent the input but before it returns to the
    export: the kill registered at the spawn (``on_spawn``) kills the child during the purge,
    and the export, back from ``start()``, sees the cancelled lease and answers 410."""
    retained(manager, findings=make_findings(2000))
    service = ReportService(manager, manager.clock)
    jobs: list[PdfJob] = []
    killed_by_purge: list[bool] = []
    real_start = PdfJob.start

    async def start_then_purge(html: bytes, on_spawn: OnSpawn = None) -> PdfJob:
        job = await real_start(html, on_spawn=on_spawn)
        jobs.append(job)
        assert not job.killed
        await manager.purge(ANALYSIS_ID, "discarded")  # before start() returns to the export
        killed_by_purge.append(job.killed)
        return job

    PdfJob.start = start_then_purge  # type: ignore[method-assign]
    try:
        async with asyncio.timeout(10):  # far less than the render: the child is not awaited
            with pytest.raises(ApiError) as gone:
                await service.export(ANALYSIS_ID, "pdf", "en")
    finally:
        PdfJob.start = real_start  # type: ignore[method-assign]
    assert gone.value.status == 410 and gone.value.code == "ANALYSIS_DISCARDED"
    assert killed_by_purge == [True]
    assert jobs[0].proc.returncode == -signal.SIGKILL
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

    async def recording_start(html: bytes, on_spawn: OnSpawn = None) -> PdfJob:
        job = await real_start(html, on_spawn=on_spawn)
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
async def test_exports_write_no_file(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:  # FR-EXP-05
    """Every path this process opens for writing during three exports (JSON, HTML, PDF) is
    recorded (audit hook): there is none, not even a file of the PDF child's ``/proc`` directory
    (its OOM score is set by ``choom`` in the child, not by this process). Exactly one PDF child
    was started. The PDF child itself cannot write any file (``RLIMIT_FSIZE`` 0, tests below).

    The hook is shown to report (positive controls, hook still active): a regular file really
    written, this process's own OOM score by ``/proc/self`` and by its PID, and the PDF child's
    ``oom_score_adj`` and ``oom_adj`` (the child is gone by then; the attempt is reported all
    the same since the audit event comes before the open)."""
    retained(manager, findings=make_findings(50))
    service = ReportService(manager, manager.clock)
    spawned = spy_pdf_spawns(monkeypatch)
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
        during_exports = list(writes)
        [child] = [proc.pid for proc in spawned]  # the PDF export started exactly one child
        control = tmp_path / "control.bin"
        control.write_bytes(b"synthetic")  # a real file write
        for own in ("/proc/self/oom_score_adj", f"/proc/{os.getpid()}/oom_score_adj"):
            with open(own, "w", encoding="ascii"):  # opened, nothing written: score unchanged
                pass
        for name in ("oom_score_adj", "oom_adj"):
            path = f"/proc/{child}/{name}"
            with contextlib.suppress(FileNotFoundError), open(path, "w", encoding="ascii"):
                pass
    finally:
        active = False
    assert during_exports == []
    assert writes == [
        str(control),
        "/proc/self/oom_score_adj",
        f"/proc/{os.getpid()}/oom_score_adj",
        f"/proc/{child}/oom_score_adj",
        f"/proc/{child}/oom_adj",
    ]


# ------------------------------------------------------------------ the PDF child process
@pytest.mark.anyio
async def test_process_probes_see_a_live_pdf_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Positive control for the "nothing left" checks of this module: ``group_alive`` and
    ``pdf_child_processes`` do see a live PDF child (held at the gate, so it is certainly alive
    while they look), and stop seeing it once it is killed and reaped."""
    gate_pdf_children(monkeypatch, tmp_path)
    job = await PdfJob.start(b"<!DOCTYPE html><p>synthetic</p>")
    pid = job.proc.pid
    try:
        alive, listed = group_alive(pid), pdf_child_processes()
    finally:
        job.kill()
        code = await job.wait()
    assert alive and pid in listed
    assert code == -signal.SIGKILL
    assert not group_alive(pid) and pid not in pdf_child_processes()


@pytest.mark.anyio
async def test_pdf_child_is_confined_as_started(monkeypatch: pytest.MonkeyPatch) -> None:
    """The child exactly as ``PdfJob.start`` spawns it (not the helpers alone), inspected from
    outside while it renders a long document: the spawned PID is the Python interpreter running
    ``python -P -m app.reporting.pdf_child`` (``choom`` and ``prlimit`` ``exec``ed in place, so
    the PID ``kill`` signals is the renderer's); OOM score 1000 (the OOM killer picks it before
    the API); no file and no core dump, 150 s of CPU, 256 open files, 4 GiB of address space;
    its own session and process group (``killpg`` reaches it and nothing else); and exactly the
    allowlisted environment, so a variable of the API process (a canary here) never reaches it.

    Reading ``/proc`` right after ``start()`` returns sees the running renderer. ``start()``
    awaits ``drain()`` before it returns; whatever is not left in the stdin transport's buffer
    then (its size is read right after ``start()`` returns, with no ``await`` in between) has
    been written into the pipe. That is more than the pipe's capacity (measured with
    ``F_GETPIPE_SZ`` on the very pipe ``start()`` writes to), so the child has already read part
    of the input, which ``pdf_worker`` does only after ``pdf_child`` confined the process. That
    the values already hold when Python starts is the subject of
    ``test_pdf_child_is_confined_from_exec_before_python_runs``."""
    monkeypatch.setenv(CANARY_ENV, CANARY_VALUE)
    expected = child_environment()
    assert CANARY_ENV not in expected
    capacities: list[int] = []
    real_exec = asyncio.create_subprocess_exec

    async def measuring_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        proc = await real_exec(*args, **kwargs)
        assert proc.stdin is not None  # nothing written yet
        pipe = proc.stdin.transport.get_extra_info("pipe")
        capacities.append(fcntl.fcntl(pipe.fileno(), fcntl.F_GETPIPE_SZ))
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", measuring_exec)
    html = b"<!DOCTYPE html>" + b"<p>synthetic</p>" * 40000
    job = await PdfJob.start(html)
    assert job.proc.stdin is not None
    still_buffered = job.proc.stdin.transport.get_write_buffer_size()  # no await since start()
    pid = job.proc.pid
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1]
        oom = Path(f"/proc/{pid}/oom_score_adj").read_text(encoding="ascii").strip()
        limits = proc_limits(pid)
        raw_env = Path(f"/proc/{pid}/environ").read_bytes()
        session, group = os.getsid(pid), os.getpgid(pid)
        assert job.proc.returncode is None  # read from the running child
    finally:
        code = await reap(job)
    assert code == -signal.SIGKILL  # it was still running when killed
    [capacity] = capacities
    assert capacity > 0
    assert len(html) - still_buffered > capacity  # the child had read input: it was confined
    assert exe == os.path.realpath(sys.executable)
    assert [os.fsdecode(arg) for arg in argv] == list(PDF_CHILD)
    assert oom == "1000"
    assert limits["Max file size"] == ("0", "0")
    assert limits["Max core file size"] == ("0", "0")
    assert limits["Max cpu time"] == ("150", "150")
    assert limits["Max open files"] == ("256", "256")
    assert limits["Max address space"] == (str(4 * 1024**3), str(4 * 1024**3))
    assert session == pid and group == pid and os.getsid(0) != pid
    env = dict(entry.decode().split("=", 1) for entry in raw_env.split(b"\0") if entry)
    assert env == expected
    assert CANARY_VALUE.encode() not in raw_env


@pytest.mark.anyio
async def test_pdf_child_runs_no_python_code_between_fork_and_exec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``PdfJob.start`` spawns the child through ``asyncio.create_subprocess_exec`` with exactly
    these arguments: the production command written out here (:data:`PRODUCTION_COMMAND`:
    ``/usr/bin/choom -n 1000 --``, then ``/usr/bin/prlimit --fsize=0 --core=0 --cpu=150
    --nofile=256 --as=4294967296 --``, then ``python -P -m app.reporting.pdf_child``), which is
    also what ``child_command()`` returns; stdin and stdout piped, stderr to ``/dev/null``, the
    allowlisted environment, ``cwd=/`` and a new session (``setsid()``, done by CPython's C
    code). There is no ``preexec_fn``, and ``subprocess.Popen`` (where asyncio forks) receives
    none and the same command: no Python code runs in the child between fork and exec, which
    can deadlock in a process with threads. The child spawned that way renders (a PDF comes
    back)."""
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    popen_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    real_exec = asyncio.create_subprocess_exec
    real_popen = subprocess.Popen

    async def spy_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        calls.append((args, dict(kwargs)))
        return await real_exec(*args, **kwargs)

    class RecordingPopen(real_popen):  # type: ignore[misc,valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            popen_calls.append((args, dict(kwargs)))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy_exec)
    monkeypatch.setattr(subprocess, "Popen", RecordingPopen)
    job = await PdfJob.start(b"<!DOCTYPE html><p>synthetic</p>")
    try:
        first = await job.first_chunk()
    finally:
        await reap(job)
    assert first.startswith(b"%PDF-")
    assert calls == [
        (
            PRODUCTION_COMMAND,
            {
                "stdin": asyncio.subprocess.PIPE,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.DEVNULL,
                "env": child_environment(),
                "cwd": "/",
                "start_new_session": True,
            },
        )
    ]
    assert child_command() == list(PRODUCTION_COMMAND)
    [(popen_args, popen_kwargs)] = popen_calls
    assert tuple(popen_args[0]) == PRODUCTION_COMMAND
    assert popen_kwargs.get("preexec_fn") is None
    assert popen_kwargs["start_new_session"] is True


def test_pdf_child_confines_itself_before_any_third_party_code(tmp_path: Path) -> None:
    """The child's real entry point, run with the Python command of ``PdfJob.start`` but without
    the wrappers (:func:`run_child_probe`: ``python -P -m app.reporting.pdf_child``, the child
    environment, ``cwd=/``), so that it starts unconfined and ``confine()`` is seen at work, with
    the recording probe (:data:`CHILD_PROBE`) as its ``sitecustomize``.

    ``confine()`` runs whole, in its order (the OOM score, then FSIZE, CORE, CPU, NOFILE, AS,
    each set soft == hard), before the first read of the input. At each of its steps, nothing
    outside the standard library is loaded but the platform's own modules (``app``,
    ``dsp_common``), the entry point (``__main__``) and the probe: no module of WeasyPrint or of
    the libraries it loads; and no native library of the renderer is mapped into the process
    (:data:`RENDERER_LIBRARIES`, ``/proc/self/maps``: fontconfig loading its configuration,
    for instance, would show there and not among the modules). Each step sees the previous ones
    in effect.

    Preconditions (the probe sees the difference confinement makes): when ``confine()`` starts,
    the OOM score is not 1000 and at least one limit is not yet its confined value (the
    container may already start some at the confined value, core dumps at 0 for instance).

    Positive control: at the first and only read of the document (bounded at ``MAX_INPUT + 1``
    bytes), every limit is set and the OOM score is 1000, WeasyPrint and the libraries it
    imports are loaded, and fontconfig or Pango is mapped: the probe does see them when they are
    there. Then the child renders (a PDF on stdout, exit 0)."""
    code, out, err, probe = run_child_probe(tmp_path)
    assert code == 0 and out.startswith(b"%PDF-"), err[-2000:]
    steps = probe["confine"]
    assert [s["step"] for s in steps] == list(CONFINE_STEPS)
    assert [s.get("value") for s in steps[1:]] == list(CONFINED.values())
    before = steps[0]
    assert before["oom"] != "1000"
    assert any(before["limits"][name] != value for name, value in CONFINED.items())
    for done, step in enumerate(steps):
        loaded = tops(step["modules"])
        assert loaded <= BEFORE_CONFINE, (step["step"], step["modules"])
        assert not loaded & RENDERER, step["step"]
        assert renderer_libraries(step["libraries"]) == [], (step["step"], step["libraries"])
        assert "libc.so.6" in step["libraries"], step["step"]  # the maps were read
        assert "app.reporting.pdf" in step["modules"], step["step"]
        assert "app.reporting.pdf_worker" not in step["modules"], step["step"]
        assert (step["oom"] == "1000") == (done > 0), step["step"]
        for name in CONFINE_STEPS[1:done]:
            assert step["limits"][name] == CONFINED[name], (step["step"], name)
    [read] = probe["reads"]
    assert read["size"] == pdf_worker.MAX_INPUT + 1
    assert read["limits"] == CONFINED and read["oom"] == "1000"
    loaded = tops(read["modules"])
    assert {"weasyprint", "pydyf", "tinycss2", "cssselect2", "tinyhtml5", "cffi"} <= loaded
    assert "app.reporting.pdf_worker" in read["modules"]
    mapped = renderer_libraries(read["libraries"])
    assert any(name.startswith(("libfontconfig", "libpango")) for name in mapped), mapped


@pytest.mark.parametrize(
    ("refused", "error"),
    [
        ("oom_score_adj", b"PermissionError: [Errno 13] synthetic refusal"),
        *((name, b"ValueError: synthetic refusal") for name in CONFINED),
    ],
    ids=["oom_score_adj", *(f"RLIMIT_{name}" for name in CONFINED)],
)
def test_pdf_child_fails_closed_when_it_cannot_confine_itself(
    tmp_path: Path, refused: str, error: bytes
) -> None:
    """The child's real entry point (as above) with one step of ``confine()`` refused: the OOM
    score cannot be written, or one of the five ``setrlimit`` calls fails. The entry point ends
    at that step: the steps after it are not attempted, the error propagates (exit 1, the error
    on stderr), stdin is never read, no PDF is printed, and WeasyPrint and the libraries it
    loads were never imported (none loaded when the interpreter exits) nor their native
    libraries mapped."""
    code, out, err, probe = run_child_probe(tmp_path, refused)
    assert probe["reads"] == []  # nothing read: the failure came before the input
    assert code == 1 and out == b"", err[-2000:]
    assert error in err
    steps = [s["step"] for s in probe["confine"]]
    assert steps == list(CONFINE_STEPS[: CONFINE_STEPS.index(refused) + 1])
    assert not tops(probe["at_exit"]) & RENDERER, probe["at_exit"]
    assert "app.reporting.pdf_worker" not in probe["at_exit"]
    assert "libc.so.6" in probe["libraries_at_exit"]  # the maps were read
    assert renderer_libraries(probe["libraries_at_exit"]) == [], probe["libraries_at_exit"]


@pytest.mark.anyio
async def test_pdf_child_is_confined_from_exec_before_python_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The OOM score and the five limits already hold at the first observation that shows
    Python running in the child, before the platform's code (the entry point, ``confine()``)
    could run: only the wrappers can have set them, so the OOM killer prefers the child and the
    limits bind it before WeasyPrint or the input are anywhere near it.

    The child as ``PdfJob.start`` spawns it, held at a gate in its ``sitecustomize``
    (:func:`gate_pdf_children`): Python imports it before the entry point runs, so
    ``pdf_child.main`` and its ``confine()`` cannot run before the test opens the gate. A tiny
    input lets ``start()`` return at once. From that moment ``/proc/<pid>`` is polled with no
    ``await`` until it shows Python, then 20 more times, 10 ms apart, all before the gate
    opens. Each observation reads the program the PID runs (``exe``) first, then the OOM score
    and the limits: ``exec`` only moves forward (``choom``, ``prlimit``, Python), so values read
    after ``exe`` showed Python are Python's.

    * The programs seen are, in that order, among ``choom``, ``prlimit`` and the interpreter,
      once each, and the last is the interpreter (one PID: the wrappers ``exec`` in place).
    * At the first observation that sees Python and at every later one, the OOM score is 1000
      and all five limits are their confined values, soft == hard. Whenever ``prlimit`` is seen,
      the OOM score is already 1000 (``choom`` set it before it ran ``prlimit``).
    * Preconditions: this process's OOM score is not 1000 and at least one of its limits is not
      the confined value, so the child does not inherit them from here.
    * Control: the gate then opens, which succeeds only while the child waits in it (so every
      observation came before ``pdf_child.main`` could run), and the child renders the input (a
      PDF comes back).

    Measured in the dev image (11 runs): every run saw ``choom``, then ``prlimit``, then Python,
    first at the 16th to the 87th observation, so the polling starts before Python does."""
    expected = {
        LIMIT_LABELS[name]: (str(soft), str(hard)) for name, (soft, hard) in CONFINED.items()
    }
    own = proc_limits(os.getpid())
    assert Path("/proc/self/oom_score_adj").read_text(encoding="ascii").strip() != "1000"
    assert any(own[label] != value for label, value in expected.items()), own
    programs = [os.path.realpath(p) for p in (PRODUCTION_COMMAND[0], PRODUCTION_COMMAND[4])]
    python = os.path.realpath(sys.executable)
    programs.append(python)
    gate = gate_pdf_children(monkeypatch, tmp_path)
    job = await PdfJob.start(b"<!DOCTYPE html><p>synthetic</p>")
    pid = job.proc.pid
    observations: list[tuple[str, str, dict[str, tuple[str, str]]]] = []

    def observe() -> str:
        exe = os.readlink(f"/proc/{pid}/exe")  # first: what follows is this program's or later
        score = Path(f"/proc/{pid}/oom_score_adj").read_text(encoding="ascii").strip()
        observations.append((exe, score, proc_limits(pid)))
        return exe

    try:
        deadline = time.monotonic() + 30
        while observe() != python:  # no await: as close to the exec as this process can look
            assert time.monotonic() < deadline, observations[-1]
        first_python = len(observations) - 1
        for _ in range(20):
            await asyncio.sleep(0.01)
            observe()
        assert job.proc.returncode is None
        await open_gate(gate)  # the child was still waiting at the gate
        first = await job.first_chunk()
    finally:
        await reap(job)
    seen = [
        exe for i, (exe, _, _) in enumerate(observations) if i == 0 or observations[i - 1][0] != exe
    ]
    assert set(seen) <= set(programs) and len(set(seen)) == len(seen), seen
    assert seen == sorted(seen, key=programs.index) and seen[-1] == python, seen
    for exe, score, _ in observations:
        if exe == programs[1]:
            assert score == "1000", ("prlimit", score)
    for exe, score, limits in observations[first_python:]:
        assert exe == python
        assert score == "1000", (first_python, score)
        assert {label: limits[label] for label in expected} == expected, first_python
    assert first.startswith(b"%PDF-")


@pytest.mark.anyio
async def test_export_fails_closed_when_choom_is_missing(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``choom`` missing (``CHOOM`` points to a path that does not exist): the spawn itself
    fails (``FileNotFoundError`` for that path, from ``create_subprocess_exec``), which
    ``PdfJob.start`` turns into ``PdfError("EXPORT_FAILED")`` and ``ReportService.export`` into
    500 ``EXPORT_FAILED``. No ``Process`` exists (``Popen`` reaps the forked child whose
    ``exec`` failed) and no ``app.reporting.pdf_child`` process either; the PDF slot and the
    lease are released, and
    the next PDF export, with ``choom`` back, is served."""
    retained(manager, findings=make_findings(5))
    service = ReportService(manager, manager.clock)
    spawned = spy_pdf_spawns(monkeypatch)
    missing = str(tmp_path / "choom")
    monkeypatch.setattr(pdf_module, "CHOOM", missing)
    assert child_command() == [missing, *PRODUCTION_COMMAND[1:]]
    with pytest.raises(ApiError) as failed:
        await service.export(ANALYSIS_ID, "pdf", "en")
    assert failed.value.status == 500 and failed.value.code == "EXPORT_FAILED"
    cause = failed.value.__cause__
    assert isinstance(cause, PdfError) and cause.code == "EXPORT_FAILED"
    assert isinstance(cause.__cause__, FileNotFoundError), repr(cause.__cause__)
    assert cause.__cause__.filename == missing
    assert spawned == [] and pdf_child_processes() == []
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}

    monkeypatch.setattr(pdf_module, "CHOOM", PRODUCTION_COMMAND[0])
    again = await service.export(ANALYSIS_ID, "pdf", "en")
    assert b"".join([chunk async for chunk in again.body]).startswith(b"%PDF-")
    assert len(spawned) == 1 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("program", "status", "count"),
    [("/bin/false", 1, 5), ("missing", 127, 5), ("/bin/false", 1, 2000), ("missing", 127, 2000)],
    ids=["exits-1", "missing", "exits-1-while-sending", "missing-while-sending"],
)
async def test_export_fails_closed_when_prlimit_does_not_exec(
    manager: AnalysisManager,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    program: str,
    status: int,
    count: int,
) -> None:
    """``prlimit`` replaced by a program that ends without ``exec``ing anything (``/bin/false``:
    exit 1), or missing (``choom`` cannot ``exec`` it: exit 127). ``choom`` starts (the spawn
    succeeds), but Python never runs in the child: a ``sitecustomize`` first on the child's
    ``PYTHONPATH`` creates an empty marker file whenever Python starts there, and there is none.
    The export fails with 500 ``EXPORT_FAILED`` (caused by ``PdfError("EXPORT_FAILED")``; no
    PDF); the spawned process ended on its own with that status (not killed); no process is left
    in its group and no ``app.reporting.pdf_child`` process exists (both checked before the
    test's cleanup); the PDF slot and the lease are released. Control: with ``prlimit`` back,
    the next PDF export is served and the marker does appear.

    Where the failure shows depends on the input. 5 findings fit in the pipe: the input is
    sent, and ``first_chunk`` finds no PDF (``EXPORT_FAILED`` with no cause). 2,000 findings
    (more than the pipe and asyncio's write buffer) cannot be sent to a child that is gone:
    ``PdfJob.start`` itself fails, with the pipe's ``OSError`` as the cause, and answers
    ``EXPORT_FAILED``, not ``EXPORT_CANCELLED`` (the child was not killed)."""
    retained(manager, findings=make_findings(count))
    service = ReportService(manager, manager.clock)
    marker = tmp_path / "python-started"
    site = tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(
        f"import os\nos.close(os.open({str(marker)!r}, os.O_CREAT | os.O_WRONLY, 0o600))\n",
        encoding="utf-8",
    )
    real_environment = pdf_module.child_environment
    monkeypatch.setattr(
        pdf_module, "child_environment", lambda: first_on_path(site, real_environment())
    )
    spawned = spy_pdf_spawns(monkeypatch)
    replacement = program if program.startswith("/") else str(tmp_path / program)
    monkeypatch.setattr(pdf_module, "PRLIMIT", replacement)
    assert child_command() == [*PRODUCTION_COMMAND[:4], replacement, *PRODUCTION_COMMAND[5:]]
    real_killpg = os.killpg
    try:
        with pytest.raises(ApiError) as failed:
            await service.export(ANALYSIS_ID, "pdf", "en")
        [proc] = spawned
        code = await asyncio.wait_for(proc.wait(), 10)
        left_in_group = group_alive(proc.pid)
        children = pdf_child_processes()
    finally:
        for proc in spawned:
            with contextlib.suppress(ProcessLookupError):
                real_killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
    assert failed.value.status == 500 and failed.value.code == "EXPORT_FAILED"
    cause = failed.value.__cause__
    assert isinstance(cause, PdfError) and cause.code == "EXPORT_FAILED"
    if count > 5:  # failed while sending the input (PdfJob.start), not in first_chunk
        assert isinstance(cause.__cause__, OSError), repr(cause.__cause__)
    else:
        assert cause.__cause__ is None
    assert code == status
    assert not marker.exists()  # Python never started in the child
    assert not left_in_group and children == []
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}

    monkeypatch.setattr(pdf_module, "PRLIMIT", PRODUCTION_COMMAND[4])
    again = await service.export(ANALYSIS_ID, "pdf", "en")
    assert b"".join([chunk async for chunk in again.body]).startswith(b"%PDF-")
    assert marker.exists()  # the marker works
    assert len(spawned) == 2 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_a_refused_spawn_fails_the_export_with_a_json_error(
    manager: AnalysisManager, limiter: RateLimiter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``fork`` refused, as at the container's pids limit: ``asyncio.create_subprocess_exec``,
    which ``pdf.py`` calls, raises ``BlockingIOError`` (``EAGAIN``). Through the real route, the
    export answers 500 with exactly the JSON error ``{"error": "EXPORT_FAILED"}`` (no raw
    exception reaches the server, nothing of the OS error is in the body); the spawn was
    attempted once, with the production command; the service's counters and the lease are
    released; with the spawn allowed again, the next PDF export is served."""
    retained(manager, findings=make_findings(5))
    app, service = build_app_with_service(manager, limiter, monkeypatch)
    attempts: list[tuple[Any, ...]] = []
    real_exec = asyncio.create_subprocess_exec

    async def refusing_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        attempts.append(args)
        raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", refusing_exec)
    url = f"/api/analyses/{ANALYSIS_ID}/export/pdf"
    transport = httpx.ASGITransport(app=app, client=(FRONTEND_IP, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        refused = await c.get(url, headers=GET)
        assert refused.status_code == 500
        assert refused.headers["content-type"] == "application/json"
        assert refused.json() == {"error": "EXPORT_FAILED"}
        assert b"temporarily" not in refused.content and b"Errno" not in refused.content
        assert attempts == [PRODUCTION_COMMAND]
        assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}
        monkeypatch.setattr(asyncio, "create_subprocess_exec", real_exec)
        again = await c.get(url, headers=GET)
    assert again.status_code == 200 and again.content.startswith(b"%PDF-")
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_a_discard_during_the_start_kills_the_pdf_child_at_once(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A discard while ``PdfJob.start`` is still sending the input: the export lease can kill
    the child from its spawn (``on_spawn``), so the discard itself SIGKILLs it, without waiting
    for ``start()`` to return.

    The child is held at a gate before its entry point (:func:`gate_pdf_children`) and never
    reads stdin, so ``start()`` stays in ``drain()`` with the print HTML of 2000 findings, more
    than the pipe and the transport's high-water mark together. Preconditions, checked just
    before the discard: the export is not done, more than the high-water mark is still
    buffered, every byte written is either still in the pipe or in that buffer (the child has
    read nothing), no signal was sent yet. ``start()`` never returns here, so a kill registered
    only once it returns would never come.

    ``manager.discard`` then: SIGKILL is sent to the child's group during the discard
    (``killpg`` spied, the first signal within 0.5 s of the discard's start), the child dies of
    SIGKILL within 2 s of it, the export raises 410 ``ANALYSIS_DISCARDED`` (caused by
    ``PdfError("EXPORT_CANCELLED")``), nothing is written to the child's stdin once the discard
    began (stdin writes spied), the slot and the lease are released, and no process is left in
    the child's group nor any ``app.reporting.pdf_child`` process (both checked before the
    test's cleanup). Measured in the dev image (11 runs): SIGKILL sent 0.03 to 0.06 ms after the
    discard began (the purge cancels the leases before its first ``await``), the child reaped
    3 to 6 ms after it; the 0.5 s and 2 s bounds leave room for a loaded host."""
    retained(manager, findings=make_findings(2000))
    service = ReportService(manager, manager.clock)
    gate_pdf_children(monkeypatch, tmp_path)
    events: list[tuple[Any, ...]] = []
    spawned = spy_pdf_spawns(monkeypatch, events)
    group_signals, real_killpg = spy_group_kills(monkeypatch)
    exporting = asyncio.create_task(service.export(ANALYSIS_ID, "pdf", "en"))
    try:
        async with asyncio.timeout(60):
            while not any(event[0] == "stdin" for event in events):
                await asyncio.sleep(0.01)
        [proc] = spawned
        [size] = [event[1] for event in events if event[0] == "stdin"]
        assert proc.stdin is not None
        transport = proc.stdin.transport
        fd = transport.get_extra_info("pipe").fileno()
        capacity = fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)
        high = transport.get_write_buffer_limits()[1]
        assert size > capacity + high > 0
        await asyncio.sleep(0.2)  # nothing can drain it: the child is held at the gate
        buffered = transport.get_write_buffer_size()
        assert buffered > high and not exporting.done()
        assert pipe_unread(fd) + buffered == size  # the child has read nothing
        assert service.active_pdf == 1 and len(manager.exports[ANALYSIS_ID]) == 1
        assert group_signals == [] and proc.returncode is None
        events.append(("discard",))
        began = time.monotonic()
        await manager.discard(ANALYSIS_ID)
        during = list(group_signals)
        assert during, "no signal sent during the discard"
        code = await asyncio.wait_for(proc.wait(), 5)  # hang guard
        died = time.monotonic() - began
        with pytest.raises(ApiError) as gone:
            async with asyncio.timeout(10):
                await exporting
        left_in_group = group_alive(proc.pid)
        children = pdf_child_processes()
    finally:
        exporting.cancel()
        await asyncio.gather(exporting, return_exceptions=True)
        for child in spawned:
            with contextlib.suppress(ProcessLookupError):
                real_killpg(child.pid, signal.SIGKILL)
            await child.wait()
    assert {(pgid, sig) for pgid, sig, _ in during} == {(proc.pid, signal.SIGKILL)}
    sent_after = during[0][2] - began
    assert sent_after < 0.5, sent_after
    assert code == -signal.SIGKILL
    assert died < 2, died
    assert gone.value.status == 410 and gone.value.code == "ANALYSIS_DISCARDED"
    cause = gone.value.__cause__
    assert isinstance(cause, PdfError) and cause.code == "EXPORT_CANCELLED"
    assert events == [("spawn", proc.pid), ("stdin", size), ("discard",)]
    assert not left_in_group and children == []
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_a_lease_cancelled_at_the_spawn_gets_the_pdf_child_no_input(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lease is already cancelled when the child exists: the analysis expires (the clock
    moved past its retention window, ``expire_due`` purges it) while ``create_subprocess_exec``
    spawns the child, after the export's last check of the lease and before ``on_spawn``. The
    purge itself signals nothing (no kill registered yet). ``on_spawn`` registers the kill on
    the cancelled lease, which runs it at once, and ``PdfJob.start`` sends nothing: no write to
    the child's stdin at all (spied); ``PdfError("EXPORT_CANCELLED")`` and the export answers 410
    ``ANALYSIS_DISCARDED``; the child died of SIGKILL, sent to its group (spied); no process is
    left in its group (checked before the test's cleanup); the slot and the lease are
    released."""
    retained(manager, findings=make_findings(5))
    service = ReportService(manager, manager.clock)
    events: list[tuple[Any, ...]] = []
    spawned = spy_pdf_spawns(monkeypatch, events)
    group_signals, real_killpg = spy_group_kills(monkeypatch)
    spying_exec = asyncio.create_subprocess_exec
    clock = manager.clock
    assert isinstance(clock, FakeClock)
    signals_at_expiry: list[int] = []

    async def spawn_then_expire(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        proc = await spying_exec(*args, **kwargs)
        clock.advance(4000)
        assert await manager.expire_due() == [ANALYSIS_ID]
        signals_at_expiry.append(len(group_signals))
        events.append(("expired",))
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn_then_expire)
    try:
        with pytest.raises(ApiError) as gone:
            await service.export(ANALYSIS_ID, "pdf", "en")
        [proc] = spawned
        code = await asyncio.wait_for(proc.wait(), 10)
        sent = [(pgid, sig) for pgid, sig, _ in group_signals]
        left_in_group = group_alive(proc.pid)
    finally:
        for child in spawned:
            with contextlib.suppress(ProcessLookupError):
                real_killpg(child.pid, signal.SIGKILL)
            await child.wait()
    assert events == [("spawn", proc.pid), ("expired",)]  # no stdin write at all
    assert signals_at_expiry == [0]
    assert gone.value.status == 410 and gone.value.code == "ANALYSIS_DISCARDED"
    cause = gone.value.__cause__
    assert isinstance(cause, PdfError) and cause.code == "EXPORT_CANCELLED"
    assert code == -signal.SIGKILL
    assert sent and set(sent) == {(proc.pid, signal.SIGKILL)}
    assert not left_in_group
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


@pytest.mark.anyio
async def test_pdf_job_sends_no_input_to_a_child_killed_at_its_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``PdfJob.start`` directly, with an ``on_spawn`` that kills the job (what the export lease
    does when it is already cancelled): ``on_spawn`` receives the job of the spawned child,
    ``start()`` raises ``PdfError("EXPORT_CANCELLED")``, nothing is written to the child's stdin
    (spied), and the child died of SIGKILL (reaped by ``start()`` itself)."""
    events: list[tuple[Any, ...]] = []
    spawned = spy_pdf_spawns(monkeypatch, events)
    given: list[PdfJob] = []

    def kill_at_spawn(job: PdfJob) -> None:
        given.append(job)
        job.kill()

    try:
        with pytest.raises(PdfError) as cancelled:
            await PdfJob.start(b"<!DOCTYPE html><p>synthetic</p>", on_spawn=kill_at_spawn)
        [proc] = spawned
        code = proc.returncode  # start() awaited the child before it raised
    finally:
        for child in spawned:
            with contextlib.suppress(ProcessLookupError):
                child.kill()
            await child.wait()
    assert cancelled.value.code == "EXPORT_CANCELLED"
    assert [job.proc for job in given] == [proc]
    assert events == [("spawn", proc.pid)]  # no stdin write
    assert code == -signal.SIGKILL


@pytest.mark.anyio
async def test_a_cancelled_start_kills_the_pdf_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The task awaiting ``PdfJob.start`` is cancelled while ``start()`` is still sending the
    input: 4 MiB, more than the pipe and the stdin transport's high-water mark together, to a
    child held at a gate before its entry point (:func:`gate_pdf_children`), so it reads nothing
    and ``drain()`` blocks (precondition, checked when cancelling: the input was written to the
    transport, more than the high-water mark is still buffered, the task is not done).

    ``CancelledError`` propagates out of ``start()``, the child (found through the spawn spy)
    dies of SIGKILL, sent by ``PdfJob.kill`` to its process group (spied), no process is left in
    its group, and no ``app.reporting.pdf_child`` process is left in ``/proc`` (both checked
    before the test's cleanup kills anything)."""
    gate_pdf_children(monkeypatch, tmp_path)
    events: list[tuple[Any, ...]] = []
    spawned = spy_pdf_spawns(monkeypatch, events)
    group_signals: list[tuple[int, int]] = []
    real_killpg = os.killpg

    def spy_killpg(pgid: int, sig: int) -> None:
        group_signals.append((pgid, sig))
        real_killpg(pgid, sig)

    monkeypatch.setattr(pdf_module.os, "killpg", spy_killpg)
    html = b"<!DOCTYPE html>" + b"<p>synthetic</p>" * (4 * 1024**2 // 16)
    starting = asyncio.create_task(PdfJob.start(html))
    try:
        async with asyncio.timeout(30):
            while ("stdin", len(html)) not in events:
                await asyncio.sleep(0.01)
        [proc] = spawned
        assert proc.stdin is not None
        transport = proc.stdin.transport
        pipe = fcntl.fcntl(transport.get_extra_info("pipe").fileno(), fcntl.F_GETPIPE_SZ)
        high = transport.get_write_buffer_limits()[1]
        assert len(html) > pipe + high > 0
        await asyncio.sleep(0.2)  # nothing can drain it: the child is held at the gate
        buffered = transport.get_write_buffer_size()
        assert buffered > high and not starting.done()
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting
        code = await asyncio.wait_for(proc.wait(), 10)
        sent = list(group_signals)  # before the cleanup below signals anything
        left_in_group = group_alive(proc.pid)
        children = pdf_child_processes()
    finally:
        starting.cancel()
        await asyncio.gather(starting, return_exceptions=True)
        for child in spawned:
            with contextlib.suppress(ProcessLookupError):
                real_killpg(child.pid, signal.SIGKILL)
            await child.wait()
    assert code == -signal.SIGKILL
    assert sent == [(proc.pid, signal.SIGKILL)]
    assert not left_in_group and children == []


@pytest.mark.anyio
async def test_an_export_fails_when_the_pdf_child_cannot_confine_itself(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The whole export path, with the child as ``PdfJob.start`` spawns it (wrappers included),
    except that a ``sitecustomize`` (put first on the child's ``PYTHONPATH``) makes the
    ``RLIMIT_NOFILE`` ``setrlimit`` of ``confine()`` fail (a synthetic refusal: ``prlimit`` has
    already set that limit; a ``prlimit`` that cannot run is covered above). Control: the same
    export renders without it. With it, the export fails with 500 ``EXPORT_FAILED`` (no PDF),
    the refusal did happen in the child (it created an empty marker file, which
    ``RLIMIT_FSIZE`` 0, already set, still allows), and the PDF slot and the lease are
    released."""
    retained(manager, findings=make_findings(5))
    service = ReportService(manager, manager.clock)
    control = await service.export(ANALYSIS_ID, "pdf", "en")
    assert b"".join([chunk async for chunk in control.body]).startswith(b"%PDF-")

    marker = tmp_path / "refused"
    (tmp_path / "sitecustomize.py").write_text(
        "import os, resource\n"
        "real_setrlimit = resource.setrlimit\n"
        "def refusing_setrlimit(which, limits):\n"
        "    if which == resource.RLIMIT_NOFILE:\n"
        f"        os.close(os.open({str(marker)!r}, os.O_CREAT | os.O_WRONLY, 0o600))\n"
        "        raise ValueError('synthetic refusal')\n"
        "    return real_setrlimit(which, limits)\n"
        "resource.setrlimit = refusing_setrlimit\n",
        encoding="utf-8",
    )
    real_environment = pdf_module.child_environment

    def sabotaged_environment() -> dict[str, str]:
        env = real_environment()
        return env | {"PYTHONPATH": os.pathsep.join((str(tmp_path), env["PYTHONPATH"]))}

    monkeypatch.setattr(pdf_module, "child_environment", sabotaged_environment)
    with pytest.raises(ApiError) as failed:
        await service.export(ANALYSIS_ID, "pdf", "en")
    assert failed.value.status == 500 and failed.value.code == "EXPORT_FAILED"
    assert marker.exists() and marker.stat().st_size == 0
    assert service.active == 0 and service.active_pdf == 0 and manager.exports == {}


def test_pdf_child_entry_point_fetches_nothing() -> None:  # ST-XSS-03
    """The real production command (``child_command()``: ``choom``, ``prlimit``, then ``python
    -P -m app.reporting.pdf_child``, which also confines itself before it imports WeasyPrint),
    run as the export runs it (the child environment, ``cwd=/``, its own session), with no
    fetcher injected: a document referencing an HTTP image, a ``file:`` stylesheet or an
    ``@font-face`` URL fails (non-zero exit, no PDF on stdout), and the local listener those
    HTTP URLs point to accepts no connection. The image and the stylesheet reach the deny-all
    fetcher (its refusal on stderr). The font is stopped earlier: WeasyPrint creates a temporary
    directory for it before fetching, which ``RLIMIT_FSIZE`` 0 makes impossible (the fetcher's
    refusal of fonts is checked in-process by ``test_report_xss.py``). The same document without
    the reference renders (control), and the listener does record a connection made to it
    (self-check)."""
    page = "<!DOCTYPE html><html><head>{head}</head><body><p>synthetic</p>{body}</body></html>"
    command = child_command()
    assert command == list(PRODUCTION_COMMAND)
    runs: dict[str, subprocess.Popen[bytes]] = {}
    with ConnectionRecorder() as listener:
        probe = socket.create_connection(("127.0.0.1", listener.port), timeout=5)
        probe.close()
        deadline = time.monotonic() + 5
        while not listener.accepted and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(listener.accepted) == 1  # the listener sees connections
        listener.accepted.clear()

        base = f"http://127.0.0.1:{listener.port}"
        font = f"@font-face{{font-family:probe;src:url({base}/f.woff)}} p{{font-family:probe}}"
        documents = {
            "control": page.format(head="", body=""),
            "img": page.format(head="", body=f'<img src="{base}/x.png" alt="">'),
            "stylesheet": page.format(
                head='<link rel="stylesheet" href="file:///etc/hostname">', body=""
            ),
            "font-face": page.format(head=f"<style>{font}</style>", body=""),
        }
        results: dict[str, tuple[bytes, bytes, int]] = {}
        try:
            for name in documents:
                runs[name] = subprocess.Popen(  # noqa: S603 - fixed interpreter and module
                    command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=child_environment(), cwd="/",
                    start_new_session=True,
                )  # fmt: skip
            for name, proc in runs.items():
                out, err = proc.communicate(documents[name].encode(), timeout=120)
                results[name] = (out, err, proc.returncode)
        finally:
            for proc in runs.values():
                proc.kill()
                proc.wait()
    out, err, code = results["control"]
    assert code == 0 and out.startswith(b"%PDF-"), err[-2000:]
    refusals = {
        "img": b"FatalURLFetchingError: resource fetching is disabled for reports",
        "stylesheet": b"FatalURLFetchingError: resource fetching is disabled for reports",
        "font-face": b"FileNotFoundError: [Errno 2] No usable temporary directory found",
    }
    for name, refusal in refusals.items():
        out, err, code = results[name]
        assert code != 0 and b"%PDF-" not in out, name
        assert refusal in err, (name, err[-2000:])
    assert listener.accepted == []


@pytest.mark.parametrize("confined_by", ["confine", "wrappers"])
def test_pdf_child_cannot_write_files(tmp_path: Path, confined_by: str) -> None:
    """A Python process confined either by ``confine()`` (as ``pdf_child`` does) or only by the
    production wrappers (the ``choom``/``prlimit`` part of ``child_command()``, no ``confine()``
    call) cannot write into a file: the write fails with ``File too large`` (``RLIMIT_FSIZE``
    0) and the file stays absent or empty."""
    target = tmp_path / "leak.pdf"
    write = f"f = open({str(target)!r}, 'wb'); f.write(b'x' * 10); f.flush()"
    if confined_by == "confine":
        script = "from app.reporting.pdf import confine; confine(); " + write
        command = [sys.executable, "-c", script]
    else:
        wrappers = child_command()[: -len(PDF_CHILD)]
        assert wrappers == list(PRODUCTION_COMMAND[: -len(PDF_CHILD)])
        command = [*wrappers, sys.executable, "-c", write]
    result = subprocess.run(  # noqa: S603 - fixed interpreter and script
        command, env=child_environment(), cwd="/",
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


def own_limits() -> dict[str, tuple[int, int]]:
    """This process's rlimits, by the names of :data:`CONFINED`."""
    return {name: resource.getrlimit(getattr(resource, f"RLIMIT_{name}")) for name in CONFINED}


class RecordingInput(io.BytesIO):
    """A stdin buffer that records each read in ``events``."""

    def __init__(self, data: bytes, events: list[str]) -> None:
        super().__init__(data)
        self.events = events

    def read(self, size: int | None = -1) -> bytes:
        self.events.append("read")
        return super().read(size)


def record_confinement(monkeypatch: pytest.MonkeyPatch, events: list[str]) -> None:
    """Every way this process could be confined is recorded instead of done (the real
    ``confine()`` would confine the test process itself: no file and 150 s of CPU for the rest
    of the run, and coverage could no longer save its data): ``confine`` as ``pdf`` and
    ``pdf_child`` know it, and ``resource.setrlimit``."""
    monkeypatch.setattr(pdf_module, "confine", lambda: events.append("confine"))
    monkeypatch.setattr(pdf_child, "confine", lambda: events.append("confine"))
    monkeypatch.setattr(resource, "setrlimit", lambda *args: events.append(f"setrlimit {args!r}"))


def test_pdf_worker_main_reads_stdin_and_writes_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    """``pdf_worker.main`` in this process only reads stdin, renders and writes the PDF on
    stdout: it does not confine (no ``confine`` call, no ``setrlimit``: recorded instead of
    done), the child entry point does (next test). An input over ``MAX_INPUT`` gives exit code
    3. The limits and the OOM score of this process are unchanged afterwards."""
    events: list[str] = []
    unconfined = own_limits()
    score = Path("/proc/self/oom_score_adj").read_text(encoding="ascii")
    record_confinement(monkeypatch, events)
    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(RecordingInput(b"<p>synthetic</p>", events)))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out))
    assert pdf_worker.main() == 0
    assert out.getvalue().startswith(b"%PDF-")
    assert events == ["read"]
    monkeypatch.setattr(pdf_worker, "MAX_INPUT", 4)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(RecordingInput(b"<p>too large</p>", events)))
    assert pdf_worker.main() == 3
    assert events == ["read"] * 2
    assert own_limits() == unconfined
    assert Path("/proc/self/oom_score_adj").read_text(encoding="ascii") == score


def test_pdf_child_main_confines_before_it_imports_the_renderer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``pdf_child.main`` in this process, with ``confine`` recorded instead of done (as above)
    and ``app.reporting.pdf_worker`` unloaded (from ``sys.modules`` and its package, restored
    afterwards), so that ``main`` really imports it; an import hook records that import. The
    order is: confine, import the renderer, read the input; then it renders (exit code 0, a
    PDF on stdout). If ``confine`` fails, ``main`` raises that error and neither imports the
    renderer nor reads anything. This process's limits are unchanged afterwards."""
    events: list[str] = []
    unconfined = own_limits()
    record_confinement(monkeypatch, events)

    class RecordingFinder(importlib.abc.MetaPathFinder):
        def find_spec(
            self, fullname: str, path: Any, target: Any = None
        ) -> importlib.machinery.ModuleSpec | None:
            if fullname == "app.reporting.pdf_worker":
                events.append("import")
            return None  # the regular finders load it

    package = sys.modules["app.reporting"]
    monkeypatch.delitem(sys.modules, "app.reporting.pdf_worker")
    monkeypatch.delattr(package, "pdf_worker")
    monkeypatch.setattr(sys, "meta_path", [RecordingFinder(), *sys.meta_path])
    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(RecordingInput(b"<p>synthetic</p>", events)))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out))
    assert pdf_child.main() == 0
    assert events == ["confine", "import", "read"]
    assert out.getvalue().startswith(b"%PDF-")
    assert "app.reporting.pdf_worker" in sys.modules  # imported by main()

    refusal = PermissionError(errno.EACCES, "synthetic refusal")

    def refusing_confine() -> None:
        events.append("confine")
        raise refusal

    events.clear()
    monkeypatch.delitem(sys.modules, "app.reporting.pdf_worker")
    monkeypatch.delattr(package, "pdf_worker")
    monkeypatch.setattr(pdf_child, "confine", refusing_confine)
    with pytest.raises(PermissionError) as refused:
        pdf_child.main()
    assert refused.value is refusal
    assert events == ["confine"]
    assert "app.reporting.pdf_worker" not in sys.modules
    assert own_limits() == unconfined
