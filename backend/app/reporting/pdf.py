"""PDF export (FR-EXP-03, ST-XSS-03): WeasyPrint in a child process, with no resource fetching.

Rendering happens in a short-lived child process (:mod:`app.reporting.pdf_worker`), never in the
API process:

* the single Uvicorn worker (ADR-002) also runs the egress gateway and the SSE streams; a
  10,000-finding layout takes tens of seconds of CPU and would stall them;
* the layout's memory is returned to the system when the child exits, and if it ever exceeds the
  container's limit the kernel's OOM killer picks the child (the largest process), not the API
  with its sessions and results;
* a discard, an expiry or a client that goes away kills the child at once (process group), so no
  copy of the results outlives the analysis (Phase 05 lifecycle).

The child receives the print HTML on stdin and writes the PDF to stdout: no file is written
(``RLIMIT_FSIZE`` 0), nothing is fetched (deny-all URL fetcher that aborts the rendering), and
its environment is reduced to what Python and fontconfig need.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import resource
import signal
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Final

import app
import dsp_common

PDF_TIMEOUT_SECONDS: Final = 120.0
MAX_HTML_BYTES: Final = 256 * 1024 * 1024
READ_CHUNK: Final = 64 * 1024
CPU_SECONDS: Final = 150
OPEN_FILES: Final = 256
ADDRESS_SPACE: Final = 4 * 1024**3
OOM_SCORE_ADJ: Final = 1000  # the first process the OOM killer picks in the backend container


class PdfError(Exception):
    """The child failed, timed out or was killed (the export answers an error, never a PDF)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def child_environment() -> dict[str, str]:
    """An allowlisted environment: no secret, no proxy, no locale surprises."""
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONHASHSEED": "0",
    }
    # Where this process imports the platform from (/opt/dsp in the image), not inherited.
    roots = (Path(m.__file__ or ".").resolve().parent.parent for m in (app, dsp_common))
    env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(str(r) for r in roots))
    if "VIRTUAL_ENV" in os.environ:
        env["VIRTUAL_ENV"] = os.environ["VIRTUAL_ENV"]
    return env


def _limits() -> None:  # pragma: no cover - runs in the child between fork and exec
    # The child shares the backend's memory limit with the API. If a layout ever outgrows it,
    # the kernel's OOM killer must pick the child (the export fails), never the API process that
    # holds the sessions and results: raising one's own score needs no privilege.
    with open("/proc/self/oom_score_adj", "w", encoding="ascii") as score:
        score.write(str(OOM_SCORE_ADJ))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_NOFILE, (OPEN_FILES, OPEN_FILES))
    resource.setrlimit(resource.RLIMIT_AS, (ADDRESS_SPACE, ADDRESS_SPACE))


class PdfJob:
    """One child process rendering one PDF. ``kill()`` is safe to call at any time."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self.killed = False

    @classmethod
    async def start(cls, html: bytes) -> PdfJob:
        if len(html) > MAX_HTML_BYTES:
            raise PdfError("EXPORT_TOO_LARGE")
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "app.reporting.pdf_worker",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=child_environment(),
            cwd="/",
            start_new_session=True,
            preexec_fn=_limits,  # only setrlimit, between fork and exec
        )
        job = cls(proc)
        assert proc.stdin is not None
        try:
            proc.stdin.write(html)
            await proc.stdin.drain()
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError) as exc:
            job.kill()
            raise PdfError("EXPORT_FAILED") from exc
        return job

    def kill(self) -> None:
        """SIGKILL the child's process group (it cannot outlive a discard)."""
        self.killed = True
        if self.proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(self.proc.pid, signal.SIGKILL)

    async def first_chunk(self, timeout: float = PDF_TIMEOUT_SECONDS) -> bytes:
        """Wait for the start of the PDF: WeasyPrint writes only once the layout is done, so a
        failure is known before any byte reaches the client."""
        assert self.proc.stdout is not None
        try:
            chunk = await asyncio.wait_for(self.proc.stdout.read(READ_CHUNK), timeout)
        except TimeoutError:
            self.kill()
            await self.wait()
            raise PdfError("EXPORT_TIMEOUT") from None
        if not chunk.startswith(b"%PDF-"):
            cancelled = self.killed  # killed by a purge or a client that went away
            self.kill()
            await self.wait()
            raise PdfError("EXPORT_CANCELLED" if cancelled else "EXPORT_FAILED")
        return chunk

    async def rest(self) -> AsyncIterator[bytes]:
        assert self.proc.stdout is not None
        while chunk := await self.proc.stdout.read(READ_CHUNK):
            yield chunk
        code = await self.wait()
        if code != 0:
            raise PdfError("EXPORT_FAILED")

    async def wait(self) -> int:
        try:
            return await asyncio.wait_for(self.proc.wait(), 10)
        except TimeoutError:
            self.kill()
            return await self.proc.wait()
