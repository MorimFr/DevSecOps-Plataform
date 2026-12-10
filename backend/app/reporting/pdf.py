"""PDF export (FR-EXP-03, ST-XSS-03): WeasyPrint in a child process, with no resource fetching.

Rendering happens in a short-lived child process (:mod:`app.reporting.pdf_child`, which runs
:mod:`app.reporting.pdf_worker`), never in the API process:

* the single Uvicorn worker (ADR-002) also runs the egress gateway and the SSE streams; a
  10,000-finding layout takes tens of seconds of CPU and would stall them;
* the layout's memory is returned to the system when the child exits, and if it ever exceeds the
  container's limit the kernel's OOM killer normally picks the child (``oom_score_adj`` 1000),
  not the API with its sessions and results; not always: an API that alone holds about the
  whole limit can still outscore it (RR-11, H-33);
* a discard, an expiry or a client that goes away kills the child at once (process group), so no
  copy of the results outlives the analysis (Phase 05 lifecycle), unless the renderer runs
  injected code: a ``setsid()`` grandchild leaves the group and survives the kill (RR-10).

The child receives the print HTML on stdin and writes the PDF to stdout: no file is written
(``RLIMIT_FSIZE`` 0), nothing is fetched (deny-all URL fetcher that aborts the rendering), and
its environment is reduced to what Python and fontconfig need.

The OOM score and the rlimits apply from ``exec``, before Python starts in the child: the child
is started through util-linux ``choom`` (OOM score) and ``prlimit`` (rlimits), which set them on
themselves and ``exec`` the next program, as the scanner starts its tools (``prlimit``). No
Python code runs between ``fork`` and ``exec``: ``preexec_fn`` is not safe in a process with
threads (the API runs work in threads), where it can deadlock the child. The child sets the same
limits again (:func:`confine`, in :mod:`app.reporting.pdf_child`) before WeasyPrint loads and
before it reads its input, so it is confined however it is started. A wrapper or ``confine``
failing fails the export.

The caller can register the child (``on_spawn``, the export lease) before any input is sent, so
a purge during the start kills it at once; a start that is cancelled kills the child too.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import resource
import signal
import sys
from collections.abc import AsyncIterator, Callable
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
OOM_SCORE_ADJ: Final = 1000  # the OOM killer's preferred victim, not a guaranteed one (RR-11)
CHOOM: Final = "/usr/bin/choom"  # util-linux, in the image's base system (VERSIONS.md)
PRLIMIT: Final = "/usr/bin/prlimit"
CHILD_MODULE: Final = "app.reporting.pdf_child"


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


def child_command() -> list[str]:
    """``choom`` sets the OOM score, ``prlimit`` the rlimits (one value: soft and hard), each on
    itself before it ``exec``s the next program, so Python starts in the child already confined.
    ``-P``: no current directory (``/``) on the child's ``sys.path``."""
    return [
        CHOOM, "-n", str(OOM_SCORE_ADJ), "--",
        PRLIMIT, "--fsize=0", "--core=0", f"--cpu={CPU_SECONDS}", f"--nofile={OPEN_FILES}",
        f"--as={ADDRESS_SPACE}", "--",
        sys.executable, "-P", "-m", CHILD_MODULE,
    ]  # fmt: skip


def confine() -> None:  # pragma: no cover - runs in the PDF child, before it reads its input
    """Limits of the PDF child, set again by the child itself (``pdf_child.main``) before it
    imports WeasyPrint and reads the HTML: the same values ``child_command`` applies from
    ``exec``, so the child is confined even if it is ever started another way. Soft and hard
    limits are equal, and the backend runs as an unprivileged user with every capability dropped
    (no ``CAP_SYS_RESOURCE``, compose), so the child cannot raise them again. Any failure here
    ends the child before it imports or reads anything, and the export fails (fail closed)."""
    # The child shares the backend's memory limit with the API. If a layout ever outgrows it,
    # the kernel's OOM killer should pick the child (the export fails), not the API process that
    # holds the sessions and results (preferred, not guaranteed: RR-11); raising one's own score
    # needs no privilege.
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
    async def start(cls, html: bytes, on_spawn: Callable[[PdfJob], None] | None = None) -> PdfJob:
        """Start a child and send it ``html``. ``on_spawn`` runs once the child exists, before
        any input is sent (the export lease registers ``kill`` there). A child killed by then is
        not sent anything (``EXPORT_CANCELLED``)."""
        if len(html) > MAX_HTML_BYTES:
            raise PdfError("EXPORT_TOO_LARGE")
        try:
            proc = await asyncio.create_subprocess_exec(
                *child_command(),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=child_environment(),
                cwd="/",
                start_new_session=True,  # setsid() in C: no Python code between fork and exec
            )
        except OSError as exc:
            # A fork or exec the system refuses (pids limit, memory, a missing wrapper): no child.
            # Residual (SECURITY §5.6): if asyncio fails to register a child it already started
            # (pidfd_open or epoll failing), that child is left waiting on stdin, with no input.
            raise PdfError("EXPORT_FAILED") from exc
        job = cls(proc)
        assert proc.stdin is not None
        try:
            if on_spawn is not None:
                on_spawn(job)
            if job.killed:
                raise PdfError("EXPORT_CANCELLED")
            proc.stdin.write(html)
            await proc.stdin.drain()
            proc.stdin.close()
        except (OSError, PdfError) as exc:  # killed meanwhile, or the child is gone (pipe)
            cancelled = job.killed
            job.kill()
            await job.wait()
            raise PdfError("EXPORT_CANCELLED" if cancelled else "EXPORT_FAILED") from exc
        except BaseException:  # cancelled while sending the input: never leave the child behind
            job.kill()
            raise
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
