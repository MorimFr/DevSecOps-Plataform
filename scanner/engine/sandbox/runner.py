"""Tool process runner (SECURITY section 5.4).

* argv list only, never a shell; the child first runs ``confine.py`` (Landlock: the tool's own
  directories only, no TCP except allowed ports, no signal/ptrace towards the worker), which
  executes ``prlimit`` (address space, CPU, open files, file size, no core dumps), which
  executes the tool: no Python code of the worker runs between fork and exec. A missing or
  too old Landlock makes the launcher exit 125: the tool never runs unconfined;
* own process group per run (``process_group=0``); timeout or cancel sends SIGTERM to the group,
  then SIGKILL after a grace period;
* after every run the orphan sweep kills whatever the tool left behind, including processes that
  left the group with ``setsid`` (the worker is their subreaper);
* stdout/stderr go to files created with ``O_EXCL|O_NOFOLLOW``; the file-size rlimit caps them.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from engine.sandbox import confine, procs

log = logging.getLogger("dsp.scanner.sandbox")

PRLIMIT: Final = "/usr/bin/prlimit"
DEFAULT_TERM_GRACE: Final = 5.0
CONFINE: Final = Path(confine.__file__)
# Root of the engine code (read-only for tools: the fake tool and the probes live there).
CODE_ROOT: Final = str(Path(__file__).resolve().parents[2])


class SandboxError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Limits:
    address_space_bytes: int
    cpu_seconds: int
    nofile: int
    fsize_bytes: int


@dataclass(frozen=True, slots=True)
class RunOutcome:
    returncode: int | None
    timed_out: bool
    cancelled: bool
    duration: float
    orphans_killed: int

    @property
    def signal(self) -> int | None:
        if self.returncode is not None and self.returncode < 0:
            return -self.returncode
        return None


def _validate_argv(argv: Sequence[str]) -> list[str]:
    if not argv:
        raise SandboxError("empty argv")
    checked: list[str] = []
    for arg in argv:
        if not isinstance(arg, str) or "\x00" in arg:
            raise SandboxError("argv entries must be strings without NUL")
        checked.append(arg)
    if not checked[0].startswith("/"):
        raise SandboxError("argv[0] must be an absolute path")
    return checked


def _open_output(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(path, flags, 0o600)


class SandboxRunner:
    def __init__(
        self,
        prlimit: str = PRLIMIT,
        term_grace: float = DEFAULT_TERM_GRACE,
        python: str = sys.executable,
    ) -> None:
        self.prlimit = prlimit
        self.term_grace = term_grace
        self.python = python
        self.active: set[int] = set()
        self.max_concurrent = 0
        self.sandbox_abi = confine.abi_version()

    def command(self, argv: Sequence[str], limits: Limits, policy: confine.Policy) -> list[str]:
        launcher = [self.python, "-I", "-S", str(CONFINE), "--policy", policy.to_json(), "--"]
        return [
            *launcher,
            self.prlimit,
            f"--as={limits.address_space_bytes}",
            f"--cpu={limits.cpu_seconds}",
            f"--nofile={limits.nofile}",
            f"--fsize={limits.fsize_bytes}",
            "--core=0",
            "--",
            *_validate_argv(argv),
        ]

    async def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: float,
        limits: Limits,
        stdout: Path,
        stderr: Path,
        cancel: asyncio.Event,
        policy: confine.Policy,
    ) -> RunOutcome:
        full = self.command(argv, limits, policy)
        out_fd = _open_output(stdout)
        err_fd = _open_output(stderr)
        started = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *full,
                cwd=str(cwd),
                env=dict(env),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=out_fd,
                stderr=err_fd,
                process_group=0,
                close_fds=True,
            )
        finally:
            os.close(out_fd)
            os.close(err_fd)
        self.active.add(proc.pid)
        self.max_concurrent = max(self.max_concurrent, len(self.active))
        timed_out = False
        cancelled = False
        try:
            wait_task = asyncio.ensure_future(proc.wait())
            cancel_task = asyncio.ensure_future(cancel.wait())
            done, _ = await asyncio.wait(
                {wait_task, cancel_task},
                timeout=max(timeout, 0.0),
                return_when=asyncio.FIRST_COMPLETED,
            )
            cancel_task.cancel()
            if wait_task not in done:
                cancelled = cancel_task in done
                timed_out = not cancelled
                await self._terminate_group(proc)
            returncode = await proc.wait()
        finally:
            self.active.discard(proc.pid)
        killed = self.sweep(pgid=proc.pid)
        return RunOutcome(
            returncode=returncode,
            timed_out=timed_out,
            cancelled=cancelled,
            duration=time.monotonic() - started,
            orphans_killed=killed,
        )

    async def _terminate_group(self, proc: asyncio.subprocess.Process) -> None:
        pgid = proc.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            return
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=self.term_grace)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            return

    def sweep(self, pgid: int | None = None, deadline_s: float = 5.0) -> int:
        """Kill every process the worker did not start itself (orphans, escaped groups)."""
        me = os.getpid()
        killed: set[int] = set()
        end = time.monotonic() + deadline_s
        while True:
            table = procs.list_processes()
            states = {p.pid: p.state for p in table}
            protected = set(self.active)
            for pid in self.active:
                protected |= procs.descendants(pid, table)
            targets = procs.descendants(me, table)
            if pgid is not None:
                targets |= procs.group_members(pgid, table)
            targets -= protected
            targets.discard(me)
            live = {pid for pid in targets if states.get(pid) != "Z"}
            procs.reap_zombies(exclude=self.active)
            if not live or time.monotonic() > end:
                break
            killed |= live
            procs.signal_pids(live, signal.SIGKILL)
            time.sleep(0.05)
        if killed:
            log.warning("orphan sweep killed %d process(es)", len(killed))
        return len(killed)
