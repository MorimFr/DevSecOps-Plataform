"""Process table helpers based on ``/proc`` (no external tools).

The worker is the child subreaper (and PID 1 in the container), so every process a tool leaves
behind, including ones that called ``setsid`` to escape their process group, is re-parented to
the worker and found by :func:`descendants`.
"""

from __future__ import annotations

import os
import signal
from dataclasses import dataclass
from pathlib import Path

PROC = Path("/proc")


@dataclass(frozen=True, slots=True)
class ProcInfo:
    pid: int
    ppid: int
    pgid: int
    state: str


def _read_stat(pid_dir: Path) -> ProcInfo | None:
    try:
        raw = (pid_dir / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    # comm may contain spaces and parentheses: split after the last ')'.
    _, _, rest = raw.rpartition(")")
    fields = rest.split()
    if len(fields) < 3:
        return None
    try:
        return ProcInfo(int(pid_dir.name), int(fields[1]), int(fields[2]), fields[0])
    except ValueError:
        return None


def list_processes(proc_root: Path = PROC) -> list[ProcInfo]:
    result: list[ProcInfo] = []
    for entry in proc_root.iterdir():
        if entry.name.isdigit():
            info = _read_stat(entry)
            if info is not None:
                result.append(info)
    return result


def descendants(root_pid: int, procs: list[ProcInfo]) -> set[int]:
    children: dict[int, list[int]] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p.pid)
    found: set[int] = set()
    stack = list(children.get(root_pid, []))
    while stack:
        pid = stack.pop()
        if pid in found:
            continue
        found.add(pid)
        stack.extend(children.get(pid, []))
    return found


def group_members(pgid: int, procs: list[ProcInfo]) -> set[int]:
    return {p.pid for p in procs if p.pgid == pgid}


def signal_pids(pids: set[int], sig: signal.Signals) -> int:
    sent = 0
    for pid in pids:
        try:
            os.kill(pid, sig)
            sent += 1
        except (ProcessLookupError, PermissionError):
            continue
    return sent


def reap_zombies(exclude: set[int]) -> int:
    """Reap zombie children of this process that asyncio is not waiting for."""
    me = os.getpid()
    reaped = 0
    for p in list_processes():
        if p.ppid == me and p.state == "Z" and p.pid not in exclude:
            try:
                os.waitpid(p.pid, os.WNOHANG)
                reaped += 1
            except ChildProcessError:
                continue
    return reaped
