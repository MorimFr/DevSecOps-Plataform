"""Sandboxed subprocess runner (SECURITY section 5.4): rlimits, groups, timeouts, orphans."""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from engine.process_security import scrubbed_env
from engine.sandbox import procs
from engine.sandbox.confine import Policy
from engine.sandbox.runner import CODE_ROOT, SandboxError, SandboxRunner
from tests.conftest import TEST_LIMITS


def py(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


async def run(
    runner: SandboxRunner,
    tmp_path: Path,
    code: str,
    timeout: float = 20,
    cancel: asyncio.Event | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int | None, bool, bool, int, str]:
    outdir = tmp_path / f"run{time.monotonic_ns()}"
    outdir.mkdir()
    outcome = await runner.run(
        py(code),
        cwd=outdir,
        env=env if env is not None else scrubbed_env(),
        timeout=timeout,
        limits=TEST_LIMITS,
        stdout=outdir / "out",
        stderr=outdir / "err",
        cancel=cancel or asyncio.Event(),
        policy=Policy(read_write=(str(tmp_path),), extra_read_only=(CODE_ROOT,)),
    )
    stdout = (outdir / "out").read_text(errors="replace")
    return (
        outcome.returncode,
        outcome.timed_out,
        outcome.cancelled,
        outcome.orphans_killed,
        stdout,
    )


def test_command_confines_then_prlimits_and_validates_argv(runner: SandboxRunner) -> None:
    policy = Policy()
    cmd = runner.command(["/bin/true", "--", "x"], TEST_LIMITS, policy)
    assert cmd[:3] == [runner.python, "-I", "-S"] and cmd[3].endswith("confine.py")
    assert cmd[4:7] == ["--policy", policy.to_json(), "--"]
    assert cmd[7] == "/usr/bin/prlimit"
    assert "--core=0" in cmd
    tail = cmd[7:]
    assert tail[tail.index("--") + 1 :] == ["/bin/true", "--", "x"]
    for bad in ([], ["relative"], ["/bin/x", "a\x00b"]):
        with pytest.raises(SandboxError):
            runner.command(bad, TEST_LIMITS, policy)


@pytest.mark.anyio
async def test_success_and_exit_code(runner: SandboxRunner, tmp_path: Path) -> None:
    code, timed_out, cancelled, killed, out = await run(
        runner, tmp_path, "print('hello'); raise SystemExit(7)"
    )
    assert (code, timed_out, cancelled, killed) == (7, False, False, 0)
    assert out.strip() == "hello"
    assert runner.active == set()


@pytest.mark.anyio
async def test_rlimits_are_applied(runner: SandboxRunner, tmp_path: Path) -> None:
    code = (
        "import resource as r;"
        "print(r.getrlimit(r.RLIMIT_AS)[0], r.getrlimit(r.RLIMIT_NOFILE)[0],"
        " r.getrlimit(r.RLIMIT_CORE)[0], r.getrlimit(r.RLIMIT_FSIZE)[0],"
        " r.getrlimit(r.RLIMIT_CPU)[0])"
    )
    _, _, _, _, out = await run(runner, tmp_path, code)
    values = [int(v) for v in out.split()]
    assert values == [
        TEST_LIMITS.address_space_bytes,
        TEST_LIMITS.nofile,
        0,
        TEST_LIMITS.fsize_bytes,
        TEST_LIMITS.cpu_seconds,
    ]


@pytest.mark.anyio
async def test_memory_cap_stops_a_runaway_tool(runner: SandboxRunner, tmp_path: Path) -> None:
    code, timed_out, *_ = await run(
        runner, tmp_path, "x = [bytearray(64 << 20) for _ in range(64)]"
    )
    assert code != 0
    assert not timed_out


@pytest.mark.anyio
async def test_output_cap_kills_a_flooding_tool(runner: SandboxRunner, tmp_path: Path) -> None:
    # Python ignores SIGXFSZ and gets EFBIG instead; native tools are killed by the signal.
    code, timed_out, _, _, out = await run(
        runner, tmp_path, "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)"
    )
    assert code not in (0, None)
    assert not timed_out
    assert len(out) <= TEST_LIMITS.fsize_bytes


@pytest.mark.anyio
async def test_environment_is_exactly_what_was_passed(
    runner: SandboxRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DSP_WORKER_SECRET", "must-not-leak")
    _, _, _, _, out = await run(
        runner, tmp_path, "import os; print(sorted(os.environ))", env=scrubbed_env()
    )
    assert "DSP_WORKER_SECRET" not in out
    assert set(eval(out)) <= {"PATH", "LANG", "LC_ALL", "TZ"}  # noqa: S307 - our own output


@pytest.mark.anyio
async def test_timeout_kills_the_whole_group(runner: SandboxRunner, tmp_path: Path) -> None:
    pidfile = tmp_path / "child.pid"
    code = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n"
        f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(600)\n"
    )
    started = time.monotonic()
    rc, timed_out, cancelled, _, _ = await run(runner, tmp_path, code, timeout=1.5)
    assert timed_out and not cancelled
    assert rc is not None and rc < 0
    assert time.monotonic() - started < 10
    child = int(pidfile.read_text())
    assert not _alive(child)


@pytest.mark.anyio
async def test_term_ignored_escalates_to_kill(runner: SandboxRunner, tmp_path: Path) -> None:
    code = (
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('ready', flush=True)\n"
        "time.sleep(600)\n"
    )
    rc, timed_out, *_ = await run(runner, tmp_path, code, timeout=1)
    assert timed_out
    assert rc == -signal.SIGKILL


@pytest.mark.anyio
async def test_cancel_stops_the_tool(runner: SandboxRunner, tmp_path: Path) -> None:
    cancel = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.call_later(0.5, cancel.set)
    started = time.monotonic()
    rc, timed_out, cancelled, *_ = await run(
        runner, tmp_path, "import time; time.sleep(600)", timeout=60, cancel=cancel
    )
    assert cancelled and not timed_out
    assert rc is not None and rc < 0
    assert time.monotonic() - started < 10


@pytest.mark.anyio
async def test_setsid_orphan_is_swept(runner: SandboxRunner, tmp_path: Path) -> None:
    pidfile = tmp_path / "orphan.pid"
    code = (
        "import os, time\n"
        "if os.fork() == 0:\n"
        "    os.setsid()\n"
        "    if os.fork() == 0:\n"
        f"        open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "        time.sleep(600)\n"
        "    os._exit(0)\n"
        "os.wait()\n"
        "for _ in range(200):\n"
        f"    if os.path.exists({str(pidfile)!r}): break\n"
        "    time.sleep(0.01)\n"
    )
    rc, _, _, killed, _ = await run(runner, tmp_path, code)
    assert rc == 0
    assert killed >= 1
    assert not _alive(int(pidfile.read_text()))


@pytest.mark.anyio
async def test_sweep_spares_active_runs(runner: SandboxRunner, tmp_path: Path) -> None:
    cancel = asyncio.Event()
    task = asyncio.create_task(
        run(runner, tmp_path, "import time; time.sleep(600)", timeout=60, cancel=cancel)
    )
    for _ in range(100):
        if runner.active:
            break
        await asyncio.sleep(0.02)
    (pid,) = runner.active
    assert runner.sweep() == 0
    assert _alive(pid)
    assert runner.max_concurrent == 1
    cancel.set()
    await task


def test_procs_helpers() -> None:
    table = procs.list_processes()
    me = os.getpid()
    assert any(p.pid == me for p in table)
    assert me not in procs.descendants(me, table)
    assert procs.group_members(os.getpgid(0), table)
    assert procs.signal_pids({2**22 + 12345}, signal.SIGKILL) == 0
    assert procs.reap_zombies(exclude=set()) >= 0


def test_procs_reaps_zombie_children() -> None:
    child = subprocess.Popen([sys.executable, "-I", "-c", "pass"])
    pid = child.pid
    for _ in range(200):
        state = next((p.state for p in procs.list_processes() if p.pid == pid), None)
        if state == "Z":
            break
        time.sleep(0.01)
    assert procs.reap_zombies(exclude=set()) >= 1
    assert all(p.pid != pid for p in procs.list_processes())
    child.returncode = 0  # reaped above, not by Popen


def test_procs_read_stat_tolerates_garbage(tmp_path: Path) -> None:
    fake = tmp_path / "proc"
    (fake / "123").mkdir(parents=True)
    (fake / "123" / "stat").write_text("123 (weird) name) S")
    (fake / "124").mkdir()
    (fake / "124" / "stat").write_text("124 (x) S a b")
    (fake / "125").mkdir()
    (fake / "self").mkdir()
    assert procs.list_processes(fake) == []


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False
