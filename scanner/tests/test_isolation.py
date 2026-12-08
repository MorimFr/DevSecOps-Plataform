"""Same-UID isolation of tool processes (Phase 02 review, 3.3; proposed ADR-029).

Real subprocesses under real Landlock rulesets, synthetic data only. Process groups, file modes and
``PR_SET_DUMPABLE`` are not treated as isolation: every attempt below is made by a process of the
worker's own UID, and only the Landlock domain (plus the worker's snapshot guard for ``chmod``)
stands in its way.
"""

from __future__ import annotations

import asyncio
import dataclasses
import errno
import os
import socket
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from dsp_common.contracts import FakeScenario, ToolState, ToolStatus
from engine.adapters.base import ToolContext
from engine.adapters.fake import default_fakes
from engine.executor.sequential import PlannedTool, SequentialExecutor
from engine.inventory import build_inventory
from engine.process_security import scrubbed_env
from engine.sandbox import confine, procs, snapshot
from engine.sandbox.confine import LandlockError, Policy
from engine.sandbox.runner import CODE_ROOT, SandboxRunner
from engine.sandbox.snapshot import (
    Entry,
    GuardReport,
    SnapshotGuard,
    manifest,
    verify_and_restore,
)
from engine.workspace import Workspace, WorkspaceManager
from tests.conftest import TEST_LIMITS

JOB = "c3" * 16
MARKED = b"x = 1  # DSP-FAKE-FINDING\n"


@pytest.fixture
def ws(workspaces: WorkspaceManager) -> Workspace:
    w = workspaces.create(JOB)
    w.write_file("app/main.py", MARKED)
    w.write_file("infra/main.tf", b'resource "x" "y" {}\n')
    return w


def plan_for(
    ws: Workspace, items: list[tuple[str, FakeScenario | None]], timeout: float = 30
) -> list[PlannedTool]:
    adapters = {a.id: a for a in default_fakes(proxy_host="127.0.0.1")}
    inventory = build_inventory(ws.src)
    plan = []
    for tool_id, scenario in items:
        d = ws.tool_dirs(tool_id)
        ctx = ToolContext(
            job_id=JOB, tool_id=tool_id, src=ws.src, out_dir=d.out, work_dir=d.work,
            home=d.home, tmp=d.tmp, inventory=inventory, limits=TEST_LIMITS,
            timeout=timeout, scenario=scenario,
        )  # fmt: skip
        state = ToolState(id=tool_id, display_name=tool_id, status=ToolStatus.PENDING)
        plan.append(PlannedTool(adapters[tool_id], state, ctx))
    return plan


async def execute(
    runner: SandboxRunner,
    plan: list[PlannedTool],
    ws: Workspace,
    cancel: asyncio.Event | None = None,
) -> int:
    guard = SnapshotGuard(ws.src)
    executor = SequentialExecutor(runner, max_findings_per_tool=100)
    result = await executor.run(
        plan, cancel or asyncio.Event(), time.monotonic() + 120, lambda: None, guard=guard
    )
    return len(result.findings)


def notes_of(state: ToolState) -> dict[str, str]:
    return dict(n[4:].split("=", 1) for n in state.notes if n.startswith("iso:"))


def stable(entries: dict[str, Entry]) -> dict[str, Entry]:
    """A manifest without change times (a repair moves them; everything else must match)."""
    return {rel: dataclasses.replace(e, ctime_ns=0) for rel, e in entries.items()}


def test_landlock_is_available_with_the_required_abi() -> None:
    assert confine.abi_version() >= confine.MIN_ABI
    assert SandboxRunner().sandbox_abi == confine.abi_version()


@pytest.mark.anyio
async def test_isolation_probe_is_contained(
    runner: SandboxRunner, ws: Workspace, workspaces: WorkspaceManager
) -> None:
    workspaces.uploads_dir()  # exists, so a denial is Landlock's and not ENOENT
    before = manifest(ws.src)
    content = {p: p.read_bytes() for p in ws.src.rglob("*") if p.is_file()}
    plan = plan_for(ws, [("fake-gamma", FakeScenario.ISOLATION_PROBE), ("fake-alpha", None)])
    findings = await execute(runner, plan, ws)
    probe, follower = plan[0].state, plan[1].state
    notes = notes_of(probe)
    allowed = {k for k, v in notes.items() if v == "allowed"}
    # Only metadata changes (not Landlock rights: mode, times, user.* attributes, the last one
    # where the file system supports it) and a symlink inside the tool's own directory.
    metadata = {"snapshot_chmod", "snapshot_utime", "snapshot_setxattr"}
    assert allowed - metadata == {"symlink_create_in_own_dir"}, notes
    assert {"snapshot_chmod", "snapshot_utime"} <= allowed, notes
    assert notes["snapshot_setxattr"] in ("allowed", "denied(EOPNOTSUPP)"), notes
    for name in (
        "snapshot_write", "snapshot_truncate", "snapshot_create", "snapshot_unlink",
        "snapshot_rename", "snapshot_write_via_symlink", "other_tool_output", "other_tool_home",
        "job_dir_list", "workspaces_list", "uploads_list", "run_secrets_list", "tmp_write",
        "engine_code_write", "fifo_create", "worker_environ", "worker_mem", "worker_fd_target",
        "worker_api_tcp",
    ):  # fmt: skip
        assert notes[name].startswith("denied("), (name, notes[name])
    assert notes["worker_signal"] == "denied(EPERM)", "Landlock signal scope (ABI >= 6)"
    # These paths exist: the denial is Landlock's, not a missing path.
    existing = ("other_tool_output", "other_tool_home", "uploads_list", "job_dir_list")
    for name in (*existing, "workspaces_list"):
        assert notes[name] == "denied(EACCES)", (name, notes[name])
    assert notes["snapshot_hardlink_out"] in ("denied(EXDEV)", "denied(EACCES)")
    # The worker detected the metadata changes, reverted them and discarded the probe's output.
    assert probe.status is ToolStatus.FAILED
    assert probe.reason == "the tool altered the snapshot: its output is discarded"
    guard_note = next(n for n in probe.notes if n.startswith("sandbox:snapshot_guard="))
    assert "unrestorable=0" in guard_note and "mode:" in guard_note and "mtime:" in guard_note
    # The next tool sees the snapshot exactly as acquired (mode, times, attributes, content).
    assert follower.status is ToolStatus.SUCCEEDED
    assert findings == 1
    assert stable(manifest(ws.src)) == stable(before)
    assert {p: p.read_bytes() for p in ws.src.rglob("*") if p.is_file()} == content
    assert not (ws.out / "fake-alpha" / "planted").exists()
    assert not list(Path("/tmp").glob("dsp-probe-*"))  # noqa: S108 - the probe's target


@pytest.mark.anyio
async def test_output_symlink_and_fifo_are_never_read(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-gamma", FakeScenario.SYMLINK_OUTPUT)])
    await execute(runner, plan, ws)
    state = plan[0].state
    assert state.status is ToolStatus.FAILED
    assert state.reason == "no output file"
    result = ws.out / "fake-gamma" / "result.json"
    assert result.is_symlink(), "the tool could plant a symlink, the worker did not follow it"
    assert not stat.S_ISFIFO(os.lstat(result).st_mode)


def _tool_processes() -> set[int]:
    return procs.descendants(os.getpid(), procs.list_processes())


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["timeout", "cancel"])
async def test_no_orphan_survives_timeout_or_cancel(
    runner: SandboxRunner, ws: Workspace, how: str
) -> None:
    plan = plan_for(
        ws, [("fake-gamma", FakeScenario.ORPHAN_HANG)], timeout=3 if how == "timeout" else 60
    )
    cancel = asyncio.Event()
    task = asyncio.create_task(execute(runner, plan, ws, cancel))
    pidfile = ws.out / "fake-gamma" / "orphan.pid"
    async with asyncio.timeout(20):
        while not (pidfile.exists() and pidfile.read_text().strip()):
            await asyncio.sleep(0.05)
    orphan = int(pidfile.read_text())
    if how == "cancel":
        cancel.set()
    await asyncio.wait_for(task, 30)
    state = plan[0].state
    expected = ToolStatus.TIMED_OUT if how == "timeout" else ToolStatus.CANCELLED
    assert state.status is expected
    assert any(n.startswith("sandbox:orphans_killed=") for n in state.notes)
    procs.reap_zombies(exclude=set())
    assert not Path(f"/proc/{orphan}").exists() or procs._read_stat(Path(f"/proc/{orphan}")) is None
    assert _tool_processes() == set()


@pytest.mark.anyio
async def test_unavailable_sandbox_never_runs_the_tool(
    runner: SandboxRunner, tmp_path: Path
) -> None:
    marker = tmp_path / "ran"
    # An invalid rule (port out of range) makes the launcher fail before exec: fail closed.
    outcome = await runner.run(
        [sys.executable, "-I", "-c", f"open({str(marker)!r}, 'w').close()"],
        cwd=tmp_path,
        env=scrubbed_env(),
        timeout=20,
        limits=TEST_LIMITS,
        stdout=tmp_path / "out",
        stderr=tmp_path / "err",
        cancel=asyncio.Event(),
        policy=Policy(read_write=(str(tmp_path),), connect_ports=(70000,)),
    )
    assert outcome.returncode == confine.EXIT_UNAVAILABLE
    assert not marker.exists()
    assert "sandbox unavailable" in (tmp_path / "err").read_text()


def test_confine_refuses_an_insufficient_abi_and_bad_arguments() -> None:
    # Both fail before landlock_restrict_self: the test process is never confined.
    with pytest.raises(LandlockError):
        confine.apply(Policy(), abi=confine.MIN_ABI - 1)
    assert confine.main(["--policy", "{not json", "--", "/bin/true"]) == confine.EXIT_UNAVAILABLE
    assert confine.main(["/bin/true"]) == 64


def test_policy_round_trip_and_rights() -> None:
    policy = Policy(read_write=("/w",), connect_ports=(3128,), extra_read_only=("/src", CODE_ROOT))
    assert Policy.from_json(policy.to_json()) == policy
    assert confine.handled_fs(1) == (1 << 13) - 1
    assert confine.handled_fs(6) & confine.TRUNCATE and confine.handled_fs(6) & confine.IOCTL_DEV
    assert not confine.RO & confine.WRITE_FILE
    assert not confine.RW & (confine.MAKE_FIFO | confine.MAKE_SOCK | confine.MAKE_CHAR)


def in_child(fn: Callable[[], int]) -> int:
    """Run ``fn`` in a forked child (Landlock is irreversible: never confine the test process)."""
    pid = os.fork()
    if pid == 0:
        code = 70
        try:
            code = fn()
        except BaseException:  # noqa: BLE001 - reported as an exit code
            code = 71
        os._exit(code)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def coverage_dir() -> tuple[str, ...]:
    """The working directory holds the coverage data files: a confined child keeps write access
    to it (and nothing else of the test's) so its own measurement can still be saved."""
    return (os.getcwd(),)


def _denied(action: Callable[[], object]) -> bool:
    try:
        action()
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno == errno.EACCES
    return False


def test_apply_confines_the_calling_process(tmp_path: Path) -> None:
    allowed = tmp_path / "rw"
    allowed.mkdir()
    (tmp_path / "outside.txt").write_text("synthetic")
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    assert not str(tmp_path).startswith(os.getcwd())

    def child() -> int:
        rw = (str(allowed), *coverage_dir())
        abi = confine.apply(Policy(read_write=rw, devices=("/dev/null", "/missing")))
        failures = 0
        (allowed / "ok.txt").write_text("ok")  # its own directory: allowed
        failures |= 0 if _denied(lambda: (tmp_path / "outside.txt").read_text()) else 1
        failures |= 0 if _denied(lambda: os.listdir(tmp_path)) else 2
        if abi >= 4:
            with socket.socket() as sock:
                failures |= 0 if _denied(lambda: sock.connect(("127.0.0.1", port))) else 4
        if abi >= 6:
            failures |= 0 if _denied(lambda: os.kill(os.getppid(), 0)) else 8
        return failures

    try:
        assert in_child(child) == 0
    finally:
        listener.close()
    assert (allowed / "ok.txt").read_text() == "ok"
    assert os.listdir(tmp_path), "the test process itself was never confined"


def test_apply_reports_kernel_refusals() -> None:
    def child() -> int:
        try:
            confine.apply(Policy(connect_ports=(70000,)))  # port out of range: EINVAL
        except LandlockError as exc:
            return 0 if exc.errno == errno.EINVAL else 2
        return 1

    assert in_child(child) == 0


def test_main_confines_then_execs(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    policy = Policy(read_write=(str(tmp_path), *coverage_dir())).to_json()
    script = f"open({str(marker)!r}, 'w').close()"

    def child() -> int:
        return confine.main(["--policy", policy, "--", sys.executable, "-I", "-c", script])

    assert in_child(child) == 0
    assert marker.exists()


def test_snapshot_guard_restores_modes_and_counts_changes(ws: Workspace) -> None:
    guard = SnapshotGuard(ws.src)
    assert guard.check().intact
    os.chmod(ws.src / "app" / "main.py", 0)
    os.chmod(ws.src / "app", 0)
    report = guard.check()
    assert (report.changes, report.restored, report.unrestorable) == (2, 2, 0)
    assert (ws.src / "app" / "main.py").read_bytes() == MARKED
    assert guard.check().intact  # re-baselined: the repair's own ctime change is not a change
    # Entries added behind the guard's back cannot be repaired: integrity lost.
    (ws.src / "added.txt").write_bytes(b"1")
    report = verify_and_restore(ws.src, guard.expected)
    # The new entry, and the root directory's modification time (repaired).
    assert (report.changes, report.unrestorable) == (2, 1)
    assert report.kinds == {"added": 1, "mtime": 1}


def test_snapshot_guard_reports_removed_and_resized_files(ws: Workspace) -> None:
    (ws.src / "link").symlink_to("app/main.py")
    guard = SnapshotGuard(ws.src)
    (ws.src / "infra" / "main.tf").unlink()
    (ws.src / "app" / "main.py").write_bytes(MARKED + b"# same inode, new size\n")
    report = guard.check()
    # infra/main.tf missing and app/main.py resized: unrestorable. The infra directory's
    # modification time moved with the unlink: repaired.
    assert report.unrestorable == 2
    assert report.kinds == {"missing": 1, "replaced": 1, "mtime": 1}


def test_snapshot_guard_restores_modification_times(ws: Workspace) -> None:
    target = ws.src / "app" / "main.py"
    original = os.lstat(target).st_mtime_ns
    guard = SnapshotGuard(ws.src)
    os.utime(target, ns=(1, 1))
    report = guard.check()
    assert (report.changes, report.restored, report.unrestorable) == (1, 1, 0)
    assert report.kinds == {"mtime": 1}
    assert os.lstat(target).st_mtime_ns == original
    assert guard.check().intact


def _xattrs_supported(path: Path) -> bool:
    try:
        os.setxattr(path, "user.dsp-test", b"1")
        os.removexattr(path, "user.dsp-test")
    except OSError:
        return False
    return True


def test_snapshot_guard_restores_extended_attributes(ws: Workspace) -> None:
    target = ws.src / "app" / "main.py"
    if not _xattrs_supported(target):
        pytest.skip("user.* extended attributes not supported by this file system")
    other = ws.src / "infra" / "main.tf"
    os.setxattr(other, "user.kept", b"original")
    guard = SnapshotGuard(ws.src)
    os.setxattr(target, "user.added", b"x")  # added
    os.setxattr(other, "user.kept", b"changed")  # changed
    report = guard.check()
    assert (report.changes, report.restored, report.unrestorable) == (2, 2, 0)
    assert report.kinds == {"xattr": 2}
    assert os.listxattr(target) == []
    assert os.getxattr(other, "user.kept") == b"original"
    os.removexattr(other, "user.kept")  # removed
    report = guard.check()
    assert (report.changes, report.unrestorable) == (1, 0)
    assert os.getxattr(other, "user.kept") == b"original"


def test_snapshot_guard_detects_a_change_undone_by_the_tool(ws: Workspace) -> None:
    # chmod then chmod back: every field matches again, but ctime (not settable from user
    # space) proves the metadata was touched. The tool is failed; nothing needs repairing.
    target = ws.src / "app" / "main.py"
    mode = os.lstat(target).st_mode
    guard = SnapshotGuard(ws.src)
    time.sleep(0.01)
    os.chmod(target, 0)
    os.chmod(target, mode)
    report = guard.check()
    assert (report.changes, report.unrestorable, report.kinds) == (1, 0, {"ctime": 1})
    assert guard.check().intact


def test_snapshot_guard_treats_a_failed_repair_as_unrestorable(
    ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = SnapshotGuard(ws.src)
    os.utime(ws.src / "app" / "main.py", ns=(1, 1))

    def refuse(*args: object, **kwargs: object) -> None:
        raise PermissionError("synthetic refusal")

    monkeypatch.setattr(snapshot.os, "utime", refuse)
    report = guard.check()
    assert report.changes == 1 and report.unrestorable == 1
    assert report.kinds == {"mtime": 1, "repair_error": 1}
    assert "unrestorable=1" in report.summary()


class _BrokenGuard(SnapshotGuard):
    """Reports an unrestorable change after the first tool (the executor must stop)."""

    def check(self) -> GuardReport:
        report = GuardReport(changes=1, unrestorable=1)
        report.note("added")
        return report


@pytest.mark.anyio
async def test_executor_stops_when_the_snapshot_cannot_be_restored(
    runner: SandboxRunner, ws: Workspace
) -> None:
    plan = plan_for(ws, [("fake-alpha", None), ("fake-gamma", None), ("fake-beta", None)])
    executor = SequentialExecutor(runner, max_findings_per_tool=100)
    result = await executor.run(
        plan, asyncio.Event(), time.monotonic() + 60, lambda: None, guard=_BrokenGuard(ws.src)
    )
    first, second, third = (item.state for item in plan)
    assert result.integrity_lost
    assert first.status is ToolStatus.FAILED
    assert first.reason is not None and "could not be restored" in first.reason
    assert [second.status, third.status] == [ToolStatus.FAILED, ToolStatus.FAILED]
    assert second.reason == third.reason == "not run: snapshot integrity lost"
    assert result.findings == []


@pytest.mark.anyio
async def test_executor_fails_closed_when_the_guard_cannot_read(
    runner: SandboxRunner, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = SnapshotGuard(ws.src)

    def unreadable() -> GuardReport:
        raise PermissionError("synthetic")

    monkeypatch.setattr(guard, "check", unreadable)
    plan = plan_for(ws, [("fake-alpha", None), ("fake-gamma", None)])
    executor = SequentialExecutor(runner, max_findings_per_tool=100)
    result = await executor.run(plan, asyncio.Event(), time.monotonic() + 60, lambda: None, guard)
    assert result.integrity_lost
    assert plan[1].state.reason == "not run: snapshot integrity lost"


def test_manifest_skips_entries_that_vanish(ws: Workspace, monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.lstat

    def vanishing(path: str | os.PathLike[str]) -> os.stat_result:
        if str(path).endswith("main.tf"):
            raise FileNotFoundError(str(path))
        return real(path)

    monkeypatch.setattr(snapshot.os, "lstat", vanishing)
    assert "infra/main.tf" not in manifest(ws.src)
    assert "app/main.py" in manifest(ws.src)


def test_snapshot_guard_reads_attributes_hidden_by_a_mode_change(ws: Workspace) -> None:
    # chmod 000 also hides user.* attributes (reading them needs read permission): the guard
    # repairs the mode first, then compares and repairs the attributes.
    target = ws.src / "app" / "main.py"
    if not _xattrs_supported(target):
        pytest.skip("user.* extended attributes not supported by this file system")
    guard = SnapshotGuard(ws.src)
    os.setxattr(target, "user.planted", b"1")
    os.chmod(target, 0)
    report = guard.check()
    assert (report.changes, report.restored, report.unrestorable) == (1, 1, 0)
    assert os.listxattr(target) == []
    assert guard.check().intact
