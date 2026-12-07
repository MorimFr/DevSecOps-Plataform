"""SequentialExecutor + FakeAdapter: statuses, isolation of failures, limits (FR-ANL-02/06/13)."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from dsp_common.contracts import CoverageLevel, FakeScenario, ToolState, ToolStatus
from engine.adapters.base import ToolContext
from engine.adapters.fake import FakeAdapter, default_fakes
from engine.adapters.registry import AdapterRegistry
from engine.executor.sequential import PlannedTool, SequentialExecutor, status_from
from engine.inventory import build_inventory
from engine.sandbox.runner import RunOutcome, SandboxRunner
from engine.workspace import Workspace, WorkspaceManager
from tests.conftest import TEST_LIMITS

JOB = "a1" * 16


@pytest.fixture
def ws(workspaces: WorkspaceManager) -> Workspace:
    w = workspaces.create(JOB)
    w.write_file("app/main.py", b"x = 1  # DSP-FAKE-FINDING\n")
    w.write_file("infra/main.tf", b'resource "x" "y" {}\n')
    return w


def plan_for(
    ws: Workspace, items: list[tuple[str, FakeScenario | None]], timeout: float = 20
) -> list[PlannedTool]:
    adapters = {a.id: a for a in default_fakes(proxy_host="127.0.0.1")}
    inventory = build_inventory(ws.src)
    plan = []
    for tool_id, scenario in items:
        out_dir, work_dir = ws.tool_dirs(tool_id)
        ctx = ToolContext(
            job_id=JOB, tool_id=tool_id, src=ws.src, out_dir=out_dir, work_dir=work_dir,
            home=ws.home, tmp=ws.tmp, inventory=inventory, limits=TEST_LIMITS,
            timeout=timeout, scenario=scenario,
        )  # fmt: skip
        state = ToolState(id=tool_id, display_name=tool_id, status=ToolStatus.PENDING)
        plan.append(PlannedTool(adapters[tool_id], state, ctx))
    return plan


async def execute(
    runner: SandboxRunner,
    plan: list[PlannedTool],
    deadline_in: float = 60,
    cancel: asyncio.Event | None = None,
    **kwargs: int,
) -> tuple[list[ToolStatus], int, bool]:
    executor = SequentialExecutor(runner, **{"max_findings_per_tool": 100, **kwargs})
    updates = 0

    def on_update() -> None:
        nonlocal updates
        updates += 1

    result = await executor.run(
        plan, cancel or asyncio.Event(), time.monotonic() + deadline_in, on_update
    )
    assert updates >= len(plan)
    return [p.state.status for p in plan], len(result.findings), result.truncated


@pytest.mark.anyio
async def test_all_succeed_with_findings(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-alpha", None), ("fake-beta", None), ("fake-gamma", None)])
    statuses, findings, truncated = await execute(runner, plan)
    assert statuses == [ToolStatus.SUCCEEDED] * 3
    # The fake tool reports every marker line in the snapshot, one per tool.
    assert findings == 3
    assert not truncated
    assert runner.max_concurrent == 1, "tools must never run concurrently"
    assert all(p.state.started_at and p.state.finished_at for p in plan)


@pytest.mark.anyio
async def test_findings_exit_code_is_not_a_failure(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-beta", FakeScenario.FINDINGS)])
    statuses, findings, _ = await execute(runner, plan)
    assert statuses == [ToolStatus.SUCCEEDED]
    assert findings == 1
    assert plan[0].state.findings == 1


@pytest.mark.anyio
async def test_partial_failure_is_isolated(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(
        ws,
        [
            ("fake-alpha", FakeScenario.FAIL),
            ("fake-beta", FakeScenario.INVALID_OUTPUT),
            ("fake-gamma", FakeScenario.LIMITED),
        ],
    )
    statuses, findings, _ = await execute(runner, plan)
    assert statuses == [ToolStatus.FAILED, ToolStatus.FAILED, ToolStatus.LIMITED]
    assert plan[0].state.reason == "tool exited with 3"
    assert plan[1].state.reason == "invalid output"
    assert any(c.level is CoverageLevel.REDUCED for c in plan[2].state.coverage)
    assert findings == 1


@pytest.mark.anyio
async def test_timeout_marks_only_that_tool(runner: SandboxRunner, ws: Workspace) -> None:
    # Only the hanging tool gets the short limit: the healthy one keeps a generous limit, so a
    # loaded host cannot turn its normal run into a timeout.
    plan = plan_for(ws, [("fake-alpha", FakeScenario.TIMEOUT), ("fake-gamma", None)], timeout=60)
    plan[0].context.timeout = 1
    statuses, _, _ = await execute(runner, plan, deadline_in=120)
    assert statuses == [ToolStatus.TIMED_OUT, ToolStatus.SUCCEEDED]
    assert plan[0].state.reason == "tool timeout reached"


@pytest.mark.anyio
async def test_memory_and_output_abuse_fail_the_tool_not_the_worker(
    runner: SandboxRunner, ws: Workspace
) -> None:
    plan = plan_for(
        ws,
        [("fake-alpha", FakeScenario.MEMORY_HOG), ("fake-beta", FakeScenario.OUTPUT_FLOOD),
         ("fake-gamma", None)],
        timeout=120,
    )  # fmt: skip
    # Generous time limits: the memory and output limits must decide, not the clock (a loaded
    # host can make allocating up to the address-space limit slow).
    statuses, _, _ = await execute(runner, plan, deadline_in=400)
    assert statuses == [ToolStatus.FAILED, ToolStatus.FAILED, ToolStatus.SUCCEEDED]


@pytest.mark.anyio
async def test_orphans_are_killed_and_reported(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-gamma", FakeScenario.ORPHAN)])
    statuses, _, _ = await execute(runner, plan)
    assert statuses == [ToolStatus.SUCCEEDED]
    notes = plan[0].state.notes
    assert any(n.startswith("sandbox:orphans_killed=") for n in notes)
    assert "orphan:alive_after_sweep=false" in notes


@pytest.mark.anyio
async def test_cancel_marks_running_and_pending(runner: SandboxRunner, ws: Workspace) -> None:
    cancel = asyncio.Event()
    asyncio.get_running_loop().call_later(1.0, cancel.set)
    plan = plan_for(ws, [("fake-alpha", FakeScenario.SLOW), ("fake-gamma", None)])
    statuses, _, _ = await execute(runner, plan, cancel=cancel)
    assert statuses == [ToolStatus.CANCELLED, ToolStatus.CANCELLED]
    assert plan[1].state.reason == "analysis cancelled before the tool ran"


@pytest.mark.anyio
async def test_global_deadline(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-alpha", FakeScenario.TIMEOUT), ("fake-gamma", None)], timeout=60)
    statuses, _, _ = await execute(runner, plan, deadline_in=1)
    assert statuses == [ToolStatus.TIMED_OUT, ToolStatus.TIMED_OUT]
    assert plan[1].state.reason == "global timeout reached before the tool ran"


@pytest.mark.anyio
async def test_finding_caps(runner: SandboxRunner, workspaces: WorkspaceManager) -> None:
    w = workspaces.create("b2" * 16)
    w.write_file("many.py", b"DSP-FAKE-FINDING\n", repeat=30)
    plan = plan_for(w, [("fake-alpha", None), ("fake-gamma", None)])
    _, findings, truncated = await execute(
        runner, plan, max_findings_per_tool=20, max_findings_total=25
    )
    assert findings == 25
    assert truncated
    assert plan[0].state.findings == 20
    assert plan[1].state.findings == 5


@pytest.mark.anyio
async def test_engine_error_in_adapter_is_isolated(runner: SandboxRunner, ws: Workspace) -> None:
    plan = plan_for(ws, [("fake-alpha", None), ("fake-gamma", None)])

    class Boom(RuntimeError):
        pass

    async def broken(*_: object) -> RunOutcome:
        raise Boom

    def broken_cleanup(*_: object) -> None:
        raise OSError

    plan[0].adapter.run = broken  # type: ignore[method-assign]
    plan[0].adapter.cleanup = broken_cleanup  # type: ignore[method-assign]
    statuses, _, _ = await execute(runner, plan)
    assert statuses == [ToolStatus.FAILED, ToolStatus.SUCCEEDED]
    assert plan[0].state.reason == "engine error: Boom"


def test_status_from() -> None:
    base = {"duration": 1.0, "orphans_killed": 0}
    assert status_from(RunOutcome(0, False, True, **base), None) is ToolStatus.CANCELLED
    assert status_from(RunOutcome(0, True, False, **base), None) is ToolStatus.TIMED_OUT
    assert status_from(RunOutcome(0, False, False, **base), None) is ToolStatus.FAILED
    assert RunOutcome(-9, False, False, **base).signal == 9
    assert RunOutcome(1, False, False, **base).signal is None


def _ctx(ws: Workspace, adapter: FakeAdapter) -> ToolContext:
    out_dir, work_dir = ws.tool_dirs(adapter.id)
    return ToolContext(
        job_id=JOB, tool_id=adapter.id, src=ws.src, out_dir=out_dir, work_dir=work_dir,
        home=ws.home, tmp=ws.tmp, inventory=build_inventory(ws.src), limits=TEST_LIMITS,
        timeout=5,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "no output file"),
        (b"{}", "invalid output"),
        (b'{"findings": [{"path": "a"}]}', "invalid finding in output"),
        (b'{"findings": [], "coverage": [{"subject": "x", "level": "BAD"}]}', "invalid output"),
    ],
)
def test_fake_parse_rejects_bad_output(ws: Workspace, content: bytes | None, reason: str) -> None:
    adapter = default_fakes()[0]
    ctx = _ctx(ws, adapter)
    if content is not None:
        (ctx.out_dir / "result.json").write_bytes(content)
    parsed = adapter.parse(ctx, RunOutcome(0, False, False, 0.1, 0), 10)
    assert not parsed.valid
    assert parsed.reason == reason


def test_fake_parse_rejects_oversized_output(ws: Workspace) -> None:
    adapter = default_fakes()[0]
    ctx = _ctx(ws, adapter)
    (ctx.out_dir / "result.json").write_bytes(b" " * (16 * 1024 * 1024 + 1))
    assert adapter.parse(ctx, RunOutcome(0, False, False, 0.1, 0), 10).reason == "output too large"


def test_fake_parse_refuses_symlinked_output(ws: Workspace, tmp_path: Path) -> None:
    adapter = default_fakes()[0]
    ctx = _ctx(ws, adapter)
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"findings": []}))
    (ctx.out_dir / "result.json").symlink_to(target)
    assert adapter.parse(ctx, RunOutcome(0, False, False, 0.1, 0), 10).reason == "no output file"


def test_fake_applicability(ws: Workspace, workspaces: WorkspaceManager) -> None:
    alpha, beta, gamma = default_fakes()
    inv = build_inventory(ws.src)
    assert alpha.applicability(inv, None).applicable
    assert not alpha.applicability(inv, FakeScenario.NOT_APPLICABLE).applicable
    empty = build_inventory(workspaces.create("d3" * 16).src)
    assert gamma.applicability(empty, None).reason == "empty snapshot"
    go_only = workspaces.create("e4" * 16)
    go_only.write_file("main.go", b"package main")
    assert beta.applicability(build_inventory(go_only.src), None).reason == (
        "no content in this tool's domain"
    )
    assert [c.subject for c in gamma.coverage_plan(inv, None)] == ["python", "terraform"]


def test_registry() -> None:
    registry = AdapterRegistry()
    for adapter in default_fakes():
        registry.register(adapter)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(default_fakes()[0])
    assert registry.ids() == ["fake-alpha", "fake-beta", "fake-gamma"]
    assert registry.get("nope") is None
    info = registry.describe()
    assert [i.id for i in info] == registry.ids()
    assert info[0].categories == ["SAST"]
