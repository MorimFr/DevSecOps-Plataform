"""JobManager: lifecycle, single active job, cancel, failures, wipe, purge (ARCHITECTURE 5.2)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest

from dsp_common.contracts import (
    EgressGrant,
    FakeScenario,
    JobPhase,
    JobRequest,
    SourceSpec,
    SyntheticFile,
    ToolSelection,
    ToolStatus,
)
from engine import workspace as workspace_module
from engine.config import WorkerConfig
from engine.jobs import (
    JobBusyError,
    JobConflictError,
    JobError,
    JobManager,
    JobNotFoundError,
    SandboxUnavailableError,
    WorkspaceResidualError,
)
from engine.sandbox import confine
from engine.sandbox.snapshot import GuardReport
from engine.workspace import WorkspaceWipeError

JOB = "f0" * 16
OTHER = "f1" * 16


def request(
    job_id: str = JOB,
    tools: list[ToolSelection] | None = None,
    files: list[SyntheticFile] | None = None,
    **kwargs: object,
) -> JobRequest:
    return JobRequest(
        job_id=job_id,
        source=SourceSpec(
            kind="synthetic",
            files=files
            if files is not None
            else [
                SyntheticFile(path="app/main.py", content="x = 1  # DSP-FAKE-FINDING\n"),
                SyntheticFile(path="infra/main.tf", content="resource {}\n"),
            ],
        ),
        tools=tools
        or [ToolSelection(id="fake-alpha"), ToolSelection(id="fake-beta"),
            ToolSelection(id="fake-gamma")],
        **kwargs,
    )  # fmt: skip


async def until(manager: JobManager, job_id: str, *phases: JobPhase, limit: float = 30) -> None:
    async with asyncio.timeout(limit):
        while manager.status(job_id).phase not in phases:
            await asyncio.sleep(0.05)


async def run_to_end(manager: JobManager, req: JobRequest) -> None:
    await manager.create(req)
    await until(manager, req.job_id, JobPhase.ACQUIRED, JobPhase.FAILED)
    if manager.status(req.job_id).phase is JobPhase.ACQUIRED:
        await manager.scan(req.job_id)
        await until(manager, req.job_id, JobPhase.DONE, JobPhase.CANCELLED, JobPhase.FAILED)


@pytest.mark.anyio
async def test_full_lifecycle_and_wipe(manager: JobManager) -> None:
    status = await manager.create(request())
    assert status.phase is JobPhase.ACQUIRING
    assert manager.health().active_job == JOB
    await until(manager, JOB, JobPhase.ACQUIRED)
    # The scanner never starts scanning on its own: it waits for the backend (ADR-021).
    await asyncio.sleep(0.3)
    assert manager.status(JOB).phase is JobPhase.ACQUIRED
    with pytest.raises(JobConflictError):
        manager.results(JOB)
    await manager.scan(JOB)
    with pytest.raises(JobConflictError):
        await manager.scan(JOB)
    await until(manager, JOB, JobPhase.DONE)
    results = manager.results(JOB)
    assert [t.status for t in results.tools] == [ToolStatus.SUCCEEDED] * 3
    assert len(results.findings) == 3
    assert not manager.workspaces.exists(JOB), "workspace must be wiped when the job ends"
    assert manager.health().active_job is None
    assert await manager.purge(JOB)
    with pytest.raises(JobNotFoundError):
        manager.status(JOB)


@pytest.mark.anyio
async def test_not_applicable_and_not_selected(manager: JobManager) -> None:
    tools = [
        ToolSelection(id="fake-alpha", selected=False),
        ToolSelection(id="fake-beta"),
        ToolSelection(id="fake-gamma", scenario=FakeScenario.NOT_APPLICABLE),
    ]
    files = [SyntheticFile(path="main.go", content="package main\n")]
    await run_to_end(manager, request(tools=tools, files=files))
    statuses = [t.status for t in manager.status(JOB).tools]
    assert statuses == [ToolStatus.NOT_SELECTED, ToolStatus.NOT_APPLICABLE,
                        ToolStatus.NOT_APPLICABLE]  # fmt: skip
    assert manager.status(JOB).phase is JobPhase.DONE


@pytest.mark.anyio
async def test_only_one_active_job(manager: JobManager) -> None:
    await manager.create(request())
    with pytest.raises(JobBusyError):
        await manager.create(request(job_id=OTHER))
    await manager.cancel(JOB)
    with pytest.raises(JobConflictError):
        await manager.create(request())
    await manager.create(request(job_id=OTHER))
    await manager.purge_all()


@pytest.mark.anyio
async def test_cancel_during_acquired(manager: JobManager) -> None:
    await manager.create(request())
    await until(manager, JOB, JobPhase.ACQUIRED)
    status = await manager.cancel(JOB)
    assert status.phase is JobPhase.CANCELLED
    assert {t.status for t in status.tools} == {ToolStatus.CANCELLED}
    assert not manager.workspaces.exists(JOB)
    assert (await manager.cancel(JOB)).phase is JobPhase.CANCELLED


@pytest.mark.anyio
async def test_cancel_during_scan_kills_tool(manager: JobManager) -> None:
    tools = [ToolSelection(id="fake-alpha", scenario=FakeScenario.TIMEOUT),
             ToolSelection(id="fake-gamma")]  # fmt: skip
    await manager.create(request(tools=tools))
    await until(manager, JOB, JobPhase.ACQUIRED)
    await manager.scan(JOB)
    async with asyncio.timeout(10):
        while manager.status(JOB).tools[0].status is not ToolStatus.RUNNING:
            await asyncio.sleep(0.05)
    await manager.cancel(JOB)
    await until(manager, JOB, JobPhase.CANCELLED, limit=15)
    statuses = [t.status for t in manager.status(JOB).tools]
    assert statuses == [ToolStatus.CANCELLED, ToolStatus.CANCELLED]
    assert manager.runner.active == set()
    assert not manager.workspaces.exists(JOB)


@pytest.mark.anyio
async def test_capacity_exceeded_fails_and_wipes(manager: JobManager) -> None:
    files = [SyntheticFile(path="big.txt", content="x" * 4096, repeat=4096)]
    await run_to_end(manager, request(files=files))
    status = manager.status(JOB)
    assert status.phase is JobPhase.FAILED
    assert status.error_code == "WORKSPACE_CAPACITY_EXCEEDED"
    assert {t.status for t in status.tools} == {ToolStatus.FAILED}
    assert not manager.workspaces.exists(JOB)


@pytest.mark.anyio
async def test_invalid_path_fails(manager: JobManager) -> None:
    await run_to_end(manager, request(files=[SyntheticFile(path="../escape.py", content="x")]))
    assert manager.status(JOB).error_code == "INVALID_SOURCE_PATH"


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


@pytest.mark.anyio
async def test_corrupt_upload_fails_and_is_consumed(manager: JobManager) -> None:
    upload_id = "ab" * 16
    await manager.uploads.receive(upload_id, _one(b"PK\x03\x04"))
    req = JobRequest(
        job_id=JOB,
        source=SourceSpec(kind="upload", upload_id=upload_id),
        tools=[ToolSelection(id="fake-alpha")],
    )
    await run_to_end(manager, req)
    assert manager.status(JOB).error_code == "ZIP_INVALID"
    assert not manager.uploads.exists(upload_id)


@pytest.mark.anyio
async def test_validation(manager: JobManager) -> None:
    with pytest.raises(JobError, match="unknown tool"):
        await manager.create(request(tools=[ToolSelection(id="semgrep")]))
    with pytest.raises(JobError, match="duplicate"):
        await manager.create(
            request(tools=[ToolSelection(id="fake-alpha"), ToolSelection(id="fake-alpha")])
        )
    upload = JobRequest(
        job_id=JOB, source=SourceSpec(kind="upload", upload_id="cd" * 16),
        tools=[ToolSelection(id="fake-alpha")],
    )  # fmt: skip
    with pytest.raises(JobError) as exc:
        await manager.create(upload)
    assert exc.value.code == "UPLOAD_NOT_FOUND"
    assert manager.jobs == {}


@pytest.mark.anyio
async def test_test_mode_features_are_refused_in_production(
    manager: JobManager, config: WorkerConfig
) -> None:
    manager.config = WorkerConfig(**{**_fields(config), "test_mode": False})
    with pytest.raises(JobError) as exc:
        await manager.create(request())
    assert exc.value.code == "SOURCE_NOT_AVAILABLE"
    scenario = [ToolSelection(id="fake-alpha", scenario=FakeScenario.FAIL)]
    with pytest.raises(JobError) as exc:
        await manager.create(request(tools=scenario))
    assert exc.value.code == "TEST_MODE_ONLY"
    grant = EgressGrant(target_host="github.com", token="t" * 40)
    with pytest.raises(JobError) as exc:
        await manager.create(request(egress=grant))
    assert exc.value.code in {"SOURCE_NOT_AVAILABLE", "TEST_MODE_ONLY"}


def _fields(config: WorkerConfig) -> dict[str, object]:
    return {name: getattr(config, name) for name in config.__dataclass_fields__}


@pytest.mark.anyio
async def test_unpurged_jobs_are_bounded(manager: JobManager) -> None:
    for index in range(8):
        job_id = f"{index:032x}"
        await run_to_end(manager, request(job_id=job_id, tools=[ToolSelection(id="fake-beta")]))
    with pytest.raises(JobBusyError) as exc:
        await manager.create(request(job_id="9" * 32))
    assert exc.value.code == "SCANNER_JOBS_NOT_PURGED"
    assert await manager.purge_all() == 8
    assert manager.jobs == {}


@pytest.mark.anyio
async def test_purge_active_job_cancels_it(manager: JobManager) -> None:
    await manager.create(request())
    await until(manager, JOB, JobPhase.ACQUIRED)
    assert await manager.purge(JOB)
    assert not await manager.purge(JOB)
    assert not manager.workspaces.exists(JOB)


@pytest.mark.anyio
async def test_egress_probe_failure_fails_acquisition(manager: JobManager) -> None:
    # No gateway listens on 127.0.0.1:1 in the unit environment: the probe cannot connect.
    grant = EgressGrant(proxy_host="127.0.0.1", proxy_port=1, target_host="github.com",
                        token="t" * 40)  # fmt: skip
    await run_to_end(manager, request(egress=grant))
    status = manager.status(JOB)
    assert status.error_code == "EGRESS_FAILED"
    assert any(n.startswith("egress:probe=connect=unreachable") for n in status.acquisition_notes)
    assert not manager.workspaces.exists(JOB)


@pytest.mark.anyio
async def test_acquisition_timeout(manager: JobManager, config: WorkerConfig) -> None:
    manager.config = WorkerConfig(**{**_fields(config), "acquisition_timeout_seconds": 0})
    await run_to_end(manager, request())
    assert manager.status(JOB).error_code == "ACQUISITION_TIMEOUT"


# ---------------------------------------------------------------- confirmed wipe (3.4)


@pytest.mark.anyio
async def test_failed_wipe_is_reported_and_blocks_new_jobs(
    manager: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = workspace_module.shutil.rmtree
    monkeypatch.setattr(workspace_module.shutil, "rmtree", lambda *_a, **_k: None)
    await run_to_end(manager, request())
    status = manager.status(JOB)
    assert status.phase is JobPhase.DONE
    assert status.workspace_wiped is False, "never reported as wiped without evidence"
    assert manager.health().residual_workspaces == 1
    # Purge cannot confirm either: it raises (the API answers 500) and keeps the job.
    with pytest.raises(WorkspaceWipeError):
        await manager.purge(JOB)
    assert JOB in manager.jobs
    # A new job is refused while the residual workspace exists (fail closed).
    with pytest.raises(WorkspaceResidualError) as exc:
        await manager.create(request(job_id=OTHER))
    assert (exc.value.status_code, exc.value.code) == (503, "WORKSPACE_RESIDUAL")
    monkeypatch.setattr(workspace_module.shutil, "rmtree", real)
    assert await manager.purge(JOB)
    assert manager.health().residual_workspaces == 0
    await run_to_end(manager, request(job_id=OTHER))
    assert manager.status(OTHER).workspace_wiped is True


@pytest.mark.anyio
async def test_leftover_from_a_crash_is_removed_before_a_new_job(manager: JobManager) -> None:
    stale = manager.workspaces.create("d" * 32)
    stale.write_file("left.py", b"x")
    assert manager.residual_count() == 1
    await run_to_end(manager, request())
    assert not stale.root.exists()
    assert manager.status(JOB).workspace_wiped is True


@pytest.mark.anyio
async def test_purge_all_reports_unconfirmed_wipes(
    manager: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    await run_to_end(manager, request())
    manager.workspaces.create("d" * 32)
    monkeypatch.setattr(workspace_module.shutil, "rmtree", lambda *_a, **_k: None)
    with pytest.raises(WorkspaceWipeError):
        await manager.purge_all()


@pytest.mark.anyio
async def test_jobs_are_refused_below_the_required_landlock_abi(manager: JobManager) -> None:
    # Phase 03 preliminary correction: untrusted code needs Landlock ABI >= 6 (fs, TCP, scopes).
    assert confine.MIN_ABI == 6
    manager.runner.sandbox_abi = confine.MIN_ABI - 1
    with pytest.raises(SandboxUnavailableError) as info:
        await manager.create(request())
    assert info.value.status_code == 503
    assert info.value.code == "SANDBOX_UNAVAILABLE"
    assert JOB not in manager.jobs and not manager.workspaces.exists(JOB)
    health = manager.health()
    assert (health.sandbox_abi, health.sandbox_min_abi) == (5, 6)


@pytest.mark.anyio
async def test_lost_snapshot_integrity_fails_the_job(
    manager: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine import jobs as jobs_module

    class Unrestorable:
        def __init__(self, root: object) -> None:
            del root

        def check(self) -> GuardReport:
            return GuardReport(changes=1, unrestorable=1)

    monkeypatch.setattr(jobs_module, "SnapshotGuard", Unrestorable)
    await run_to_end(manager, request())
    status = manager.status(JOB)
    assert status.phase is JobPhase.FAILED
    assert status.error_code == "SNAPSHOT_INTEGRITY_LOST"
    reasons = [t.reason for t in status.tools]
    assert reasons[1:] == ["not run: snapshot integrity lost"] * 2
    assert status.workspace_wiped
