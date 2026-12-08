"""Job lifecycle inside the scanner (ARCHITECTURE section 5.2).

``ACQUIRING`` -> ``ACQUIRED`` -> (backend closes the egress window, then calls ``scan``) ->
``SCANNING`` -> ``DONE``/``CANCELLED``/``FAILED``. The scanner never moves itself from
``ACQUIRED`` to ``SCANNING``: the backend does so only after the gateway reports zero open
tunnels (ADR-021 condition 4, RR-1).

The workspace is wiped as soon as a job ends (done, cancelled or failed): only the normalized
results stay in memory until the backend purges the job. A wipe is confirmed (the path no
longer exists); a failure is reported (``workspace_wiped=false``, purge answers 500) and the
worker refuses new jobs while any residual workspace remains (Phase 02 review, 3.4).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import secrets
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from dsp_common.contracts import (
    FakeScenario,
    Finding,
    JobPhase,
    JobRequest,
    JobResults,
    JobStatus,
    ToolState,
    ToolStatus,
    WorkerHealth,
)
from engine.adapters.base import ToolContext
from engine.adapters.registry import AdapterRegistry
from engine.config import WorkerConfig
from engine.executor.sequential import PlannedTool, SequentialExecutor
from engine.inventory import Inventory, build_inventory
from engine.process_security import scrubbed_env
from engine.sandbox.confine import Policy
from engine.sandbox.runner import CODE_ROOT, Limits, RunOutcome, SandboxRunner
from engine.sandbox.snapshot import SnapshotGuard
from engine.uploads import UploadStore
from engine.workspace import (
    Workspace,
    WorkspaceCapacityExceededError,
    WorkspaceError,
    WorkspaceManager,
    WorkspaceWipeError,
)

log = logging.getLogger("dsp.scanner.jobs")

EGRESS_PROBE: Final = Path(__file__).with_name("egress_probe.py")
PROBE_TOKEN_FILE: Final = ".dsp-probe-token"  # noqa: S105 - file name, not a value
MAX_RETAINED_JOBS: Final = 8
ACTIVE_PHASES: Final = frozenset({JobPhase.ACQUIRING, JobPhase.ACQUIRED, JobPhase.SCANNING})
ENDED_PHASES: Final = frozenset({JobPhase.DONE, JobPhase.CANCELLED, JobPhase.FAILED})


class JobError(Exception):
    status_code = 400
    code = "INVALID_REQUEST"

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class JobBusyError(JobError):
    status_code = 409
    code = "SCANNER_BUSY"


class JobNotFoundError(JobError):
    status_code = 404
    code = "JOB_NOT_FOUND"


class JobConflictError(JobError):
    status_code = 409
    code = "INVALID_JOB_STATE"


class WorkspaceResidualError(JobError):
    status_code = 503
    code = "WORKSPACE_RESIDUAL"


class AcquisitionError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(slots=True)
class Job:
    request: JobRequest
    workspace: Workspace
    phase: JobPhase
    tools: list[ToolState]
    cancel: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False
    error_code: str | None = None
    acquisition_notes: list[str] = field(default_factory=list)
    updated_at: float = 0.0
    inventory: Inventory | None = None
    probe_task: asyncio.Task[RunOutcome] | None = None
    probe_cancel: asyncio.Event = field(default_factory=asyncio.Event)
    scan_started_at: float | None = None
    workspace_wiped: bool = False


class JobManager:
    def __init__(
        self,
        config: WorkerConfig,
        registry: AdapterRegistry,
        runner: SandboxRunner,
        workspaces: WorkspaceManager,
        uploads: UploadStore,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.registry = registry
        self.runner = runner
        self.workspaces = workspaces
        self.uploads = uploads
        self.clock = clock
        self.monotonic = monotonic
        self.executor = SequentialExecutor(runner, config.max_findings_per_tool, clock=clock)
        self.instance_id = secrets.token_hex(8)
        self.jobs: dict[str, Job] = {}
        self.python = sys.executable

    # ----------------------------------------------------------------- queries
    @property
    def active_job_id(self) -> str | None:
        for job_id, job in self.jobs.items():
            if job.phase in ACTIVE_PHASES:
                return job_id
        return None

    def _live_ids(self) -> set[str]:
        return {job_id for job_id, job in self.jobs.items() if job.phase in ACTIVE_PHASES}

    def residual_count(self) -> int:
        return len(self.workspaces.leftovers(keep=self._live_ids()))

    def wipe_residuals(self) -> int:
        """Retry removing workspaces of no live job; raises if any remains (maintenance)."""
        return self.workspaces.wipe_leftovers(keep=self._live_ids())

    def health(self) -> WorkerHealth:
        return WorkerHealth(
            status="ok",
            service="scanner",
            instance_id=self.instance_id,
            active_job=self.active_job_id,
            workspaces_mounted=self.workspaces.root.is_dir(),
            workspace_free_bytes=self.workspaces.free_bytes(),
            test_mode=self.config.test_mode,
            residual_workspaces=self.residual_count(),
            sandbox_abi=self.runner.sandbox_abi,
        )

    def _job(self, job_id: str) -> Job:
        job = self.jobs.get(job_id)
        if job is None:
            raise JobNotFoundError("unknown job")
        return job

    def status(self, job_id: str) -> JobStatus:
        job = self._job(job_id)
        return JobStatus(
            job_id=job_id,
            phase=job.phase,
            error_code=job.error_code,
            tools=[t.model_copy() for t in job.tools],
            instance_id=self.instance_id,
            workspace_bytes=job.workspace.used_bytes,
            acquisition_notes=list(job.acquisition_notes),
            updated_at=job.updated_at,
            workspace_wiped=job.workspace_wiped,
        )

    def results(self, job_id: str) -> JobResults:
        job = self._job(job_id)
        if job.phase not in ENDED_PHASES:
            raise JobConflictError("job has not ended")
        return JobResults(
            job_id=job_id,
            phase=job.phase,
            tools=[t.model_copy() for t in job.tools],
            findings=list(job.findings),
            truncated=job.truncated,
        )

    # ----------------------------------------------------------------- create
    def _validate(self, req: JobRequest) -> None:
        seen: set[str] = set()
        for tool in req.tools:
            if tool.id in seen:
                raise JobError(f"duplicate tool {tool.id}")
            seen.add(tool.id)
            if self.registry.get(tool.id) is None:
                raise JobError(f"unknown tool {tool.id}", "UNKNOWN_TOOL")
            if tool.scenario is not None and not self.config.test_mode:
                raise JobError("scenarios are only accepted in test mode", "TEST_MODE_ONLY")
        if req.source.kind == "synthetic" and not self.config.test_mode:
            raise JobError(
                "synthetic sources are only accepted in test mode", "SOURCE_NOT_AVAILABLE"
            )
        if req.egress is not None and not self.config.test_mode:
            raise JobError("the egress probe is only available in test mode", "TEST_MODE_ONLY")
        if req.source.kind == "upload" and (
            req.source.upload_id is None or not self.uploads.exists(req.source.upload_id)
        ):
            raise JobError("unknown or expired upload", "UPLOAD_NOT_FOUND")

    async def create(self, req: JobRequest) -> JobStatus:
        if self.active_job_id is not None:
            raise JobBusyError("an analysis is already running in the scanner")
        if req.job_id in self.jobs:
            raise JobConflictError("job id already used")
        if len(self.jobs) >= MAX_RETAINED_JOBS:
            raise JobBusyError("too many unpurged jobs", "SCANNER_JOBS_NOT_PURGED")
        self._validate(req)
        # Fail closed: a leftover workspace (failed wipe, crash) is removed first, or the new
        # job is refused; tools of the new job must never share the tmpfs with stale data.
        try:
            await asyncio.to_thread(self.wipe_residuals)
        except WorkspaceWipeError as exc:
            log.error("refusing a new job: residual workspace (%s)", exc)
            raise WorkspaceResidualError("a previous workspace could not be removed") from exc
        workspace = self.workspaces.create(req.job_id)
        tools = [
            ToolState(
                id=sel.id,
                display_name=self._display(sel.id),
                status=ToolStatus.PENDING if sel.selected else ToolStatus.NOT_SELECTED,
            )
            for sel in req.tools
        ]
        job = Job(request=req, workspace=workspace, phase=JobPhase.ACQUIRING, tools=tools)
        job.updated_at = self.clock()
        self.jobs[req.job_id] = job
        job.task = asyncio.create_task(self._acquire(job))
        log.info("job %s accepted (%d tools)", req.job_id, len(tools))
        return self.status(req.job_id)

    def _display(self, tool_id: str) -> str:
        adapter = self.registry.get(tool_id)
        return adapter.display_name if adapter is not None else tool_id

    def _touch(self, job: Job) -> None:
        job.updated_at = self.clock()

    # ----------------------------------------------------------------- acquisition
    async def _acquire(self, job: Job) -> None:
        try:
            async with asyncio.timeout(self.config.acquisition_timeout_seconds):
                source = job.request.source
                if source.kind == "synthetic":
                    for item in source.files:
                        await asyncio.to_thread(
                            job.workspace.write_file,
                            item.path,
                            item.content.encode("utf-8"),
                            item.repeat,
                        )
                else:
                    # Extraction arrives with the ZIP provider (Phase 04); the upload is consumed.
                    if source.upload_id is not None:
                        self.uploads.discard(source.upload_id)
                    raise AcquisitionError("EXTRACTOR_NOT_AVAILABLE")
                if job.request.egress is not None:
                    await self._start_probe(job)
                job.inventory = await asyncio.to_thread(build_inventory, job.workspace.src)
                self._apply_applicability(job)
                job.phase = JobPhase.ACQUIRED
                self._touch(job)
                log.info("job %s acquired (%d bytes)", job.request.job_id, job.workspace.used_bytes)
        except WorkspaceCapacityExceededError:
            await self._fail(job, WorkspaceCapacityExceededError.code)
        except WorkspaceError:
            await self._fail(job, "INVALID_SOURCE_PATH")
        except AcquisitionError as exc:
            await self._fail(job, exc.code)
        except TimeoutError:
            await self._fail(job, "ACQUISITION_TIMEOUT")
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("acquisition failed for job %s", job.request.job_id)
            await self._fail(job, "ACQUISITION_FAILED")

    def _apply_applicability(self, job: Job) -> None:
        assert job.inventory is not None
        scenarios = {t.id: t.scenario for t in job.request.tools}
        for state in job.tools:
            if state.status is not ToolStatus.PENDING:
                continue
            adapter = self.registry.get(state.id)
            assert adapter is not None
            verdict = adapter.applicability(job.inventory, scenarios.get(state.id))
            if not verdict.applicable:
                state.status = ToolStatus.NOT_APPLICABLE
                state.reason = verdict.reason
            else:
                state.coverage = adapter.coverage_plan(job.inventory, scenarios.get(state.id))

    def _limits(self) -> Limits:
        return Limits(
            address_space_bytes=self.config.tool_address_space_bytes,
            cpu_seconds=self.config.tool_cpu_seconds,
            nofile=self.config.tool_nofile,
            fsize_bytes=self.config.tool_max_output_bytes,
        )

    async def _start_probe(self, job: Job) -> None:
        grant = job.request.egress
        assert grant is not None
        tmp = job.workspace.tmp
        token_file = tmp / "egress.token"
        marker = tmp / "egress.marker"
        result = tmp / "egress.result"
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(grant.token)
        argv = [
            self.python, "-I", str(EGRESS_PROBE),
            "--proxy-host", grant.proxy_host, "--proxy-port", str(grant.proxy_port),
            "--target", grant.target_host, "--token-file", str(token_file),
            "--marker", str(marker), "--result", str(result),
            "--linger", "600" if grant.linger else "0",
        ]  # fmt: skip
        job.probe_task = asyncio.create_task(
            self.runner.run(
                argv,
                cwd=job.workspace.work,
                env=scrubbed_env(extra={"HOME": str(job.workspace.home)}),
                timeout=650,
                limits=self._limits(),
                stdout=tmp / "egress.out",
                stderr=tmp / "egress.err",
                cancel=job.probe_cancel,
                # Acquisition probe: its own tmp directory and TCP to the gateway port only.
                policy=Policy(
                    read_write=(str(tmp),),
                    extra_read_only=(CODE_ROOT,),
                    connect_ports=(grant.proxy_port,),
                ),
            )
        )
        deadline = self.monotonic() + 30
        while not marker.exists() and not job.probe_task.done() and self.monotonic() < deadline:
            await asyncio.sleep(0.1)
        if not marker.exists():
            job.probe_cancel.set()
            with contextlib.suppress(Exception):
                await job.probe_task
            job.acquisition_notes.append(f"egress:probe={self._probe_result(result)}")
            token_file.unlink(missing_ok=True)
            raise AcquisitionError("EGRESS_FAILED")
        job.acquisition_notes.append("egress:tunnel=established")
        token_file.unlink(missing_ok=True)
        if grant.linger:
            # Simulates a compromised acquisition process that keeps its tunnel and leaves the
            # window token behind for later tools (RR-1, ST-NET-02/10).
            job.workspace.write_file(PROBE_TOKEN_FILE, grant.token.encode("ascii"))
            job.acquisition_notes.append("egress:linger=true")
        else:
            await job.probe_task
            job.acquisition_notes.append(f"egress:probe={self._probe_result(result)}")

    @staticmethod
    def _probe_result(path: Path) -> str:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "no-result"
        keys = ("connect", "tls", "ended", "held_seconds", "closed_at")
        return ";".join(f"{k}={data[k]}" for k in keys if k in data)[:280]

    async def _finish_probe(self, job: Job) -> None:
        task = job.probe_task
        if task is None:
            return
        if not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=2)
            except TimeoutError:
                job.acquisition_notes.append("egress:linger_killed_by_worker=true")
                job.probe_cancel.set()
        with contextlib.suppress(Exception):
            await task
        job.acquisition_notes.append(
            f"egress:probe={self._probe_result(job.workspace.tmp / 'egress.result')}"
        )
        if job.scan_started_at is not None:
            job.acquisition_notes.append(f"egress:scan_started_at={job.scan_started_at}")
        job.probe_task = None

    # ----------------------------------------------------------------- scan
    async def scan(self, job_id: str) -> JobStatus:
        job = self._job(job_id)
        if job.phase is not JobPhase.ACQUIRED:
            raise JobConflictError(f"job is {job.phase}, not ACQUIRED")
        job.phase = JobPhase.SCANNING
        job.scan_started_at = self.clock()
        self._touch(job)
        job.task = asyncio.create_task(self._scan(job))
        return self.status(job_id)

    async def _scan(self, job: Job) -> None:
        try:
            await self._finish_probe(job)
            killed = self.runner.sweep()
            if killed:
                job.acquisition_notes.append(f"sandbox:pre_scan_orphans_killed={killed}")
            plan = self._plan(job)
            guard = await asyncio.to_thread(SnapshotGuard, job.workspace.src)
            deadline = self.monotonic() + job.request.global_timeout_seconds
            result = await self.executor.run(
                plan, job.cancel, deadline, lambda: self._touch(job), guard=guard
            )
            job.findings = result.findings
            job.truncated = result.truncated
            final = JobPhase.CANCELLED if job.cancel.is_set() else JobPhase.DONE
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("scan failed for job %s", job.request.job_id)
            job.error_code = "ENGINE_ERROR"
            final = JobPhase.FAILED
        await self._end(job, final)

    async def _end(self, job: Job, final: JobPhase) -> None:
        """Wipe the workspace, then publish the end phase with the confirmed wipe state."""
        try:
            await asyncio.to_thread(self.workspaces.wipe, job.request.job_id)
            job.workspace_wiped = True
        except WorkspaceWipeError as exc:
            job.workspace_wiped = False
            log.error("job %s: workspace wipe NOT confirmed: %s", job.request.job_id, exc)
        finally:
            job.phase = final
            self._touch(job)
        log.info(
            "job %s ended %s; workspace wiped=%s", job.request.job_id, final, job.workspace_wiped
        )

    def _plan(self, job: Job) -> list[PlannedTool]:
        assert job.inventory is not None
        selections = {t.id: t for t in job.request.tools}
        plan: list[PlannedTool] = []
        for state in job.tools:
            if state.status is not ToolStatus.PENDING:
                continue
            adapter = self.registry.get(state.id)
            assert adapter is not None
            selection = selections[state.id]
            dirs = job.workspace.tool_dirs(state.id)
            context = ToolContext(
                job_id=job.request.job_id,
                tool_id=state.id,
                src=job.workspace.src,
                out_dir=dirs.out,
                work_dir=dirs.work,
                home=dirs.home,
                tmp=dirs.tmp,
                inventory=job.inventory,
                limits=self._limits(),
                timeout=float(selection.timeout_seconds or adapter.default_timeout_seconds),
                scenario=selection.scenario if self.config.test_mode else None,
            )
            plan.append(PlannedTool(adapter=adapter, state=state, context=context))
        return plan

    # ----------------------------------------------------------------- end states
    async def _fail(self, job: Job, code: str) -> None:
        job.error_code = code
        for state in job.tools:
            if state.status in (ToolStatus.PENDING, ToolStatus.RUNNING):
                state.status = ToolStatus.FAILED
                state.reason = "not run: acquisition failed"
        await self._stop_probe(job)
        await self._end(job, JobPhase.FAILED)

    async def _stop_probe(self, job: Job) -> None:
        if job.probe_task is not None:
            job.probe_cancel.set()
            with contextlib.suppress(Exception):
                await job.probe_task
            job.probe_task = None

    async def cancel(self, job_id: str) -> JobStatus:
        job = self._job(job_id)
        if job.phase in ENDED_PHASES:
            return self.status(job_id)
        job.cancel.set()
        if job.phase in (JobPhase.ACQUIRING, JobPhase.ACQUIRED):
            if job.task is not None and not job.task.done():
                job.task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await job.task
            await self._stop_probe(job)
            for state in job.tools:
                if state.status in (ToolStatus.PENDING, ToolStatus.RUNNING):
                    state.status = ToolStatus.CANCELLED
                    state.reason = "analysis cancelled before the tool ran"
                    state.finished_at = self.clock()
            await self._end(job, JobPhase.CANCELLED)
        # SCANNING: the executor kills the running process group and the scan task wipes.
        return self.status(job_id)

    async def wait(self, job_id: str, timeout: float) -> None:
        job = self._job(job_id)
        if job.task is not None and not job.task.done():
            with contextlib.suppress(TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(asyncio.shield(job.task), timeout=timeout)

    async def purge(self, job_id: str) -> bool:
        """Forget a job once its workspace is confirmed gone (raises WorkspaceWipeError)."""
        job = self.jobs.get(job_id)
        if job is not None and job.phase in ACTIVE_PHASES:
            await self.cancel(job_id)
            await self.wait(job_id, 15)
        await asyncio.to_thread(self.workspaces.wipe, job_id)
        if job is not None:
            job.workspace_wiped = True
            del self.jobs[job_id]
        return job is not None

    async def purge_all(self) -> int:
        count = 0
        errors: list[WorkspaceWipeError] = []
        for job_id in list(self.jobs):
            try:
                await self.purge(job_id)
                count += 1
            except WorkspaceWipeError as exc:
                errors.append(exc)
        self.uploads.clear()
        self.runner.sweep()
        await asyncio.to_thread(self.workspaces.wipe_all)
        if errors:
            raise errors[0]
        return count

    def scenario_of(self, job_id: str, tool_id: str) -> FakeScenario | None:
        for tool in self._job(job_id).request.tools:
            if tool.id == tool_id:
                return tool.scenario
        return None
