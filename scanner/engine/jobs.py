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
import re
import secrets
import shutil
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
    ScanRequest,
    SonarTarget,
    ToolState,
    ToolStatus,
    VulnDbInfo,
    VulnDbUpdateRequest,
    WorkerHealth,
)
from engine.adapters.base import ToolContext
from engine.adapters.registry import AdapterRegistry
from engine.config import WorkerConfig
from engine.executor.sequential import PlannedTool, SequentialExecutor
from engine.inventory import Inventory, build_inventory
from engine.process_security import scrubbed_env
from engine.sandbox.confine import MIN_ABI, Policy
from engine.sandbox.runner import CODE_ROOT, Limits, RunOutcome, SandboxRunner
from engine.sandbox.snapshot import SnapshotGuard
from engine.sources import git as gitsrc
from engine.uploads import UploadStore
from engine.vulndb import VulnDbError, VulnDbStore
from engine.workspace import (
    Workspace,
    WorkspaceCapacityExceededError,
    WorkspaceError,
    WorkspaceManager,
    WorkspaceWipeError,
    remove_tree,
    remove_unsafe_entries,
    tree_bytes,
)

log = logging.getLogger("dsp.scanner.jobs")

EGRESS_PROBE: Final = Path(__file__).with_name("egress_probe.py")
VULNDB_FETCH: Final = Path(__file__).with_name("vulndb_fetch.py")
VULNDB_TIMEOUT: Final = 840.0
SOURCES_DIR: Final = Path(__file__).with_name("sources")
EXTRACT: Final = SOURCES_DIR / "extract.py"
LOCALCOPY: Final = SOURCES_DIR / "localcopy.py"
EXTRACT_TIMEOUT: Final = 120.0  # SECURITY section 5.1
COPY_TIMEOUT: Final = 300.0
SIZE_WATCH_INTERVAL: Final = 1.0
ALIAS_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
CODE_RE: Final = re.compile(r"^[A-Z][A-Z0-9_]{2,39}$")
# Codes an acquisition helper may report (anything else becomes ACQUISITION_FAILED).
HELPER_CODES: Final = frozenset(
    {
        "ZIP_INVALID", "ZIP_ENCRYPTED", "ZIP_UNSAFE_PATH", "ZIP_UNSUPPORTED_ENTRY",
        "ZIP_TOO_MANY_ENTRIES", "ZIP_TOO_LARGE", "ZIP_RATIO_EXCEEDED", "ZIP_DUPLICATE_ENTRY",
        "LOCAL_SOURCE_NOT_READ_ONLY", "LOCAL_SOURCE_NOT_FOUND", "LOCAL_PATH_NOT_FOUND",
        "LOCAL_PATH_INVALID", "LOCAL_TOO_DEEP", "LOCAL_TOO_MANY_ENTRIES", "LOCAL_TOO_LARGE",
        "LOCAL_READ_FAILED",
    }
)  # fmt: skip
GIB: Final = 1024**3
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


class SandboxUnavailableError(JobError):
    """Landlock below the required ABI: no analysis of untrusted code may start (ADR-029)."""

    status_code = 503
    code = "SANDBOX_UNAVAILABLE"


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
    # SonarQube project and analysis token (ScanRequest), dropped when the job ends.
    sonar: SonarTarget | None = None
    # Git history scan (Q-02): the clone's git directory, kept outside the snapshot for Gitleaks.
    git_dir: Path | None = None
    history_truncated: bool = False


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
        store: VulnDbStore | None = None,
    ) -> None:
        self.config = config
        self.store = store or VulnDbStore()
        # True while the vulnerability DB is being fetched: no job may start (maintenance).
        self.vulndb_updating = False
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
            sandbox_min_abi=MIN_ABI,
            vulnerability_db=self.store.info(),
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
            inventory=job.inventory.summary() if job.inventory is not None else None,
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
            inventory=job.inventory.summary() if job.inventory is not None else None,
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
        source = req.source
        if source.kind == "synthetic" and not self.config.test_mode:
            raise JobError(
                "synthetic sources are only accepted in test mode", "SOURCE_NOT_AVAILABLE"
            )
        if source.kind in ("github", "azure-devops"):
            # The backend resolves a provider repository into a ``git`` source with its token.
            raise JobError("provider sources are resolved by the backend", "SOURCE_NOT_AVAILABLE")
        if source.kind == "git":
            # The clone needs the acquisition window of the URL's host (ADR-021).
            if req.egress is None or source.url is None:
                raise JobError("a Git source needs an acquisition window", "EGRESS_REQUIRED")
            if req.egress.linger:
                raise JobError("linger is an egress-probe option", "TEST_MODE_ONLY")
            try:
                gitsrc.validate_url(source.url, req.egress.target_host)
                if source.ref is not None:
                    gitsrc.validate_ref(source.ref)
            except gitsrc.GitSourceError as exc:
                raise JobError("invalid Git source", exc.code) from exc
        elif req.egress is not None and not self.config.test_mode:
            raise JobError("the egress probe is only available in test mode", "TEST_MODE_ONLY")
        if source.kind == "upload" and (
            source.upload_id is None or not self.uploads.exists(source.upload_id)
        ):
            raise JobError("unknown or expired upload", "UPLOAD_NOT_FOUND")
        if source.kind == "local" and source.alias not in self.local_sources():
            raise JobError("unknown local source", "LOCAL_SOURCE_NOT_FOUND")

    def local_sources(self) -> list[str]:
        """Aliases the operator mounted under the local-sources root (SECURITY section 5.3)."""
        root = self.config.local_sources_root
        try:
            with os.scandir(root) as listing:
                entries = sorted(listing, key=lambda e: e.name)
        except OSError:
            return []
        return [
            e.name for e in entries if ALIAS_RE.match(e.name) and e.is_dir(follow_symlinks=False)
        ]

    async def create(self, req: JobRequest) -> JobStatus:
        if self.runner.sandbox_abi < MIN_ABI:
            # Fail closed before anything is acquired: the tools could not be confined.
            raise SandboxUnavailableError(
                f"Landlock ABI {self.runner.sandbox_abi} < {MIN_ABI}: analyses are disabled"
            )
        if self.active_job_id is not None:
            raise JobBusyError("an analysis is already running in the scanner")
        if self.vulndb_updating:
            raise JobBusyError("the vulnerability DB is being updated", "MAINTENANCE_IN_PROGRESS")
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
                elif source.kind == "upload":
                    await self._acquire_upload(job)
                elif source.kind == "local":
                    await self._acquire_local(job)
                elif source.kind == "git":
                    await self._acquire_git(job)
                else:
                    raise AcquisitionError("SOURCE_NOT_AVAILABLE")
                if source.kind != "synthetic":
                    unsafe = await asyncio.to_thread(remove_unsafe_entries, job.workspace.src)
                    if unsafe:
                        job.acquisition_notes.append(f"acquisition:unsafe_entries_removed={unsafe}")
                if job.request.egress is not None and source.kind != "git":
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
        finally:
            self._forget_credentials(job)

    @staticmethod
    def _forget_credentials(job: Job) -> None:
        """Drop the clone credential and the window token once acquisition is over (Q-03): they
        are never needed again and never reach a tool, a status or a log."""
        req = job.request
        if req.source.kind != "git":
            return
        source = req.source.model_copy(update={"credential": None})
        job.request = req.model_copy(update={"source": source, "egress": None})

    # ----------------------------------------------------------------- acquisition helpers
    def _acquire_dirs(self, job: Job) -> Path:
        """``tmp/acquire``: the helper's result file and scratch space (read-write for it)."""
        path = job.workspace.tmp / "acquire"
        path.mkdir(mode=0o700, exist_ok=True)
        return path

    async def _confined(
        self,
        job: Job,
        argv: list[str],
        *,
        name: str,
        env: dict[str, str],
        timeout: float,
        read_write: tuple[str, ...],
        read_only: tuple[str, ...] = (),
        connect_ports: tuple[int, ...] = (),
        cancel: asyncio.Event | None = None,
        fsize: int | None = None,
    ) -> RunOutcome:
        """Run an acquisition helper under Landlock and rlimits. When the job is cancelled the
        helper's process group is killed before the cancellation goes on (no orphan writing into
        a workspace being wiped)."""
        run_cancel = cancel or asyncio.Event()
        quota = fsize or job.workspace.quota_bytes
        task = asyncio.ensure_future(
            self.runner.run(
                argv,
                cwd=job.workspace.work,
                env=env,
                timeout=timeout,
                limits=Limits(self.config.tool_address_space_bytes, int(timeout) + 5, 1024, quota),
                stdout=job.workspace.tmp / f"{name}.out",
                stderr=job.workspace.tmp / f"{name}.err",
                cancel=run_cancel,
                policy=Policy(
                    read_write=read_write,
                    extra_read_only=(*read_only, CODE_ROOT),
                    connect_ports=connect_ports,
                ),
            )
        )
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            run_cancel.set()
            with contextlib.suppress(Exception):
                await task
            raise

    def _helper_env(self, job: Job, scratch: Path) -> dict[str, str]:
        return scrubbed_env(extra={"HOME": str(job.workspace.home), "TMPDIR": str(scratch)})

    @staticmethod
    def _helper_outcome(outcome: RunOutcome, result_file: Path, default: str) -> None:
        """Raise the helper's error code (allow-listed) unless it reported success."""
        if outcome.timed_out:
            raise AcquisitionError("ACQUISITION_TIMEOUT")
        data = JobManager._fetch_result(result_file)
        if outcome.returncode == 0 and data.get("ok") is True:
            return
        code = data.get("code")
        if isinstance(code, str) and code in HELPER_CODES:
            raise AcquisitionError(code)
        raise AcquisitionError(default)

    def _charge_snapshot(self, job: Job, *extra: Path) -> int:
        """Charge the bytes actually on disk (the helper's own count is not trusted)."""
        size = tree_bytes(job.workspace.src, *extra)
        job.workspace.charge(size)
        return size

    async def _acquire_upload(self, job: Job) -> None:
        """Safe extraction of the intake ZIP (SECURITY section 5.1). The archive is deleted right
        after, whatever the outcome (single use, ST-ZIP-06)."""
        upload_id = job.request.source.upload_id
        assert upload_id is not None
        archive = self.uploads.path_of(upload_id)
        if archive is None:
            raise AcquisitionError("UPLOAD_NOT_FOUND")
        scratch = self._acquire_dirs(job)
        result = scratch / "extract.json"
        remaining = job.workspace.quota_bytes - job.workspace.used_bytes
        argv = [
            self.python, "-I", str(EXTRACT), "--archive", str(archive),
            "--dest", str(job.workspace.src), "--result", str(result),
            "--max-bytes", str(remaining),
        ]  # fmt: skip
        try:
            outcome = await self._confined(
                job,
                argv,
                name="extract",
                env=self._helper_env(job, scratch),
                timeout=EXTRACT_TIMEOUT,
                read_write=(str(job.workspace.src), str(scratch)),
                read_only=(str(archive),),
            )
        finally:
            self.uploads.discard(upload_id)
        self._helper_outcome(outcome, result, "ZIP_INVALID")
        size = await asyncio.to_thread(self._charge_snapshot, job)
        job.acquisition_notes.append(f"source:zip;bytes={size}")

    async def _acquire_local(self, job: Job) -> None:
        """Snapshot copy of ``/mnt/sources/<alias>/<path>`` (SECURITY section 5.3): the helper
        reads the read-only alias mount only and never follows a link."""
        source = job.request.source
        assert source.alias is not None
        root = self.config.local_sources_root / source.alias
        scratch = self._acquire_dirs(job)
        result = scratch / "copy.json"
        remaining = job.workspace.quota_bytes - job.workspace.used_bytes
        argv = [
            self.python, "-I", str(LOCALCOPY), "--root", str(root), f"--path={source.path}",
            "--dest", str(job.workspace.src), "--result", str(result),
            "--max-bytes", str(remaining),
        ]  # fmt: skip
        outcome = await self._confined(
            job,
            argv,
            name="copy",
            env=self._helper_env(job, scratch),
            timeout=COPY_TIMEOUT,
            read_write=(str(job.workspace.src), str(scratch)),
            read_only=(str(root),),
        )
        self._helper_outcome(outcome, result, "LOCAL_READ_FAILED")
        data = self._fetch_result(result)
        size = await asyncio.to_thread(self._charge_snapshot, job)
        notes = f"source:local;bytes={size}"
        for key in ("skipped_links", "skipped_special"):
            value = data.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                notes += f";{key}={value}"
        job.acquisition_notes.append(notes)

    async def _acquire_git(self, job: Job) -> None:
        """Hardened clone through the acquisition window (SECURITY section 5.2, ADR-021)."""
        req = job.request
        source, grant = req.source, req.egress
        assert source.url is not None and grant is not None
        try:
            url = gitsrc.validate_url(source.url, grant.target_host)
        except gitsrc.GitSourceError as exc:
            raise AcquisitionError(exc.code) from exc
        credential = (
            gitsrc.CloneCredential(
                source.credential.mode, source.credential.username, source.credential.secret
            )
            if source.credential is not None
            else None
        )
        depth = gitsrc.HISTORY_DEPTH if source.history else gitsrc.DEFAULT_DEPTH
        scratch = self._acquire_dirs(job)
        git_parent = job.workspace.root / "git"
        git_parent.mkdir(mode=0o700, exist_ok=True)
        git_dir = git_parent / "repo"
        proxy = f"http://dsp:{grant.token}@{grant.proxy_host}:{grant.proxy_port}"
        try:
            plan = gitsrc.clone_plan(
                url=url,
                ref=source.ref,
                depth=depth,
                dest=job.workspace.src,
                git_dir=git_dir,
                home=job.workspace.home,
                proxy=proxy,
                credential=credential,
                base_env=scrubbed_env(extra={"TMPDIR": str(scratch)}),
            )
        except gitsrc.GitSourceError as exc:
            raise AcquisitionError(exc.code) from exc
        await self.clone(job, plan, git_parent, connect_ports=(grant.proxy_port,))
        await self._finish_clone(job, git_dir, keep_history=source.history)

    async def clone(
        self,
        job: Job,
        plan: gitsrc.ClonePlan,
        git_parent: Path,
        *,
        connect_ports: tuple[int, ...],
        read_only: tuple[str, ...] = (),
    ) -> None:
        """Run the clone confined, with a size watchdog: the clone is killed as soon as the
        snapshot plus the git directory would exceed the workspace quota."""
        scratch = self._acquire_dirs(job)
        stop = asyncio.Event()
        exceeded = asyncio.Event()
        paths = (job.workspace.src, git_parent)
        budget = job.workspace.quota_bytes - job.workspace.used_bytes
        watch = asyncio.create_task(self._watch_size(paths, budget, stop, exceeded))
        try:
            outcome = await self._confined(
                job,
                plan.argv,
                name="git",
                env=plan.env,
                timeout=gitsrc.CLONE_TIMEOUT,
                read_write=(
                    str(job.workspace.src),
                    str(git_parent),
                    str(scratch),
                    str(job.workspace.home),
                ),
                read_only=read_only,
                connect_ports=connect_ports,
                cancel=stop,
                # A pack file may briefly exceed the quota before the watchdog or the final
                # check sees it; the tmpfs size remains the hard limit (ENOSPC = quota).
                fsize=2 * job.workspace.quota_bytes,
            )
        finally:
            stop.set()
            await watch
        size = await asyncio.to_thread(tree_bytes, *paths)
        if exceeded.is_set() or size > budget:
            raise WorkspaceCapacityExceededError("the clone exceeds the workspace quota")
        if outcome.timed_out:
            raise AcquisitionError("GIT_CLONE_TIMEOUT")
        if outcome.returncode != 0:
            code = gitsrc.classify_failure(self._read_tail(job.workspace.tmp / "git.err"))
            if code == WorkspaceCapacityExceededError.code:
                raise WorkspaceCapacityExceededError("the clone exceeds the workspace quota")
            raise AcquisitionError(code)

    @staticmethod
    async def _watch_size(
        paths: tuple[Path, ...], budget: int, stop: asyncio.Event, exceeded: asyncio.Event
    ) -> None:
        while not stop.is_set():
            if await asyncio.to_thread(tree_bytes, *paths) > budget:
                exceeded.set()
                stop.set()
                return
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=SIZE_WATCH_INTERVAL)

    @staticmethod
    def _read_tail(path: Path, limit: int = 8192) -> str:
        """The end of a helper's stderr, for classification only: never logged or shown."""
        try:
            with path.open("rb") as handle:
                handle.seek(max(path.stat().st_size - limit, 0))
                return handle.read(limit).decode("utf-8", "replace")
        except OSError:
            return ""

    async def _finish_clone(self, job: Job, git_dir: Path, *, keep_history: bool) -> None:
        """Remove the ``.git`` link from the snapshot; keep the git directory only for the
        history scan (outside the snapshot, read-only for Gitleaks), charge both."""
        gitlink = job.workspace.src / ".git"
        if os.path.lexists(gitlink) and not gitlink.is_dir():
            gitlink.unlink()
        if keep_history:
            job.git_dir = git_dir
            job.history_truncated = gitsrc.history_truncated(git_dir)
            size = await asyncio.to_thread(self._charge_snapshot, job, git_dir)
            notes = f"source:git;depth={gitsrc.HISTORY_DEPTH};bytes={size}"
            if job.history_truncated:
                notes += f";history_truncated_at={gitsrc.HISTORY_DEPTH}"
        else:
            await asyncio.to_thread(remove_tree, git_dir.parent)
            size = await asyncio.to_thread(self._charge_snapshot, job)
            notes = f"source:git;depth={gitsrc.DEFAULT_DEPTH};bytes={size}"
        job.acquisition_notes.append(notes)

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
    async def scan(self, job_id: str, request: ScanRequest | None = None) -> JobStatus:
        job = self._job(job_id)
        if job.phase is not JobPhase.ACQUIRED:
            raise JobConflictError(f"job is {job.phase}, not ACQUIRED")
        if request is not None and request.sonar is not None:
            if request.sonar.project_key != f"dsp-{job_id}":
                raise JobError("the SonarQube project does not belong to this job")
            job.sonar = request.sonar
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
            if result.integrity_lost:
                # The snapshot could not be restored after a tool changed it: stop, report.
                job.error_code = "SNAPSHOT_INTEGRITY_LOST"
                final = JobPhase.FAILED
            else:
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
        job.sonar = None  # the analysis token is not kept beyond the scan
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
                options=job.request.options,
                # Only the SonarQube adapter receives the analysis token.
                sonar=job.sonar if state.id == "sonarqube" else None,
                # Only Gitleaks reads the git directory (history scan, Q-02).
                git_dir=job.git_dir if state.id == "gitleaks" else None,
                history_truncated=job.history_truncated,
            )
            plan.append(PlannedTool(adapter=adapter, state=state, context=context))
        return plan

    # ----------------------------------------------------------------- vulnerability DB
    async def update_vulndb(self, request: VulnDbUpdateRequest) -> VulnDbInfo:
        """Fetch the Trivy DB through the maintenance window (ADR-013/021), confined, then make
        it current. Refused while a job exists in an active phase."""
        if self.active_job_id is not None:
            raise JobBusyError("an analysis is running: maintenance refused")
        if self.vulndb_updating:
            raise JobBusyError("an update is already running", "MAINTENANCE_IN_PROGRESS")
        if self.runner.sandbox_abi < MIN_ABI:
            raise SandboxUnavailableError("the fetcher cannot be confined")
        grant = request.egress
        self.vulndb_updating = True
        staging: Path | None = None
        try:
            staging = await asyncio.to_thread(self.store.new_staging)
            work = staging / ".fetch"
            work.mkdir(mode=0o700)
            token_file = work / "token"
            fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(grant.token)
            result_file = work / "result.json"
            argv = [
                self.python, "-I", str(VULNDB_FETCH),
                "--proxy-host", grant.proxy_host, "--proxy-port", str(grant.proxy_port),
                "--token-file", str(token_file), "--out", str(staging),
                "--result", str(result_file),
            ]  # fmt: skip
            outcome = await self.runner.run(
                argv,
                cwd=work,
                env=scrubbed_env(extra={"HOME": str(work), "TMPDIR": str(work)}),
                timeout=VULNDB_TIMEOUT,
                limits=Limits(2 * GIB, int(VULNDB_TIMEOUT), 256, 5 * GIB),
                stdout=work / "stdout.log",
                stderr=work / "stderr.log",
                cancel=asyncio.Event(),
                # Its staging directory only, TCP to the gateway port only.
                policy=Policy(
                    read_write=(str(staging),),
                    extra_read_only=(CODE_ROOT,),
                    connect_ports=(grant.proxy_port,),
                ),
            )
            token_file.unlink(missing_ok=True)
            result = self._fetch_result(result_file)
            if outcome.timed_out:
                raise VulnDbError("FETCH_TIMEOUT")
            if outcome.returncode != 0 or result.get("ok") is not True:
                errors = result.get("errors")
                detail = ";".join(str(e) for e in errors)[:150] if isinstance(errors, list) else ""
                log.warning("vulnerability DB fetch failed: %s", detail or outcome.returncode)
                raise VulnDbError(f"FETCH_FAILED:{detail}" if detail else "FETCH_FAILED")
            await asyncio.to_thread(shutil.rmtree, work, True)
            info = await asyncio.to_thread(self.store.promote, staging, str(result["digest"]))
            staging = None
            log.info("vulnerability DB updated (DB time %s)", info.updated_at)
            return info
        finally:
            if staging is not None:
                await asyncio.to_thread(shutil.rmtree, staging, True)
            self.vulndb_updating = False

    @staticmethod
    def _fetch_result(path: Path) -> dict[str, object]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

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
