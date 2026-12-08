"""Shared fakes: clock, scanner worker and settings. Synthetic data only."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.core.config import Settings
from app.internal.scanner import ScannerError
from dsp_common.contracts import (
    AdapterInfo,
    Category,
    Finding,
    FindingSource,
    JobPhase,
    JobRequest,
    JobResults,
    JobStatus,
    Location,
    Severity,
    ToolState,
    ToolStatus,
)

FRONTEND_IP = "10.30.0.2"
SCANNER_IP = "10.40.0.3"


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.wall = start
        self.mono = 500.0

    def now(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


def settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "public_port": 3000,
        "sonar_url": "http://sonarqube:9000/sonarqube",
        "environment": "production",
        "test_mode": True,
        "status_poll_seconds": 0.01,
    }
    base.update(overrides)
    return Settings(**base)


ADAPTERS = [
    AdapterInfo(id="fake-alpha", display_name="Fake SAST", version="1", categories=[Category.SAST],
                default_timeout_seconds=60),
    AdapterInfo(id="fake-beta", display_name="Fake IaC", version="1", categories=[Category.IAC],
                default_timeout_seconds=60),
]  # fmt: skip


def finding(tool: str, n: int = 1) -> Finding:
    fp = f"{n:064x}"
    return Finding(
        id=fp[:16],
        fingerprint=fp,
        sources=[FindingSource(tool=tool, tool_rule_id="R1", tool_version="1")],
        category=Category.SAST,
        severity=Severity.HIGH,
        title="synthetic",
        description="synthetic",
        location=Location(path="a.py", start_line=n, end_line=n),
    )


@dataclass
class FakeJob:
    request: JobRequest
    phase: JobPhase
    tools: list[ToolState]
    polls: int = 0
    notes: list[str] = field(default_factory=list)


@dataclass
class FakeScanner:
    """Scripted stand-in for :class:`app.internal.scanner.ScannerClient`.

    ``outcome`` maps a tool id to its final status; ``acquire`` is the phase reached after
    acquisition; ``scan_polls`` is how many status polls a scan takes.
    """

    outcome: dict[str, ToolStatus] = field(default_factory=dict)
    acquire: JobPhase = JobPhase.ACQUIRED
    acquire_error: str | None = None
    scan_polls: int = 2
    instance_id: str = "inst-1"
    unavailable: bool = False
    jobs: dict[str, FakeJob] = field(default_factory=dict)
    purged: list[str] = field(default_factory=list)
    purge_all_calls: int = 0
    purge_all_failures: int = 0
    purge_failures: int = 0
    uploads: dict[str, bytes] = field(default_factory=dict)
    deleted_uploads: list[str] = field(default_factory=list)
    upload_status: int | None = None
    events: list[str] = field(default_factory=list)
    on_scan: Any = None
    hold_acquiring: asyncio.Event | None = None
    wipe_unconfirmed: bool = False

    def _check(self) -> None:
        if self.unavailable:
            from app.internal.http import InternalHttpError

            raise InternalHttpError("ConnectionRefusedError")

    def _status(self, job_id: str) -> JobStatus:
        job = self.jobs.get(job_id)
        if job is None:
            raise ScannerError(404, "JOB_NOT_FOUND")
        return JobStatus(
            job_id=job_id,
            phase=job.phase,
            error_code=self.acquire_error if job.phase is JobPhase.FAILED else None,
            tools=[t.model_copy() for t in job.tools],
            instance_id=self.instance_id,
            workspace_bytes=0,
            acquisition_notes=list(job.notes),
            updated_at=0.0,
            workspace_wiped=job.phase in (JobPhase.DONE, JobPhase.CANCELLED, JobPhase.FAILED)
            and not self.wipe_unconfirmed,
        )

    async def health(self) -> Any:
        self._check()
        return None

    async def adapters(self) -> list[AdapterInfo]:
        self._check()
        return list(ADAPTERS)

    async def create_job(self, request: JobRequest) -> JobStatus:
        self._check()
        self.events.append("create")
        tools = [
            ToolState(id=t.id, display_name=t.id,
                      status=ToolStatus.PENDING if t.selected else ToolStatus.NOT_SELECTED)
            for t in request.tools
        ]  # fmt: skip
        self.jobs[request.job_id] = FakeJob(request, JobPhase.ACQUIRING, tools)
        return self._status(request.job_id)

    async def status(self, job_id: str) -> JobStatus:
        self._check()
        job = self.jobs.get(job_id)
        if job is not None:
            job.polls += 1
            if job.phase is JobPhase.ACQUIRING and (
                self.hold_acquiring is None or self.hold_acquiring.is_set()
            ):
                job.phase = self.acquire
                if self.acquire is JobPhase.FAILED:
                    for t in job.tools:
                        if t.status is ToolStatus.PENDING:
                            t.status = ToolStatus.FAILED
            elif job.phase is JobPhase.SCANNING:
                if job.polls >= self.scan_polls:
                    for t in job.tools:
                        if t.status in (ToolStatus.PENDING, ToolStatus.RUNNING):
                            t.status = self.outcome.get(t.id, ToolStatus.SUCCEEDED)
                    job.phase = JobPhase.DONE
                else:
                    for t in job.tools:
                        if t.status is ToolStatus.PENDING:
                            t.status = ToolStatus.RUNNING
                            break
        return self._status(job_id)

    async def scan(self, job_id: str) -> JobStatus:
        self._check()
        self.events.append("scan")
        if self.on_scan is not None:
            self.on_scan()
        job = self.jobs[job_id]
        if job.phase is not JobPhase.ACQUIRED:
            raise ScannerError(409, "INVALID_JOB_STATE")
        job.phase = JobPhase.SCANNING
        job.polls = 0
        return self._status(job_id)

    async def cancel(self, job_id: str) -> JobStatus:
        self._check()
        self.events.append("cancel")
        job = self.jobs.get(job_id)
        if job is None:
            raise ScannerError(404, "JOB_NOT_FOUND")
        if job.phase not in (JobPhase.DONE, JobPhase.FAILED):
            job.phase = JobPhase.CANCELLED
            for t in job.tools:
                if t.status in (ToolStatus.PENDING, ToolStatus.RUNNING):
                    t.status = ToolStatus.CANCELLED
        return self._status(job_id)

    async def results(self, job_id: str) -> JobResults:
        self._check()
        job = self.jobs[job_id]
        findings = [
            finding(t.id, i)
            for i, t in enumerate(job.tools, start=1)
            if t.status in (ToolStatus.SUCCEEDED, ToolStatus.LIMITED)
        ]
        return JobResults(job_id=job_id, phase=job.phase, tools=job.tools, findings=findings)

    async def purge(self, job_id: str) -> None:
        self._check()
        if self.purge_failures:
            self.purge_failures -= 1
            raise ScannerError(500, "SCANNER_ERROR")
        self.purged.append(job_id)
        self.jobs.pop(job_id, None)

    async def purge_all(self) -> int:
        self.purge_all_calls += 1
        if self.purge_all_failures:
            self.purge_all_failures -= 1
            from app.internal.http import InternalHttpError

            raise InternalHttpError("ConnectionRefusedError")
        count = len(self.jobs)
        self.jobs.clear()
        return count

    async def put_upload(self, upload_id: str, chunks: AsyncIterator[bytes]) -> int:
        data = bytearray()
        async for chunk in chunks:
            data += chunk
        if self.upload_status is not None:
            raise ScannerError(self.upload_status, "UPLOAD_TOO_LARGE")
        self.uploads[upload_id] = bytes(data)
        return len(data)

    async def delete_upload(self, upload_id: str) -> None:
        self.deleted_uploads.append(upload_id)


@dataclass
class FakeSonarCleaner:
    """Stand-in for the gate's cleanup side: ``down`` or ``fail`` attempts keep it pending."""

    down: bool = False
    fail: int = 0
    failed_after: int = 3
    removed: list[str] = field(default_factory=list)
    attempts: dict[str, int] = field(default_factory=dict)
    probes: list[str] = field(default_factory=list)

    async def cleanup_analysis(self, analysis_id: str) -> bool:
        self.attempts.setdefault(analysis_id, 0)
        if self.down or self.fail > 0:
            if not self.down:
                self.fail -= 1
            self.attempts[analysis_id] += 1
            return False
        del self.attempts[analysis_id]
        self.removed.append(analysis_id)
        return True

    async def retry(self) -> None:
        for analysis_id in list(self.attempts):
            await self.cleanup_analysis(analysis_id)

    def is_pending(self, analysis_id: str) -> bool:
        return analysis_id in self.attempts

    def has_failed(self, analysis_id: str) -> bool:
        return self.attempts.get(analysis_id, 0) >= self.failed_after

    async def create_probe(self, analysis_id: str) -> None:
        if self.down:
            raise OSError("sonarqube down")
        self.probes.append(analysis_id)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def scanner() -> FakeScanner:
    return FakeScanner()
