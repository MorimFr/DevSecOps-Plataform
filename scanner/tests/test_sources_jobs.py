"""Source acquisition in the worker (Phase 04): confined extraction, local copy, Git requests.

ST-ZIP-06 (intake removal), the fail-closed checks of local sources and Git requests, and the
clone credential's lifetime on a failure path (ST-SEC-01, unit level). Synthetic data only.
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import zipfile
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest

from dsp_common.contracts import (
    EgressGrant,
    GitCredential,
    JobPhase,
    JobRequest,
    SourceSpec,
    ToolSelection,
)
from engine.config import WorkerConfig
from engine.jobs import JobError, JobManager
from engine.workspace import remove_unsafe_entries, tree_bytes

from .test_jobs import until

JOB = "d0" * 16
CANARY = "dsp-canary-clone-credential-" + "7" * 24
TOKEN = "dspwindowtoken" + "q" * 32


async def _bytes(data: bytes) -> AsyncIterator[bytes]:
    yield data


def zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buffer.getvalue()


def tools() -> list[ToolSelection]:
    return [ToolSelection(id="fake-alpha")]


async def upload_job(manager: JobManager, data: bytes) -> str:
    upload_id = "ab" * 16
    await manager.uploads.receive(upload_id, _bytes(data))
    req = JobRequest(
        job_id=JOB, source=SourceSpec(kind="upload", upload_id=upload_id), tools=tools()
    )
    await manager.create(req)
    await until(manager, JOB, JobPhase.ACQUIRED, JobPhase.FAILED)
    return upload_id


@pytest.mark.anyio
async def test_zip_upload_is_extracted_confined_and_the_intake_removed(manager: JobManager) -> None:
    upload_id = "ab" * 16
    await manager.uploads.receive(
        upload_id, _bytes(zip_bytes([("app/main.py", b"x = 1\n"), ("README.md", b"# r\n")]))
    )
    intake = manager.uploads.path_of(upload_id)
    assert intake is not None and intake.exists()
    req = JobRequest(
        job_id=JOB, source=SourceSpec(kind="upload", upload_id=upload_id), tools=tools()
    )
    await manager.create(req)
    await until(manager, JOB, JobPhase.ACQUIRED, JobPhase.FAILED)
    status = manager.status(JOB)
    assert status.phase is JobPhase.ACQUIRED, status.error_code
    workspace = manager.jobs[JOB].workspace
    assert (workspace.src / "app" / "main.py").read_bytes() == b"x = 1\n"
    assert workspace.used_bytes == 10
    assert "source:zip;bytes=10" in status.acquisition_notes
    # ST-ZIP-06: the intake archive is gone, the upload id cannot be used again.
    assert not intake.exists()
    assert not manager.uploads.exists(upload_id)


@pytest.mark.anyio
async def test_hostile_zip_fails_wipes_and_removes_the_intake(
    manager: JobManager, root: Path
) -> None:
    upload_id = await upload_job(manager, zip_bytes([("ok.txt", b"1"), ("../../escape.txt", b"x")]))
    status = manager.status(JOB)
    assert status.phase is JobPhase.FAILED
    assert status.error_code == "ZIP_UNSAFE_PATH"
    assert status.workspace_wiped
    assert not manager.uploads.exists(upload_id)
    assert not list((root / ".uploads").iterdir())
    assert not (root / "escape.txt").exists()
    assert not (root.parent / "escape.txt").exists()


@pytest.mark.anyio
async def test_zip_over_the_workspace_quota(manager: JobManager) -> None:
    # 5 MiB of random data (stored: no ratio issue) against the 4 MiB test quota.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("big.bin", os.urandom(5 * 1024 * 1024))
    manager.uploads.max_bytes = 8 * 1024 * 1024
    await upload_job(manager, buffer.getvalue())
    assert manager.status(JOB).error_code == "ZIP_TOO_LARGE"


@pytest.mark.anyio
async def test_local_sources_listing_and_fail_closed(
    manager: JobManager, config: WorkerConfig, tmp_path: Path
) -> None:
    sources = tmp_path / "mnt-sources"
    (sources / "projects").mkdir(parents=True)
    (sources / "projects" / "repo").mkdir()
    (sources / "projects" / "repo" / "a.py").write_text("x = 1\n")
    (sources / "Bad Alias").mkdir()
    (sources / "file-alias").write_text("not a directory")
    (sources / "linked").symlink_to(tmp_path)
    manager.config = replace(config, local_sources_root=sources)
    assert manager.local_sources() == ["projects"]

    unknown = JobRequest(job_id=JOB, source=SourceSpec(kind="local", alias="linked"), tools=tools())
    with pytest.raises(JobError) as exc:
        await manager.create(unknown)
    assert exc.value.code == "LOCAL_SOURCE_NOT_FOUND"

    # A temporary directory is not a read-only mount: the copy is refused (ST-PATH-03).
    req = JobRequest(
        job_id=JOB, source=SourceSpec(kind="local", alias="projects", path="repo"), tools=tools()
    )
    await manager.create(req)
    await until(manager, JOB, JobPhase.ACQUIRED, JobPhase.FAILED)
    assert manager.status(JOB).error_code == "LOCAL_SOURCE_NOT_READ_ONLY"


@pytest.mark.anyio
async def test_local_sources_root_missing(
    manager: JobManager, config: WorkerConfig, tmp_path: Path
) -> None:
    manager.config = replace(config, local_sources_root=tmp_path / "absent")
    assert manager.local_sources() == []


def git_request(**source: object) -> JobRequest:
    spec = {"kind": "git", "url": "https://github.com/octocat/Hello-World.git", **source}
    return JobRequest(
        job_id=JOB,
        source=SourceSpec.model_validate(spec),
        tools=tools(),
        egress=EgressGrant(
            proxy_host="127.0.0.1", proxy_port=9, target_host="github.com", token=TOKEN
        ),
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("req", "code"),
    [
        (git_request().model_copy(update={"egress": None}), "EGRESS_REQUIRED"),
        (git_request(url="https://gitlab.com/org/repo.git"), "EGRESS_HOST_NOT_ALLOWED"),
        (git_request(url="https://github.com/org/repo.git?x=1"), "GIT_URL_INVALID"),
        (git_request(ref="--upload-pack=x"), "GIT_REF_INVALID"),
    ],
)
async def test_git_requests_are_validated_before_anything_runs(
    manager: JobManager, req: JobRequest, code: str
) -> None:
    with pytest.raises(JobError) as exc:
        await manager.create(req)
    assert exc.value.code == code
    assert manager.jobs == {}


@pytest.mark.anyio
async def test_linger_is_refused_for_git(manager: JobManager) -> None:
    req = git_request()
    assert req.egress is not None
    req = req.model_copy(update={"egress": req.egress.model_copy(update={"linger": True})})
    with pytest.raises(JobError) as exc:
        await manager.create(req)
    assert exc.value.code == "TEST_MODE_ONLY"


@pytest.mark.anyio
@pytest.mark.parametrize(
    "source",
    [
        SourceSpec(kind="github", owner="octocat", repo="Hello-World"),
        SourceSpec(kind="azure-devops", organization="org", project="p", repository="r"),
    ],
)
async def test_provider_sources_never_reach_the_scanner(
    manager: JobManager, source: SourceSpec
) -> None:
    with pytest.raises(JobError) as exc:
        await manager.create(JobRequest(job_id=JOB, source=source, tools=tools()))
    assert exc.value.code == "SOURCE_NOT_AVAILABLE"


@pytest.mark.anyio
async def test_clone_credential_is_dropped_on_a_failure_path(
    manager: JobManager, caplog: pytest.LogCaptureFixture
) -> None:
    """ST-SEC-01 (unit level): the gateway is unreachable (closed port), the clone fails; the
    credential and the window token leave the job, appear in no status and no log."""
    caplog.set_level(logging.DEBUG)
    req = git_request(credential=GitCredential(username="x-access-token", secret=CANARY))
    assert CANARY not in repr(req)
    await manager.create(req)
    await until(manager, JOB, JobPhase.ACQUIRED, JobPhase.FAILED, limit=60)
    status = manager.status(JOB)
    assert status.phase is JobPhase.FAILED
    assert status.error_code == "GIT_NETWORK_FAILED"
    assert status.workspace_wiped
    job = manager.jobs[JOB]
    assert job.request.source.credential is None
    assert job.request.egress is None
    dumped = status.model_dump_json() + manager.results(JOB).model_dump_json()
    assert CANARY not in dumped and TOKEN not in dumped
    assert CANARY not in caplog.text and TOKEN not in caplog.text


@pytest.mark.anyio
async def test_cancel_during_a_clone_kills_it(manager: JobManager) -> None:
    """The clone waits on a gateway that accepts and never answers: cancel kills it."""
    done = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        del reader
        await done.wait()
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        req = git_request()
        assert req.egress is not None
        req = req.model_copy(update={"egress": req.egress.model_copy(update={"proxy_port": port})})
        await manager.create(req)
        await asyncio.sleep(1.5)
        assert manager.status(JOB).phase is JobPhase.ACQUIRING
        assert manager.runner.active
        status = await manager.cancel(JOB)
        assert status.phase is JobPhase.CANCELLED
        assert status.workspace_wiped
        assert not manager.runner.active
    finally:
        done.set()
        server.close()
        await server.wait_closed()


def test_tree_bytes_and_unsafe_entries(tmp_path: Path) -> None:
    root = tmp_path / "src"
    (root / "d").mkdir(parents=True)
    (root / "d" / "a.txt").write_bytes(b"12345")
    (root / "b.txt").write_bytes(b"123")
    (root / "link").symlink_to("/etc/passwd")
    (root / "dirlink").symlink_to(tmp_path)
    os.mkfifo(root / "d" / "fifo")
    assert tree_bytes(root) == 8
    assert remove_unsafe_entries(root) == 3
    assert sorted(str(p.relative_to(root)) for p in root.rglob("*")) == ["b.txt", "d", "d/a.txt"]
