"""Shared fixtures. Every test uses synthetic data only (TESTING-STRATEGY section 4)."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from engine.adapters.fake import default_fakes
from engine.adapters.registry import AdapterRegistry
from engine.config import MIB, WorkerConfig
from engine.jobs import JobManager
from engine.process_security import set_child_subreaper
from engine.sandbox.runner import Limits, SandboxRunner
from engine.uploads import UploadStore
from engine.workspace import WorkspaceManager

SECRET = "w" * 64
VERIFIER = hashlib.sha256(SECRET.encode()).digest()
BACKEND_IP = "10.20.0.5"

TEST_LIMITS = Limits(address_space_bytes=512 * MIB, cpu_seconds=60, nofile=256, fsize_bytes=8 * MIB)


@pytest.fixture(scope="session", autouse=True)
def _subreaper() -> None:
    # Orphans that call setsid must be re-parented to the test process, as they are to the
    # worker (PID 1) in the container.
    set_child_subreaper()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def root(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "workspaces"
    path.mkdir(mode=0o700)
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def config(root: Path) -> WorkerConfig:
    return WorkerConfig(
        workspaces=root,
        workspace_quota_bytes=4 * MIB,
        upload_max_bytes=64 * 1024,
        test_mode=True,
        tool_address_space_bytes=512 * MIB,
        tool_cpu_seconds=60,
        tool_nofile=256,
        tool_max_output_bytes=8 * MIB,
        acquisition_timeout_seconds=30,
    )


@pytest.fixture
def runner() -> SandboxRunner:
    return SandboxRunner(term_grace=0.5)


@pytest.fixture
def registry() -> AdapterRegistry:
    reg = AdapterRegistry()
    for adapter in default_fakes(proxy_host="127.0.0.1"):
        reg.register(adapter)
    return reg


@pytest.fixture
def workspaces(config: WorkerConfig) -> WorkspaceManager:
    return WorkspaceManager(config.workspaces, config.workspace_quota_bytes)


@pytest.fixture
def uploads(workspaces: WorkspaceManager, config: WorkerConfig) -> UploadStore:
    return UploadStore(workspaces, config.upload_max_bytes, 60, 2)


@pytest.fixture
def manager(
    config: WorkerConfig,
    registry: AdapterRegistry,
    runner: SandboxRunner,
    workspaces: WorkspaceManager,
    uploads: UploadStore,
) -> JobManager:
    return JobManager(config, registry, runner, workspaces, uploads)
