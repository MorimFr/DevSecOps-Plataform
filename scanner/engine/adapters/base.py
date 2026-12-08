"""Adapter contract (ARCHITECTURE section 4.3).

An adapter declares applicability and a coverage plan from the inventory, builds an argv-only
command, and interprets the run: parseable output is *valid* whatever the findings ("findings
are never failures", ADR-023). The executor decides the tool status from the outcome.
"""

from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from dsp_common.contracts import (
    AnalysisOptions,
    Category,
    CoverageEntry,
    FakeScenario,
    Finding,
    SonarTarget,
)
from dsp_common.findings import fingerprint as fingerprint  # re-export
from engine.inventory import Inventory
from engine.sandbox.confine import Policy
from engine.sandbox.runner import CODE_ROOT, Limits, RunOutcome, SandboxRunner


@dataclass(frozen=True, slots=True)
class Applicability:
    applicable: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Command:
    argv: list[str]
    env_extra: Mapping[str, str] = field(default_factory=dict)
    # TCP ports the tool may connect to (Landlock, ABI >= 4). Empty: no TCP at all.
    connect_ports: tuple[int, ...] = ()


@dataclass(slots=True)
class ToolContext:
    job_id: str
    tool_id: str
    src: Path
    out_dir: Path
    work_dir: Path
    home: Path
    tmp: Path
    inventory: Inventory
    limits: Limits
    timeout: float
    scenario: FakeScenario | None = None
    options: AnalysisOptions = field(default_factory=AnalysisOptions)
    # SonarQube project and analysis token of this job (ScanRequest); None when SonarQube is not
    # available for the analysis. Only the SonarQube adapter reads it.
    sonar: SonarTarget | None = None
    # Values an adapter resolves when it runs (e.g. the vulnerability DB directory), per run.
    scratch: dict[str, str] = field(default_factory=dict)
    # Git history scan (Phase 04, Q-02): the clone's git directory, outside the snapshot, and
    # whether the 500-commit cap cut the history. Only the Gitleaks adapter receives it.
    git_dir: Path | None = None
    history_truncated: bool = False


@dataclass(slots=True)
class ParsedResult:
    valid: bool
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reason: str | None = None
    truncated: bool = False
    # What the result depends on (rule pack, DB version, Compute Engine task...), shown with it.
    metadata: dict[str, str] = field(default_factory=dict)


class ScannerAdapter(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def display_name(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def categories(self) -> frozenset[Category]: ...

    @property
    def default_timeout_seconds(self) -> int: ...

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability: ...

    def coverage_plan(
        self, inv: Inventory, scenario: FakeScenario | None
    ) -> list[CoverageEntry]: ...

    def build_command(self, ctx: ToolContext) -> Command: ...

    async def run(
        self, ctx: ToolContext, runner: SandboxRunner, env: Mapping[str, str], cancel: asyncio.Event
    ) -> RunOutcome: ...

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult: ...

    def cleanup(self, ctx: ToolContext) -> None: ...


def tool_policy(ctx: ToolContext, connect_ports: tuple[int, ...] = ()) -> Policy:
    """Landlock policy of one tool run: its own directories read-write, the snapshot and the
    engine code read-only, nothing else of the workspace (other tools, other jobs, uploads)."""
    return Policy(
        read_write=(str(ctx.out_dir), str(ctx.work_dir), str(ctx.home), str(ctx.tmp)),
        extra_read_only=(str(ctx.src), CODE_ROOT),
        connect_ports=connect_ports,
    )


def read_regular_file(path: Path, limit: int) -> bytes | None:
    """Read a tool output file the worker trusts nothing about: no symlink (``O_NOFOLLOW``), no
    FIFO/device (``O_NONBLOCK`` + regular-file check), at most ``limit + 1`` bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        return handle.read(limit + 1)
