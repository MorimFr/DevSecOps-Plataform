"""Adapter contract (ARCHITECTURE section 4.3).

An adapter declares applicability and a coverage plan from the inventory, builds an argv-only
command, and interprets the run: parseable output is *valid* whatever the findings ("findings
are never failures", ADR-023). The executor decides the tool status from the outcome.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from dsp_common.contracts import Category, CoverageEntry, FakeScenario, Finding
from engine.inventory import Inventory
from engine.sandbox.runner import Limits, RunOutcome, SandboxRunner


@dataclass(frozen=True, slots=True)
class Applicability:
    applicable: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Command:
    argv: list[str]
    env_extra: Mapping[str, str] = field(default_factory=dict)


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


@dataclass(slots=True)
class ParsedResult:
    valid: bool
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reason: str | None = None
    truncated: bool = False


class ScannerAdapter(Protocol):
    id: str
    display_name: str
    version: str
    categories: frozenset[Category]
    default_timeout_seconds: int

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


def fingerprint(*parts: str) -> str:
    """SHA-256 over the identifying parts of a finding (ARCHITECTURE section 6)."""
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8", "surrogateescape"))
        digest.update(b"\x1f")
    return digest.hexdigest()
