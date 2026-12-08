"""Shared machinery of the real tool adapters (Phase 03).

* :class:`ToolAdapter` runs one pinned tool through the sandbox runner: Landlock policy (its own
  directories read-write, the snapshot read-only, only the TCP ports the adapter declares), a
  scrubbed environment, its own per-tool address-space limit, ``cwd`` = its own work directory
  (never the repository, ADR-018).
* :func:`load_json_output` reads a tool's JSON output as an untrusted regular file.
* Coverage helpers turn the inventory into :class:`CoverageEntry` lists (COVERAGE-MATRIX).
* :func:`tool_versions` reads the build-time version manifest (no tool is run to ask).
* :func:`make_finding` builds a normalized finding: masked texts, workspace-relative path,
  fingerprint over (category, kind, tool rule, path, line[, package]) and never a snippet.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
from collections.abc import Mapping
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import Any, ClassVar, Final

from dsp_common.contracts import (
    Category,
    CoverageEntry,
    CoverageLevel,
    FakeScenario,
    Finding,
    Severity,
)
from dsp_common.findings import https_links as https_links  # re-export
from dsp_common.findings import make_finding as make_finding  # re-export
from dsp_common.masking import scrub
from engine.adapters.base import (
    Applicability,
    Command,
    ParsedResult,
    ToolContext,
    read_regular_file,
)
from engine.inventory import Inventory
from engine.sandbox.confine import Policy
from engine.sandbox.runner import CODE_ROOT, RunOutcome, SandboxRunner

TOOLS_ROOT: Final = Path(os.environ.get("DSP_TOOLS_ROOT", "/opt/tools"))
CONFIG_DIR: Final = TOOLS_ROOT / "config"
VERSIONS_FILE: Final = TOOLS_ROOT / "versions.json"
MAX_OUTPUT_BYTES: Final = 256 * 1024 * 1024
STDOUT: Final = "stdout.log"
STDERR: Final = "stderr.log"
GIB: Final = 1024**3

FULL: Final = CoverageLevel.FULL
REDUCED: Final = CoverageLevel.REDUCED
UNAVAILABLE: Final = CoverageLevel.UNAVAILABLE

Level = tuple[CoverageLevel, str | None]
MAX_LINE_BYTES: Final = 64 * 1024
MAX_FILE_SCAN_BYTES: Final = 8 * 1024 * 1024


@cache
def tool_versions() -> dict[str, str]:
    """Pinned versions written at image build (``/opt/tools/versions.json``)."""
    try:
        data = json.loads(VERSIONS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def coverage_from(found: Mapping[str, int], table: Mapping[str, Level]) -> list[CoverageEntry]:
    """One entry per detected subject that the table puts in the tool's domain."""
    entries: list[CoverageEntry] = []
    for subject in sorted(found):
        level = table.get(subject)
        if level is None or found[subject] <= 0:
            continue
        entries.append(CoverageEntry(subject=subject, level=level[0], reason=level[1]))
    return entries


def load_json_output(path: Path, limit: int = MAX_OUTPUT_BYTES) -> tuple[Any, str | None]:
    """``(data, None)`` or ``(None, reason)``: an untrusted file (no symlink, no FIFO, capped)."""
    raw = read_regular_file(path, limit)
    if raw is None:
        return None, "no output file"
    if len(raw) > limit:
        return None, "output too large"
    try:
        return json.loads(raw), None
    except ValueError:
        return None, "invalid output"


def severity_of(label: str | None, table: Mapping[str, Severity], default: Severity) -> Severity:
    if not label:
        return default
    return table.get(str(label).strip().upper(), default)


def relative_path(raw: object, src: Path) -> str:
    """A tool path made relative to the snapshot root, POSIX form, capped."""
    text = str(raw)
    root = str(src).rstrip("/") + "/"
    if text.startswith(root):
        text = text[len(root) :]
    elif text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")[:1024] or "."


def as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 1:
        return value
    if isinstance(value, str) and value.isdigit() and int(value) >= 1:
        return int(value)
    return None


def text(value: object, limit: int) -> str:
    """Untrusted tool text: string only, masked (URL credentials, high-entropy tokens), capped."""
    if not isinstance(value, str):
        return ""
    return scrub(value, max_len=limit)


def source_lines(src: Path, relative: str, line: int | None, before: int = 1) -> list[bytes]:
    """Lines ``line-before .. line`` of a snapshot file, read like the inventory does (no symlink,
    regular file only, bounded). Used only to *detect* inline suppression markers: the content is
    never copied into a finding."""
    if line is None or line < 1 or ".." in Path(relative).parts:
        return []
    path = src / relative
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        with os.fdopen(fd, "rb", closefd=False) as handle:
            wanted = range(max(line - before, 1), line + 1)
            found: list[bytes] = []
            read = 0
            for number, raw in enumerate(handle, start=1):
                read += len(raw)
                if number in wanted:
                    found.append(raw[:MAX_LINE_BYTES])
                if number >= line or read > MAX_FILE_SCAN_BYTES:
                    break
            return found
    except OSError:
        return []
    finally:
        os.close(fd)


class ToolAdapter:
    """Base of the five real adapters. Subclasses set the class attributes and implement
    ``applicability``, ``coverage_plan``, ``build_command`` and ``parse``."""

    id: ClassVar[str]
    display_name: ClassVar[str]
    categories: ClassVar[frozenset[Category]]
    default_timeout_seconds: ClassVar[int] = 900
    version_key: ClassVar[str]
    # Per-tool RLIMIT_AS. JVM and Go runtimes reserve address space they never touch; the real
    # memory bound is the container limit (the OOM killer prefers the tool, confine.py).
    address_space_bytes: ClassVar[int | None] = None
    # Per-tool RLIMIT_FSIZE (largest single file the tool may write). Default: the worker's
    # output cap. Every file still lands in the job's tmpfs, bounded by its size (ADR-022).
    file_size_bytes: ClassVar[int | None] = None
    exit_codes_ok: ClassVar[frozenset[int]] = frozenset({0})

    @property
    def version(self) -> str:
        return tool_versions().get(self.version_key, "unknown")

    # --- contract defaults -------------------------------------------------------------
    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        raise NotImplementedError

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        raise NotImplementedError

    def build_command(self, ctx: ToolContext) -> Command:
        raise NotImplementedError

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        raise NotImplementedError

    def extra_read_only(self, ctx: ToolContext) -> tuple[str, ...]:
        return ()

    def cleanup(self, ctx: ToolContext) -> None:
        return None

    # --- execution -----------------------------------------------------------------------
    def policy(self, ctx: ToolContext, command: Command) -> Policy:
        return Policy(
            read_write=(str(ctx.out_dir), str(ctx.work_dir), str(ctx.home), str(ctx.tmp)),
            extra_read_only=(str(ctx.src), CODE_ROOT, *self.extra_read_only(ctx)),
            connect_ports=command.connect_ports,
        )

    async def run(
        self, ctx: ToolContext, runner: SandboxRunner, env: Mapping[str, str], cancel: asyncio.Event
    ) -> RunOutcome:
        command = self.build_command(ctx)
        limits = ctx.limits
        if self.address_space_bytes is not None:
            limits = replace(limits, address_space_bytes=self.address_space_bytes)
        if self.file_size_bytes is not None:
            limits = replace(limits, fsize_bytes=self.file_size_bytes)
        base_env = {
            "HOME": str(ctx.home),
            "TMPDIR": str(ctx.tmp),
            "XDG_CONFIG_HOME": str(ctx.home / ".config"),
            "XDG_CACHE_HOME": str(ctx.home / ".cache"),
            "LANG": "C.UTF-8",
        }
        return await runner.run(
            command.argv,
            cwd=ctx.work_dir,
            env={**env, **base_env, **command.env_extra},
            timeout=ctx.timeout,
            limits=limits,
            stdout=ctx.out_dir / STDOUT,
            stderr=ctx.out_dir / STDERR,
            cancel=cancel,
            policy=self.policy(ctx, command),
        )

    def exit_failure(self, outcome: RunOutcome) -> ParsedResult | None:
        """A failed run (exit code outside the tool's documented set) as an invalid result."""
        if outcome.returncode in self.exit_codes_ok:
            return None
        if outcome.returncode == 125:
            return ParsedResult(valid=False, reason="sandbox unavailable: the tool did not run")
        if outcome.signal is not None:
            return ParsedResult(valid=False, reason=f"tool killed by signal {outcome.signal}")
        return ParsedResult(valid=False, reason=f"tool exited with {outcome.returncode}")

    def cap(self, findings: list[Finding], max_findings: int) -> tuple[list[Finding], bool]:
        if len(findings) > max_findings:
            return findings[:max_findings], True
        return findings, False
