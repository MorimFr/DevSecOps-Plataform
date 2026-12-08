"""FakeAdapter: a configurable test adapter that runs ``fake_tool.py`` as a real subprocess.

Registered only in test mode (``DSP_TEST_MODE=1``). Three instances with different domains let
tests reach every tool status, including ``NOT_APPLICABLE``.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from dsp_common.contracts import (
    Category,
    CoverageEntry,
    CoverageLevel,
    FakeScenario,
    Finding,
    FindingKind,
    FindingSource,
    Location,
    Severity,
)
from engine.adapters.base import (
    Applicability,
    Command,
    ParsedResult,
    ToolContext,
    fingerprint,
    read_regular_file,
    tool_policy,
)
from engine.inventory import Inventory
from engine.sandbox.runner import RunOutcome, SandboxRunner

FAKE_TOOL: Final = Path(__file__).with_name("fake_tool.py")
RESULT_FILE: Final = "result.json"
MAX_RESULT_BYTES: Final = 16 * 1024 * 1024
FINDINGS_EXIT_CODES: Final = frozenset({0, 1})
GATEWAY_PORT: Final = 3128
KIND_OF: Final = {
    Category.SAST: FindingKind.VULNERABILITY,
    Category.IAC: FindingKind.MISCONFIGURATION,
    Category.SECRETS: FindingKind.SECRET,
    Category.SCA: FindingKind.VULNERABLE_DEPENDENCY,
    Category.QUALITY: FindingKind.CODE_SMELL,
}


class FakeAdapter:
    version = "1.0.0"

    def __init__(
        self,
        adapter_id: str,
        display_name: str,
        categories: frozenset[Category],
        extensions: frozenset[str] | None,
        default_timeout_seconds: int = 60,
        python: str = sys.executable,
        proxy_host: str = "backend",
    ) -> None:
        self.id = adapter_id
        self.display_name = display_name
        self.categories = categories
        self.extensions = extensions
        self.default_timeout_seconds = default_timeout_seconds
        self.python = python
        self.proxy_host = proxy_host

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if scenario is FakeScenario.NOT_APPLICABLE:
            return Applicability(False, "no content in this tool's domain (scenario)")
        if inv.files == 0:
            return Applicability(False, "empty snapshot")
        if self.extensions is not None and not inv.has_extension(self.extensions):
            return Applicability(False, "no content in this tool's domain")
        return Applicability(True)

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        subjects = sorted(inv.subjects) if self.extensions is None else ["fake-domain"]
        return [CoverageEntry(subject=s, level=CoverageLevel.FULL) for s in subjects[:16]]

    def build_command(self, ctx: ToolContext) -> Command:
        scenario = (ctx.scenario or FakeScenario.SUCCEED).value
        argv = [
            self.python,
            "-I",
            str(FAKE_TOOL),
            "--tool",
            self.id,
            "--scenario",
            scenario,
            "--out",
            str(ctx.out_dir / RESULT_FILE),
            "--proxy-host",
            self.proxy_host,
            "--",
            str(ctx.src),
        ]
        # The egress scenario may open TCP to the gateway and to 443: what it then reaches is
        # decided by the network (no route) and the gateway (refused while scanning).
        ports = (GATEWAY_PORT, 443) if ctx.scenario is FakeScenario.EGRESS_ATTEMPT else ()
        return Command(
            argv=argv,
            env_extra={"HOME": str(ctx.home), "TMPDIR": str(ctx.tmp)},
            connect_ports=ports,
        )

    async def run(
        self, ctx: ToolContext, runner: SandboxRunner, env: Mapping[str, str], cancel: asyncio.Event
    ) -> RunOutcome:
        command = self.build_command(ctx)
        return await runner.run(
            command.argv,
            cwd=ctx.work_dir,
            env={**env, **command.env_extra},
            timeout=ctx.timeout,
            limits=ctx.limits,
            stdout=ctx.out_dir / "stdout.log",
            stderr=ctx.out_dir / "stderr.log",
            cancel=cancel,
            policy=tool_policy(ctx, command.connect_ports),
        )

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        if outcome.returncode not in FINDINGS_EXIT_CODES:
            return ParsedResult(valid=False, reason=f"tool exited with {outcome.returncode}")
        raw = read_regular_file(ctx.out_dir / RESULT_FILE, MAX_RESULT_BYTES)
        if raw is None:
            return ParsedResult(valid=False, reason="no output file")
        if len(raw) > MAX_RESULT_BYTES:
            return ParsedResult(valid=False, reason="output too large")
        try:
            data: Any = json.loads(raw)
            items: list[Any] = list(data["findings"])
            coverage = [CoverageEntry.model_validate(c) for c in data.get("coverage", [])]
            notes = [str(n)[:300] for n in data.get("notes", [])][:30]
        except (ValueError, KeyError, TypeError, ValidationError):
            return ParsedResult(valid=False, reason="invalid output")
        findings: list[Finding] = []
        truncated = len(items) > max_findings
        for item in items[:max_findings]:
            try:
                findings.append(self._finding(item))
            except (KeyError, TypeError, ValueError, ValidationError):
                return ParsedResult(valid=False, reason="invalid finding in output")
        notes.extend(self._orphan_checks(notes))
        return ParsedResult(
            valid=True,
            findings=findings,
            coverage=self.coverage_plan(ctx.inventory, ctx.scenario) + coverage,
            notes=notes,
            truncated=truncated,
        )

    def _finding(self, item: dict[str, Any]) -> Finding:
        path = str(item["path"])[:1024]
        line = item.get("line")
        rule = str(item["rule"])[:256]
        start = int(line) if line is not None else None
        fp = fingerprint("fake", self.id, rule, path, str(start))
        category = sorted(self.categories)[0]
        return Finding(
            id=fp[:16],
            fingerprint=fp,
            sources=[FindingSource(tool=self.id, tool_rule_id=rule, tool_version=self.version)],
            category=category,
            kind=KIND_OF[category],
            severity=Severity(str(item["severity"])),
            title=str(item["title"])[:512],
            description=str(item.get("message", ""))[:4096],
            location=Location(path=path, start_line=start, end_line=start),
        )

    @staticmethod
    def _orphan_checks(notes: list[str]) -> list[str]:
        extra: list[str] = []
        for note in notes:
            if note.startswith("orphan:pid="):
                pid = note.split("=", 1)[1]
                alive = pid.isdigit() and Path(f"/proc/{pid}").exists()
                extra.append(f"orphan:alive_after_sweep={str(alive).lower()}")
        return extra

    def cleanup(self, ctx: ToolContext) -> None:
        return None


def default_fakes(proxy_host: str = "backend") -> list[FakeAdapter]:
    return [
        FakeAdapter(
            "fake-alpha",
            "Fake SAST",
            frozenset({Category.SAST}),
            frozenset({".py", ".js"}),
            proxy_host=proxy_host,
        ),
        FakeAdapter(
            "fake-beta",
            "Fake IaC",
            frozenset({Category.IAC}),
            frozenset({".tf", ".yaml"}),
            proxy_host=proxy_host,
        ),
        FakeAdapter(
            "fake-gamma",
            "Fake secrets",
            frozenset({Category.SECRETS}),
            None,
            proxy_host=proxy_host,
        ),
    ]
