"""Sequential execution of the planned adapters with failure isolation (ARCHITECTURE 5.1, 5.4).

* one tool process tree at a time (FR-ANL-02);
* a tool failure, timeout or crash marks only that tool (FR-ANL-06);
* findings never decide the status (FR-ANL-13): valid output is ``SUCCEEDED``, or ``LIMITED``
  when any coverage entry is reduced or unavailable;
* cancel marks the running tool and every pending tool ``CANCELLED``; the global deadline marks
  them ``TIMED_OUT``;
* after every tool the snapshot guard verifies the snapshot: a tool that changed it is ``FAILED``
  (its output discarded); if the snapshot cannot be restored the analysis stops and every
  remaining tool is ``FAILED`` (``integrity_lost``): no tool may read an unproven snapshot.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from dsp_common.contracts import CoverageLevel, Finding, ToolState, ToolStatus
from engine.adapters.base import ParsedResult, ScannerAdapter, ToolContext
from engine.process_security import scrubbed_env
from engine.sandbox.runner import RunOutcome, SandboxRunner
from engine.sandbox.snapshot import GuardReport, SnapshotGuard

log = logging.getLogger("dsp.scanner.executor")


@dataclass(slots=True)
class PlannedTool:
    adapter: ScannerAdapter
    state: ToolState
    context: ToolContext


@dataclass(slots=True)
class ExecutionResult:
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False
    # The snapshot changed and could not be restored: the analysis stopped (Phase 03, 2).
    integrity_lost: bool = False


class Executor(Protocol):
    async def run(
        self,
        plan: list[PlannedTool],
        cancel: asyncio.Event,
        deadline: float,
        on_update: Callable[[], None],
        guard: SnapshotGuard | None = None,
    ) -> ExecutionResult: ...


def status_from(outcome: RunOutcome, parsed: ParsedResult | None) -> ToolStatus:
    if outcome.cancelled:
        return ToolStatus.CANCELLED
    if outcome.timed_out:
        return ToolStatus.TIMED_OUT
    if parsed is None or not parsed.valid:
        return ToolStatus.FAILED
    if any(c.level is not CoverageLevel.FULL for c in parsed.coverage):
        return ToolStatus.LIMITED
    return ToolStatus.SUCCEEDED


class SequentialExecutor:
    def __init__(
        self,
        runner: SandboxRunner,
        max_findings_per_tool: int,
        max_findings_total: int = 50_000,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.runner = runner
        self.max_findings_per_tool = max_findings_per_tool
        self.max_findings_total = max_findings_total
        self.clock = clock
        self.monotonic = monotonic

    async def run(
        self,
        plan: list[PlannedTool],
        cancel: asyncio.Event,
        deadline: float,
        on_update: Callable[[], None],
        guard: SnapshotGuard | None = None,
    ) -> ExecutionResult:
        result = ExecutionResult()
        for item in plan:
            state = item.state
            if state.status is not ToolStatus.PENDING:
                continue
            if result.integrity_lost:
                self._finish(state, ToolStatus.FAILED, "not run: snapshot integrity lost")
                on_update()
                continue
            if cancel.is_set():
                self._finish(state, ToolStatus.CANCELLED, "analysis cancelled before the tool ran")
                on_update()
                continue
            remaining = deadline - self.monotonic()
            if remaining <= 0:
                self._finish(
                    state, ToolStatus.TIMED_OUT, "global timeout reached before the tool ran"
                )
                on_update()
                continue
            item.context.timeout = min(item.context.timeout, remaining)
            state.status = ToolStatus.RUNNING
            state.started_at = self.clock()
            state.version = str(item.adapter.version)[:64]
            on_update()
            await self._run_one(item, cancel, result, guard)
            on_update()
        return result

    async def _run_one(
        self,
        item: PlannedTool,
        cancel: asyncio.Event,
        result: ExecutionResult,
        guard: SnapshotGuard | None,
    ) -> None:
        state = item.state
        parsed: ParsedResult | None = None
        report = GuardReport()
        try:
            outcome = await item.adapter.run(item.context, self.runner, scrubbed_env(), cancel)
            if not (outcome.cancelled or outcome.timed_out):
                parsed = item.adapter.parse(item.context, outcome, self.max_findings_per_tool)
        except Exception as exc:  # noqa: BLE001 - one tool must never stop the pipeline
            log.warning("tool %s crashed in the engine: %s", state.id, type(exc).__name__)
            self._finish(state, ToolStatus.FAILED, f"engine error: {type(exc).__name__}")
            return
        finally:
            try:
                item.adapter.cleanup(item.context)
            except Exception:  # noqa: BLE001 - cleanup errors are logged, never fatal
                log.warning("cleanup of %s failed", state.id)
            if guard is not None:
                # The next tool must see the snapshot exactly as acquired.
                report = await self._verify(guard, state.id)
        if not report.intact:
            state.notes.append(f"sandbox:snapshot_guard={report.summary()}")
            if parsed is not None:
                state.notes.extend(parsed.notes[: 32 - len(state.notes)])
            if report.unrestorable:
                result.integrity_lost = True
                log.error(
                    "tool %s altered the snapshot beyond repair (%s): analysis stopped",
                    state.id, report.summary(),
                )  # fmt: skip
                self._finish(
                    state, ToolStatus.FAILED,
                    "the tool altered the snapshot and it could not be restored: analysis stopped",
                )  # fmt: skip
                return
            log.warning("tool %s altered the snapshot: %s", state.id, report.summary())
            self._finish(
                state, ToolStatus.FAILED, "the tool altered the snapshot: its output is discarded"
            )
            return

        status = status_from(outcome, parsed)
        reason = None
        if status is ToolStatus.TIMED_OUT:
            reason = "tool timeout reached"
        elif status is ToolStatus.CANCELLED:
            reason = "analysis cancelled while the tool was running"
        elif parsed is not None and not parsed.valid:
            reason = parsed.reason
        elif status is ToolStatus.LIMITED:
            reason = "reduced or unavailable coverage for some content"
        if outcome.orphans_killed:
            state.notes.append(f"sandbox:orphans_killed={outcome.orphans_killed}")
        if parsed is not None and parsed.valid:
            room = self.max_findings_total - len(result.findings)
            accepted = parsed.findings[: max(room, 0)]
            result.findings.extend(accepted)
            result.truncated = (
                result.truncated or parsed.truncated or len(accepted) < len(parsed.findings)
            )
            state.findings = len(accepted)
            state.coverage = parsed.coverage[:32]
            state.notes.extend(parsed.notes[: 32 - len(state.notes)])
            for key, value in list(parsed.metadata.items())[:16]:
                state.metadata[str(key)[:64]] = str(value)[:256]
        self._finish(state, status, reason)

    @staticmethod
    async def _verify(guard: SnapshotGuard, tool_id: str) -> GuardReport:
        try:
            return await asyncio.to_thread(guard.check)
        except OSError as exc:
            # The guard itself could not read the snapshot: integrity is not proven.
            log.error("snapshot guard failed after %s: %s", tool_id, type(exc).__name__)
            report = GuardReport(changes=1, unrestorable=1)
            report.note("guard_error")
            return report

    def _finish(self, state: ToolState, status: ToolStatus, reason: str | None) -> None:
        state.status = status
        state.reason = reason
        state.finished_at = self.clock()
