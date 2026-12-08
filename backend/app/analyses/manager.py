"""Analysis lifecycle (ARCHITECTURE sections 5.1-5.5, ADR-021, ADR-023).

``QUEUED`` -> ``ACQUIRING`` -> ``SCANNING`` -> ``FINALIZING`` -> terminal
(``COMPLETED``/``PARTIAL``/``FAILED``/``CANCELLED``) -> retained 60 min -> purged.

* Single slot: one active analysis; a retained one does not block a new one (FR-ANL-01).
* The egress window (if any) is closed, with every tunnel terminated, before the scanner is told
  to scan; ``SCANNING`` is entered only when the gateway reports zero tunnels (ST-NET-10).
* Everything lives in memory (ADR-002). Purge is idempotent and retried; the startup
  reconciliation wipes whatever a previous run left in the scanner (FR-RET-05).
* Discard and expiry drop the results at once, then clean the SonarQube artefacts and the
  scanner's copy. The analysis is reported as completely discarded only when both are
  confirmed; until then it stays in ``discarded`` (410 ``ANALYSIS_DISCARDED`` with the cleanup
  state, never its data) and the cleanup is retried (Phase 02 review, 3.1).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Final, Protocol

from app.analyses.classification import LIMITATION_NOTICE, classify
from app.core.clock import Clock
from app.core.config import Settings
from app.egress.gateway import EgressGateway, GatewayStateError
from app.egress.policy import PolicyError, check_git_host
from app.internal.http import InternalHttpError
from app.internal.scanner import ScannerClient, ScannerError
from dsp_common.contracts import (
    ACTIVE_STATES,
    NO_EGRESS_STATES,
    TERMINAL_STATES,
    AdapterInfo,
    AnalysisResults,
    AnalysisState,
    AnalysisView,
    CreateAnalysisRequest,
    EgressGrant,
    Finding,
    JobPhase,
    JobRequest,
    JobStatus,
    ToolSelection,
    ToolState,
    ToolStatus,
)

log = logging.getLogger("dsp.backend.analyses")

UPLOAD_TTL_SECONDS: Final = 900
ENDED_JOB_PHASES: Final = frozenset({JobPhase.DONE, JobPhase.CANCELLED, JobPhase.FAILED})
SCANNER_PURGE_FAILED_AFTER: Final = 8
MAX_SSE_SUBSCRIBERS: Final = 8
SSE_HEARTBEAT_SECONDS: Final = 15.0
MAX_TIMELINE: Final = 64
POLL_GRACE_SECONDS: Final = 120


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail


class ScannerRestartedError(Exception):
    pass


@dataclass(slots=True)
class Analysis:
    id: str
    request: CreateAnalysisRequest
    selections: list[ToolSelection]
    tools: list[ToolState]
    created_at: float
    updated_at: float
    state: AnalysisState = AnalysisState.QUEUED
    error_code: str | None = None
    terminal_at: float | None = None
    retention_expires_at: float | None = None
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False
    timeline: list[str] = field(default_factory=list)
    version: int = 0
    cancel_requested: bool = False
    purging: bool = False
    scanner_instance: str | None = None
    # Scanner acquisition notes already copied to the timeline (kept across polls: the notes
    # list of a job only grows, and both the acquisition and the scan phase poll it).
    notes_seen: int = 0
    # Set (synchronously) when acquisition ends: from then on the gateway refuses every CONNECT
    # for this analysis, before and while the window is being closed (ADR-021 condition 4).
    egress_sealed: bool = False
    task: asyncio.Task[None] | None = None


class SonarCleaner(Protocol):
    """The SonarQube side of discard/expiry (implemented by :class:`app.sonar.gate.SonarGate`)."""

    async def cleanup_analysis(self, analysis_id: str) -> bool: ...

    def is_pending(self, analysis_id: str) -> bool: ...

    def has_failed(self, analysis_id: str) -> bool: ...

    async def create_probe(self, analysis_id: str) -> None: ...


@dataclass(slots=True)
class Discarded:
    reason: str
    since: float
    failure_logged: bool = False


@dataclass(frozen=True, slots=True)
class CleanupOutcome:
    complete: bool
    pending: tuple[str, ...] = ()
    failed: bool = False

    @property
    def label(self) -> str:
        return "COMPLETE" if self.complete else ("FAILED" if self.failed else "PENDING")


class AnalysisManager:
    def __init__(
        self,
        settings: Settings,
        scanner: ScannerClient,
        gateway: EgressGateway | None,
        clock: Clock,
        sonar: SonarCleaner | None = None,
    ) -> None:
        self.settings = settings
        self.scanner = scanner
        self.gateway = gateway
        self.clock = clock
        self.sonar = sonar
        self.analyses: dict[str, Analysis] = {}
        self.adapters: list[AdapterInfo] = []
        self.ready = False
        self.uploads: dict[str, float] = {}
        # Scanner purges not confirmed yet, with their attempt count.
        self.pending_scanner_purges: dict[str, int] = {}
        # Discarded/expired analyses whose cleanup is not confirmed yet (no data kept).
        self.discarded: dict[str, Discarded] = {}
        self.subscribers = 0
        self._changed = asyncio.Condition()
        self._create_lock = asyncio.Lock()

    # ------------------------------------------------------------------ queries
    def active(self) -> Analysis | None:
        return next((a for a in self.analyses.values() if a.state in ACTIVE_STATES), None)

    def blocks_egress(self) -> bool:
        """Gateway hook (ADR-021 condition 4)."""
        return any(
            a.state in NO_EGRESS_STATES or (a.egress_sealed and a.state in ACTIVE_STATES)
            for a in self.analyses.values()
        )

    def live_ids(self) -> set[str]:
        """Analyses whose SonarQube artefacts must survive a sweep."""
        return {a.id for a in self.analyses.values() if not a.purging}

    def get(self, analysis_id: str) -> Analysis:
        analysis = self.analyses.get(analysis_id)
        if analysis is None or analysis.purging:
            if analysis_id in self.discarded:
                outcome = self.cleanup_outcome(analysis_id)
                raise ApiError(
                    410, "ANALYSIS_DISCARDED",
                    f"cleanup {outcome.label}: {','.join(outcome.pending) or '-'}",
                )  # fmt: skip
            raise ApiError(404, "ANALYSIS_NOT_FOUND")
        return analysis

    def cleanup_outcome(self, analysis_id: str) -> CleanupOutcome:
        pending: list[str] = []
        failed = False
        if self.sonar is not None and self.sonar.is_pending(analysis_id):
            pending.append("sonarqube")
            failed = self.sonar.has_failed(analysis_id)
        attempts = self.pending_scanner_purges.get(analysis_id)
        if attempts is not None:
            pending.append("scanner")
            failed = failed or attempts >= SCANNER_PURGE_FAILED_AFTER
        return CleanupOutcome(complete=not pending, pending=tuple(pending), failed=failed)

    def cleanup_summary(self) -> dict[str, int]:
        outcomes = [self.cleanup_outcome(i) for i in self.discarded]
        return {
            "pending": sum(1 for o in outcomes if not o.complete),
            "failed": sum(1 for o in outcomes if o.failed),
        }

    def view(self, a: Analysis) -> AnalysisView:
        left = None
        if a.retention_expires_at is not None:
            left = max(int(a.retention_expires_at - self.clock.now()), 0)
        return AnalysisView(
            id=a.id,
            state=a.state,
            error_code=a.error_code,
            created_at=a.created_at,
            updated_at=a.updated_at,
            terminal_at=a.terminal_at,
            retention_expires_at=a.retention_expires_at,
            retention_seconds_left=left,
            tools=[t.model_copy() for t in a.tools],
            findings=len(a.findings),
            timeline=list(a.timeline),
            version=a.version,
        )

    def results(self, analysis_id: str) -> AnalysisResults:
        a = self.get(analysis_id)
        if a.state not in TERMINAL_STATES:
            raise ApiError(409, "ANALYSIS_NOT_FINISHED")
        return AnalysisResults(
            id=a.id,
            state=a.state,
            tools=[t.model_copy() for t in a.tools],
            findings=list(a.findings),
            truncated=a.truncated,
            notice=LIMITATION_NOTICE,
        )

    # ------------------------------------------------------------------ change feed
    async def _notify(self, a: Analysis) -> None:
        a.version += 1
        a.updated_at = self.clock.now()
        async with self._changed:
            self._changed.notify_all()

    async def _set_state(self, a: Analysis, state: AnalysisState, note: str | None = None) -> None:
        a.state = state
        self._timeline(a, f"{state.value}" + (f" ({note})" if note else ""))
        log.info("analysis %s -> %s", a.id, state.value)
        await self._notify(a)

    def _timeline(self, a: Analysis, entry: str) -> None:
        if len(a.timeline) < MAX_TIMELINE:
            a.timeline.append(f"{self.clock.now():.3f} {entry[:200]}")

    async def events(self, analysis_id: str) -> AsyncIterator[str]:
        """SSE: one ``analysis`` event per change, heartbeats, ``removed`` at purge."""
        a = self.get(analysis_id)
        if self.subscribers >= MAX_SSE_SUBSCRIBERS:
            raise ApiError(429, "TOO_MANY_STREAMS")
        self.subscribers += 1
        try:
            seen = -1
            while True:
                current = self.analyses.get(analysis_id)
                if current is None or current.purging:
                    yield "event: removed\ndata: {}\n\n"
                    return
                a = current
                if a.version != seen:
                    seen = a.version
                    yield f"event: analysis\ndata: {self.view(a).model_dump_json()}\n\n"
                    continue
                async with self._changed:
                    try:
                        await asyncio.wait_for(self._changed.wait(), SSE_HEARTBEAT_SECONDS)
                    except TimeoutError:
                        yield ": keep-alive\n\n"
        finally:
            self.subscribers -= 1

    # ------------------------------------------------------------------ uploads
    def register_upload(self, upload_id: str) -> None:
        self.expire_uploads()
        self.uploads[upload_id] = self.clock.now() + UPLOAD_TTL_SECONDS

    def expire_uploads(self) -> list[str]:
        now = self.clock.now()
        stale = [k for k, exp in self.uploads.items() if exp <= now]
        for key in stale:
            del self.uploads[key]
        return stale

    # ------------------------------------------------------------------ create
    def _selections(self, req: CreateAnalysisRequest) -> list[ToolSelection]:
        known = {a.id for a in self.adapters}
        if req.tools is None:
            return [ToolSelection(id=a.id) for a in self.adapters]
        requested = {t.id: t for t in req.tools}
        if len(requested) != len(req.tools):
            raise ApiError(400, "DUPLICATE_TOOL")
        unknown = set(requested) - known
        if unknown:
            raise ApiError(400, "UNKNOWN_TOOL", ",".join(sorted(unknown))[:200])
        if any(t.scenario is not None for t in req.tools) and not self.settings.test_mode:
            raise ApiError(400, "TEST_MODE_ONLY")
        return [requested.get(a.id, ToolSelection(id=a.id, selected=False)) for a in self.adapters]

    async def create(self, req: CreateAnalysisRequest) -> Analysis:
        async with self._create_lock:
            if not self.ready:
                raise ApiError(503, "NOT_READY")
            if self.active() is not None:
                raise ApiError(409, "ANALYSIS_ACTIVE")
            if req.source.kind == "synthetic" and not self.settings.test_mode:
                raise ApiError(400, "SOURCE_NOT_AVAILABLE")
            if req.sonar_probe and (not self.settings.test_mode or self.sonar is None):
                raise ApiError(400, "TEST_MODE_ONLY")
            if req.egress_probe_host is not None:
                if not self.settings.test_mode or self.gateway is None:
                    raise ApiError(400, "TEST_MODE_ONLY")
                try:
                    check_git_host(req.egress_probe_host, self.settings.egress_git_hosts)
                except PolicyError as exc:
                    # ST-NET-09: refused before any window opens.
                    raise ApiError(400, exc.code) from exc
            selections = self._selections(req)
            if not any(s.selected for s in selections):
                raise ApiError(400, "NO_TOOL_SELECTED")
            if req.source.kind == "upload":
                self.expire_uploads()
                if req.source.upload_id is None or req.source.upload_id not in self.uploads:
                    raise ApiError(400, "UPLOAD_NOT_FOUND")
                del self.uploads[req.source.upload_id]
            now = self.clock.now()
            analysis = Analysis(
                id=secrets.token_hex(16),
                request=req,
                selections=selections,
                tools=[
                    ToolState(
                        id=s.id,
                        display_name=self._display(s.id),
                        status=ToolStatus.PENDING if s.selected else ToolStatus.NOT_SELECTED,
                    )
                    for s in selections
                ],
                created_at=now,
                updated_at=now,
            )
            self.analyses[analysis.id] = analysis
            self._timeline(analysis, "QUEUED")
            analysis.task = asyncio.create_task(self._run(analysis))
            log.info("analysis %s accepted", analysis.id)
            return analysis

    def _display(self, tool_id: str) -> str:
        return next((a.display_name for a in self.adapters if a.id == tool_id), tool_id)

    # ------------------------------------------------------------------ orchestration
    async def _run(self, a: Analysis) -> None:
        acquisition_failed = False
        finalize_failed = False
        try:
            await self._set_state(a, AnalysisState.ACQUIRING)
            grant = await self._open_egress(a)
            if a.cancel_requested:
                return
            job = JobRequest(
                job_id=a.id,
                source=a.request.source,
                tools=a.selections,
                global_timeout_seconds=a.request.global_timeout_seconds or 3600,
                egress=grant,
            )
            status = await self.scanner.create_job(job)
            a.scanner_instance = status.instance_id
            if a.cancel_requested:
                await self._cancel_in_scanner(a)
            status = await self._poll(
                a, {JobPhase.ACQUIRED, JobPhase.FAILED, JobPhase.CANCELLED}, 900
            )
            # RR-1 / ST-NET-10: no new tunnel from here on, then the window closes with every
            # tunnel confirmed terminated (sockets closed, tasks ended) before any tool runs.
            a.egress_sealed = True
            await self._close_egress(a, "acquisition finished")
            if status.phase is JobPhase.FAILED:
                acquisition_failed = True
                a.error_code = status.error_code or "ACQUISITION_FAILED"
                self._merge_tools(a, status.tools)
                return
            if status.phase is JobPhase.CANCELLED or a.cancel_requested:
                self._merge_tools(a, status.tools)
                return
            if self.gateway is not None and not self.gateway.quiescent():
                # Fail closed: a window or an unconfirmed tunnel remains (it never happens when
                # close_window returned normally; checked again right before SCANNING).
                acquisition_failed = True
                a.error_code = "EGRESS_NOT_CLOSED"
                log.error("analysis %s: egress not quiescent before SCANNING", a.id)
                return
            await self._set_state(a, AnalysisState.SCANNING)
            await self.scanner.scan(a.id)
            limit = (a.request.global_timeout_seconds or 3600) + POLL_GRACE_SECONDS
            status = await self._poll(
                a, {JobPhase.DONE, JobPhase.CANCELLED, JobPhase.FAILED}, limit
            )
            if status.phase is JobPhase.FAILED:
                finalize_failed = True
                a.error_code = status.error_code or "ENGINE_ERROR"
            await self._set_state(a, AnalysisState.FINALIZING)
            results = await self.scanner.results(a.id)
            self._merge_tools(a, results.tools)
            a.findings = list(results.findings)
            a.truncated = results.truncated
            await self._sonar_probe(a)
        except asyncio.CancelledError:
            raise
        except ScannerRestartedError:
            a.error_code = "SCANNER_RESTARTED"
            acquisition_failed = a.state is AnalysisState.ACQUIRING
            finalize_failed = not acquisition_failed
        except (ScannerError, InternalHttpError, TimeoutError) as exc:
            code = exc.code if isinstance(exc, ScannerError) else "SCANNER_UNAVAILABLE"
            a.error_code = a.error_code or code
            acquisition_failed = a.state in (AnalysisState.QUEUED, AnalysisState.ACQUIRING)
            finalize_failed = not acquisition_failed
        except GatewayStateError as exc:
            a.error_code = exc.code
            acquisition_failed = True
        except Exception:
            log.exception("analysis %s failed in the orchestrator", a.id)
            a.error_code = a.error_code or "INTERNAL_ERROR"
            finalize_failed = True
        finally:
            await self._finish(a, acquisition_failed, finalize_failed)

    async def _sonar_probe(self, a: Analysis) -> None:
        """Test mode only: create the artefacts Phase 03 will create, to test their cleanup."""
        if not (a.request.sonar_probe and self.settings.test_mode and self.sonar is not None):
            return
        try:
            await self.sonar.create_probe(a.id)
            self._timeline(a, "sonarqube probe project created")
        except Exception as exc:  # noqa: BLE001 - reported in the timeline, never fatal
            self._timeline(a, f"sonarqube probe project failed ({type(exc).__name__})")

    async def _open_egress(self, a: Analysis) -> EgressGrant | None:
        host = a.request.egress_probe_host
        if host is None or self.gateway is None:
            return None
        window = await self.gateway.open_window("acquisition", host, 600)
        self._timeline(a, f"egress window opened for {host}")
        return EgressGrant(
            target_host=host, token=window.token, linger=a.request.egress_probe_linger
        )

    async def _close_egress(self, a: Analysis, reason: str) -> None:
        """Close the window (if any) and confirm every tunnel closed, even without a window.

        Raises ``GatewayStateError("EGRESS_CLOSE_UNCONFIRMED")`` when the gateway cannot confirm.
        """
        if self.gateway is None or self.gateway.quiescent():
            return
        terminated = await self.gateway.close_window(reason)
        self._timeline(
            a, f"egress window closed ({reason}); tunnels terminated={terminated}; "
            f"open={self.gateway.open_tunnels}",
        )  # fmt: skip

    async def _poll(self, a: Analysis, phases: set[JobPhase], limit: float) -> JobStatus:
        deadline = self.clock.monotonic() + limit
        while True:
            try:
                status = await self.scanner.status(a.id)
            except ScannerError as exc:
                if exc.status == 404:
                    raise ScannerRestartedError from exc
                raise
            if a.scanner_instance is not None and status.instance_id != a.scanner_instance:
                raise ScannerRestartedError
            for note in status.acquisition_notes[a.notes_seen :]:
                self._timeline(a, note)
            a.notes_seen = max(a.notes_seen, len(status.acquisition_notes))
            if self._merge_tools(a, status.tools):
                await self._notify(a)
            if status.phase in phases:
                if status.phase in ENDED_JOB_PHASES and not status.workspace_wiped:
                    self._timeline(a, "scanner workspace wipe NOT confirmed (purge retried)")
                return status
            if self.clock.monotonic() > deadline:
                await self._cancel_in_scanner(a)
                raise TimeoutError
            await asyncio.sleep(self.settings.status_poll_seconds)

    def _merge_tools(self, a: Analysis, tools: list[ToolState]) -> bool:
        if not tools:
            return False
        before = [t.model_dump() for t in a.tools]
        by_id = {t.id: t for t in tools}
        a.tools = [by_id.get(t.id, t).model_copy() for t in a.tools]
        return before != [t.model_dump() for t in a.tools]

    async def _cancel_in_scanner(self, a: Analysis) -> None:
        with contextlib.suppress(ScannerError, InternalHttpError):
            await self.scanner.cancel(a.id)

    async def _finish(self, a: Analysis, acquisition_failed: bool, finalize_failed: bool) -> None:
        a.egress_sealed = True
        try:
            await self._close_egress(a, "analysis ended")
        except GatewayStateError as exc:
            # Never silent: the analysis cannot be trusted and the gateway stays fail closed.
            log.error("analysis %s: %s at the end of the analysis", a.id, exc.code)
            a.error_code = a.error_code or exc.code
            acquisition_failed = acquisition_failed or a.state is AnalysisState.ACQUIRING
            finalize_failed = finalize_failed or not acquisition_failed
        cancelled = a.cancel_requested
        for tool in a.tools:
            if tool.status in (ToolStatus.PENDING, ToolStatus.RUNNING):
                tool.status = ToolStatus.CANCELLED if cancelled else ToolStatus.FAILED
                tool.reason = tool.reason or (
                    "analysis cancelled" if cancelled else "not completed: analysis failed"
                )
        final = classify(
            (t.status for t in a.tools),
            user_cancelled=cancelled,
            acquisition_failed=acquisition_failed,
            finalize_failed=finalize_failed,
        )
        if final is AnalysisState.FAILED and a.error_code is None:
            a.error_code = "NO_VALID_RESULTS"
        now = self.clock.now()
        a.terminal_at = now
        a.retention_expires_at = now + self.settings.retention_seconds
        await self._set_state(a, final)
        # The normalized results now live in the backend: free the scanner's copy at once.
        await self._purge_scanner(a.id)

    async def _purge_scanner(self, job_id: str) -> bool:
        """Ask the scanner to drop the job; 204 means its workspace is confirmed wiped."""
        try:
            await self.scanner.purge(job_id)
        except (ScannerError, InternalHttpError) as exc:
            attempts = self.pending_scanner_purges.get(job_id, 0) + 1
            self.pending_scanner_purges[job_id] = attempts
            code = exc.code if isinstance(exc, ScannerError) else "SCANNER_UNAVAILABLE"
            if attempts == SCANNER_PURGE_FAILED_AFTER:
                log.error("scanner purge of %s FAILED %d times (%s)", job_id, attempts, code)
            else:
                log.warning("scanner purge of %s not confirmed (%s); retried", job_id, code)
            return False
        self.pending_scanner_purges.pop(job_id, None)
        return True

    # ------------------------------------------------------------------ user actions
    async def cancel(self, analysis_id: str) -> Analysis:
        a = self.get(analysis_id)
        if a.state in TERMINAL_STATES or a.cancel_requested:
            return a
        a.cancel_requested = True
        a.egress_sealed = True
        self._timeline(a, "cancel requested")
        try:
            await self._close_egress(a, "cancelled")
        except GatewayStateError as exc:
            log.error("analysis %s: %s while cancelling", a.id, exc.code)
            a.error_code = a.error_code or exc.code
        await self._cancel_in_scanner(a)
        await self._notify(a)
        return a

    async def discard(self, analysis_id: str) -> CleanupOutcome:
        a = self.get(analysis_id)
        if a.state not in TERMINAL_STATES:
            raise ApiError(409, "ANALYSIS_ACTIVE", "cancel the analysis before discarding it")
        outcome = await self.purge(a.id, "discarded")
        assert outcome is not None
        return outcome

    async def purge(self, analysis_id: str, reason: str) -> CleanupOutcome | None:
        """Ordered purge (ARCHITECTURE section 5.5): data first, then confirmed cleanup.

        Returns ``None`` if the analysis is unknown (idempotent), otherwise whether the
        SonarQube artefacts and the scanner copy are confirmed removed.
        """
        a = self.analyses.get(analysis_id)
        if a is None:
            return None
        a.purging = True
        # Results leave memory first: nothing of the analysis is served from now on.
        a.findings = []
        self.discarded[a.id] = Discarded(reason=reason, since=self.clock.now())
        del self.analyses[a.id]
        async with self._changed:
            self._changed.notify_all()
        if self.sonar is not None:
            try:
                await self.sonar.cleanup_analysis(a.id)
            except Exception:  # registered in the gate before the attempt, retried there
                log.exception("sonarqube cleanup of %s raised; retried by the gate", a.id)
        await self._purge_scanner(a.id)
        return self._settle_discard(a.id)

    def _settle_discard(self, analysis_id: str) -> CleanupOutcome:
        outcome = self.cleanup_outcome(analysis_id)
        record = self.discarded.get(analysis_id)
        if outcome.complete:
            if record is not None:
                del self.discarded[analysis_id]
                log.info("analysis %s purged (%s): cleanup confirmed", analysis_id, record.reason)
        elif record is not None and outcome.failed and not record.failure_logged:
            record.failure_logged = True
            log.error(
                "analysis %s (%s): cleanup FAILED for %s; retried in the background",
                analysis_id, record.reason, ",".join(outcome.pending),
            )  # fmt: skip
        elif record is not None:
            log.warning(
                "analysis %s (%s): cleanup pending for %s",
                analysis_id, record.reason, ",".join(outcome.pending),
            )  # fmt: skip
        return outcome

    # ------------------------------------------------------------------ background
    async def expire_due(self) -> list[str]:
        """Purge every retained analysis whose 60-minute window has elapsed (FR-RET-01)."""
        now = self.clock.now()
        due = [
            a.id
            for a in self.analyses.values()
            if a.retention_expires_at is not None and now >= a.retention_expires_at
        ]
        for analysis_id in due:
            await self.purge(analysis_id, "expired")
        for job_id in list(self.pending_scanner_purges):
            await self._purge_scanner(job_id)
        for analysis_id in list(self.discarded):
            self._settle_discard(analysis_id)
        self.expire_uploads()
        return due

    async def maintenance_loop(self, interval: float = 5.0) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await self.expire_due()
            except Exception:  # noqa: BLE001 - the loop must survive
                log.warning("retention pass failed")

    async def reconcile(self, max_backoff: float = 10.0) -> None:
        """Startup reconciliation: nothing from a previous run survives (FR-RET-05)."""
        delay = 0.5
        while True:
            try:
                purged = await self.scanner.purge_all()
                self.adapters = await self.scanner.adapters()
                self.ready = True
                log.info(
                    "startup reconciliation done: %d scanner job(s) purged, %d adapter(s)",
                    purged, len(self.adapters),
                )  # fmt: skip
                return
            except (ScannerError, InternalHttpError, ValueError):
                log.info("scanner not reachable yet; retrying reconciliation in %.1fs", delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, max_backoff)

    async def shutdown(self) -> None:
        for a in list(self.analyses.values()):
            if a.task is not None and not a.task.done():
                a.task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await a.task
