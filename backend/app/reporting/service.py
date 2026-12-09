"""Result queries and exports of retained analyses (Phase 05, FR-RES-03/04, FR-EXP-01..05).

Exports are generated on demand for one response and never stored (FR-EXP-05): the report is a
snapshot in memory, the bytes are streamed as they are produced, and the PDF is rendered by a
child process that writes to a pipe (:mod:`app.reporting.pdf`).

Exports never race with the purge. Every export holds a *lease* registered with the analysis
manager:

* a lease is granted only for a terminal analysis that is not being purged (``PURGING``: 410);
* the purge cancels every lease of the analysis *before* it drops the results; a cancelled
  export sends no further byte (the stream is aborted, so the client sees an incomplete
  transfer, never a truncated file presented as complete) and its PDF child is killed;
* the retention window is not extended by an export in progress: expiry purges as usual.

A PDF sends no byte until its layout is done, so the route also passes a ``disconnected`` probe:
a client that leaves during the layout gets its child killed at once instead of holding the
single PDF slot until the render or the timeout ends.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Final, Literal

from app.analyses.manager import Analysis, AnalysisManager, ApiError, ExportLease
from app.core.clock import Clock
from app.reporting.build import build_report, summarize
from app.reporting.html import render as render_html
from app.reporting.html import render_text
from app.reporting.pdf import PdfError, PdfJob
from app.reporting.query import FindingFilter, select
from dsp_common.contracts import Finding
from dsp_common.findings import https_links
from dsp_common.report import (
    REPORT_LANGUAGES,
    FindingPage,
    FindingSort,
    Report,
    ResultSummary,
    ToolResult,
)

ExportFormat = Literal["json", "html", "pdf"]
Disconnected = Callable[[], Awaitable[bool]]
CHUNK: Final = 64 * 1024
DISCONNECT_POLL_SECONDS: Final = 0.5
MAX_EXPORTS: Final = 4
MAX_PDF: Final = 1
MEDIA_TYPES: Final[dict[str, str]] = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}


class ExportCancelledError(Exception):
    """The analysis was discarded or expired while its export was streaming."""


@dataclass(frozen=True, slots=True)
class Export:
    media_type: str
    filename: str
    body: AsyncIterator[bytes]


class ReportService:
    def __init__(self, manager: AnalysisManager, clock: Clock) -> None:
        self.manager = manager
        self.clock = clock
        self.active = 0
        self.active_pdf = 0
        self._open: set[ExportLease] = set()

    # ------------------------------------------------------------------ queries
    def _terminal(self, analysis_id: str) -> Analysis:
        a = self.manager.get(analysis_id)
        self.manager.require_terminal(a)
        return a

    def summary(self, analysis_id: str) -> ResultSummary:
        a = self._terminal(analysis_id)
        results = self.manager.results(analysis_id)
        report = build_report(a, results, self.clock.now())
        live = results.sonarqube.project_url if results.sonarqube else None
        left = max(int((a.retention_expires_at or 0) - self.clock.now()), 0)
        return ResultSummary(
            analysis=report.analysis,
            notice=report.notice,
            limitations=report.limitations,
            tools=report.tools,
            coverage=report.coverage,
            inventory=report.inventory,
            source=report.source,
            vulnerability_db=report.vulnerability_db,
            sonarqube_url=live,
            sonarqube=report.sonarqube,
            summary=report.summary,
            truncated=report.truncated,
            retention_seconds_left=left,
        )

    def findings(
        self,
        analysis_id: str,
        flt: FindingFilter,
        sort: FindingSort,
        descending: bool,
        offset: int,
        limit: int,
    ) -> FindingPage:
        a = self._terminal(analysis_id)
        chosen = select(a.findings, flt, sort, descending)
        return FindingPage(
            total=len(chosen),
            offset=offset,
            limit=limit,
            sort=sort,
            descending=descending,
            summary=summarize(chosen),
            # Same reference rule as the exports (ST-XSS-04): only https links reach a client.
            items=[
                f.model_copy(update={"references": https_links(f.references)})
                for f in chosen[offset : offset + limit]
            ],
        )

    def tool(self, analysis_id: str, tool_id: str) -> ToolResult:
        a = self._terminal(analysis_id)
        results = self.manager.results(analysis_id)
        tool = next((t for t in results.tools if t.id == tool_id), None)
        if tool is None:
            raise ApiError(404, "TOOL_NOT_FOUND")
        own: list[Finding] = [f for f in a.findings if any(s.tool == tool_id for s in f.sources)]
        return ToolResult(
            analysis_id=a.id,
            analysis_state=a.state,
            tool=tool,
            coverage=[r for r in results.coverage if r.tool == tool_id],
            summary=summarize(own),
        )

    # ------------------------------------------------------------------ exports
    def snapshot(self, analysis_id: str) -> tuple[ExportLease, Report]:
        """Lease first (refused while ``PURGING``), then the report built from memory."""
        lease = self.manager.open_export(analysis_id)
        try:
            a = self.manager.get(analysis_id)
            report = build_report(a, self.manager.results(analysis_id), self.clock.now())
        except BaseException:
            self.manager.close_export(lease)
            raise
        return lease, report

    async def export(
        self,
        analysis_id: str,
        fmt: ExportFormat,
        language: str,
        *,
        disconnected: Disconnected | None = None,
    ) -> Export:
        if language not in REPORT_LANGUAGES:
            raise ApiError(400, "UNSUPPORTED_LANGUAGE")
        if self.active >= MAX_EXPORTS:
            raise ApiError(429, "EXPORT_BUSY")
        if fmt == "pdf" and self.active_pdf >= MAX_PDF:
            raise ApiError(429, "EXPORT_BUSY")
        lease, report = self.snapshot(analysis_id)
        self._open.add(lease)
        self.active += 1
        pdf = fmt == "pdf"
        self.active_pdf += int(pdf)
        try:
            chunks = await self._produce(lease, report, fmt, language, disconnected)
        except BaseException:
            self._release(lease, pdf)
            raise
        del report  # the stream holds what it still needs; nothing else keeps the snapshot
        suffix = "" if fmt == "json" else f"-{language}"
        return Export(
            media_type=MEDIA_TYPES[fmt],
            filename=f"dsp-report-{analysis_id[:12]}{suffix}.{fmt}",
            body=self._guarded(lease, chunks, pdf),
        )

    async def _produce(
        self,
        lease: ExportLease,
        report: Report,
        fmt: ExportFormat,
        language: str,
        disconnected: Disconnected | None,
    ) -> AsyncIterator[bytes]:
        if fmt == "json":
            text = await asyncio.to_thread(report.model_dump_json, indent=2)
            return _from_sync(_slices(text.encode("utf-8")))
        if fmt == "html":
            return _from_sync(piece.encode("utf-8") for piece in render_html(report, language))
        html = await asyncio.to_thread(render_text, report, language, print_mode=True)
        if lease.cancelled:
            raise ApiError(410, "ANALYSIS_DISCARDED")
        try:
            # The lease can kill the child from the moment it exists, before any input is sent:
            # a purge during the start kills it at once (add_cancel runs kill at once if the
            # purge already came).
            job = await PdfJob.start(
                html.encode("utf-8"), on_spawn=lambda child: lease.add_cancel(child.kill)
            )
        except PdfError as exc:
            if lease.cancelled:
                raise ApiError(410, "ANALYSIS_DISCARDED") from exc
            raise ApiError(500, exc.code) from exc
        del html
        if lease.cancelled:  # the purge came after the input was sent: the child is killed
            await job.wait()
            raise ApiError(410, "ANALYSIS_DISCARDED")
        try:
            first = await _first_chunk(job, disconnected)
        except PdfError as exc:
            if lease.cancelled:
                raise ApiError(410, "ANALYSIS_DISCARDED") from exc
            status = 500 if exc.code == "EXPORT_FAILED" else 503
            raise ApiError(status, exc.code) from exc
        return _pdf_stream(job, first)

    async def _guarded(
        self, lease: ExportLease, chunks: AsyncIterator[bytes], pdf: bool
    ) -> AsyncIterator[bytes]:
        try:
            async for chunk in chunks:
                if lease.cancelled:
                    raise ExportCancelledError
                yield chunk
                await asyncio.sleep(0)  # let a purge run between chunks
            if lease.cancelled:
                raise ExportCancelledError
        finally:
            lease.cancel()  # kills a PDF child that is still running (client gone)
            self._release(lease, pdf)

    def _release(self, lease: ExportLease, pdf: bool) -> None:
        self.manager.close_export(lease)
        if lease in self._open:
            self._open.discard(lease)
            self.active -= 1
            self.active_pdf -= int(pdf)


def _slices(data: bytes) -> Iterator[bytes]:
    for start in range(0, len(data), CHUNK):
        yield data[start : start + CHUNK]


async def _from_sync(items: Iterator[bytes]) -> AsyncIterator[bytes]:
    for item in items:
        yield item


async def _first_chunk(job: PdfJob, disconnected: Disconnected | None) -> bytes:
    """The PDF's first bytes, while watching for a client that goes away during the layout."""
    task = asyncio.ensure_future(job.first_chunk())
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=DISCONNECT_POLL_SECONDS)
            if done:
                return task.result()
            if disconnected is not None and await disconnected():
                job.kill()  # first_chunk() then ends with EXPORT_CANCELLED and reaps the child
    finally:
        if not task.done():  # this coroutine was cancelled: the child must not outlive it
            job.kill()
            task.cancel()


async def _pdf_stream(job: PdfJob, first: bytes) -> AsyncIterator[bytes]:
    try:
        yield first
        async for chunk in job.rest():
            yield chunk
    except PdfError as exc:
        raise ExportCancelledError from exc
    finally:
        job.kill()
