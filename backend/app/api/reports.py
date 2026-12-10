"""Result query and export routes (Phase 05). All are side-effect-free GETs (ADR-024): an export
is generated for the response and kept nowhere. ``Cache-Control: no-store`` and the other API
security headers are added by the request guard middleware; downloads also set it explicitly.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Final

from fastapi import APIRouter, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import JSONResponse, StreamingResponse

from app.analyses.manager import ApiError
from app.core.ratelimit import RateLimiter
from app.reporting.query import MAX_TEXT, FindingFilter
from app.reporting.service import ExportFormat, ReportService
from dsp_common.contracts import Category, FindingKind, Severity
from dsp_common.export_schemas import report_schema
from dsp_common.report import (
    MAX_PAGE,
    REPORT_SCHEMA_VERSION,
    FindingPage,
    FindingSort,
    ResultSummary,
    ToolResult,
)

TOOL_PATTERN: Final = r"^[a-z][a-z0-9-]{1,31}$"
ToolParam = Annotated[str, PathParam(pattern=TOOL_PATTERN)]


def build_report_router(reports: ReportService, limiter: RateLimiter) -> APIRouter:
    router = APIRouter()

    @router.get("/api/report-schema/v1")
    async def schema() -> JSONResponse:
        # The published JSON Schema of the export (FR-EXP-01), identical to
        # shared/schemas/report-v1.schema.json (drift-tested).
        return JSONResponse(report_schema(), media_type="application/schema+json")

    @router.get("/api/analyses/{analysis_id}/summary")
    async def summary(analysis_id: str) -> ResultSummary:
        return reports.summary(analysis_id)

    @router.get("/api/analyses/{analysis_id}/findings")
    async def findings(
        analysis_id: str,
        severity: Annotated[list[Severity], Query()] = [],  # noqa: B006 - FastAPI query list
        kind: Annotated[list[FindingKind], Query()] = [],  # noqa: B006
        category: Annotated[list[Category], Query()] = [],  # noqa: B006
        tool: Annotated[list[str], Query(max_length=32)] = [],  # noqa: B006
        suppressed: bool | None = None,
        multi_tool: bool | None = None,
        cwe: Annotated[str | None, Query(pattern=r"^CWE-[0-9]{1,6}$")] = None,
        path: Annotated[str | None, Query(min_length=1, max_length=1024)] = None,
        q: Annotated[str | None, Query(min_length=1, max_length=MAX_TEXT)] = None,
        sort: FindingSort = FindingSort.SEVERITY,
        order: Annotated[str, Query(pattern=r"^(asc|desc)$")] = "asc",
        offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 100,
    ) -> FindingPage:
        if len(tool) > 16 or not all(re.fullmatch(TOOL_PATTERN, t) for t in tool):
            raise ApiError(422, "INVALID_REQUEST")
        flt = FindingFilter(
            severity=frozenset(severity),
            kind=frozenset(kind),
            category=frozenset(category),
            tool=frozenset(tool),
            suppressed=suppressed,
            multi_tool=multi_tool,
            cwe=cwe,
            path_prefix=path,
            text=q,
        )
        return reports.findings(analysis_id, flt, sort, order == "desc", offset, limit)

    @router.get("/api/analyses/{analysis_id}/tools/{tool_id}")
    async def tool_result(analysis_id: str, tool_id: ToolParam) -> ToolResult:
        return reports.tool(analysis_id, tool_id)

    @router.get("/api/analyses/{analysis_id}/export/{fmt}")
    async def export(
        request: Request,
        analysis_id: str,
        fmt: ExportFormat,
        lang: Annotated[str, Query(pattern=r"^(en|pt-BR)$")] = "en",
    ) -> StreamingResponse:
        if not limiter.allow("exports"):
            raise ApiError(429, "RATE_LIMITED")
        # A PDF sends nothing during its layout: the probe lets a client that leaves free it.
        result = await reports.export(analysis_id, fmt, lang, disconnected=request.is_disconnected)
        headers: dict[str, Any] = {
            "Content-Disposition": f'attachment; filename="{result.filename}"',
            "Cache-Control": "no-store",
            "X-DSP-Report-Schema": REPORT_SCHEMA_VERSION,
        }
        return StreamingResponse(result.body, media_type=result.media_type, headers=headers)

    return router
