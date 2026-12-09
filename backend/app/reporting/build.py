"""Assemble the report of one analysis (Phase 05, FR-EXP-04, FR-COV-02/03, FR-RES-06/07).

The report is a snapshot of the in-memory results, built on demand for one response and never
stored. Everything is copied from the same :class:`AnalysisResults` the API serves, so the
JSON, HTML and PDF exports and the result API agree.

What a report never contains (FR-EXP-04, FR-RES-06):

* a credential: the source descriptor comes from the stored request, which never holds one
  (the Git URL was validated without user information, query or fragment, ADR-033), and only
  the descriptor's own fields are copied;
* a SonarQube link: the project is deleted with the analysis (ADR-007), so exports drop the
  links of the findings and the project;
* unmasked tool text: titles, descriptions, tool reasons and notes pass through the same masker
  the adapters use (idempotent), and references keep only ``https:`` links.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

from app.analyses.manager import Analysis
from dsp_common.contracts import (
    CONTRACT_VERSION,
    AnalysisResults,
    AnalysisState,
    CoverageEntry,
    CoverageRow,
    Finding,
    FindingKind,
    SourceSpec,
    ToolState,
)
from dsp_common.findings import https_links
from dsp_common.masking import scrub
from dsp_common.report import (
    SEVERITY_ORDER,
    Report,
    ReportAnalysis,
    ReportGenerator,
    ReportSonar,
    ReportSource,
    ReportSummary,
    SeverityCounts,
)

PLATFORM_VERSION: Final = "0.5.0"
_SOURCE_FIELDS: Final[dict[str, tuple[str, ...]]] = {
    "synthetic": (),
    "upload": (),
    "git": ("url", "ref", "history"),
    "github": ("owner", "repo", "ref", "history"),
    "azure-devops": ("organization", "project", "repository", "ref", "history"),
    "local": ("alias", "path"),
}


def timestamp(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, tz=UTC)


def source_descriptor(spec: SourceSpec) -> ReportSource:
    """Only the fields that describe the source of its kind; never ``credential``."""
    values: dict[str, object] = {"kind": spec.kind}
    for name in _SOURCE_FIELDS[spec.kind]:
        values[name] = getattr(spec, name)
    if spec.kind == "local" and not spec.path:
        values["path"] = None
    return ReportSource.model_validate(values)


def summarize(findings: list[Finding]) -> ReportSummary:
    severity: dict[str, int] = {}
    kinds: dict[FindingKind, int] = {}
    categories: dict[str, int] = {}
    tools: dict[str, int] = {}
    suppressed = multi = 0
    for f in findings:
        severity[f.severity.value] = severity.get(f.severity.value, 0) + 1
        kinds[f.kind] = kinds.get(f.kind, 0) + 1
        categories[f.category.value] = categories.get(f.category.value, 0) + 1
        names = {s.tool for s in f.sources}
        for name in names:
            tools[name] = tools.get(name, 0) + 1
        suppressed += int(f.suppressed_in_source)
        multi += int(len(names) > 1)
    return ReportSummary.model_validate(
        {
            "total": len(findings),
            "by_severity": SeverityCounts.model_validate(severity),
            "by_kind": dict(sorted(kinds.items())),
            "by_category": dict(sorted(categories.items())),
            "by_tool": dict(sorted(tools.items())),
            "suppressed_in_source": suppressed,
            "multi_tool": multi,
        }
    )


def export_finding(f: Finding) -> Finding:
    """A finding as exported: no SonarQube link, masked text, ``https:`` references only."""
    return f.model_copy(
        update={
            "sources": [s.model_copy(update={"url": None}) for s in f.sources],
            "title": scrub(f.title, 512) or f.sources[0].tool_rule_id,
            "description": scrub(f.description, 4096),
            "references": https_links(f.references),
        }
    )


def export_tool(t: ToolState) -> ToolState:
    return t.model_copy(
        update={
            "reason": scrub(t.reason, 500) if t.reason else t.reason,
            "notes": [scrub(n, 500) for n in t.notes],
            "coverage": [_scrub_reason(c) for c in t.coverage],
            "metadata": dict(t.metadata),
        }
    )


def _scrub_reason[C: (CoverageEntry, CoverageRow)](c: C) -> C:
    """Coverage reasons are copied from tool reasons: masked again, like every exported text."""
    return c.model_copy(update={"reason": scrub(c.reason, 500) if c.reason else c.reason})


def analysis_block(a: Analysis, state: AnalysisState) -> ReportAnalysis:
    assert a.terminal_at is not None and a.retention_expires_at is not None
    return ReportAnalysis(
        id=a.id,
        state=state.value,  # type: ignore[arg-type]  # terminal, checked by the caller
        complete=state is AnalysisState.COMPLETED,
        error_code=a.error_code,
        created_at=timestamp(a.created_at),
        finished_at=timestamp(a.terminal_at),
        retention_expires_at=timestamp(a.retention_expires_at),
        duration_seconds=round(max(a.terminal_at - a.created_at, 0.0), 3),
    )


def sonar_block(results: AnalysisResults) -> ReportSonar | None:
    if results.sonarqube is None:
        return None
    s = results.sonarqube
    return ReportSonar(
        project_key=s.project_key,
        quality_gate=s.quality_gate,
        measures=dict(s.measures),
        counts=dict(s.counts),
    )


def _report_order(f: Finding) -> tuple[int, str, int]:
    return SEVERITY_ORDER.index(f.severity), f.location.path, f.location.start_line or 0


def build_report(a: Analysis, results: AnalysisResults, now: float) -> Report:
    """The export snapshot of a terminal analysis (``results`` from ``manager.results``)."""
    # Most severe first, then location: the order dedup() already stores, made a property of the
    # report itself, because the PDF lists only the first PDF_MAX_FINDINGS (ADR-035 item 6).
    findings = sorted((export_finding(f) for f in results.findings), key=_report_order)
    return Report(
        generator=ReportGenerator(version=PLATFORM_VERSION, contract_version=CONTRACT_VERSION),
        generated_at=timestamp(now),
        analysis=analysis_block(a, results.state),
        notice=results.notice,
        limitations=[scrub(n, 1000) for n in results.limitations],
        tools=[export_tool(t) for t in results.tools],
        coverage=[_scrub_reason(r) for r in results.coverage],
        inventory=results.inventory.model_copy() if results.inventory else None,
        source=source_descriptor(a.request.source),
        vulnerability_db=results.vulnerability_db,
        sonarqube=sonar_block(results),
        summary=summarize(findings),
        truncated=results.truncated,
        findings=findings,
    )
