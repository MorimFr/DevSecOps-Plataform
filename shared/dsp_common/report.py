"""Report contract v1 (Phase 05, FR-EXP-01/04) and the result query models (FR-RES-03/04).

``Report`` is what every export carries: the JSON export is this model, and the HTML and PDF
exports render the same instance, so the three always agree. Its JSON Schema is published as
``shared/schemas/report-v1.schema.json`` (generated, never edited by hand).

Order matters: the classification, the limitations and the coverage report come before the
findings (FR-COV-03), also in the JSON key order. A report never carries a credential, a source
snippet or a secret value: the source descriptor is built from the validated request with every
credential removed, and findings never held matched text (ARCHITECTURE section 6).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import Field

from dsp_common.contracts import (
    ADO_NAME_PATTERN,
    ADO_ORG_PATTERN,
    GITHUB_OWNER_PATTERN,
    GITHUB_REPO_PATTERN,
    LOCAL_ALIAS_PATTERN,
    AnalysisState,
    Category,
    Contract,
    CoverageRow,
    Finding,
    FindingKind,
    InventorySummary,
    Severity,
    SourceKind,
    ToolId,
    ToolState,
    VulnDbInfo,
)

REPORT_SCHEMA_VERSION: Final = "1"
REPORT_SCHEMA_ID: Final = "urn:dsp:schema:report:v1"
REPORT_SCHEMA_FILE: Final = "report-v1.schema.json"
GENERATOR_NAME: Final = "DevSecOps Platform"
REPORT_LANGUAGES: Final = ("en", "pt-BR")
MAX_PAGE: Final = 500

TerminalState = Literal["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]


class ReportGenerator(Contract):
    name: Literal["DevSecOps Platform"] = "DevSecOps Platform"
    version: str = Field(max_length=32)
    contract_version: str = Field(max_length=8)


class ReportSource(Contract):
    """What was analysed, without any credential (FR-EXP-04).

    ``git``: the HTTPS URL as validated at creation (no user information, query or fragment);
    ``github`` / ``azure-devops``: the repository picked from the provider listing; ``local``:
    the operator's alias and the relative path; ``upload``: a ZIP sent through the UI (its
    content is not described here).
    """

    kind: SourceKind
    url: str | None = Field(default=None, max_length=512)
    ref: str | None = Field(default=None, max_length=200)
    history: bool = False
    owner: str | None = Field(default=None, pattern=GITHUB_OWNER_PATTERN)
    repo: str | None = Field(default=None, pattern=GITHUB_REPO_PATTERN)
    organization: str | None = Field(default=None, pattern=ADO_ORG_PATTERN)
    project: str | None = Field(default=None, pattern=ADO_NAME_PATTERN)
    repository: str | None = Field(default=None, pattern=ADO_NAME_PATTERN)
    alias: str | None = Field(default=None, pattern=LOCAL_ALIAS_PATTERN)
    path: str | None = Field(default=None, max_length=512)


class ReportAnalysis(Contract):
    id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    state: TerminalState
    # True only for COMPLETED: every applicable tool succeeded without limitation (ADR-023).
    complete: bool
    error_code: str | None = Field(default=None, max_length=64)
    created_at: datetime
    finished_at: datetime
    retention_expires_at: datetime
    duration_seconds: float = Field(ge=0)


class SeverityCounts(Contract):
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)
    info: int = Field(default=0, ge=0)


class ReportSummary(Contract):
    """Counts over the findings. A merged finding counts once per tool in ``by_tool``."""

    total: int = Field(ge=0)
    by_severity: SeverityCounts
    by_kind: dict[FindingKind, int] = Field(default_factory=dict)
    by_category: dict[Category, int] = Field(default_factory=dict)
    by_tool: dict[ToolId, int] = Field(default_factory=dict)
    suppressed_in_source: int = Field(default=0, ge=0)
    multi_tool: int = Field(default=0, ge=0)


class ReportSonar(Contract):
    """SonarQube's view of the analysis. The link to the native UI is not exported: the project
    is deleted with the analysis (ADR-007), so the link would point to nothing."""

    project_key: str = Field(max_length=64)
    quality_gate: str | None = Field(default=None, max_length=16)
    measures: dict[str, str] = Field(default_factory=dict, max_length=32)
    counts: dict[str, int] = Field(default_factory=dict, max_length=16)


class Report(Contract):
    """An analysis report, schema v1. Field order is the reading order."""

    schema_version: Literal["1"] = "1"
    generator: ReportGenerator
    generated_at: datetime
    analysis: ReportAnalysis
    # "Not a certification": how to read the results (ADR-023, T-20).
    notice: str = Field(max_length=1000)
    limitations: list[str] = Field(default_factory=list, max_length=256)
    tools: list[ToolState]
    coverage: list[CoverageRow] = Field(default_factory=list)
    inventory: InventorySummary | None = None
    source: ReportSource
    vulnerability_db: VulnDbInfo | None = None
    sonarqube: ReportSonar | None = None
    summary: ReportSummary
    truncated: bool = False
    findings: list[Finding]


# --- Result query API (browser) -----------------------------------------------------------


class FindingSort(StrEnum):
    SEVERITY = "severity"
    PATH = "path"
    TOOL = "tool"
    KIND = "kind"
    TITLE = "title"


class FindingPage(Contract):
    """``GET /api/analyses/{id}/findings``: one page of the filtered, sorted findings."""

    total: int = Field(ge=0)
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=MAX_PAGE)
    sort: FindingSort
    descending: bool
    # Counts over the whole filtered set (not just this page).
    summary: ReportSummary
    items: list[Finding]


class ResultSummary(Contract):
    """``GET /api/analyses/{id}/summary``: everything about the results except the findings.

    The classification, limitations and coverage are always part of it, so no client can show
    findings without them (FR-COV-03).
    """

    analysis: ReportAnalysis
    notice: str
    limitations: list[str]
    tools: list[ToolState]
    coverage: list[CoverageRow]
    inventory: InventorySummary | None = None
    source: ReportSource
    vulnerability_db: VulnDbInfo | None = None
    # Live: the native UI link exists only while the analysis is retained (FR-RES-05).
    sonarqube_url: str | None = Field(default=None, max_length=512)
    sonarqube: ReportSonar | None = None
    summary: ReportSummary
    truncated: bool = False
    retention_seconds_left: int = Field(ge=0)


class ToolResult(Contract):
    """``GET /api/analyses/{id}/tools/{tool}``: one tool's run, coverage and finding counts."""

    analysis_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    analysis_state: AnalysisState
    tool: ToolState
    coverage: list[CoverageRow]
    summary: ReportSummary


SEVERITY_ORDER: Final = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
