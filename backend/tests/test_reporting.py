"""Reporting engine (Phase 05): report v1 and its schema, masking, classification and coverage
first (FT-COV-03), result queries (FR-RES-03/04), HTML/PDF rendering, i18n. Synthetic data only.

Lifecycle, API and XSS tests: ``test_report_api.py`` and ``test_report_xss.py``. The export-side
reference filter (ST-XSS-04) and the re-masking of coverage reasons are proven here on findings
and tool states built with the contract models directly, so nothing upstream (``make_finding``,
the adapters) has already filtered or masked what the export must filter or mask.
"""

from __future__ import annotations

import hashlib
import json
import re
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Final

import pytest
from markupsafe import escape

from app.analyses.manager import AnalysisManager
from app.findings.normalize import dedup
from app.reporting.build import (
    PLATFORM_VERSION,
    build_report,
    export_finding,
    source_descriptor,
    summarize,
)
from app.reporting.html import CSP, CSS, render_text
from app.reporting.i18n import EN, MESSAGES, PT_BR, MissingTranslationError, translator
from app.reporting.query import FindingFilter, select
from app.reporting.service import ReportService
from dsp_common.contracts import (
    AnalysisState,
    Category,
    CoverageEntry,
    CoverageLevel,
    CoverageRow,
    Finding,
    FindingKind,
    FindingSource,
    GitCredential,
    Location,
    Severity,
    SourceSpec,
    ToolState,
    ToolStatus,
    VulnDbInfo,
)
from dsp_common.export_schemas import report_schema
from dsp_common.masking import REDACTED
from dsp_common.report import FindingSort, Report
from tests.conftest import FakeClock, FakeScanner, settings
from tests.report_fixtures import (
    ANALYSIS_ID,
    CANARY_PASSWORD,
    CANARY_TOKEN,
    SONAR_LINK,
    make_findings,
    retained,
)
from tests.schema_validator import SchemaValidationError, UnsupportedKeywordError, Validator

SCHEMA_FILE = Path(__file__).resolve().parent.parent / "schemas" / "report-v1.schema.json"


@pytest.fixture
def manager(scanner: FakeScanner, clock: FakeClock) -> AnalysisManager:
    return AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]


def report_of(manager: AnalysisManager, **kw: Any) -> Report:
    a = retained(manager, **kw)
    return build_report(a, manager.results(a.id), manager.clock.now())


def published_schema() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    return loaded


def raw_finding(
    title: str,
    *sources: tuple[str, str],
    severity: Severity = Severity.HIGH,
    kind: FindingKind = FindingKind.VULNERABILITY,
    category: Category = Category.SAST,
    path: str = "src/app/a.py",
    line: int | None = 1,
    cwe: tuple[str, ...] = (),
    references: tuple[str, ...] = (),
    description: str | None = None,
    suppressed: bool = False,
) -> Finding:
    """A finding built with the contract model itself, as a scanner payload could carry it:
    unlike ``make_finding`` nothing is masked and no reference is filtered."""
    digest = hashlib.sha256(title.encode()).hexdigest()
    return Finding(
        id=digest[:16],
        fingerprint=digest,
        sources=[
            FindingSource(tool=tool, tool_rule_id=rule, tool_version="1.0")
            for tool, rule in sources or (("semgrep", "rule-x"),)
        ],
        category=category,
        kind=kind,
        severity=severity,
        title=title,
        description=f"About {title}." if description is None else description,
        location=Location(path=path, start_line=line, end_line=line),
        cwe=list(cwe),
        references=list(references),
        suppressed_in_source=suppressed,
    )


def query_fixture() -> list[Finding]:
    """Eight findings of known composition; titles start with A..G and M (see ``letters``).

    M is a real merge: ``dedup`` joins a Gitleaks and a SonarQube secret on the same line into one
    finding whose sources are gitleaks then sonarqube and whose title and description are the
    more severe (SonarQube) one's. C is a single-source finding of M's Gitleaks rule.
    """
    leak = raw_finding("mike leak", ("gitleaks", "generic-api-key"), kind=FindingKind.SECRET,
                       category=Category.SECRETS, path="src/app/settings.py", line=12,
                       description="Gitleaks description lost in the merge.")  # fmt: skip
    hotspot = raw_finding("mike secret", ("sonarqube", "secrets:S6418"),
                          severity=Severity.CRITICAL, kind=FindingKind.SECRET,
                          category=Category.SECRETS, path="src/app/settings.py", line=12,
                          description="SonarQube merged description.")  # fmt: skip
    (merged,) = dedup([leak, hotspot])
    assert [(s.tool, s.tool_rule_id) for s in merged.sources] == [
        ("gitleaks", "generic-api-key"),
        ("sonarqube", "secrets:S6418"),
    ]
    assert (merged.title, merged.severity) == ("mike secret", Severity.CRITICAL)
    return [
        raw_finding("Alpha injection", ("semgrep", "python.sqli"), severity=Severity.CRITICAL,
                    path="src/app/a.py", line=10, cwe=("CWE-79",)),
        raw_finding("bravo sql", ("semgrep", "python.sqli-2"), path="src/app/b.py", line=5,
                    cwe=("CWE-89",), suppressed=True),
        raw_finding("Charlie key", ("gitleaks", "generic-api-key"), kind=FindingKind.SECRET,
                    category=Category.SECRETS, path="config/c.env", line=1,
                    description="Gitleaks own description."),
        raw_finding("delta package", ("trivy", "CVE-2026-0001"), severity=Severity.MEDIUM,
                    kind=FindingKind.VULNERABLE_DEPENDENCY, category=Category.SCA,
                    path="requirements.txt", line=None, cwe=("CWE-1395",)),
        raw_finding("Echo bucket", ("checkov", "CKV_AWS_20"), severity=Severity.LOW,
                    kind=FindingKind.MISCONFIGURATION, category=Category.IAC,
                    path="infra/main.tf", line=3, cwe=("CWE-284",), suppressed=True),
        raw_finding("foxtrot smell", ("sonarqube", "python:S1192"), severity=Severity.INFO,
                    kind=FindingKind.CODE_SMELL, category=Category.QUALITY,
                    path="src/application/f.py", line=7),
        raw_finding("Golf bug", ("sonarqube", "python:S2259"), severity=Severity.MEDIUM,
                    kind=FindingKind.BUG, category=Category.QUALITY, path="src/app/g.py", line=2),
        merged,
    ]  # fmt: skip


def letters(findings: list[Finding]) -> str:
    """The query fixture's findings by the first letter of their title, in order."""
    return "".join(f.title[0].upper() for f in findings)


# Ties on every sort key but a tie-breaker: label (stored as the description, which no sort or
# filter reads), title, severity, kind, tool, path, line. p, q and v share severity, path, tool,
# kind and title up to case, and differ only by line (v has none: it counts as 0); r differs
# from them only by path; s shares p's path and line but not its severity; w is the only
# checkov, INFO and VULNERABLE_DEPENDENCY finding. No two rows tie on a whole sort key.
TIE_ROWS: Final = [
    ("p", "Tie", Severity.HIGH, FindingKind.VULNERABILITY, "semgrep", "src/t.py", 20),
    ("q", "tie", Severity.HIGH, FindingKind.VULNERABILITY, "semgrep", "src/t.py", 3),
    ("r", "TIE", Severity.HIGH, FindingKind.VULNERABILITY, "semgrep", "src/s.py", 50),
    ("s", "Tie later", Severity.CRITICAL, FindingKind.VULNERABILITY, "semgrep", "src/t.py", 20),
    ("v", "tIe", Severity.HIGH, FindingKind.VULNERABILITY, "semgrep", "src/t.py", None),
    ("w", "tie", Severity.INFO, FindingKind.VULNERABLE_DEPENDENCY, "checkov", "src/a.py", 1),
]
# Exact orders over tie_fixture(), every tie decided by the sort's documented tie-breakers:
# SEVERITY (severity, path, line), PATH (path, line, severity), TOOL and KIND (the key, then
# severity, path, line), TITLE (case-insensitive title, path, line).
TIE_ORDER: Final = {
    FindingSort.SEVERITY: "srvqpw",
    FindingSort.PATH: "wrvqsp",
    FindingSort.TOOL: "wsrvqp",
    FindingSort.KIND: "srvqpw",
    FindingSort.TITLE: "wrvqps",
}


def tie_fixture(ids_reversed: bool) -> list[Finding]:
    """TIE_ROWS as findings, in row order. The ids (the base order of equal keys) run with the
    rows or against them, so a tie-breaker a sort dropped would leave one of the two wrong."""
    findings: list[Finding] = []
    for index, (label, title, severity, kind, tool, path, line) in enumerate(TIE_ROWS):
        f = raw_finding(title, (tool, f"rule-{label}"), severity=severity, kind=kind, path=path,
                        line=line, description=label)  # fmt: skip
        rank = len(TIE_ROWS) - 1 - index if ids_reversed else index
        findings.append(f.model_copy(update={"id": f"{rank:016x}"}))
    return findings


def tags(findings: list[Finding]) -> str:
    """The tie fixture's findings by label, in order."""
    return "".join(f.description for f in findings)


def section(html: str, name: str) -> str:
    """The markup of ``<section id="name">``."""
    start = html.index(f'<section id="{name}">')
    return html[start : html.index("</section>", start)]


def rows_of(part: str) -> list[str]:
    """The body rows of the table in ``part`` (the header row excluded)."""
    return [row.split("</tr>")[0] for row in part.split("<tr>")[1:] if "<th>" not in row]


def row_with(rows: list[str], needle: str) -> str:
    matches = [row for row in rows if needle in row]
    assert len(matches) == 1, needle
    return matches[0]


# ------------------------------------------------------------------ JSON report and schema
def test_published_schema_is_the_generated_one() -> None:
    assert published_schema() == report_schema()
    assert published_schema()["$id"] == "urn:dsp:schema:report:v1"
    assert published_schema()["$schema"] == "https://json-schema.org/draft/2020-12/schema"


@pytest.mark.parametrize("state", [AnalysisState.COMPLETED, AnalysisState.PARTIAL,
                                   AnalysisState.FAILED, AnalysisState.CANCELLED])  # fmt: skip
def test_report_validates_against_the_published_schema(
    manager: AnalysisManager, state: AnalysisState
) -> None:  # FR-EXP-01
    report = report_of(manager, state=state, findings=make_findings(60, hostile=True))
    document = json.loads(report.model_dump_json())
    Validator(published_schema()).validate(document)
    assert document["schema_version"] == "1"
    assert document["analysis"]["state"] == state.value
    assert document["analysis"]["complete"] is (state is AnalysisState.COMPLETED)


def test_schema_validator_rejects_bad_documents_and_fails_closed(
    manager: AnalysisManager,
) -> None:
    document = json.loads(report_of(manager).model_dump_json())
    validator = Validator(published_schema())
    for mutate in (
        lambda d: d["analysis"].update(state="RUNNING"),
        lambda d: d.update(unexpected=True),
        lambda d: d["findings"][0].pop("severity"),
        lambda d: d["findings"][0].update(severity="severe"),
        lambda d: d.update(generated_at="yesterday"),
        lambda d: d["summary"].update(total=-1),
    ):
        broken = json.loads(json.dumps(document))
        mutate(broken)
        with pytest.raises(SchemaValidationError):
            validator.validate(broken)
    with pytest.raises(UnsupportedKeywordError):
        Validator({"type": "object", "unevaluatedProperties": False}).validate({})


def test_schema_requires_every_field_an_export_always_carries(
    manager: AnalysisManager,
) -> None:  # FR-EXP-01
    """The published and the generated schema (serialization mode) list every field the platform
    always writes as required, defaults included: the report's schema_version, limitations,
    coverage and truncated, every Finding, ToolState and CoverageRow field. A real export missing
    one of them is rejected by the validator with the missing field named."""
    for schema in (published_schema(), report_schema()):
        required = set(schema["required"])
        assert {"schema_version", "limitations", "coverage", "truncated", "findings"} <= required
        assert required == set(Report.model_fields)
        defs = schema["$defs"]
        finding_required = set(defs["Finding"]["required"])
        assert finding_required == set(Finding.model_fields)
        assert {"description", "cwe", "cve", "package", "references", "suppressed_in_source",
                "secret_hint"} <= finding_required  # fmt: skip
        assert set(defs["ToolState"]["required"]) == set(ToolState.model_fields)
        assert set(defs["CoverageRow"]["required"]) == set(CoverageRow.model_fields)
    document = json.loads(report_of(manager).model_dump_json())
    validator = Validator(published_schema())
    validator.validate(document)
    for path in (
        ("limitations",),
        ("truncated",),
        ("coverage",),
        ("schema_version",),
        ("findings", 0, "references"),
        ("findings", 0, "suppressed_in_source"),
        ("tools", 0, "notes"),
        ("coverage", 0, "reason"),
    ):
        broken = json.loads(json.dumps(document))
        parent = broken
        for key in path[:-1]:
            parent = parent[key]
        del parent[path[-1]]
        with pytest.raises(SchemaValidationError, match=f"missing required '{path[-1]}'"):
            validator.validate(broken)


def test_classification_limitations_and_coverage_come_before_findings(
    manager: AnalysisManager,
) -> None:  # FT-COV-03 (JSON)
    keys = list(json.loads(report_of(manager).model_dump_json()))
    assert keys.index("analysis") < keys.index("notice") < keys.index("limitations")
    assert keys.index("limitations") < keys.index("coverage") < keys.index("findings")
    assert keys.index("tools") < keys.index("findings")
    assert keys[-1] == "findings"


def test_report_carries_coverage_limitations_versions_and_times(
    manager: AnalysisManager,
) -> None:  # FR-EXP-04, FR-RES-07, FR-COV-02
    report = report_of(manager)
    assert report.analysis.state == "PARTIAL" and report.analysis.complete is False
    assert any("Checkov TIMED_OUT" in note for note in report.limitations)
    levels = {(r.tool, r.subject): r.level for r in report.coverage}
    assert levels[("checkov", "terraform")] is CoverageLevel.UNAVAILABLE
    assert levels[("sonarqube", "javascript")] is CoverageLevel.UNAVAILABLE
    assert {t.id: t.version for t in report.tools}["semgrep"] == "1.187.0"
    assert report.tools[0].metadata == {"rules": "pack-2026.12"}
    assert report.vulnerability_db is not None and report.vulnerability_db.age_hours == 20.0
    assert report.analysis.duration_seconds == 115.0
    assert report.analysis.retention_expires_at > report.analysis.finished_at
    assert report.summary.total == 25 and report.summary.by_severity.critical == 5
    assert report.notice.startswith("Results are only as complete as the coverage report")


def test_source_descriptor_never_carries_a_credential() -> None:  # FR-EXP-04, ST-SEC-01
    spec = SourceSpec(kind="git", url="https://github.com/o/r.git", ref="dev", history=True,
                      credential=GitCredential(secret=CANARY_PASSWORD))  # fmt: skip
    dumped = source_descriptor(spec).model_dump_json()
    assert CANARY_PASSWORD not in dumped and "credential" not in dumped
    assert json.loads(dumped)["url"] == "https://github.com/o/r.git"
    upload = source_descriptor(SourceSpec(kind="upload", upload_id="b" * 32))
    assert upload.model_dump(exclude_none=True) == {"kind": "upload", "history": False}
    local = source_descriptor(SourceSpec(kind="local", alias="fixture"))
    assert (local.alias, local.path) == ("fixture", None)
    ado = source_descriptor(SourceSpec(kind="azure-devops", organization="org", project="P",
                                       repository="r"))  # fmt: skip
    assert (ado.organization, ado.project, ado.repository) == ("org", "P", "r")


def test_exports_drop_sonarqube_links_and_keep_only_https_references(
    manager: AnalysisManager,
) -> None:
    report = report_of(manager)
    dumped = report.model_dump_json()
    assert SONAR_LINK not in dumped and "sonar.localhost" not in dumped
    # 25 findings, 5 of them SonarQube's (each with a link before the export), 1 https link each.
    assert sum(s.tool == "sonarqube" for f in report.findings for s in f.sources) == 5
    assert all(s.url is None for f in report.findings for s in f.sources)
    assert sum(len(f.references) for f in report.findings) == 25
    assert all(r.startswith("https://") for f in report.findings for r in f.references)
    refs = json.dumps([f.references for f in report.findings])
    assert "javascript:" not in refs and "http://insecure.invalid" not in dumped
    # The live API keeps the links while the analysis is retained (FR-RES-05).
    assert any(s.url == SONAR_LINK for f in manager.results(report.analysis.id).findings
               for s in f.sources)  # fmt: skip


# ST-XSS-04 corpus: every entry carries a "dropped-" marker that must never reach an export.
DROPPED_REFERENCES: Final = (
    "javascript:alert('dropped-js')",
    "JAVASCRIPT:alert('dropped-upper')",
    "data:text/html,<b>dropped-data</b>",
    "http://dropped-http.invalid/x",
    "ftp://dropped-ftp.invalid/x",
    "vbscript:msgbox('dropped-vbs')",
    " https://dropped-space.invalid/x",
)
MORE_DROPPED_REFERENCES: Final = (
    "JaVaScRiPt:alert('dropped-mixed')",
    "\thttps://dropped-tab.invalid/x",
    "https:dropped-no-slashes.invalid/x",
    "//dropped-relative.invalid/x",
    "https://dropped-long.invalid/" + "a" * 600,
)
KEPT_REFERENCE: Final = "https://kept.example.invalid/advisory?id=1&lang=en"
KEPT_SECOND: Final = "https://kept-two.example.invalid/x"


def test_exports_keep_only_https_references_of_unfiltered_findings(
    manager: AnalysisManager,
) -> None:  # ST-XSS-04
    """Findings whose references were never filtered (built with the contract model, as a
    scanner payload may carry them) are exported with only their well-formed ``https://`` links:
    javascript:, data:, http:, ftp:, vbscript:, mixed-case schemes, whitespace-prefixed,
    scheme-relative, slash-less and over-long links are dropped from the JSON and the HTML;
    duplicates are kept once. The PDF's print HTML gives each finding its own print line
    (severity, title, location, kind, rule), exactly and in order, and prints no finding
    reference at all, not even the kept ``https://`` ones. A bare title substring would not
    prove the first line: both findings share one rule, so "About Reference one." is also the
    rule appendix's description."""
    one = raw_finding("Reference one", references=(*DROPPED_REFERENCES, KEPT_REFERENCE))
    two = raw_finding("Reference two", path="src/app/r2.py", references=(
        MORE_DROPPED_REFERENCES[0], KEPT_SECOND, *MORE_DROPPED_REFERENCES[1:], KEPT_SECOND,
    ))  # fmt: skip
    a = retained(manager, findings=[one, two])
    stored = manager.results(a.id).findings
    assert [f.references for f in stored] == [one.references, two.references]  # unfiltered
    assert export_finding(one).references == [KEPT_REFERENCE]
    assert export_finding(two).references == [KEPT_SECOND]
    report = build_report(a, manager.results(a.id), manager.clock.now())
    assert [f.references for f in report.findings] == [[KEPT_REFERENCE], [KEPT_SECOND]]
    dumped = report.model_dump_json()
    exported = [f["references"] for f in json.loads(dumped)["findings"]]
    assert exported == [[KEPT_REFERENCE], [KEPT_SECOND]]
    assert "dropped-" not in dumped
    for language in MESSAGES:
        html = render_text(report, language)
        assert "dropped-" not in html
        assert f'<dd class="mono">{escape(KEPT_REFERENCE)}<br></dd>' in html
        assert "https://kept.example.invalid/advisory?id=1&amp;lang=en" in html
        assert f'<dd class="mono">{KEPT_SECOND}<br></dd>' in html
        print_html = render_text(report, language, print_mode=True)
        assert "dropped-" not in print_html
        t = translator(language)
        assert re.findall(r'<p class="f">[^<]*</p>', print_html) == [
            f'<p class="f">{t("severity.high").upper()} &middot; {title}\n{where} &middot; '
            f'{t("kind.VULNERABILITY")} &middot; semgrep rule-x</p>'
            for title, where in (("Reference one", "src/app/a.py:1"),
                                 ("Reference two", "src/app/r2.py:1"))
        ]  # fmt: skip
        assert print_html.count('<p class="f">') == 2
        assert re.findall(r'<p class="rule">[^\n]*</p>', print_html) == [
            '<p class="rule"><b>semgrep rule-x</b>: About Reference one.</p>'
        ]  # the shared rule, listed once with the first finding's description
        assert "kept.example.invalid" not in print_html
        assert "kept-two.example.invalid" not in print_html
        assert f"<dt>{translator(language)('references')}</dt>" not in print_html


def test_canaries_never_leave_unmasked(manager: AnalysisManager) -> None:  # ST-SEC-02
    leaky = Finding(
        id="f" * 16, fingerprint="f" * 64,
        sources=[FindingSource(tool="semgrep", tool_rule_id="R", tool_version="1")],
        category=Category.SAST, kind=FindingKind.VULNERABILITY, severity=Severity.HIGH,
        title=f"token {CANARY_TOKEN}", description=f"https://u:{CANARY_PASSWORD}@h.invalid/x",
        location=Location(path="a.py", start_line=1),
    )  # fmt: skip
    a = retained(manager, findings=[leaky])
    a.tools[0].reason = f"failed with {CANARY_TOKEN}"
    report = build_report(a, manager.results(a.id), manager.clock.now())
    outputs = [
        report.model_dump_json(),
        render_text(report, "en"),
        render_text(report, "pt-BR", print_mode=True),
    ]
    for text in outputs:
        assert CANARY_TOKEN not in text and CANARY_PASSWORD not in text
        assert REDACTED in text


def test_coverage_reasons_are_masked_again_in_every_export(
    manager: AnalysisManager,
) -> None:  # ST-SEC-02
    """Coverage reasons copied from tool text are masked again on export, both in the report's
    coverage rows and in each tool's own coverage entries: a canary token and a URL password in
    them never reach the JSON, the HTML or the print HTML (en and pt-BR), and the rows still say
    where the text was masked."""
    a = retained(manager)
    gitleaks, checkov = a.tools[1], a.tools[3]
    assert (gitleaks.id, checkov.id) == ("gitleaks", "checkov")
    gitleaks.coverage = [CoverageEntry(subject="all-files", level=CoverageLevel.REDUCED,
                                       reason=f"capped near {CANARY_TOKEN}")]  # fmt: skip
    checkov.reason = f"stopped at https://u:{CANARY_PASSWORD}@h.invalid/x"
    checkov.coverage = [CoverageEntry(subject="terraform", level=CoverageLevel.FULL,
                                      reason=f"planned with {CANARY_TOKEN}")]  # fmt: skip
    live = manager.results(a.id).model_dump_json()
    assert CANARY_TOKEN in live and CANARY_PASSWORD in live  # only the export masks them
    report = build_report(a, manager.results(a.id), manager.clock.now())
    rows = {(r.tool, r.subject): r.reason for r in report.coverage}
    assert rows[("gitleaks", "all-files")] == f"capped near {REDACTED}"
    assert rows[("checkov", "terraform")] == f"timed_out: stopped at https://{REDACTED}@h.invalid/x"
    entries = {(t.id, c.subject): c.reason for t in report.tools for c in t.coverage}
    assert entries[("gitleaks", "all-files")] == f"capped near {REDACTED}"
    assert entries[("checkov", "terraform")] == f"planned with {REDACTED}"
    outputs = [report.model_dump_json()] + [
        render_text(report, language, print_mode=print_mode)
        for language in MESSAGES
        for print_mode in (False, True)
    ]
    for text in outputs:
        assert CANARY_TOKEN not in text and CANARY_PASSWORD not in text
    for html in outputs[1:]:
        coverage = section(html, "coverage")
        assert f'<td class="small">capped near {REDACTED}</td>' in coverage
        assert f'<td class="small">timed_out: stopped at https://{REDACTED}@h.invalid/x</td>' in (
            coverage
        )


# ------------------------------------------------------------------ HTML
class Structure(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str | None]] = []
        self.text: list[str] = []
        self.style: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attrs.extend(attrs)
        self._in_style = tag == "style"

    def handle_endtag(self, tag: str) -> None:
        self._in_style = False

    def handle_data(self, data: str) -> None:
        (self.style if self._in_style else self.text).append(data)


def parse(html: str) -> Structure:
    s = Structure()
    s.feed(html)
    s.close()
    return s


def test_html_is_self_contained_and_scriptless(manager: AnalysisManager) -> None:  # FR-EXP-02
    html = render_text(report_of(manager), "en")
    s = parse(html)
    assert "script" not in s.tags and "link" not in s.tags and "img" not in s.tags
    assert s.tags.count("style") == 1 and "".join(s.style) == CSS
    names = {name for name, _ in s.attrs}
    assert names <= {"lang", "class", "id", "charset", "http-equiv", "content", "name"}
    assert all("://" not in (value or "") for _, value in s.attrs)
    assert "url(" not in CSS and "@import" not in CSS
    assert ("content", CSP) in s.attrs
    assert "default-src 'none'" in CSP and "unsafe-inline" not in CSP


def test_html_style_hash_matches_the_csp() -> None:
    import base64

    digest = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    assert f"'sha256-{digest}'" in CSP


@pytest.mark.parametrize("print_mode", [False, True])
def test_html_puts_classification_and_coverage_before_findings(
    manager: AnalysisManager, print_mode: bool
) -> None:  # FT-COV-03 (HTML and the PDF's source)
    report = report_of(manager)
    html = render_text(report, "en", print_mode=print_mode)
    order = [
        html.index("banner banner-PARTIAL"),
        html.index('id="limitations"'),
        html.index("Checkov TIMED_OUT"),
        html.index('id="coverage"'),
        html.index('id="findings"'),
        html.index(report.findings[0].title.split(" <")[0]),
    ]
    assert order == sorted(order)
    assert "Not complete: read the limitations" in html


def test_html_states_completeness_honestly(manager: AnalysisManager) -> None:
    completed = render_text(report_of(manager, state=AnalysisState.COMPLETED), "en")
    assert "banner-COMPLETED" in completed and "Complete: every applicable tool" in completed
    empty = render_text(report_of(manager, state=AnalysisState.COMPLETED, findings=[]), "en")
    assert "This does not mean the code is free of vulnerabilities" in empty


T0: Final = 1_700_000_000.0  # 2023-11-14 22:13:20 UTC
GENERATED: Final = T0 + 200  # 2023-11-14 22:16:40 UTC
VULNDB_DIGEST: Final = "sha256:" + "5eed" * 16
GIT_SOURCE: Final = SourceSpec(kind="git", url="https://git.example.invalid/team/zeta-repo.git",
                               ref="release/<77>&x", history=True)  # fmt: skip
# Status, level, state, yes/no and vulnerability DB labels (the block's heading and each row's
# name) as each language must print them (not read from i18n).
LABELS: Final[dict[str, dict[str, str]]] = {
    "en": {
        "SUCCEEDED": "Succeeded", "LIMITED": "Limited", "TIMED_OUT": "Timed out",
        "FAILED": "Failed", "FULL": "Full", "REDUCED": "Reduced", "UNAVAILABLE": "Unavailable",
        "state": "FAILED", "yes": "yes", "no": "no",
        "vulndb": "Vulnerability database (Trivy)",
        "vulndb_schema": "Database schema version", "vulndb_updated": "Database date",
        "vulndb_downloaded": "Downloaded", "vulndb_digest": "Database digest",
        "vulndb_age": "Age (hours)", "vulndb_stale": "Older than the staleness limit",
    },
    "pt-BR": {
        "SUCCEEDED": "Concluída", "LIMITED": "Limitada", "TIMED_OUT": "Tempo esgotado",
        "FAILED": "Falhou", "FULL": "Completa", "REDUCED": "Reduzida",
        "UNAVAILABLE": "Indisponível", "state": "FALHOU (FAILED)", "yes": "sim", "no": "não",
        "vulndb": "Base de vulnerabilidades (Trivy)",
        "vulndb_schema": "Versão do esquema da base", "vulndb_updated": "Data da base",
        "vulndb_downloaded": "Baixada em", "vulndb_digest": "Digest da base",
        "vulndb_age": "Idade (horas)", "vulndb_stale": "Mais antiga que o limite de atualização",
    },
}  # fmt: skip
# The vulnerability DB block's row names, in the order the block prints them.
VULNDB_ROWS: Final = ("vulndb_schema", "vulndb_updated", "vulndb_downloaded", "vulndb_digest",
                      "vulndb_age", "vulndb_stale")  # fmt: skip


def vulndb_block(analysis: str, language: str) -> str:
    """The vulnerability DB block of the analysis section, from its heading as ``language`` must
    print it (LABELS) to the end of its list; raises ValueError when that heading is absent."""
    start = analysis.index(f"<h3>{LABELS[language]['vulndb']}</h3>")
    return analysis[start : analysis.index("</dl>", start)]


# id, display name, status, reason, version, start (UTC), duration (s), details cell.
TOOL_ROWS: Final = [
    ("semgrep", "Semgrep Zeta", "SUCCEEDED", None, "1.187.0-zeta", "2023-11-14 22:13:30 UTC",
     "42.5", '<span class="mono">rules</span>: pack-zeta&lt;42&gt;&amp;co<br>'),
    ("gitleaks", "Gitleaks Zeta", "LIMITED", "history capped at 77 commits", "8.30.1-zeta",
     "2023-11-14 22:13:40 UTC", "7.0", "zeta note: 3 files skipped<br>"),
    ("trivy", "Trivy Zeta", "SUCCEEDED", None, "0.70.0-zeta", "2023-11-14 22:13:50 UTC", "12.0",
     '<span class="mono">db_schema</span>: 2<br>'),
    ("checkov", "Checkov Zeta", "TIMED_OUT", "time limit reached at 900 s", "3.4.11-zeta",
     "2023-11-14 22:14:00 UTC", "900.0", ""),
    ("sonarqube", "SonarQube Zeta", "FAILED", "compute engine task failed", "26.12-zeta",
     "2023-11-14 22:14:10 UTC", "61.5", '<span class="mono">ce_task</span>: AZ-task-99<br>'),
]  # fmt: skip
# tool, subject, level, reason (a tool that did not finish makes its subjects UNAVAILABLE).
COVERAGE_ROWS: Final = [
    ("semgrep", "zeta-python", "FULL", ""),
    ("gitleaks", "zeta-files", "REDUCED", "history capped at 77"),
    ("trivy", "zeta-pip", "FULL", ""),
    ("checkov", "zeta-terraform", "UNAVAILABLE", "timed_out: time limit reached at 900 s"),
    ("sonarqube", "zeta-java", "UNAVAILABLE", "failed: compute engine task failed"),
]


def distinct_tools() -> list[ToolState]:
    """One tool per outcome, each with its own version, start, duration, reason and metadata."""
    return [
        ToolState(id="semgrep", display_name="Semgrep Zeta", status=ToolStatus.SUCCEEDED,
                  started_at=T0 + 10, finished_at=T0 + 52.5, findings=3, version="1.187.0-zeta",
                  metadata={"rules": "pack-zeta<42>&co"},
                  coverage=[CoverageEntry(subject="zeta-python", level=CoverageLevel.FULL)]),
        ToolState(id="gitleaks", display_name="Gitleaks Zeta", status=ToolStatus.LIMITED,
                  reason="history capped at 77 commits", started_at=T0 + 20, finished_at=T0 + 27,
                  version="8.30.1-zeta", notes=["zeta note: 3 files skipped"],
                  coverage=[CoverageEntry(subject="zeta-files", level=CoverageLevel.REDUCED,
                                          reason="history capped at 77")]),
        ToolState(id="trivy", display_name="Trivy Zeta", status=ToolStatus.SUCCEEDED,
                  started_at=T0 + 30, finished_at=T0 + 42, version="0.70.0-zeta",
                  metadata={"db_schema": "2"},
                  coverage=[CoverageEntry(subject="zeta-pip", level=CoverageLevel.FULL)]),
        ToolState(id="checkov", display_name="Checkov Zeta", status=ToolStatus.TIMED_OUT,
                  reason="time limit reached at 900 s", started_at=T0 + 40,
                  finished_at=T0 + 940, version="3.4.11-zeta",
                  coverage=[CoverageEntry(subject="zeta-terraform", level=CoverageLevel.FULL)]),
        ToolState(id="sonarqube", display_name="SonarQube Zeta", status=ToolStatus.FAILED,
                  reason="compute engine task failed", started_at=T0 + 50,
                  finished_at=T0 + 111.5, version="26.12-zeta", metadata={"ce_task": "AZ-task-99"},
                  coverage=[CoverageEntry(subject="zeta-java", level=CoverageLevel.FULL)]),
    ]  # fmt: skip


@pytest.mark.parametrize("print_mode", [False, True])
@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_html_and_pdf_source_carry_the_run_metadata(
    manager: AnalysisManager, language: str, print_mode: bool
) -> None:  # FR-EXP-04, FR-RES-07, FT-COV-03
    """The HTML and the print HTML (the PDF's only input) of each language carry, as escaped
    text in the right place: the classification state, completeness, error code and notice; the
    generation, start, end and retention times and the duration; every limitation; each tool's
    status, reason, version, start, duration, metadata and notes; each coverage row's tool,
    subject, level and reason; the Git source's URL, ref and history flag; and the vulnerability
    DB's schema version, date, download time, digest, age and staleness (FR-RES-07), in that
    order, under the heading and row names pinned per language in LABELS."""
    a = retained(manager, state=AnalysisState.FAILED, tools=distinct_tools(), source=GIT_SOURCE)
    a.error_code = "ENGINE_ERROR"
    a.created_at, a.terminal_at, a.retention_expires_at = T0, T0 + 123, T0 + 3723
    a.vulnerability_db = VulnDbInfo(present=True, schema_version=2, age_hours=37.5, stale=True,
                                    updated_at="2031-07-04T05:06:07+00:00",
                                    downloaded_at="2031-07-05T08:09:10+00:00",
                                    digest=VULNDB_DIGEST)  # fmt: skip
    report = build_report(a, manager.results(a.id), GENERATED)
    assert [(r.tool, r.subject, r.level.value, r.reason or "") for r in report.coverage] == (
        COVERAGE_ROWS
    )
    html = render_text(report, language, print_mode=print_mode)
    t, label = translator(language), LABELS[language]

    head = html[: html.index('<section id="classification">')]
    assert f'<dt>{t("analysis_id")}</dt><dd class="mono">{ANALYSIS_ID}</dd>' in head
    assert f"<dt>{t('generated')}</dt><dd>2023-11-14 22:16:40 UTC</dd>" in head
    assert f"DevSecOps Platform {PLATFORM_VERSION} &middot; schema v1</dd>" in head

    classification = section(html, "classification")
    assert '<div class="banner banner-FAILED">' in classification
    assert f'<p class="state">{label["state"]}</p>' in classification
    assert f"<p>{t('complete_no')}</p>" in classification
    assert f'<p>{t("error_code")}: <span class="mono">ENGINE_ERROR</span></p>' in classification
    assert report.notice.startswith("Results are only as complete as the coverage report")
    assert f"<p>{escape(report.notice)}</p>" in classification

    limitations = section(html, "limitations")
    assert f"<h2>{t('limitations')} ({len(report.limitations)})</h2>" in limitations
    assert limitations.count("<li>") == len(report.limitations) > 4
    for item in report.limitations:
        assert f"<li>{escape(item)}</li>" in limitations
    for item in (
        "Checkov Zeta TIMED_OUT: time limit reached at 900 s",
        "SonarQube Zeta FAILED: compute engine task failed",
        "Gitleaks Zeta - zeta-files: REDUCED (history capped at 77)",
        "The vulnerability DB is stale: recent advisories may be missing.",
    ):
        assert f"<li>{item}</li>" in limitations

    tools = rows_of(section(html, "tools"))
    assert len(tools) == len(TOOL_ROWS)
    for tool_id, name, status, reason, version, started, seconds, details in TOOL_ROWS:
        row = row_with(tools, f'<span class="mono muted">{tool_id}</span>')
        assert f'<td>{name}<br><span class="mono muted">{tool_id}</span></td>' in row
        assert f'<span class="status status-{status}">{label[status]}</span>' in row
        if reason:
            assert f'<br><span class="small">{reason}</span>' in row
        else:
            assert '<span class="small">' not in row
        assert f'<td class="mono">{version}</td>' in row
        assert f'{seconds} {t("seconds")}<br><span class="small muted">{started}</span>' in row
        assert f'<td class="small">{details}</td>' in row

    coverage = rows_of(section(html, "coverage"))
    assert len(coverage) == len(COVERAGE_ROWS)
    for tool_id, subject, level, reason in COVERAGE_ROWS:
        row = row_with(coverage, f"<td>{subject}</td>")
        assert row.startswith(f'<td class="mono">{tool_id}</td>')
        assert (f'<td>{subject}</td><td><span class="level level-{level}">{label[level]}</span>'
                f'</td><td class="small">{reason}</td>') in row  # fmt: skip

    analysis = section(html, "analysis")
    for key, value in (
        ("source", t("source.git")),
        ("history_scan", label["yes"]),
        ("created", "2023-11-14 22:13:20 UTC"),
        ("finished", "2023-11-14 22:15:23 UTC"),
        ("duration", f"123.0 {t('seconds')}"),
        ("retention", "2023-11-14 23:15:23 UTC"),
    ):
        assert f"<dt>{t(key)}</dt><dd>{value}</dd>" in analysis, key
    # The DB block's heading and row names are the literals each language must print (LABELS).
    db = vulndb_block(analysis, language)
    assert re.findall(r"<dt>([^<]*)</dt>", db) == [label[key] for key in VULNDB_ROWS]
    for key, value in (
        ("vulndb_schema", "2"),
        ("vulndb_updated", "2031-07-04T05:06:07+00:00"),
        ("vulndb_downloaded", "2031-07-05T08:09:10+00:00"),
        ("vulndb_age", "37.5"),
        ("vulndb_stale", label["yes"]),
    ):
        assert f"<dt>{label[key]}</dt><dd>{value}</dd>" in db, key
    assert f'<dt>{label["vulndb_digest"]}</dt><dd class="mono">{VULNDB_DIGEST}</dd>' in db
    assert '<dt>URL</dt><dd class="mono">https://git.example.invalid/team/zeta-repo.git</dd>' in (
        analysis
    )
    assert f'<dt>{t("ref")}</dt><dd class="mono">release/&lt;77&gt;&amp;x</dd>' in analysis


@pytest.mark.parametrize("print_mode", [False, True])
@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_html_and_pdf_source_print_a_fresh_db_and_dashes_for_unknown_db_values(
    manager: AnalysisManager, language: str, print_mode: bool
) -> None:  # FR-RES-07
    """In the HTML and the print HTML of each language, a fresh vulnerability DB (stale=False)
    has "no" in its staleness row; a schema version and an age are printed even when they are 0;
    each value the DB info lacks (schema version, date, download time, digest, age) is printed as
    "-"; and without any DB info the vulnerability DB block is absent. The block's heading, row
    names and yes/no are the literals pinned per language in LABELS, not read from i18n."""
    t, label = translator(language), LABELS[language]
    assert t("no") != label["yes"]
    assert label["no"] != label["yes"]
    a = retained(manager)

    def analysis_of(db: VulnDbInfo | None) -> str:
        a.vulnerability_db = db
        report = build_report(a, manager.results(a.id), GENERATED)
        return section(render_text(report, language, print_mode=print_mode), "analysis")

    fresh = analysis_of(VulnDbInfo(present=True, schema_version=0, age_hours=0.0, stale=False))
    assert f"<h3>{t('vulndb')}</h3>" in fresh
    db = vulndb_block(fresh, language)
    assert re.findall(r"<dt>([^<]*)</dt>", db) == [label[key] for key in VULNDB_ROWS]
    for key, value in (
        ("vulndb_schema", "0"),
        ("vulndb_updated", "-"),
        ("vulndb_downloaded", "-"),
        ("vulndb_age", "0.0"),
        ("vulndb_stale", label["no"]),
    ):
        assert f"<dt>{label[key]}</dt><dd>{value}</dd>" in db, key
    assert f'<dt>{label["vulndb_digest"]}</dt><dd class="mono">-</dd>' in db
    unknown = vulndb_block(analysis_of(VulnDbInfo(present=False)), language)  # stale: True
    for key, value in (("vulndb_schema", "-"), ("vulndb_age", "-"),
                       ("vulndb_stale", label["yes"])):  # fmt: skip
        assert f"<dt>{label[key]}</dt><dd>{value}</dd>" in unknown, key
    absent = analysis_of(None)
    assert f"<h3>{t('vulndb')}</h3>" not in absent
    assert f"<h3>{label['vulndb']}</h3>" not in absent
    assert all(f"<dt>{t(key)}</dt>" not in absent for key in VULNDB_ROWS)
    assert all(f"<dt>{label[key]}</dt>" not in absent for key in VULNDB_ROWS)


@pytest.mark.parametrize("print_mode", [False, True])
@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_html_and_pdf_source_describe_each_source_kind(
    manager: AnalysisManager, language: str, print_mode: bool
) -> None:  # FR-EXP-04
    """GitHub (owner/repo, default ref, no history), Azure DevOps (organization / project /
    repository, ref, history), local (alias and optional path) and upload sources are described
    with their own fields in both languages and both modes; local and upload sources show no ref
    or history row, and an upload's id is never printed."""
    t = translator(language)
    cases: list[tuple[SourceSpec, list[str]]] = [
        (SourceSpec(kind="github", owner="zeta-owner", repo="zeta.repo_1"), [
            '<dt>GitHub</dt><dd class="mono">zeta-owner/zeta.repo_1</dd>',
            f'<dt>{t("ref")}</dt><dd class="mono">{t("default_ref")}</dd>',
            f'<dt>{t("history_scan")}</dt><dd>{t("no")}</dd>',
        ]),
        (SourceSpec(kind="azure-devops", organization="zeta-org", project="Zeta Project",
                    repository="zeta-repo", ref="hotfix-9", history=True), [
            '<dt>Azure DevOps</dt><dd class="mono">zeta-org / Zeta Project / zeta-repo</dd>',
            f'<dt>{t("ref")}</dt><dd class="mono">hotfix-9</dd>',
            f'<dt>{t("history_scan")}</dt><dd>{t("yes")}</dd>',
        ]),
        (SourceSpec(kind="local", alias="zeta-alias", path="sub/zeta-dir"),
         [f'<dt>{t("source.local")}</dt><dd class="mono">zeta-alias/sub/zeta-dir</dd>']),
        (SourceSpec(kind="local", alias="zeta-root"),
         [f'<dt>{t("source.local")}</dt><dd class="mono">zeta-root</dd>']),
        (SourceSpec(kind="upload", upload_id="b" * 32), []),
    ]  # fmt: skip
    for spec, expected in cases:
        a = retained(manager, source=spec)
        report = build_report(a, manager.results(a.id), GENERATED)
        analysis = section(render_text(report, language, print_mode=print_mode), "analysis")
        assert f"<dt>{t('source')}</dt><dd>{t('source.' + spec.kind)}</dd>" in analysis
        for item in expected:
            assert item in analysis, item
        if spec.kind in ("local", "upload"):
            assert f"<dt>{t('ref')}</dt>" not in analysis
            assert f"<dt>{t('history_scan')}</dt>" not in analysis
        assert "b" * 32 not in analysis


def test_translations_have_the_same_keys_and_render_everything(
    manager: AnalysisManager,
) -> None:  # 0 i18n gaps
    assert set(EN) == set(PT_BR)
    assert all(value.strip() for table in MESSAGES.values() for value in table.values())
    for enum_prefix, values in (
        ("status.", [s.value for s in ToolStatus]),
        ("severity.", [s.value for s in Severity]),
        ("kind.", [k.value for k in FindingKind]),
        ("category.", [c.value for c in Category]),
        ("level.", [c.value for c in CoverageLevel]),
        ("state.", ["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]),
        ("source.", ["synthetic", "upload", "git", "github", "azure-devops", "local"]),
    ):
        for value in values:
            assert f"{enum_prefix}{value}" in EN, f"{enum_prefix}{value}"
    with pytest.raises(MissingTranslationError):
        translator("en")("no.such.key")
    report = report_of(manager, findings=make_findings(40))
    pt = render_text(report, "pt-BR")
    assert 'lang="pt-BR"' in pt and "Relatório de análise de segurança" in pt
    assert "Relatório de cobertura" in pt and "Limitações" in pt
    for language in MESSAGES:
        for source in (SourceSpec(kind="github", owner="o", repo="r"),
                       SourceSpec(kind="local", alias="fixture", path="sub/dir"),
                       SourceSpec(kind="upload", upload_id="b" * 32)):  # fmt: skip
            a = retained(manager, source=source)
            for print_mode in (False, True):
                render_text(build_report(a, manager.results(a.id), 0.0), language,
                            print_mode=print_mode)  # fmt: skip
    with pytest.raises(ValueError, match="unsupported language"):
        render_text(report, "fr")


# ------------------------------------------------------------------ PDF source (print HTML)
@pytest.mark.parametrize(("count", "unique", "more"), [(300, 300, 0), (301, 301, 1),
                                                        (500, 400, 100)])  # fmt: skip
def test_pdf_source_lists_rule_descriptions_once_and_bounded(
    manager: AnalysisManager, count: int, unique: int, more: int
) -> None:
    """Each unique rule description is listed once under its "tool rule" label, in (tool, rule)
    order; the first 300 are listed, and only when some are left out is their exact number
    announced ("+N"), once."""
    report = report_of(manager, findings=make_findings(count, unique_rules=unique))
    html = render_text(report, "en", print_mode=True)
    # make_findings: finding i is <tool> <tool>.rule-(i % unique), tool = TOOLS[i % 5].
    tools = ("semgrep", "gitleaks", "trivy", "checkov", "sonarqube")
    every = sorted({(tools[i % 5], f"{tools[i % 5]}.rule-{i % unique}") for i in range(count)})
    assert len(every) == unique == 300 + more
    labels = re.findall(r'<p class="rule"><b>([^<]*)</b>: ', html)
    assert labels == [f"{tool} {rule}" for tool, rule in every[:300]]  # capped, each rule once
    assert html.count('class="rule"') == 300
    assert html.count("<b>checkov checkov.rule-3</b>: Rule description 3. ") == 1
    cut = EN["description_cut"]
    if more:  # the rest is announced with its exact count
        assert html.count('<p class="rule muted">') == 1
        assert f'<p class="rule muted">+{more} &middot; {cut}</p>' in html
        assert all(f"<b>{tool} {rule}</b>" not in html for tool, rule in every[300:])
    else:
        assert '<p class="rule muted">' not in html
    assert html.count(cut) == 1 + bool(more)
    assert html.count('<p class="f">') == count
    assert "<details" not in html


@pytest.mark.parametrize("reverse", [False, True])
def test_pdf_source_lists_a_merged_finding_description_under_all_its_rules(
    manager: AnalysisManager, reverse: bool
) -> None:
    """A merged finding's single description is listed once, under "gitleaks generic-api-key,
    sonarqube secrets:S6418", and is never credited to either rule alone, whichever comes first:
    the Gitleaks rule alone keeps its own description, the SonarQube rule has no entry alone."""
    findings = query_fixture()
    report = report_of(manager, findings=findings[::-1] if reverse else findings)
    html = render_text(report, "en", print_mode=True)
    labels = re.findall(r'<p class="rule"><b>([^<]*)</b>: ', html)
    assert labels == [
        "checkov CKV_AWS_20",
        "gitleaks generic-api-key",
        "gitleaks generic-api-key, sonarqube secrets:S6418",
        "semgrep python.sqli",
        "semgrep python.sqli-2",
        "sonarqube python:S1192",
        "sonarqube python:S2259",
        "trivy CVE-2026-0001",
    ]
    merged = (
        "<b>gitleaks generic-api-key, sonarqube secrets:S6418</b>: SonarQube merged description."
    )
    assert html.count(f'<p class="rule">{merged}</p>') == 1
    own = '<p class="rule"><b>gitleaks generic-api-key</b>: Gitleaks own description.</p>'
    assert html.count(own) == 1
    assert "<b>sonarqube secrets:S6418</b>" not in html
    assert html.count("SonarQube merged description.") == 1
    assert "Gitleaks description lost in the merge." not in html


def numbered_words(length: int) -> str:
    """Exactly ``length`` characters of "w0001 w0002 ...": every position is distinguishable,
    and no token is long enough (20 characters) for the export's masker to redact."""
    text = " ".join(f"w{i:04d}" for i in range(1, 1000))
    assert len(text) >= length
    return text[:length]


# rule id: description, and the text the PDF's rule appendix must print for it before escaping
# (PDF_DESCRIPTION_CHARS = 600; a longer one is cut to its first 599 characters, trailing
# whitespace stripped, then "…"; the template escapes the result).
CUT_UNDER: Final = numbered_words(599)  # ends "w0100"
CUT_EXACT: Final = CUT_UNDER + "Z"
CUT_OVER: Final = CUT_UNDER + "YZ"
# Characters 593 to 599 are whitespace: the first 599 end in 6 of them, all stripped.
CUT_SPACES: Final = numbered_words(593) + " \t \t  \t" + "tail after the cut"
# 4096 characters (the contract's maximum), non-ASCII: the cut keeps 599 characters, not 599
# UTF-8 bytes.
CUT_MAX: Final = ("ação " * 820)[:4096]
# 600 characters in 840 UTF-8 bytes: the threshold counts characters, so it is printed whole.
CUT_UTF8: Final = "ação " * 119 + "ações"
# 600 characters full of "&", "<", ">", '"' and "'": over 600 characters once escaped, and still
# printed whole (the threshold counts the raw text).
CUT_MARKUP: Final = ("R&D <x> \"q\" 'p' " * 38)[:599] + "&"
# Over 600 characters; the raw characters right before the cut (594 to 598) and right after it
# (599 to 603) are the five that escaping changes: the first 599 raw characters are kept.
CUT_MARKUP_EDGE: Final = numbered_words(594) + "&<>\"'" + "'\"><&" + " tail after the cut"
# Raw characters 597 to 601 are "&": the first 599 end in two of them. Escaping first and cutting
# at 599 would end the text in a split entity ("&a").
CUT_AMPERSANDS: Final = numbered_words(597) + "&&&&&" + " tail after the cut"
# Characters 593 to 599 are whitespace beyond spaces and tabs: newline, carriage return and
# no-break space as well, ordered so that stripping from the right reaches each of the three
# only after the ones to its right are gone.
CUT_BREAKS: Final = numbered_words(593) + "\n\r\xa0 \t \n" + "tail after the cut"
DESCRIPTION_CUTS: Final = {
    "rule-a-599": (CUT_UNDER, CUT_UNDER),
    "rule-b-600": (CUT_EXACT, CUT_EXACT),
    "rule-c-601": (CUT_OVER, CUT_UNDER + "…"),
    "rule-d-spaces": (CUT_SPACES, numbered_words(593) + "…"),
    "rule-e-4096": (CUT_MAX, "ação " * 119 + "ação…"),
    "rule-f-utf8-600": (CUT_UTF8, CUT_UTF8),
    "rule-g-markup-600": (CUT_MARKUP, CUT_MARKUP),
    "rule-h-markup-edge": (CUT_MARKUP_EDGE, numbered_words(594) + "&<>\"'…"),
    "rule-i-ampersands": (CUT_AMPERSANDS, numbered_words(597) + "&&…"),
    "rule-j-breaks": (CUT_BREAKS, numbered_words(593) + "…"),
}
# The five entities markupsafe's escape (Jinja2's autoescape) produces.
ESCAPED_ENTITY: Final = re.compile(r"&(?:amp|lt|gt|#34|#39);")


def test_pdf_source_cuts_long_rule_descriptions_and_the_html_keeps_them_whole(
    manager: AnalysisManager,
) -> None:  # FR-EXP-03, ADR-035
    """In the print HTML (en and pt-BR) a rule description of 599 or exactly 600 characters is
    printed whole, also when those 600 characters are 840 UTF-8 bytes or are over 600 characters
    once escaped; one of 601 to 623 or of 4096 characters is printed as its first 599 characters
    followed by "…" (600 characters, never more, counted on the unescaped text), and one whose
    first 599 characters end in whitespace (spaces, tabs, newline, carriage return, no-break
    space) is printed with that whitespace stripped before the "…". The cut is made on the raw
    text and its result escaped: "&", "<", ">", '"' and "'" right before the cut are printed as
    whole entities, and no "&" in a printed description starts anything but a whole entity. The
    full text of a cut description is nowhere in the print HTML, raw or escaped. The HTML export
    and the JSON report carry every description in full, and the HTML has no rule appendix."""
    assert [len(text) for text, _ in DESCRIPTION_CUTS.values()] == [
        599, 600, 601, 618, 4096, 600, 600, 623, 621, 618,
    ]  # fmt: skip
    assert CUT_SPACES[593:600].isspace() and not CUT_SPACES[592].isspace()
    assert CUT_BREAKS[593:600].isspace() and not CUT_BREAKS[592].isspace()
    assert CUT_BREAKS[:599].rstrip(" \t") != CUT_BREAKS[:599].rstrip()
    assert len(CUT_UTF8.encode()) == 840
    assert len(str(escape(CUT_MARKUP))) > 600 and CUT_MARKUP.count("&") > 1
    assert CUT_MARKUP_EDGE[594:604] == "&<>\"''\"><&" and CUT_AMPERSANDS[597:602] == "&" * 5
    findings = [
        raw_finding(f"Cut {rule}", ("semgrep", rule), path=f"src/app/{rule}.py", description=text)
        for rule, (text, _) in DESCRIPTION_CUTS.items()
    ]
    report = report_of(manager, findings=findings)
    exported = {f.sources[0].tool_rule_id: f.description for f in report.findings}
    assert exported == {rule: text for rule, (text, _) in DESCRIPTION_CUTS.items()}
    for language in MESSAGES:
        print_html = render_text(report, language, print_mode=True)
        # Escaped text has no "<": [^<]* spans a newline a description may print, and an
        # unescaped "<" in a description would leave its entry unmatched and fail the comparison.
        printed = re.findall(r'<p class="rule"><b>([^<]*)</b>: ([^<]*)</p>', print_html)
        assert printed == [(f"semgrep {rule}", str(escape(shown))) for rule, (_, shown) in
                           DESCRIPTION_CUTS.items()]  # fmt: skip
        for (rule, (text, _)), (_, markup) in zip(DESCRIPTION_CUTS.items(), printed, strict=True):
            assert "&" not in ESCAPED_ENTITY.sub("", markup), rule
            shown = unescape(markup)
            assert len(shown) <= 600, rule
            if len(text) <= 600:
                assert shown == text and markup == str(escape(text)), rule
                continue
            assert shown.endswith("…") and shown.count("…") == 1, rule
            assert shown[:-1] == text[:599].rstrip() and not shown[-2].isspace(), rule
            assert markup == str(escape(text[:599].rstrip())) + "…", rule
            assert text not in print_html and str(escape(text)) not in print_html, rule
        html = render_text(report, language)
        description = translator(language)("description")
        for text, _ in DESCRIPTION_CUTS.values():
            assert html.count(f"<dt>{description}</dt><dd>{escape(text)}</dd>") == 1
        assert '<p class="rule">' not in html


PDF_CUT: Final = {
    "en": "This PDF lists the first 5 of 12 findings, the most severe first. "
    "The HTML and JSON exports list all of them.",
    "pt-BR": "Este PDF lista os primeiros 5 de 12 achados, dos mais graves aos menos graves. "
    "As exportações HTML e JSON listam todos.",
}
PDF_LISTED: Final = {
    "en": [("CRITICAL", "Synthetic finding 0"), ("CRITICAL", "Synthetic finding 10"),
           ("CRITICAL", "Synthetic finding 5"), ("HIGH", "Synthetic finding 1"),
           ("HIGH", "Synthetic finding 11")],
    "pt-BR": [("CRÍTICA", "Synthetic finding 0"), ("CRÍTICA", "Synthetic finding 10"),
              ("CRÍTICA", "Synthetic finding 5"), ("ALTA", "Synthetic finding 1"),
              ("ALTA", "Synthetic finding 11")],
}  # fmt: skip


@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_pdf_source_lists_at_most_the_cap_most_severe_findings_and_says_so(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, language: str
) -> None:  # FR-EXP-03
    """With the cap at 5 and 12 findings in the manager's order (``dedup``: most severe first),
    the print HTML lists exactly 5 findings, the 3 critical and the first 2 high ones, after one
    notice that names 5 of 12; the heading still counts 12; the HTML lists all 12, no notice."""
    monkeypatch.setattr("app.reporting.html.PDF_MAX_FINDINGS", 5)
    ordered = dedup(make_findings(12))
    report = report_of(manager, findings=ordered)
    pdf_source = render_text(report, language, print_mode=True)
    listed = re.findall(r'<p class="f">([^&]+) &middot; ([^\n]+)\n', pdf_source)
    assert listed == PDF_LISTED[language]
    assert pdf_source.count('<p class="f">') == 5
    left_out = {f.severity for f in ordered[5:]}
    assert Severity.CRITICAL not in left_out and left_out == {
        Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
    }  # fmt: skip
    findings = section(pdf_source, "findings")
    notice = f'<p class="banner banner-PARTIAL">{PDF_CUT[language]}</p>'
    assert pdf_source.count(PDF_CUT[language]) == 1 and notice in findings
    assert findings.index(notice) < findings.index('<p class="f">')
    assert f"<h2>{translator(language)('findings')} (12)</h2>" in findings
    html = render_text(report, language)
    assert html.count('<details class="finding">') == 12
    assert PDF_CUT[language] not in html


@pytest.mark.parametrize("count", [4, 5])
def test_pdf_source_at_or_under_the_cap_lists_everything_without_a_notice(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:  # FR-EXP-03
    """At or under the cap every finding is listed and no cut notice is printed (the report is
    COMPLETED, so no other PARTIAL banner exists), in both languages."""
    monkeypatch.setattr("app.reporting.html.PDF_MAX_FINDINGS", 5)
    findings = dedup(make_findings(count))
    report = report_of(manager, state=AnalysisState.COMPLETED, findings=findings)
    for language in MESSAGES:
        pdf_source = render_text(report, language, print_mode=True)
        assert pdf_source.count('<p class="f">') == count
        assert 'class="banner banner-PARTIAL"' not in pdf_source
        assert MESSAGES[language]["pdf_findings_cut"].split("{shown}")[0] not in pdf_source


HTML_FINDING: Final = r'<span class="title">([^<]*)</span><span class="mono muted loc">([^<]*)<'
PRINT_FINDING: Final = r'<p class="f">[^&]+ &middot; ([^\n]+)\n(\S+) '


def html_order(html: str) -> list[tuple[str, str]]:
    """(title, location) of each finding of the HTML or of the print HTML, in document order."""
    found = re.findall(HTML_FINDING, html) + re.findall(PRINT_FINDING, html)
    return [(str(title), str(location)) for title, location in found]


def located(findings: list[Finding]) -> list[tuple[str, str]]:
    """(title, location) of each finding, as both HTML forms print them."""
    out: list[tuple[str, str]] = []
    for f in findings:
        line = f.location.start_line
        out.append((f.title, f.location.path + (f":{line}" if line else "")))
    return out


def test_report_orders_findings_itself_whatever_the_stored_order(
    manager: AnalysisManager,
) -> None:  # FR-EXP-03, ADR-035 item 6
    """build_report orders the findings most severe first, then by path, then by line (a missing
    line counting as 0), even when the analysis holds them in another order (rows order,
    reversed, rotated): the report, its JSON, its HTML and its print HTML list them in that
    order, and the stored order is left as it was."""
    expected = TIE_ORDER[FindingSort.SEVERITY]
    findings = tie_fixture(False)
    for given in (findings, findings[::-1], findings[3:] + findings[:3]):
        assert tags(given) != expected  # never already in report order
        a = retained(manager, findings=given)
        report = build_report(a, manager.results(a.id), GENERATED)
        assert tags(report.findings) == expected
        exported = json.loads(report.model_dump_json())["findings"]
        assert "".join(f["description"] for f in exported) == expected
        for language in MESSAGES:
            for print_mode in (False, True):
                html = render_text(report, language, print_mode=print_mode)
                assert html_order(html) == located(report.findings), (language, print_mode)
        assert tags(manager.results(a.id).findings) == tags(given)


# make_findings(12) in report order: critical 0, 10, 5 (by path: src/module_0/ < module_10/ <
# module_5/), high 1, 11, 6, medium 2, 7, low 3, 8, info 4, 9.
REPORT_ORDER_12: Final = [0, 10, 5, 1, 11, 6, 2, 7, 3, 8, 4, 9]


@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_pdf_cap_keeps_the_most_severe_of_findings_stored_out_of_order(
    manager: AnalysisManager, monkeypatch: pytest.MonkeyPatch, language: str
) -> None:  # FR-EXP-03
    """With the cap at 5 and 12 findings stored out of report order (reversed, or odd ones
    first), the report lists all 12 most severe first, then by path, and the print HTML lists
    the 3 critical and the first 2 high ones, not the first 5 stored, after the notice."""
    monkeypatch.setattr("app.reporting.html.PDF_MAX_FINDINGS", 5)
    findings = make_findings(12)
    expected = [f"Synthetic finding {i}" for i in REPORT_ORDER_12]
    for given in (findings[::-1], findings[1::2] + findings[::2]):
        assert [f.title for f in given[:5]] != expected[:5]  # the first 5 stored differ
        report = report_of(manager, findings=given)
        assert [f.title for f in report.findings] == expected
        pdf_source = render_text(report, language, print_mode=True)
        listed = re.findall(r'<p class="f">([^&]+) &middot; ([^\n]+)\n', pdf_source)
        assert listed == PDF_LISTED[language]
        assert pdf_source.count('<p class="f">') == 5
        assert pdf_source.count(PDF_CUT[language]) == 1
        assert render_text(report, language).count('<details class="finding">') == 12


# ------------------------------------------------------------------ queries
def test_filters_and_sorting_count_exactly_on_generated_findings() -> None:  # FR-RES-03/04
    """make_findings(100): tool and severity follow i % 5 (semgrep/critical, gitleaks/high,
    trivy/medium, checkov/low, sonarqube/info), CWE-(79 + i % 5), suppressed when i % 17 == 0,
    path src/module_(i % 97)/file_i.py, rule <tool>.rule-(i % 40): every count below follows."""
    findings = make_findings(100)
    by = lambda **kw: select(findings, FindingFilter(**kw))  # noqa: E731
    assert len(by()) == 100
    high = by(severity=frozenset({Severity.HIGH}))
    assert {f.severity for f in high} == {Severity.HIGH} and len(high) == 20
    secrets = by(kind=frozenset({FindingKind.SECRET}))
    assert {f.kind for f in secrets} == {FindingKind.SECRET} and len(secrets) == 20
    iac = by(category=frozenset({Category.IAC}))
    assert {f.category for f in iac} == {Category.IAC} and len(iac) == 20
    trivy = by(tool=frozenset({"trivy"}))
    assert all(f.sources[0].tool == "trivy" for f in trivy) and len(trivy) == 20
    suppressed = by(suppressed=True)
    assert all(f.suppressed_in_source for f in suppressed)
    assert {f.title for f in suppressed} == {f"Synthetic finding {i}" for i in range(0, 100, 17)}
    assert len(by(suppressed=True)) + len(by(suppressed=False)) == 100
    assert len(by(suppressed=False)) == 94
    assert by(multi_tool=True) == [] and len(by(multi_tool=False)) == 100
    cwe = by(cwe="cwe-80")
    assert all("CWE-80" in f.cwe for f in cwe) and len(cwe) == 20
    module = by(path_prefix="src/module_1/")
    assert all(f.location.path.startswith("src/module_1/") for f in module)
    assert {f.title for f in module} == {"Synthetic finding 1", "Synthetic finding 98"}
    assert {f.title for f in by(text="FINDING 42")} == {"Synthetic finding 42"}
    # Rule identifiers are searched too: semgrep.rule-30 and semgrep.rule-35, twice each.
    assert {f.title for f in by(text="semgrep.rule-3")} == {
        f"Synthetic finding {i}" for i in (30, 35, 70, 75)
    }
    ranked = select(findings, FindingFilter(), FindingSort.SEVERITY)
    assert ranked[0].severity is Severity.CRITICAL and ranked[-1].severity is Severity.INFO
    reverse = select(findings, FindingFilter(), FindingSort.SEVERITY, descending=True)
    assert reverse[0].severity is Severity.INFO
    paths = [f.location.path for f in select(findings, FindingFilter(), FindingSort.PATH)]
    assert paths == sorted(paths)
    titles = [f.title.casefold() for f in select(findings, FindingFilter(), FindingSort.TITLE)]
    assert titles == sorted(titles)
    tools = [f.sources[0].tool for f in select(findings, FindingFilter(), FindingSort.TOOL)]
    assert tools == sorted(tools)
    kinds = [f.kind.value for f in select(findings, FindingFilter(), FindingSort.KIND)]
    assert kinds == sorted(kinds)
    # Deterministic for equal keys.
    assert select(findings, FindingFilter()) == select(list(reversed(findings)), FindingFilter())


# Every FindingFilter field, alone and combined, with the exact letters it selects from
# query_fixture(): non-empty where it should match, empty where it should not.
FILTER_CASES: Final[list[tuple[dict[str, Any], str]]] = [
    ({}, "ABCDEFGM"),
    ({"severity": frozenset({Severity.HIGH})}, "BC"),
    ({"severity": frozenset({Severity.CRITICAL, Severity.INFO})}, "AFM"),
    ({"severity": frozenset({Severity.LOW})}, "E"),
    ({"kind": frozenset({FindingKind.SECRET})}, "CM"),
    ({"kind": frozenset({FindingKind.BUG})}, "G"),
    ({"kind": frozenset({FindingKind.VULNERABILITY, FindingKind.VULNERABLE_DEPENDENCY})}, "ABD"),
    ({"kind": frozenset({FindingKind.LICENSE})}, ""),
    ({"category": frozenset({Category.IAC})}, "E"),
    ({"category": frozenset({Category.QUALITY})}, "FG"),
    ({"category": frozenset({Category.SECRETS, Category.SCA})}, "CDM"),
    ({"tool": frozenset({"sonarqube"})}, "FGM"),  # M through its second source
    ({"tool": frozenset({"gitleaks"})}, "CM"),
    ({"tool": frozenset({"trivy", "checkov"})}, "DE"),
    ({"suppressed": True}, "BE"),
    ({"suppressed": False}, "ACDFGM"),
    ({"multi_tool": True}, "M"),
    ({"multi_tool": False}, "ABCDEFG"),
    ({"cwe": "CWE-79"}, "A"),
    ({"cwe": "cwe-89"}, "B"),  # case-insensitive
    ({"cwe": "CWE-1395"}, "D"),
    ({"cwe": "CWE-7"}, ""),  # one exact identifier, never a substring
    ({"path_prefix": "src/app/"}, "ABGM"),  # not src/application/
    ({"path_prefix": "config/c.env"}, "C"),
    ({"path_prefix": "app/"}, ""),  # a prefix, never a substring
    ({"text": "GOLF"}, "G"),  # the title, case-insensitive
    ({"text": "settings.py"}, "M"),  # the path
    ({"text": "CKV_AWS"}, "E"),  # a rule identifier
    ({"text": "s6418"}, "M"),  # the merged finding's second rule identifier
    ({"text": "no-such-text"}, ""),
    # Never the description: "About <title>." is ABDEFG's, "... description." C's and M's.
    ({"text": "about"}, ""),
    ({"text": "description"}, ""),
    ({"text": "alpha"}, "A"),  # in A's description too, but matched by its title
    ({"severity": frozenset({Severity.HIGH}), "suppressed": True}, "B"),  # filters combine
    ({"tool": frozenset({"sonarqube"}), "multi_tool": False}, "FG"),
    ({"kind": frozenset({FindingKind.SECRET}), "path_prefix": "src/"}, "M"),
]


def test_filter_cases_exercise_every_filter_field() -> None:
    used = {name for kwargs, _ in FILTER_CASES for name in kwargs}
    assert used == set(FindingFilter.__dataclass_fields__)


@pytest.mark.parametrize(("kwargs", "expected"), FILTER_CASES)
def test_each_filter_selects_exactly_the_expected_findings(
    kwargs: dict[str, Any], expected: str
) -> None:  # FR-RES-03
    """The filter keeps exactly the expected findings of query_fixture(), no more, no less."""
    chosen = select(query_fixture(), FindingFilter(**kwargs))
    assert "".join(sorted(letters(chosen))) == expected


# Exact orders over query_fixture(): severity (critical first), path, first source's tool, kind
# and case-insensitive title, each with its tie-breakers (severity, then path and line).
EXPECTED_ORDER: Final = {
    FindingSort.SEVERITY: "AMCBDGEF",
    FindingSort.PATH: "CEDABGMF",
    FindingSort.TOOL: "EMCABGFD",
    FindingSort.KIND: "GFEMCABD",
    FindingSort.TITLE: "ABCDEFGM",
}


@pytest.mark.parametrize("sort", list(FindingSort))
def test_each_sort_gives_the_exact_order_in_both_directions(sort: FindingSort) -> None:
    """Every FindingSort orders query_fixture() exactly, ascending and descending, whatever the
    input order."""
    assert set(EXPECTED_ORDER) == set(FindingSort)
    findings = query_fixture()
    for given in (findings, findings[::-1]):
        assert letters(select(given, FindingFilter(), sort)) == EXPECTED_ORDER[sort]
        descending = select(given, FindingFilter(), sort, descending=True)
        assert letters(descending) == EXPECTED_ORDER[sort][::-1]


@pytest.mark.parametrize("sort", list(FindingSort))
def test_each_sort_breaks_ties_exactly_in_both_directions(sort: FindingSort) -> None:
    """Over tie_fixture(), where findings tie on a sort's key and differ only by a tie-breaker,
    every FindingSort applies each of its documented tie-breakers: SEVERITY by path then line,
    PATH by line then severity, TOOL and KIND by severity, path then line, TITLE (case-
    insensitive) by path then line, a missing line counting as 0. The order is exact ascending
    and exactly reversed descending, whatever the input order and whichever way the ids run."""
    assert set(TIE_ORDER) == set(FindingSort)
    for ids_reversed in (False, True):
        findings = tie_fixture(ids_reversed)
        for given in (findings, findings[::-1]):
            assert tags(select(given, FindingFilter(), sort)) == TIE_ORDER[sort]
            descending = select(given, FindingFilter(), sort, descending=True)
            assert tags(descending) == TIE_ORDER[sort][::-1]


def test_multi_tool_means_distinct_tools_not_several_sources(
    manager: AnalysisManager,
) -> None:  # FR-RES-03
    """A finding with two sources of one tool (two Semgrep rules; the contract allows it) is not
    multi-tool: FindingFilter(multi_tool=True) leaves it out and multi_tool=False keeps it;
    summarize() and the report's summary count it once under its tool and not as multi-tool,
    while the merged Gitleaks and SonarQube finding M is counted as multi-tool."""
    twin = raw_finding("Twin rules", ("semgrep", "python.rule-a"), ("semgrep", "python.rule-b"))
    assert [s.tool for s in twin.sources] == ["semgrep", "semgrep"]
    merged = query_fixture()[-1]
    assert [s.tool for s in merged.sources] == ["gitleaks", "sonarqube"]
    assert select([twin], FindingFilter(multi_tool=True)) == []
    assert select([twin], FindingFilter(multi_tool=False)) == [twin]
    both = [twin, merged]
    assert select(both, FindingFilter(multi_tool=True)) == [merged]
    assert select(both, FindingFilter(multi_tool=False)) == [twin]
    alone = summarize([twin])
    assert (alone.total, alone.multi_tool, alone.by_tool) == (1, 0, {"semgrep": 1})
    summary = summarize(both)
    assert (summary.total, summary.multi_tool) == (2, 1)
    assert summary.by_tool == {"gitleaks": 1, "semgrep": 1, "sonarqube": 1}
    report = report_of(manager, findings=both)
    assert report.summary == summary
    only_twin = report_of(manager, findings=[twin]).summary
    assert (only_twin.multi_tool, only_twin.by_tool) == (0, {"semgrep": 1})


def test_paging_covers_the_filtered_set_without_gap_or_overlap(
    manager: AnalysisManager, clock: FakeClock
) -> None:  # FR-RES-03/04
    """ReportService.findings: consecutive pages (offset += limit) concatenate to the whole
    sorted set, in every sort, direction and page size, with an empty page past the end; each
    page states the total and summarizes the whole filtered set, not just its own items."""
    a = retained(manager, findings=query_fixture())
    service = ReportService(manager, clock)
    every = FindingFilter()
    pages = [service.findings(a.id, every, FindingSort.SEVERITY, False, offset, 3)
             for offset in (0, 3, 6, 9)]  # fmt: skip
    assert [letters(p.items) for p in pages] == ["AMC", "BDG", "EF", ""]
    assert [(p.total, p.offset, p.limit) for p in pages] == [(8, 0, 3), (8, 3, 3), (8, 6, 3),
                                                             (8, 9, 3)]  # fmt: skip
    for sort in FindingSort:
        for descending in (False, True):
            expected = EXPECTED_ORDER[sort][::-1] if descending else EXPECTED_ORDER[sort]
            for limit in (1, 3, 5, 8, 500):
                items = [
                    f
                    for offset in range(0, 8 + limit, limit)
                    for f in service.findings(a.id, every, sort, descending, offset, limit).items
                ]
                assert letters(items) == expected, (sort, descending, limit)
    summary = pages[2].summary  # the page holds E and F; the summary counts all 8
    assert (summary.total, summary.suppressed_in_source, summary.multi_tool) == (8, 2, 1)
    assert summary.by_severity.model_dump() == {
        "critical": 2, "high": 2, "medium": 2, "low": 1, "info": 1,
    }  # fmt: skip
    assert summary.by_tool == {"checkov": 1, "gitleaks": 2, "semgrep": 2, "sonarqube": 3,
                               "trivy": 1}  # fmt: skip
    assert summary.by_kind == {"BUG": 1, "CODE_SMELL": 1, "MISCONFIGURATION": 1, "SECRET": 2,
                               "VULNERABILITY": 2, "VULNERABLE_DEPENDENCY": 1}  # fmt: skip
    assert summary.by_category == {"IAC": 1, "QUALITY": 2, "SAST": 2, "SCA": 1, "SECRETS": 2}
    sonar = FindingFilter(tool=frozenset({"sonarqube"}))
    page = service.findings(a.id, sonar, FindingSort.SEVERITY, False, 0, 1)
    assert (page.total, letters(page.items)) == (3, "M")
    assert (page.summary.total, page.summary.multi_tool, page.summary.suppressed_in_source) == (
        3, 1, 0,
    )  # fmt: skip
    assert page.summary.by_tool == {"gitleaks": 1, "sonarqube": 3}
    assert page.summary.by_severity.model_dump() == {
        "critical": 1, "high": 0, "medium": 1, "low": 0, "info": 1,
    }  # fmt: skip
    assert page.summary == summarize(select(a.findings, sonar))
