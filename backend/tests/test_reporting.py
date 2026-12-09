"""Reporting engine (Phase 05): report v1 and its schema, masking, classification and coverage
first (FT-COV-03), result queries (FR-RES-03/04), HTML/PDF rendering, i18n. Synthetic data only.

Lifecycle, API and XSS tests: ``test_report_api.py`` and ``test_report_xss.py``.
"""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from app.analyses.manager import AnalysisManager
from app.reporting.build import build_report, source_descriptor
from app.reporting.html import CSP, CSS, render_text
from app.reporting.i18n import EN, MESSAGES, PT_BR, MissingTranslationError, translator
from app.reporting.query import FindingFilter, select
from dsp_common.contracts import (
    AnalysisState,
    Category,
    CoverageLevel,
    Finding,
    FindingKind,
    FindingSource,
    GitCredential,
    Location,
    Severity,
    SourceSpec,
    ToolStatus,
)
from dsp_common.export_schemas import report_schema
from dsp_common.masking import REDACTED
from dsp_common.report import FindingSort, Report
from tests.conftest import FakeClock, FakeScanner, settings
from tests.report_fixtures import (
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
    assert all(s.url is None for f in report.findings for s in f.sources)
    assert all(r.startswith("https://") for f in report.findings for r in f.references)
    refs = json.dumps([f.references for f in report.findings])
    assert "javascript:" not in refs and "http://insecure.invalid" not in dumped
    # The live API keeps the links while the analysis is retained (FR-RES-05).
    assert any(s.url == SONAR_LINK for f in manager.results(report.analysis.id).findings
               for s in f.sources)  # fmt: skip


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
    import hashlib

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


def test_pdf_source_lists_rule_descriptions_once_and_bounded(manager: AnalysisManager) -> None:
    report = report_of(manager, findings=make_findings(500, unique_rules=400))
    html = render_text(report, "en", print_mode=True)
    assert html.count('class="rule"') == 300  # capped; the rest is announced
    assert "+" in html and "the HTML and JSON exports carry the full text" in html
    assert html.count('<p class="f">') == 500
    assert "<details" not in html


# ------------------------------------------------------------------ queries
def test_filters_sorting_and_paging() -> None:  # FR-RES-03/04
    findings = make_findings(100)
    by = lambda **kw: select(findings, FindingFilter(**kw))  # noqa: E731
    assert len(by()) == 100
    assert {f.severity for f in by(severity=frozenset({Severity.HIGH}))} == {Severity.HIGH}
    assert {f.kind for f in by(kind=frozenset({FindingKind.SECRET}))} == {FindingKind.SECRET}
    assert {f.category for f in by(category=frozenset({Category.IAC}))} == {Category.IAC}
    assert all(f.sources[0].tool == "trivy" for f in by(tool=frozenset({"trivy"})))
    assert all(f.suppressed_in_source for f in by(suppressed=True))
    assert len(by(suppressed=True)) + len(by(suppressed=False)) == 100
    assert by(multi_tool=True) == []
    assert all("CWE-80" in f.cwe for f in by(cwe="cwe-80"))
    assert all(f.location.path.startswith("src/module_1/") for f in by(path_prefix="src/module_1/"))
    assert {f.title for f in by(text="FINDING 42")} == {"Synthetic finding 42"}
    assert len(by(text="semgrep.rule-3")) > 0  # rule identifiers are searched too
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
