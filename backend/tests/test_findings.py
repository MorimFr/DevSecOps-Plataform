"""Normalization (Phase 03, section 6): SonarQube mapping, fingerprints, conservative dedup,
summary, effective coverage matrix and limitations. Synthetic data only."""

from __future__ import annotations

from typing import Any

from app.coverage.matrix import EDITION_LIMITATIONS, coverage_rows, limitations
from app.findings.normalize import dedup, summarize
from app.findings.sonar import hotspot_finding, issue_finding, issue_url
from dsp_common.contracts import (
    AdapterInfo,
    Category,
    CoverageEntry,
    CoverageLevel,
    Finding,
    FindingKind,
    InventorySummary,
    Severity,
    ToolState,
    ToolStatus,
)
from dsp_common.findings import make_finding
from dsp_common.masking import REDACTED, scrub

KEY = "dsp-" + "a" * 32
ORIGIN = "http://sonar.localhost:3100"
CANARY = "ghp_SyntheticCanary0123456789abcdefXYZ"


def issue(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "key": "AZsynthetic1",
        "rule": "python:S1192",
        "type": "CODE_SMELL",
        "severity": "MINOR",
        "component": f"{KEY}:src/app.py",
        "textRange": {"startLine": 7, "endLine": 9},
        "message": "Define a constant instead of duplicating this literal.",
    }
    base.update(overrides)
    return base


# ------------------------------------------------------------------ SonarQube mapping
def test_sonar_kinds_stay_distinct() -> None:
    cases = [
        (issue(), Category.QUALITY, FindingKind.CODE_SMELL),
        (issue(type="BUG", rule="python:S5644"), Category.QUALITY, FindingKind.BUG),
        (issue(type="VULNERABILITY", rule="pythonsecurity:S3649"), Category.SAST,
         FindingKind.VULNERABILITY),
        (issue(type="VULNERABILITY", rule="secrets:S6290"), Category.SECRETS, FindingKind.SECRET),
        (issue(type="VULNERABILITY", rule="terraform:S6245"), Category.IAC,
         FindingKind.MISCONFIGURATION),
        (issue(type="CODE_SMELL", rule="docker:S7031"), Category.IAC, FindingKind.CODE_SMELL),
    ]  # fmt: skip
    for item, category, kind in cases:
        f = issue_finding(item, KEY, "26.12", ORIGIN)
        assert (f.category, f.kind) == (category, kind), item["rule"]
    secret = issue_finding(cases[3][0], KEY, "26.12", ORIGIN)
    assert secret.secret_hint == "value withheld"


def test_sonar_severity_prefers_impacts_then_legacy() -> None:
    impacts = issue(impacts=[{"softwareQuality": "MAINTAINABILITY", "severity": "LOW"},
                             {"softwareQuality": "SECURITY", "severity": "BLOCKER"}])  # fmt: skip
    f = issue_finding(impacts, KEY, "26.12", ORIGIN)
    assert f.severity is Severity.CRITICAL and f.sources[0].tool_severity == "BLOCKER"
    for legacy, expected in [("BLOCKER", Severity.CRITICAL), ("CRITICAL", Severity.HIGH),
                             ("MAJOR", Severity.MEDIUM), ("MINOR", Severity.LOW),
                             ("INFO", Severity.INFO), ("???", Severity.MEDIUM)]:  # fmt: skip
        assert issue_finding(issue(severity=legacy), KEY, "1", ORIGIN).severity is expected


def test_sonar_location_link_and_former_hotspot() -> None:
    f = issue_finding(issue(tags=["former-hotspot"]), KEY, "26.12", ORIGIN)
    assert f.location.path == "src/app.py"
    assert (f.location.start_line, f.location.end_line) == (7, 9)
    assert f.sources[0].url == f"{ORIGIN}/sonarqube/project/issues?id={KEY}&open=AZsynthetic1"
    assert "formerly raised as a security hotspot" in f.description
    # A component outside the project and a hostile issue key give no path and no link.
    odd = issue_finding(issue(component="other:x.py", key="a/../b?c"), KEY, "1", ORIGIN)
    assert odd.location.path == "." and odd.sources[0].url is None
    assert issue_url(ORIGIN, KEY, "x" * 65) is None


def test_sonar_hotspot_is_to_review_not_confirmed() -> None:
    h = hotspot_finding(
        {"key": "AZh1", "ruleKey": "python:S5332", "vulnerabilityProbability": "MEDIUM",
         "securityCategory": "encrypt-data", "component": f"{KEY}:a.py", "line": 3,
         "message": "Make sure that using clear-text protocols is safe here."},
        KEY, "26.12", ORIGIN,
    )  # fmt: skip
    assert h.kind is FindingKind.SECURITY_HOTSPOT and h.severity is Severity.MEDIUM
    assert "to review" in h.description
    assert h.sources[0].url == f"{ORIGIN}/sonarqube/security_hotspots?id={KEY}&hotspots=AZh1"


def test_tool_text_is_masked() -> None:
    f = issue_finding(
        issue(message=f"token {CANARY} and https://user:{CANARY}@example.invalid/x"),
        KEY, "1", ORIGIN,
    )  # fmt: skip
    dumped = f.model_dump_json()
    assert CANARY not in dumped
    assert REDACTED in f.title
    assert scrub("plain words stay as they are") == "plain words stay as they are"


# ------------------------------------------------------------------ fingerprints and dedup
def finding(tool: str, rule: str, line: int | None = 5, **kw: Any) -> Finding:
    defaults: dict[str, Any] = {
        "category": Category.SAST,
        "kind": FindingKind.VULNERABILITY,
        "severity": Severity.MEDIUM,
        "title": f"{tool} {rule}",
        "path": "app/db.py",
    }
    defaults.update(kw)
    return make_finding(tool=tool, version="1", rule=rule, start=line, **defaults)


def test_fingerprint_is_stable_and_specific() -> None:
    a, b = finding("semgrep", "r1"), finding("semgrep", "r1")
    assert a.fingerprint == b.fingerprint and len(a.fingerprint) == 64
    others = [
        finding("semgrep", "r2"),
        finding("semgrep", "r1", line=6),
        finding("sonarqube", "r1"),
        finding("semgrep", "r1", path="app/other.py"),
    ]
    assert len({a.fingerprint, *(o.fingerprint for o in others)}) == 5


def test_dedup_exact_and_correlated() -> None:
    semgrep = finding("semgrep", "sqli", cwe=["CWE-89"], severity=Severity.HIGH)
    sonar = finding("sonarqube", "pythonsecurity:S3649", cwe=["CWE-89"],
                    severity=Severity.CRITICAL, suppressed=False)  # fmt: skip
    merged = dedup([semgrep, semgrep, sonar])
    assert len(merged) == 1
    only = merged[0]
    assert {s.tool for s in only.sources} == {"semgrep", "sonarqube"}
    assert only.severity is Severity.CRITICAL and only.cwe == ["CWE-89"]


def test_dedup_is_conservative() -> None:
    base = finding("semgrep", "sqli", cwe=["CWE-89"])
    kept_apart = [
        finding("sonarqube", "x", cwe=["CWE-79"]),  # different CWE
        finding("sonarqube", "y", line=6, cwe=["CWE-89"]),  # different line
        finding("sonarqube", "z", cwe=["CWE-89"], kind=FindingKind.BUG),  # different kind
        finding("semgrep", "other", cwe=["CWE-89"]),  # same tool: never correlated
        finding("sonarqube", "w", line=None, cwe=["CWE-89"]),  # no line: never correlated
    ]
    assert len(dedup([base, *kept_apart])) == 6


def test_dedup_secrets_and_suppression() -> None:
    kw: dict[str, Any] = {"category": Category.SECRETS, "kind": FindingKind.SECRET,
                          "path": "config.env"}  # fmt: skip
    gitleaks = finding("gitleaks", "generic-api-key", line=2, suppressed=True, **kw)
    semgrep = finding("semgrep", "generic.secrets.x", line=2, **kw)
    merged = dedup([gitleaks, semgrep])
    assert len(merged) == 1
    assert not merged[0].suppressed_in_source, "suppressed only if every source says so"
    both = dedup([gitleaks, finding("semgrep", "generic.secrets.x", line=2, suppressed=True, **kw)])
    assert both[0].suppressed_in_source


def test_summary_counts_each_finding_once_per_tool() -> None:
    merged = dedup([
        finding("semgrep", "sqli", cwe=["CWE-89"], severity=Severity.HIGH),
        finding("sonarqube", "S3649", cwe=["CWE-89"], severity=Severity.LOW),
        finding("trivy", "CVE-2099-0001", line=None, category=Category.SCA,
                kind=FindingKind.VULNERABLE_DEPENDENCY, path="requirements.txt"),
    ])  # fmt: skip
    summary = summarize(merged)
    assert summary["flags"] == {"total": 2, "suppressed_in_source": 0, "multi_tool": 1}
    assert summary["tool"] == {"semgrep": 1, "sonarqube": 1, "trivy": 1}
    assert summary["severity"] == {"high": 1, "medium": 1}
    assert summarize([])["flags"]["total"] == 0


# ------------------------------------------------------------------ coverage and limitations
ADAPTERS = [
    AdapterInfo(id="semgrep", display_name="Semgrep CE", version="1", categories=[Category.SAST],
                default_timeout_seconds=60),
    AdapterInfo(id="checkov", display_name="Checkov", version="1", categories=[Category.IAC],
                default_timeout_seconds=60),
    AdapterInfo(id="trivy", display_name="Trivy", version="1", categories=[Category.SCA],
                default_timeout_seconds=60),
]  # fmt: skip
INVENTORY = InventorySummary(
    files=10, text_files=10,
    languages={"python": 4, "cpp": 2},
    ecosystems={"pip": 1},
    iac={"terraform": 2},
    signals={"semgrepignore-file": 1, "nosem": 2},
)  # fmt: skip


def tool(tool_id: str, status: ToolStatus, *entries: CoverageEntry, reason: str | None = None,
         name: str | None = None) -> ToolState:  # fmt: skip
    return ToolState(id=tool_id, display_name=name or tool_id, status=status,
                     coverage=list(entries), reason=reason)  # fmt: skip


def test_coverage_matrix_and_limitations() -> None:
    tools = [
        tool("semgrep", ToolStatus.SUCCEEDED,
             CoverageEntry(subject="python", level=CoverageLevel.FULL),
             CoverageEntry(subject="cpp", level=CoverageLevel.UNAVAILABLE, reason="no rules"),
             name="Semgrep CE"),
        tool("checkov", ToolStatus.TIMED_OUT,
             CoverageEntry(subject="terraform", level=CoverageLevel.FULL),
             reason="time limit reached", name="Checkov"),
        tool("trivy", ToolStatus.NOT_SELECTED, name="Trivy"),
    ]  # fmt: skip
    rows = coverage_rows(tools, INVENTORY, ADAPTERS)
    by_subject = {(r.tool, r.subject): r for r in rows}
    assert by_subject[("semgrep", "python")].category is Category.SAST
    assert by_subject[("semgrep", "cpp")].level is CoverageLevel.UNAVAILABLE
    tf = by_subject[("checkov", "terraform")]
    assert tf.category is Category.IAC and tf.level is CoverageLevel.UNAVAILABLE
    assert tf.reason == "timed_out: time limit reached"
    assert all(r.tool != "trivy" for r in rows)
    notes = limitations(tools, rows, INVENTORY, vulnerability_db_stale=True)
    assert "Checkov TIMED_OUT: time limit reached" in notes
    assert "Trivy was not selected: its domain was not analysed." in notes
    assert "Semgrep CE - cpp: UNAVAILABLE (no rules)" in notes
    assert "Gap - cpp (2 file(s)): no static analysis covered this language." in notes
    assert "Gap - terraform (2 file(s)): no IaC tool covered this content." in notes
    assert "Gap - pip (1 file(s)): no dependency analysis covered these files." in notes
    assert not any(n.startswith("Gap - python") for n in notes)
    assert any("semgrepignore-file (1)" in n for n in notes)
    # Edition limitations: only for tools that ran (Semgrep), never for Checkov/Trivy here.
    assert EDITION_LIMITATIONS["semgrep"] in notes
    assert EDITION_LIMITATIONS["trivy"] not in notes
    assert notes[-1] == "The vulnerability DB is stale: recent advisories may be missing."


def test_unfetched_git_content_is_a_limitation() -> None:
    """A clone never fetches submodules or LFS objects: an analysis of such a repository must say
    so, never look complete (Phase 04)."""
    tools = [tool("semgrep", ToolStatus.SUCCEEDED,
                  CoverageEntry(subject="python", level=CoverageLevel.FULL))]  # fmt: skip
    inventory = InventorySummary(files=3, text_files=3, languages={"python": 1},
                                 signals={"git-submodules": 2, "lfs-pointers": 1})  # fmt: skip
    notes = limitations(tools, coverage_rows(tools, inventory, ADAPTERS), inventory)
    assert ("Git submodules declared (2): their content was not fetched and was not analysed."
            in notes)  # fmt: skip
    assert ("Git LFS pointer files (1): the stored objects were not fetched and were not "
            "analysed." in notes)  # fmt: skip
    assert not any("tool configuration was ignored" in n for n in notes)


def test_full_coverage_lists_only_edition_limitations() -> None:
    tools = [tool("semgrep", ToolStatus.SUCCEEDED,
                  CoverageEntry(subject="python", level=CoverageLevel.FULL)),
             tool("gitleaks", ToolStatus.SUCCEEDED,
                  CoverageEntry(subject="working-tree", level=CoverageLevel.FULL))]  # fmt: skip
    inventory = InventorySummary(files=1, text_files=1, languages={"python": 1})
    rows = coverage_rows(tools, inventory, ADAPTERS)
    # Constant edition limitations are listed, but they are not coverage rows: the tools stay
    # SUCCEEDED and the analysis can be COMPLETED (COVERAGE-MATRIX section 1).
    assert limitations(tools, rows, inventory) == [EDITION_LIMITATIONS["semgrep"]]
    assert all(r.level is CoverageLevel.FULL for r in rows)
