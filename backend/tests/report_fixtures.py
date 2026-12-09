"""Synthetic retained analyses for the reporting tests (Phase 05). No real code, no real secret."""

from __future__ import annotations

from typing import Final

from app.analyses.manager import Analysis, AnalysisManager
from dsp_common.contracts import (
    AdapterInfo,
    AnalysisState,
    Category,
    CoverageEntry,
    CoverageLevel,
    CreateAnalysisRequest,
    Finding,
    FindingKind,
    InventorySummary,
    PackageRef,
    Severity,
    SonarSummary,
    SourceSpec,
    ToolSelection,
    ToolState,
    ToolStatus,
    VulnDbInfo,
)
from dsp_common.findings import make_finding

ANALYSIS_ID: Final = "c0ffee" + "0" * 26
# Canary values: they must never appear unmasked in any export (ST-SEC-01/02).
CANARY_TOKEN: Final = "ghp_" + "SyntheticReportCanary0123456789abcdEF"
CANARY_PASSWORD: Final = "Synthetic-Pass-7h3x9Qz"
SONAR_LINK: Final = "http://sonar.localhost:3100/sonarqube/project/issues?id=x&open=AZx"

REPORT_ADAPTERS: Final = [
    AdapterInfo(id="semgrep", display_name="Semgrep CE", version="1.187.0",
                categories=[Category.SAST], default_timeout_seconds=600),
    AdapterInfo(id="gitleaks", display_name="Gitleaks", version="8.30.1",
                categories=[Category.SECRETS], default_timeout_seconds=600),
    AdapterInfo(id="trivy", display_name="Trivy", version="0.70.0",
                categories=[Category.SCA], default_timeout_seconds=600),
    AdapterInfo(id="checkov", display_name="Checkov", version="3.4.11",
                categories=[Category.IAC], default_timeout_seconds=600),
    AdapterInfo(id="sonarqube", display_name="SonarQube", version="26.12",
                categories=[Category.SAST, Category.QUALITY], default_timeout_seconds=900),
]  # fmt: skip

SEVERITIES: Final = list(Severity)

# ST-XSS-01..04 payload corpus: markup, attribute breakers, script and style injection, URL
# schemes, CSS fetches, template syntax, control and bidi characters.
HOSTILE: Final = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "'><svg/onload=alert(1)>",
    "javascript:alert(document.cookie)",
    "</style><script>fetch('http://attacker.invalid/x')</script>",
    "<link rel=stylesheet href=http://attacker.invalid/a.css>",
    "<style>@import url(http://attacker.invalid/b.css);</style>",
    '<a href="http://attacker.invalid">click</a>',
    "<iframe src=//attacker.invalid></iframe>",
    "<object data=file:///etc/passwd></object>",
    "{{ 7*7 }} {% raw %} ${7*7}",
    "<!-- --><meta http-equiv=refresh content=0;url=http://attacker.invalid>",
    "‮evil‬ <b>bold</b> &amp; &lt;",
    "background:url(http://attacker.invalid/c.png)",
    "@font-face{src:url(http://attacker.invalid/f.woff)}",
]


def tool(
    tool_id: str,
    status: ToolStatus,
    *entries: CoverageEntry,
    reason: str | None = None,
    findings: int = 0,
) -> ToolState:
    names = {a.id: a for a in REPORT_ADAPTERS}
    return ToolState(
        id=tool_id,
        display_name=names[tool_id].display_name,
        status=status,
        reason=reason,
        started_at=1_000_100.0,
        finished_at=1_000_160.5,
        findings=findings,
        coverage=list(entries),
        version=names[tool_id].version,
        metadata={"rules": "pack-2026.12"} if tool_id == "semgrep" else {},
    )


def make_findings(count: int, *, hostile: bool = False, unique_rules: int = 40) -> list[Finding]:
    out: list[Finding] = []
    tools = ("semgrep", "gitleaks", "trivy", "checkov", "sonarqube")
    for i in range(count):
        name = tools[i % len(tools)]
        payload = HOSTILE[i % len(HOSTILE)] if hostile else ""
        kind = {
            "semgrep": FindingKind.VULNERABILITY,
            "gitleaks": FindingKind.SECRET,
            "trivy": FindingKind.VULNERABLE_DEPENDENCY,
            "checkov": FindingKind.MISCONFIGURATION,
            "sonarqube": FindingKind.CODE_SMELL,
        }[name]
        category = {
            "semgrep": Category.SAST,
            "gitleaks": Category.SECRETS,
            "trivy": Category.SCA,
            "checkov": Category.IAC,
            "sonarqube": Category.QUALITY,
        }[name]
        f = make_finding(
            tool=name,
            version="1.0",
            rule=f"{name}.rule-{i % unique_rules}{payload[:40]}",
            category=category,
            kind=kind,
            severity=SEVERITIES[i % len(SEVERITIES)],
            title=f"Synthetic finding {i}" + (f" {payload}" if payload else ""),
            description=f"Rule description {i % unique_rules}. {payload} " * 3,
            path=f"src/module_{i % 97}/file_{i}{payload[:30]}.py",
            start=i % 900 + 1,
            end=i % 900 + 3,
            tool_severity="HIGH",
            cwe=[f"CWE-{79 + i % 5}"],
            cve=[f"CVE-2026-{10000 + i}"] if name == "trivy" else [],
            package=PackageRef(
                ecosystem="pip", name=f"pkg{payload[:20]}", version="1.0", fixed_version="1.1"
            )
            if name == "trivy"
            else None,
            references=[
                "https://cwe.mitre.org/data/definitions/79.html",
                "javascript:alert(1)",
                "http://insecure.invalid/x",
            ],
            suppressed=i % 17 == 0,
            secret_hint="40 characters, value withheld" if name == "gitleaks" else None,
            url=SONAR_LINK if name == "sonarqube" else None,
        )
        out.append(f)
    return out


def retained(
    manager: AnalysisManager,
    *,
    state: AnalysisState = AnalysisState.PARTIAL,
    findings: list[Finding] | None = None,
    source: SourceSpec | None = None,
    analysis_id: str = ANALYSIS_ID,
    tools: list[ToolState] | None = None,
) -> Analysis:
    """A terminal analysis held in memory as if it had just finished."""
    manager.adapters = list(REPORT_ADAPTERS)
    now = manager.clock.now()
    src = source or SourceSpec(kind="git", url="https://github.com/octo/repo.git", ref="main")
    tools = tools or [
        tool("semgrep", ToolStatus.SUCCEEDED,
             CoverageEntry(subject="python", level=CoverageLevel.FULL), findings=3),
        tool("gitleaks", ToolStatus.LIMITED,
             CoverageEntry(subject="all-files", level=CoverageLevel.REDUCED,
                           reason="history capped"), reason="history capped at 500 commits"),
        tool("trivy", ToolStatus.SUCCEEDED,
             CoverageEntry(subject="pip", level=CoverageLevel.FULL)),
        tool("checkov", ToolStatus.TIMED_OUT,
             CoverageEntry(subject="terraform", level=CoverageLevel.FULL),
             reason="time limit reached"),
        tool("sonarqube", ToolStatus.SUCCEEDED,
             CoverageEntry(subject="javascript", level=CoverageLevel.UNAVAILABLE,
                           reason="SonarJS needs a Node.js bridge server (ADR-030)")),
    ]  # fmt: skip
    a = Analysis(
        id=analysis_id,
        request=CreateAnalysisRequest(source=src),
        selections=[ToolSelection(id=t.id) for t in tools],
        tools=tools,
        created_at=now - 120,
        updated_at=now,
        state=state,
        terminal_at=now - 5,
        retention_expires_at=now - 5 + manager.settings.retention_seconds,
        findings=findings if findings is not None else make_findings(25),
        inventory=InventorySummary(
            files=40,
            bytes=123456,
            text_files=38,
            languages={"python": 30, "javascript": 4},
            ecosystems={"pip": 1},
            iac={"terraform": 2},
            signals={"semgrepignore-file": 1},
        ),
        sonar_summary=SonarSummary(
            project_key=f"dsp-{analysis_id}",
            project_url="http://sonar.localhost:3100/sonarqube/dashboard",
            quality_gate="ERROR",
            measures={"ncloc": "1200"},
            counts={"CODE_SMELL": 5},
        ),
        vulnerability_db=VulnDbInfo(
            present=True,
            schema_version=2,
            updated_at="2026-12-08T00:00:00+00:00",
            age_hours=20.0,
            stale=False,
        ),
    )
    manager.analyses[a.id] = a
    return a
