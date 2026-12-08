"""Real adapters without the tools (Phase 03, sections 3 and 6): command invariants (platform
configuration only, telemetry and updates off, ``--`` before paths, secrets never in argv) and
parsers fed with synthetic tool outputs (severity, kinds, suppressions, masking, coverage,
exit codes). The tools themselves run in the image checks (deploy/tests/engine_check.py)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from dsp_common.contracts import (
    AnalysisOptions,
    Category,
    CoverageLevel,
    FindingKind,
    Severity,
    SonarTarget,
)
from engine.adapters.base import ToolContext
from engine.adapters.checkov import CheckovAdapter
from engine.adapters.common import CONFIG_DIR
from engine.adapters.gitleaks import GitleaksAdapter
from engine.adapters.real import default_adapters
from engine.adapters.semgrep import SemgrepAdapter
from engine.adapters.sonarqube import SonarQubeAdapter
from engine.adapters.trivy import DB_MISSING_EXIT, TrivyAdapter
from engine.inventory import Inventory
from engine.sandbox.runner import RunOutcome
from engine.vulndb import VulnDbStore
from tests.conftest import TEST_LIMITS

CANARY = "AKIASYNTHETIC0CANARY9"
# Built at runtime: this file holds no complete key-shaped literal (push protection and the
# repository secret scan would flag it). The value under test is unchanged.
LONG_CANARY = "_".join(("sk", "live", "SyntheticCanaryValue0123456789abcdef"))
OK = RunOutcome(0, False, False, 0.1, 0)


def context(
    tmp_path: Path, tool: str, inventory: Inventory | None = None, **kw: Any
) -> ToolContext:
    dirs = {}
    for name in ("src", "out", "work", "home", "tmp"):
        dirs[name] = tmp_path / name
        dirs[name].mkdir(parents=True, exist_ok=True)
    return ToolContext(
        job_id="a" * 32,
        tool_id=tool,
        src=dirs["src"],
        out_dir=dirs["out"],
        work_dir=dirs["work"],
        home=dirs["home"],
        tmp=dirs["tmp"],
        inventory=inventory or Inventory(files=1, text_files=1),
        limits=TEST_LIMITS,
        timeout=60,
        **kw,
    )


def write(ctx: ToolContext, name: str, data: object) -> None:
    (ctx.out_dir / name).write_text(json.dumps(data), encoding="utf-8")


def test_registry_has_the_five_approved_tools() -> None:
    ids = [a.id for a in default_adapters(VulnDbStore(Path("/nonexistent")))]
    assert ids == ["gitleaks", "semgrep", "trivy", "checkov", "sonarqube"]


# ------------------------------------------------------------------ command invariants
def test_commands_use_platform_configuration_only(tmp_path: Path) -> None:
    sonar = SonarTarget(project_key="dsp-" + "a" * 32, token="sqa_" + "f" * 40)
    ctx = context(tmp_path, "x", sonar=sonar)
    ctx.scratch["db_dir"] = str(tmp_path / "db")
    gitleaks = GitleaksAdapter().build_command(ctx).argv
    semgrep = SemgrepAdapter().build_command(ctx)
    trivy = TrivyAdapter(VulnDbStore(tmp_path)).build_command(ctx).argv
    checkov = CheckovAdapter().build_command(ctx)
    sonarqube = SonarQubeAdapter().build_command(ctx)
    # Positional snapshot paths come after "--" (no option injection from a path).
    for argv in (gitleaks, semgrep.argv, trivy):
        assert argv[-2:] == ["--", str(ctx.src)]
    assert f"--directory={ctx.src}" in checkov.argv
    # Platform configuration, never the repository's (ADR-018).
    assert str(CONFIG_DIR / "gitleaks.toml") in gitleaks
    assert str(CONFIG_DIR / "gitleaksignore") in gitleaks
    assert "--redact" in gitleaks
    assert {"--metrics", "--disable-version-check", "--oss-only", "--disable-nosem",
            "--x-ignore-semgrepignore-files", "--no-git-ignore"} <= set(semgrep.argv)  # fmt: skip
    assert semgrep.argv[semgrep.argv.index("--metrics") + 1] == "off"
    assert semgrep.env_extra["SEMGREP_SEND_METRICS"] == "off"
    assert {"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry",
            "--skip-version-check"} <= set(trivy)  # fmt: skip
    assert trivy[trivy.index("--scanners") + 1] == "vuln", "licences are off by default"
    assert str(CONFIG_DIR / "trivyignore") in trivy
    assert {"--skip-download", "--skip-results-upload"} <= set(checkov.argv)
    assert checkov.argv[checkov.argv.index("--download-external-modules") + 1] == "false"
    assert checkov.env_extra["BC_SKIP_MAPPING"] == "TRUE"
    assert "--compact" in checkov.argv
    assert "--quiet" not in checkov.argv, "quiet JSON drops skipped checks and parse errors"
    # No tool but SonarQube may connect anywhere; SonarQube only to its own port.
    for command in (semgrep, checkov):
        assert command.connect_ports == ()
    assert sonarqube.connect_ports == (9000,)
    # The analysis token travels in the environment only (never argv: /proc/<pid>/cmdline).
    assert all(sonar.token not in arg for arg in sonarqube.argv)
    assert sonarqube.env_extra["SONAR_TOKEN"] == sonar.token
    assert "-Dsonar.scm.disabled=true" in sonarqube.argv
    assert f"-Dproject.settings={CONFIG_DIR / 'sonar-project.properties'}" in sonarqube.argv
    # No build, no bytecode (ADR-023): Java sources and binaries excluded, and no
    # sonar.java.binaries / sonar.java.libraries workaround in argv or environment.
    exclusions = next(a for a in sonarqube.argv if a.startswith("-Dsonar.exclusions="))
    assert {"**/*.java", "**/*.class", "**/*.jar"} <= set(exclusions.split("=", 1)[1].split(","))
    assert not any("sonar.java." in a for a in sonarqube.argv)
    assert not any(
        "java.binaries" in v or "java.libraries" in v for v in sonarqube.env_extra.values()
    )
    # "Findings found" never fails a tool (FT-CLS-03): neutralized exit codes.
    assert gitleaks[gitleaks.index("--exit-code") + 1] == "0"
    assert "--soft-fail" in checkov.argv
    assert "--error" not in semgrep.argv and "--exit-code" not in trivy
    licences = context(tmp_path / "l", "trivy", options=AnalysisOptions(trivy_licenses=True))
    licences.scratch["db_dir"] = str(tmp_path / "db")
    argv = TrivyAdapter(VulnDbStore(tmp_path)).build_command(licences).argv
    assert argv[argv.index("--scanners") + 1] == "vuln,license"


# ------------------------------------------------------------------ Gitleaks
def test_gitleaks_findings_never_carry_the_value(tmp_path: Path) -> None:
    inventory = Inventory(files=2, text_files=2, oversized_text_files=1,
                          signals={"gitleaks-allow": 3})  # fmt: skip
    ctx = context(tmp_path, "gitleaks", inventory)
    report = [{
        "RuleID": "aws-access-token", "Description": "AWS access key", "StartLine": 3,
        "EndLine": 3, "File": f"{ctx.src}/config/settings.py", "Secret": CANARY,
        "Match": f"key = {CANARY}", "Line": f"key = '{CANARY}'",
    }]  # fmt: skip
    write(ctx, "gitleaks.json", report)
    result = GitleaksAdapter().parse(ctx, OK, 100)
    assert result.valid and len(result.findings) == 1
    f = result.findings[0]
    assert (f.category, f.kind, f.severity) == (Category.SECRETS, FindingKind.SECRET, Severity.HIGH)
    assert f.location.path == "config/settings.py" and f.location.start_line == 3
    assert CANARY not in f.model_dump_json()
    assert f.secret_hint is not None and "withheld" in f.secret_hint
    levels = {e.subject: e.level for e in result.coverage}
    assert levels == {"working-tree": CoverageLevel.FULL, "oversized-files": CoverageLevel.REDUCED,
                      "inline-suppressions": CoverageLevel.REDUCED}  # fmt: skip


@pytest.mark.parametrize(
    ("outcome", "report", "reason"),
    [
        (RunOutcome(1, False, False, 0.1, 0), [], "tool exited with 1"),
        (RunOutcome(125, False, False, 0.1, 0), [], "sandbox unavailable: the tool did not run"),
        (RunOutcome(-9, False, False, 0.1, 0), [], "tool killed by signal 9"),
        (OK, None, "no output file"),
        (OK, {"not": "a list"}, "invalid output"),
        (OK, ["not an object"], "invalid finding in output"),
    ],
)
def test_gitleaks_failures_are_never_empty_results(
    tmp_path: Path, outcome: RunOutcome, report: object, reason: str
) -> None:
    ctx = context(tmp_path, "gitleaks")
    if report is not None:
        write(ctx, "gitleaks.json", report)
    result = GitleaksAdapter().parse(ctx, outcome, 100)
    assert not result.valid and result.reason == reason


def test_gitleaks_output_is_capped(tmp_path: Path) -> None:
    ctx = context(tmp_path, "gitleaks")
    write(ctx, "gitleaks.json", [{"RuleID": "r", "File": f"{ctx.src}/f{i}", "StartLine": 1}
                                 for i in range(5)])  # fmt: skip
    result = GitleaksAdapter().parse(ctx, OK, 3)
    assert result.valid and result.truncated and len(result.findings) == 3


def test_output_file_must_be_a_regular_file(tmp_path: Path) -> None:
    ctx = context(tmp_path, "gitleaks")
    target = tmp_path / "elsewhere.json"
    target.write_text("[]", encoding="utf-8")
    (ctx.out_dir / "gitleaks.json").symlink_to(target)
    result = GitleaksAdapter().parse(ctx, OK, 10)
    assert not result.valid and result.reason == "no output file"


# ------------------------------------------------------------------ Semgrep
def semgrep_result(
    ctx: ToolContext, rule: str, path: str, line: int, **meta: Any
) -> dict[str, Any]:
    return {
        "check_id": f"opt.tools.rules.semgrep.{rule}",
        "path": f"{ctx.src}/{path}",
        "start": {"line": line, "col": 1},
        "end": {"line": line + 1, "col": 1},
        "extra": {"severity": meta.pop("severity", "ERROR"),
                  "message": meta.pop("message", "Synthetic message."),
                  "metadata": meta, "lines": "requires login"},
    }  # fmt: skip


def test_semgrep_classification_and_suppression_markers(tmp_path: Path) -> None:
    inventory = Inventory(files=3, text_files=3, languages={"python": 2, "cpp": 1},
                          iac={"terraform": 1})  # fmt: skip
    ctx = context(tmp_path, "semgrep", inventory)
    (ctx.src / "app.py").write_text("x = 1\nquery(x)  # nosemgrep\n\nother()\n", encoding="utf-8")
    results = [
        semgrep_result(ctx, "python.lang.security.audit.sqli", "app.py", 2,
                       category="security", cwe=["CWE-89: SQL Injection"],
                       references=["https://example.invalid/a", "javascript:alert(1)"],
                       message=f"Found {LONG_CANARY} in a query"),
        semgrep_result(ctx, "python.lang.correctness.useless-eqeq", "app.py", 4,
                       category="correctness", severity="WARNING"),
        semgrep_result(ctx, "terraform.aws.security.open-sg", "main.tf", 1, category="security"),
        semgrep_result(ctx, "generic.secrets.security.detected-aws-key", "app.py", 1,
                       category="security", severity="INFO"),
    ]  # fmt: skip
    errors = [
        {"type": "Syntax error", "path": f"{ctx.src}/broken.py"},
        {"type": "Timeout", "path": f"{ctx.src}/broken.py"},
        {"type": "Syntax error", "path": "/opt/tools/rules/semgrep/x.yaml"},  # a rule, not a file
    ]
    write(ctx, "semgrep.json", {"results": results, "errors": errors})
    result = SemgrepAdapter().parse(ctx, OK, 100)
    assert result.valid
    sqli, bug, iac, secret = result.findings
    assert (sqli.category, sqli.kind, sqli.severity) == (
        Category.SAST, FindingKind.VULNERABILITY, Severity.HIGH)  # fmt: skip
    assert sqli.sources[0].tool_rule_id == "python.lang.security.audit.sqli"
    assert sqli.cwe == ["CWE-89"] and sqli.references == ["https://example.invalid/a"]
    assert sqli.suppressed_in_source, "a nosemgrep marker on the line is shown, not hidden"
    assert LONG_CANARY not in sqli.model_dump_json()
    assert "requires login" not in sqli.model_dump_json(), "no snippet in a finding"
    assert (bug.category, bug.kind, bug.severity) == (
        Category.QUALITY,
        FindingKind.BUG,
        Severity.MEDIUM,
    )
    assert not bug.suppressed_in_source
    assert (iac.category, iac.kind) == (Category.IAC, FindingKind.MISCONFIGURATION)
    assert (secret.kind, secret.severity) == (FindingKind.SECRET, Severity.LOW)
    levels = {e.subject: (e.level, e.reason) for e in result.coverage}
    assert levels["python"][0] is CoverageLevel.FULL
    assert levels["cpp"][0] is CoverageLevel.UNAVAILABLE
    assert levels["parse-errors"] == (
        CoverageLevel.REDUCED,
        "1 file(s) only partly analysed (syntax error, timeout or memory limit)",
    )
    assert "rules" in result.metadata


def test_semgrep_rejects_malformed_output(tmp_path: Path) -> None:
    ctx = context(tmp_path, "semgrep")
    write(ctx, "semgrep.json", {"results": [{"check_id": "x"}]})
    assert SemgrepAdapter().parse(ctx, OK, 10).reason == "invalid finding in output"
    write(ctx, "semgrep.json", {"errors": []})
    assert SemgrepAdapter().parse(ctx, OK, 10).reason == "invalid output"
    (ctx.out_dir / "semgrep.json").write_text("{not json", encoding="utf-8")
    assert SemgrepAdapter().parse(ctx, OK, 10).reason == "invalid output"


# ------------------------------------------------------------------ Trivy
TRIVY_REPORT: dict[str, Any] = {
    "Results": [{
        "Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-0001", "PkgName": "synthetic-lib",
            "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1", "Severity": "CRITICAL",
            "Title": "Synthetic issue", "CweIDs": ["CWE-502"],
            "PrimaryURL": "https://example.invalid/CVE-2099-0001",
        }, {
            "VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "other-lib",
            "InstalledVersion": "2.0", "Severity": "UNKNOWN",
        }],
        "Licenses": [{"Name": "GPL-3.0", "PkgName": "synthetic-lib", "Category": "restricted",
                      "Severity": "HIGH", "Link": "https://example.invalid/gpl"}],
    }]
}  # fmt: skip


def trivy_ctx(tmp_path: Path, **kw: Any) -> ToolContext:
    inventory = Inventory(
        files=1, text_files=1, ecosystems={"python-requirements": 1, "npm-manifest-only": 1}
    )
    ctx = context(tmp_path, "trivy", inventory, **kw)
    ctx.scratch.update(db_dir=str(tmp_path / "db"), db_updated_at="2026-12-07T06:00:00+00:00",
                       db_age_hours="30.0", db_stale="")  # fmt: skip
    write(ctx, "trivy.json", TRIVY_REPORT)
    return ctx


def test_trivy_vulnerabilities(tmp_path: Path) -> None:
    ctx = trivy_ctx(tmp_path)
    result = TrivyAdapter(VulnDbStore(tmp_path)).parse(ctx, OK, 100)
    assert result.valid and len(result.findings) == 2, "licences are off by default"
    cve, ghsa = result.findings
    assert (cve.category, cve.kind, cve.severity) == (
        Category.SCA, FindingKind.VULNERABLE_DEPENDENCY, Severity.CRITICAL)  # fmt: skip
    assert cve.cve == ["CVE-2099-0001"] and cve.cwe == ["CWE-502"]
    assert cve.package is not None and cve.package.fixed_version == "1.0.1"
    assert cve.location.path == "requirements.txt" and cve.location.start_line is None
    assert ghsa.cve == [] and ghsa.severity is Severity.INFO
    assert cve.fingerprint != ghsa.fingerprint
    assert result.metadata["licenses"] == "off"
    assert result.metadata["vulnerability_db_updated_at"].startswith("2026-12-07")
    levels = {e.subject: e.level for e in result.coverage}
    assert levels["python-requirements"] is CoverageLevel.FULL
    assert levels["npm-manifest-only"] is CoverageLevel.UNAVAILABLE
    assert all(e.subject != "vulnerability-db" for e in result.coverage)


def test_trivy_licences_when_enabled_and_stale_db(tmp_path: Path) -> None:
    ctx = trivy_ctx(tmp_path, options=AnalysisOptions(trivy_licenses=True))
    ctx.scratch.update(db_stale="1", db_age_hours="200.0")
    result = TrivyAdapter(VulnDbStore(tmp_path)).parse(ctx, OK, 100)
    licence = [f for f in result.findings if f.kind is FindingKind.LICENSE]
    assert len(licence) == 1 and licence[0].severity is Severity.HIGH
    levels = {e.subject: e.level for e in result.coverage}
    assert levels["licenses"] is CoverageLevel.FULL
    assert levels["vulnerability-db"] is CoverageLevel.REDUCED


@pytest.mark.anyio
async def test_trivy_without_a_database_does_not_run(tmp_path: Path) -> None:
    adapter = TrivyAdapter(VulnDbStore(tmp_path))
    ctx = context(tmp_path, "trivy")

    class NeverRun:
        async def run(self, *args: Any, **kwargs: Any) -> RunOutcome:
            raise AssertionError("Trivy must not start without a usable DB")

    outcome = await adapter.run(ctx, NeverRun(), {}, asyncio.Event())  # type: ignore[arg-type]
    assert outcome.returncode == DB_MISSING_EXIT
    result = adapter.parse(ctx, outcome, 10)
    assert not result.valid
    assert result.reason is not None and "vulnerability DB update" in result.reason


# ------------------------------------------------------------------ Checkov
def test_checkov_failed_and_skipped_checks(tmp_path: Path) -> None:
    inventory = Inventory(files=2, text_files=2, iac={"terraform": 1, "helm": 1})
    ctx = context(tmp_path, "checkov", inventory)
    check = {"check_id": "CKV_AWS_20", "check_name": "S3 bucket is public",
             "file_path": "/main.tf", "file_line_range": [3, 9], "resource": "aws_s3_bucket.x",
             "severity": None, "guideline": "https://example.invalid/ckv_aws_20"}  # fmt: skip
    skipped = {**check, "check_id": "CKV_AWS_21", "severity": "LOW", "file_line_range": [10, 12]}
    reports = [
        {"check_type": "terraform", "results": {"failed_checks": [check],
                                                 "skipped_checks": [skipped],
                                                 "parsing_errors": ["/broken.tf"]}},
        {"check_type": "dockerfile", "summary": {"passed": 0}},
    ]  # fmt: skip
    write(ctx, "results_json.json", reports)
    result = CheckovAdapter().parse(ctx, OK, 100)
    assert result.valid and len(result.findings) == 2
    failed, skip = result.findings
    assert (failed.category, failed.kind) == (Category.IAC, FindingKind.MISCONFIGURATION)
    assert failed.severity is Severity.MEDIUM and failed.sources[0].tool_severity == "unrated"
    assert failed.location.path == "main.tf" and (
        failed.location.start_line,
        failed.location.end_line,
    ) == (3, 9)
    assert not failed.suppressed_in_source
    assert skip.suppressed_in_source and skip.severity is Severity.LOW
    assert "checkov:skip" in skip.description
    levels = {e.subject: e.level for e in result.coverage}
    assert levels["terraform"] is CoverageLevel.FULL
    assert levels["helm"] is CoverageLevel.UNAVAILABLE, "never rendered (no repository code)"
    assert levels["parse-errors"] is CoverageLevel.REDUCED


def test_checkov_single_report_and_invalid_output(tmp_path: Path) -> None:
    ctx = context(tmp_path, "checkov")
    write(ctx, "results_json.json", {"check_type": "terraform", "results": {"failed_checks": []}})
    assert CheckovAdapter().parse(ctx, OK, 10).valid
    write(ctx, "results_json.json", {"check_type": "terraform", "results": ["x"]})
    assert CheckovAdapter().parse(ctx, OK, 10).reason == "invalid output"


def test_checkov_ci_frameworks_with_few_policies_are_reduced(tmp_path: Path) -> None:
    iac = {"azure-pipelines": 1, "github-actions": 1, "ansible": 1}
    inventory = Inventory(files=3, text_files=3, iac=iac)
    plan = {e.subject: e for e in CheckovAdapter().coverage_plan(inventory, None)}
    assert plan["azure-pipelines"].level is CoverageLevel.REDUCED
    assert plan["azure-pipelines"].reason is not None and "jobs" in plan["azure-pipelines"].reason
    assert plan["github-actions"].level is CoverageLevel.FULL
    assert plan["ansible"].level is CoverageLevel.FULL


# ------------------------------------------------------------------ per-tool limits
class RecordingRunner:
    def __init__(self) -> None:
        self.limits: Any = None
        self.cwd: Any = None

    async def run(self, *args: Any, **kwargs: Any) -> RunOutcome:
        self.limits = kwargs["limits"]
        self.cwd = kwargs["cwd"]
        return OK


@pytest.mark.anyio
async def test_per_tool_limits_override_only_their_own_field(tmp_path: Path) -> None:
    sonar = SonarTarget(project_key="dsp-" + "c" * 32, token="sqa_" + "d" * 40)
    ctx = context(tmp_path, "sonarqube", sonar=sonar)
    runner = RecordingRunner()
    await SonarQubeAdapter().run(ctx, runner, {}, asyncio.Event())  # type: ignore[arg-type]
    # SonarScanner stores downloaded analyzers (SonarJS: 128.5 MB) in the job's tmpfs home.
    assert runner.limits.fsize_bytes == SonarQubeAdapter.file_size_bytes == 256 * 1024**2
    assert runner.limits.address_space_bytes == SonarQubeAdapter.address_space_bytes
    assert (runner.limits.cpu_seconds, runner.limits.nofile) == (
        TEST_LIMITS.cpu_seconds,
        TEST_LIMITS.nofile,
    )
    gitleaks = RecordingRunner()
    await GitleaksAdapter().run(context(tmp_path / "g", "gitleaks"), gitleaks, {}, asyncio.Event())  # type: ignore[arg-type]
    assert gitleaks.limits.fsize_bytes == TEST_LIMITS.fsize_bytes, "default: the worker's cap"
    # Platform cwd (ADR-018): the tool's own work directory, never the repository snapshot.
    assert runner.cwd == ctx.work_dir and runner.cwd != ctx.src
    assert gitleaks.cwd == tmp_path / "g" / "work"


# ------------------------------------------------------------------ SonarQube (scanner side)
def test_sonarqube_reports_the_compute_engine_task(tmp_path: Path) -> None:
    target = SonarTarget(project_key="dsp-" + "b" * 32, token="sqa_" + "e" * 40)
    ctx = context(tmp_path, "sonarqube", Inventory(files=1, text_files=1,
                                                    languages={"python": 1, "javascript": 1}),
                  sonar=target)  # fmt: skip
    (ctx.out_dir / "report-task.txt").write_text(
        "projectKey=x\nceTaskId=AZsynthetic_Task-1\nceTaskUrl=http://x\n", encoding="utf-8"
    )
    result = SonarQubeAdapter().parse(ctx, OK, 10)
    assert result.valid and result.findings == []
    assert result.metadata["ce_task"] == "AZsynthetic_Task-1"
    assert result.metadata["project_key"] == target.project_key
    levels = {e.subject: e.level for e in result.coverage}
    assert levels["python"] is CoverageLevel.FULL
    assert levels["javascript"] is CoverageLevel.UNAVAILABLE, "SonarJS needs bind (ADR-030)"
    assert "secrets" not in levels, "Gitleaks' domain: SonarQube claims no secrets coverage"
    (ctx.out_dir / "report-task.txt").write_text("ceTaskId=../../etc\n", encoding="utf-8")
    bad = SonarQubeAdapter().parse(ctx, OK, 10)
    assert not bad.valid and bad.reason == "no Compute Engine task in the scanner report"


@pytest.mark.anyio
async def test_sonarqube_without_a_project_does_not_run(tmp_path: Path) -> None:
    ctx = context(tmp_path, "sonarqube")

    class NeverRun:
        async def run(self, *args: Any, **kwargs: Any) -> RunOutcome:
            raise AssertionError("SonarScanner must not start without a project")

    outcome = await SonarQubeAdapter().run(ctx, NeverRun(), {}, asyncio.Event())  # type: ignore[arg-type]
    result = SonarQubeAdapter().parse(ctx, outcome, 10)
    assert not result.valid
    assert result.reason == "SonarQube was unavailable for this analysis: not run"
