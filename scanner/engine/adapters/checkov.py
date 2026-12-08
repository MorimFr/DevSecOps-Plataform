"""Checkov adapter: infrastructure-as-code misconfigurations (COVERAGE-MATRIX section 4).

* explicit frameworks only (no ``secrets``: Gitleaks' domain, no ``sca_*``: needs an API key,
  no ``helm``/``kustomize``/``cdk``: they render templates, fetch remote content or synthesise,
  which would execute or download repository-controlled code);
* ``--skip-download``, ``--download-external-modules false``, no API key, ``BC_SKIP_MAPPING``:
  nothing leaves the scanner; remote Terraform modules are not fetched (``REDUCED``);
* ``--directory=<src>`` in the single-token form: Checkov's configuration pre-parser only looks
  for a ``.checkov.yaml`` next to a ``-d``/``--directory`` given as two tokens, so a repository
  configuration (``skip-check: CKV_*``) is never loaded (ADR-018; regression-tested);
* ``--soft-fail``: findings are not failures; ``--compact``: no code block in the output;
  no ``--quiet``: in quiet mode the JSON report drops skipped checks and parsing errors, which
  would hide ``#checkov:skip`` suppressions and unparseable files (Phase 03 run);
* ``#checkov:skip`` comments are honoured by Checkov but reported here as findings with
  ``suppressed_in_source`` (never hidden); unparseable files are ``REDUCED`` coverage.
"""

from __future__ import annotations

from typing import Any, ClassVar, Final

from dsp_common.contracts import (
    Category,
    CoverageEntry,
    FakeScenario,
    Finding,
    FindingKind,
    Severity,
)
from engine.adapters.base import Applicability, Command, ParsedResult, ToolContext
from engine.adapters.common import (
    FULL,
    GIB,
    REDUCED,
    TOOLS_ROOT,
    UNAVAILABLE,
    Level,
    ToolAdapter,
    as_int,
    coverage_from,
    load_json_output,
    make_finding,
    relative_path,
    severity_of,
)
from engine.inventory import Inventory
from engine.sandbox.runner import RunOutcome

REPORT: Final = "results_json.json"
FRAMEWORKS: Final = (
    "terraform", "cloudformation", "kubernetes", "dockerfile", "arm", "bicep", "serverless",
    "github_actions", "gitlab_ci", "bitbucket_pipelines", "azure_pipelines", "ansible",
)  # fmt: skip
_RENDER: Final = "binary not installed: rendering templates and fetching remote dependencies is "
_RENDER_END: Final = "not allowed (it could execute or download repository-controlled content)"

TABLE: Final[dict[str, Level]] = {
    **dict.fromkeys(
        (
            "terraform",
            "cloudformation",
            "kubernetes",
            "dockerfile",
            "arm",
            "bicep",
            "serverless",
            "github-actions",
            "ansible",
        ),
        (FULL, None),
    ),
    # H-17 (Phase 03): built-in policy count per CI framework in Checkov 3.4.11.
    "azure-pipelines": (
        REDUCED,
        "4 built-in policies, on jobs and stages only (top-level steps are not checked)",
    ),
    "gitlab-ci": (REDUCED, "3 built-in policies"),
    "bitbucket-pipelines": (REDUCED, "1 built-in policy"),
    "terraform-remote-module": (REDUCED, "remote Terraform modules are not downloaded"),
    "helm": (UNAVAILABLE, "helm " + _RENDER + _RENDER_END),
    "kustomize": (UNAVAILABLE, "kustomize " + _RENDER + _RENDER_END),
    "aws-cdk": (UNAVAILABLE, "AWS CDK needs synthesis (execution of repository code)"),
}
SEVERITY: Final = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}
UNRATED: Final = "unrated"


class CheckovAdapter(ToolAdapter):
    id: ClassVar[str] = "checkov"
    display_name: ClassVar[str] = "Checkov"
    categories: ClassVar[frozenset[Category]] = frozenset({Category.IAC})
    default_timeout_seconds: ClassVar[int] = 1200
    version_key: ClassVar[str] = "checkov"
    address_space_bytes: ClassVar[int | None] = 6 * GIB

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if any(TABLE.get(s) for s in inv.iac):
            return Applicability(True)
        return Applicability(False, "no infrastructure-as-code file in the snapshot")

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        return coverage_from(inv.iac, TABLE)

    def build_command(self, ctx: ToolContext) -> Command:
        return Command(
            argv=[
                str(TOOLS_ROOT / "checkov" / "bin" / "checkov"),
                f"--directory={ctx.src}",
                "--framework",
                ",".join(FRAMEWORKS),
                "--output",
                "json",
                "--output-file-path",
                str(ctx.out_dir),
                "--soft-fail",
                "--compact",
                "--skip-download",
                "--download-external-modules",
                "false",
                "--skip-results-upload",
            ],
            env_extra={
                "BC_SKIP_MAPPING": "TRUE",
                "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false",
                "CKV_IGNORE_HIDDEN_DIRECTORIES": "false",
                "LOG_LEVEL": "WARNING",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        failure = self.exit_failure(outcome)
        if failure is not None:
            return failure
        data, error = load_json_output(ctx.out_dir / REPORT)
        if error is not None:
            return ParsedResult(valid=False, reason=error)
        reports = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        parse_errors = 0
        for report in reports:
            if not isinstance(report, dict):
                return ParsedResult(valid=False, reason="invalid output")
            results = report.get("results")
            if results is None:
                continue  # summary only: nothing of this framework was found
            if not isinstance(results, dict):
                return ParsedResult(valid=False, reason="invalid output")
            for item in results.get("failed_checks") or []:
                if isinstance(item, dict):
                    findings.append(self._finding(ctx, item, suppressed=False))
            for item in results.get("skipped_checks") or []:
                if isinstance(item, dict):
                    findings.append(self._finding(ctx, item, suppressed=True))
            errors = results.get("parsing_errors") or []
            parse_errors += len(errors) if isinstance(errors, list) else 0
        findings, truncated = self.cap(findings, max_findings)
        coverage = self.coverage_plan(ctx.inventory, None)
        if parse_errors:
            coverage.append(
                CoverageEntry(
                    subject="parse-errors",
                    level=REDUCED,
                    reason=f"{parse_errors} file(s) could not be parsed by Checkov",
                )
            )
        return ParsedResult(
            valid=True,
            findings=findings,
            coverage=coverage,
            truncated=truncated,
            metadata={"checks": f"checkov {self.version} built-in policies"},
        )

    def _finding(self, ctx: ToolContext, item: dict[str, Any], suppressed: bool) -> Finding:
        rule = str(item.get("check_id") or "unknown")
        lines = item.get("file_line_range")
        start = end = None
        if isinstance(lines, list) and len(lines) == 2:
            start, end = as_int(lines[0]), as_int(lines[1])
        label = item.get("severity")
        name = item.get("check_name")
        resource = item.get("resource")
        detail = f"Resource: {resource}" if isinstance(resource, str) else ""
        if suppressed:
            detail = (detail + ". " if detail else "") + "Skipped in the repository (checkov:skip)."
        return make_finding(
            tool=self.id,
            version=self.version,
            rule=rule,
            category=Category.IAC,
            kind=FindingKind.MISCONFIGURATION,
            severity=severity_of(
                label if isinstance(label, str) else None, SEVERITY, Severity.MEDIUM
            ),
            tool_severity=label if isinstance(label, str) and label else UNRATED,
            title=name if isinstance(name, str) else rule,
            description=detail,
            path=relative_path(item.get("file_path", ""), ctx.src),
            start=start,
            end=end,
            references=[item.get("guideline")],
            suppressed=suppressed,
        )
