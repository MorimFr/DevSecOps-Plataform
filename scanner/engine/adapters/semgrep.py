"""Semgrep CE adapter: SAST with the vendored, pinned rule pack (COVERAGE-MATRIX section 3).

* rules come only from ``/opt/tools/rules/semgrep`` (vendored at image build, pinned commit);
  ``--metrics off``, no version check, ``--oss-only``: nothing leaves the scanner;
* repository steering is disabled: ``--x-ignore-semgrepignore-files`` (a ``.semgrepignore`` with
  ``*`` would otherwise silence the scan), ``--no-git-ignore``, and ``--disable-nosem`` so that
  ``nosemgrep`` comments do not hide findings: those findings are reported with
  ``suppressed_in_source`` (ADR-018);
* ``-j 1``: one analysis process (memory, Phase 03 trial); per-file timeout 30 s;
* files Semgrep could not parse or timed out on are reported as ``REDUCED`` coverage.

Coverage levels come from the rule pack itself (rule count per language at the pinned commit,
Phase 03 evidence for H-16): a language with no rule is ``UNAVAILABLE``, whatever Semgrep's
parser supports.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar, Final

from dsp_common.contracts import (
    Category,
    CoverageEntry,
    FakeScenario,
    Finding,
    FindingKind,
    Severity,
)
from dsp_common.masking import secret_hint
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
    source_lines,
    tool_versions,
)
from engine.inventory import SEMGREP_MAX_TARGET_BYTES, Inventory
from engine.sandbox.runner import RunOutcome

REPORT: Final = "semgrep.json"
RULES_DIR: Final = TOOLS_ROOT / "rules" / "semgrep"
RULE_PREFIX: Final = "opt.tools.rules.semgrep."
_EXPERIMENTAL: Final = "experimental language support in Semgrep CE; few vendored rules"
_NO_RULES: Final = "no rule for this language in the pinned rule pack"

TABLE: Final[dict[str, Level]] = {
    **dict.fromkeys(
        (
            "python",
            "javascript",
            "typescript",
            "java",
            "go",
            "ruby",
            "php",
            "csharp",
            "scala",
            "c",
            "kotlin",
            "rust",
        ),
        (FULL, None),
    ),
    # H-16 (Phase 03): the pinned pack has only a handful of Swift rules.
    "swift": (REDUCED, "few vendored rules for Swift in the pinned rule pack"),
    **dict.fromkeys(("solidity", "ocaml", "bash", "clojure", "html"), (REDUCED, _EXPERIMENTAL)),
    "xml": (REDUCED, "one vendored rule for XML"),
    "lua": (REDUCED, "one vendored rule for Lua"),
    "cpp": (UNAVAILABLE, "no C++ rule in the pinned rule pack (C rules do not apply to C++)"),
    "elixir": (UNAVAILABLE, "Semgrep CE cannot parse Elixir (Pro engine only)"),
    "apex": (UNAVAILABLE, "Semgrep CE cannot parse Apex (Pro engine only)"),
    "dart": (UNAVAILABLE, _NO_RULES),
    "r": (UNAVAILABLE, _NO_RULES),
    "julia": (UNAVAILABLE, _NO_RULES),
    "vbnet": (UNAVAILABLE, "VB.NET is not supported by Semgrep"),
    "flex": (UNAVAILABLE, "Flex/ActionScript is not supported by Semgrep"),
}
# Infrastructure as code in Semgrep's responsibility domain (section 2 of the matrix).
IAC_TABLE: Final[dict[str, Level]] = {"terraform": (FULL, None)}
IAC_FAMILIES: Final = frozenset({"terraform", "dockerfile", "yaml", "json"})

SEVERITY: Final = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
    "INVENTORY": Severity.INFO,
    "EXPERIMENT": Severity.INFO,
}
QUALITY_CATEGORIES: Final = {
    "correctness": FindingKind.BUG,
    "best-practice": FindingKind.CODE_SMELL,
    "maintainability": FindingKind.CODE_SMELL,
    "performance": FindingKind.CODE_SMELL,
    "portability": FindingKind.CODE_SMELL,
    "compatibility": FindingKind.CODE_SMELL,
}
_NOSEM: Final = re.compile(rb"\bnosem(?:grep)?\b")
_CWE: Final = re.compile(r"CWE-\d{1,5}")
_TARGET_ERRORS: Final = ("syntax", "lexical", "parsing", "timeout", "memory", "stack")


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


class SemgrepAdapter(ToolAdapter):
    id: ClassVar[str] = "semgrep"
    display_name: ClassVar[str] = "Semgrep CE"
    categories: ClassVar[frozenset[Category]] = frozenset({Category.SAST})
    default_timeout_seconds: ClassVar[int] = 1800
    version_key: ClassVar[str] = "semgrep"
    # Semgrep's runtime maps far more than it uses; it crashed (SIGSEGV) at 8 GiB (Phase 03).
    address_space_bytes: ClassVar[int | None] = 16 * GIB

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if any(TABLE.get(s) for s in inv.languages) or any(IAC_TABLE.get(s) for s in inv.iac):
            # Also when only unsupported languages are present: the run reports the gap.
            return Applicability(True)
        return Applicability(False, "no source code in Semgrep's domain in the snapshot")

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        entries = coverage_from(inv.languages, TABLE) + coverage_from(inv.iac, IAC_TABLE)
        if inv.large_source_files:
            entries.append(
                CoverageEntry(
                    subject="large-files",
                    level=REDUCED,
                    reason=f"{inv.large_source_files} source file(s) over "
                    f"{SEMGREP_MAX_TARGET_BYTES // 1_000_000} MB are skipped",
                )
            )
        return entries

    def build_command(self, ctx: ToolContext) -> Command:
        return Command(
            argv=[
                str(TOOLS_ROOT / "semgrep" / "bin" / "semgrep"),
                "scan",
                "--metrics",
                "off",
                "--disable-version-check",
                "--oss-only",
                "--config",
                str(RULES_DIR),
                "--json",
                "--output",
                str(ctx.out_dir / REPORT),
                "--no-git-ignore",
                "--x-ignore-semgrepignore-files",
                "--disable-nosem",
                "--jobs",
                "1",
                "--timeout",
                "30",
                "--timeout-threshold",
                "3",
                "--max-target-bytes",
                str(SEMGREP_MAX_TARGET_BYTES),
                "--quiet",
                "--",
                str(ctx.src),
            ],
            env_extra={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
        )

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        failure = self.exit_failure(outcome)
        if failure is not None:
            return failure
        data, error = load_json_output(ctx.out_dir / REPORT)
        if error is not None:
            return ParsedResult(valid=False, reason=error)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            return ParsedResult(valid=False, reason="invalid output")
        findings: list[Finding] = []
        for item in data["results"]:
            if not isinstance(item, dict) or not isinstance(item.get("extra"), dict):
                return ParsedResult(valid=False, reason="invalid finding in output")
            findings.append(self._finding(ctx, item))
        findings, truncated = self.cap(findings, max_findings)
        coverage = self.coverage_plan(ctx.inventory, None)
        failed_files = self._failed_files(ctx, data.get("errors"))
        if failed_files:
            coverage.append(
                CoverageEntry(
                    subject="parse-errors",
                    level=REDUCED,
                    reason=f"{failed_files} file(s) only partly analysed (syntax error, "
                    "timeout or memory limit)",
                )
            )
        return ParsedResult(
            valid=True,
            findings=findings,
            coverage=coverage,
            truncated=truncated,
            metadata={"rules": f"semgrep-rules@{tool_versions().get('semgrep-rules', '?')[:12]}"},
        )

    @staticmethod
    def _failed_files(ctx: ToolContext, errors: object) -> int:
        if not isinstance(errors, list):
            return 0
        root = str(ctx.src).rstrip("/") + "/"
        files: set[str] = set()
        for err in errors:
            if not isinstance(err, dict):
                continue
            path = err.get("path")
            kind = str(err.get("type", "")).lower()
            in_snapshot = isinstance(path, str) and path.startswith(root)
            if in_snapshot and any(word in kind for word in _TARGET_ERRORS):
                files.add(str(path))
        return len(files)

    def _finding(self, ctx: ToolContext, item: dict[str, Any]) -> Finding:
        extra: dict[str, Any] = item["extra"]
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        assert isinstance(metadata, dict)
        check_id = str(item.get("check_id") or "unknown")
        rule = check_id[len(RULE_PREFIX) :] if check_id.startswith(RULE_PREFIX) else check_id
        family = rule.split(".", 1)[0]
        category, kind = self._classify(rule, family, str(metadata.get("category", "")).lower())
        start_info = item.get("start") if isinstance(item.get("start"), dict) else {}
        end_info = item.get("end") if isinstance(item.get("end"), dict) else {}
        assert isinstance(start_info, dict) and isinstance(end_info, dict)
        start = as_int(start_info.get("line"))
        path = relative_path(item.get("path", ""), ctx.src)
        suppressed = any(_NOSEM.search(line) for line in source_lines(ctx.src, path, start))
        cwe = [m.group(0) for s in _strings(metadata.get("cwe")) for m in _CWE.finditer(s)]
        severity_label = str(extra.get("severity") or "")
        message = extra.get("message")
        title = rule.rsplit(".", 1)[-1].replace("-", " ")
        return make_finding(
            tool=self.id,
            version=self.version,
            rule=rule,
            category=category,
            kind=kind,
            severity=severity_of(severity_label, SEVERITY, Severity.MEDIUM),
            tool_severity=severity_label,
            title=title[:1].upper() + title[1:],
            description=message if isinstance(message, str) else "",
            path=path,
            start=start,
            end=as_int(end_info.get("line")),
            cwe=cwe,
            references=_strings(metadata.get("references")),
            suppressed=suppressed,
            secret_hint=secret_hint(None) if kind is FindingKind.SECRET else None,
        )

    @staticmethod
    def _classify(rule: str, family: str, category: str) -> tuple[Category, FindingKind]:
        if ".secrets." in f".{rule}." or category == "secrets":
            return Category.SECRETS, FindingKind.SECRET
        if family in IAC_FAMILIES:
            kind = (
                FindingKind.MISCONFIGURATION if category == "security" else FindingKind.CODE_SMELL
            )
            return Category.IAC, kind
        if category in QUALITY_CATEGORIES:
            return Category.QUALITY, QUALITY_CATEGORIES[category]
        return Category.SAST, FindingKind.VULNERABILITY
