"""Gitleaks adapter: secrets in the working tree or the Git history (COVERAGE-MATRIX section 6).

* ``gitleaks dir`` on the snapshot with the platform configuration (``--config``) and an empty
  platform ignore file (``--gitleaks-ignore-path``): a repository ``.gitleaks.toml`` or
  ``.gitleaksignore`` is never read;
* ``--redact`` (100 %): the report never contains a secret value; the adapter copies nothing of
  ``Match``/``Secret`` anyway and describes the value by a hint only;
* ``--exit-code 0``: findings are not failures (ADR-023); any other exit code is a failure;
* files over ``--max-target-megabytes`` are skipped and reported as ``REDUCED``;
* Git sources with the history scan (Q-02): ``gitleaks git`` over the clone's git directory
  (at most 500 commits; a longer history is reported as ``REDUCED``), see ``_history_command``;
* lines marked ``gitleaks:allow`` are dropped by Gitleaks itself (no option disables it): their
  count is reported as ``REDUCED`` coverage, never hidden.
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
    CONFIG_DIR,
    FULL,
    GIB,
    REDUCED,
    TOOLS_ROOT,
    ToolAdapter,
    as_int,
    load_json_output,
    make_finding,
    relative_path,
)
from engine.inventory import GITLEAKS_MAX_MB, Inventory
from engine.sandbox.runner import RunOutcome
from engine.sources.git import GITCONFIG, HISTORY_DEPTH

REPORT: Final = "gitleaks.json"
# Git's well-known empty tree: attributes are read from it, never from the repository.
EMPTY_TREE: Final = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_COMMIT_RE: Final = re.compile(r"^[0-9a-f]{40}$")


class GitleaksAdapter(ToolAdapter):
    id: ClassVar[str] = "gitleaks"
    display_name: ClassVar[str] = "Gitleaks"
    categories: ClassVar[frozenset[Category]] = frozenset({Category.SECRETS})
    default_timeout_seconds: ClassVar[int] = 600
    version_key: ClassVar[str] = "gitleaks"
    # The Go runtime reserves address space at start; below ~4 GiB it panics (Phase 03 trial).
    address_space_bytes: ClassVar[int | None] = 6 * GIB

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if inv.text_files == 0:
            return Applicability(False, "no text file in the snapshot")
        return Applicability(True)

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        entries = [CoverageEntry(subject="working-tree", level=FULL)]
        if inv.oversized_text_files:
            entries.append(
                CoverageEntry(
                    subject="oversized-files",
                    level=REDUCED,
                    reason=f"{inv.oversized_text_files} text file(s) over {GITLEAKS_MAX_MB} MB "
                    "are skipped",
                )
            )
        allowed = inv.signals.get("gitleaks-allow", 0)
        if allowed:
            entries.append(
                CoverageEntry(
                    subject="inline-suppressions",
                    level=REDUCED,
                    reason=f"{allowed} 'gitleaks:allow' marker(s) in the repository: Gitleaks "
                    "does not report secrets on those lines",
                )
            )
        return entries

    def extra_read_only(self, ctx: ToolContext) -> tuple[str, ...]:
        return (str(ctx.git_dir),) if ctx.git_dir is not None else ()

    def build_command(self, ctx: ToolContext) -> Command:
        if ctx.git_dir is not None:
            return self._history_command(ctx)
        binary = str(TOOLS_ROOT / "bin" / "gitleaks")
        return Command(argv=[binary, "dir", *self._common(ctx), str(ctx.src)])

    def _history_command(self, ctx: ToolContext) -> Command:
        """``gitleaks git`` over the clone's history (Q-02). Gitleaks runs ``git log -p`` itself:
        the git directory is read-only for it (Landlock), the platform git configuration applies,
        and attributes come from the empty tree with an empty work tree and index, so that a
        repository ``.gitattributes`` cannot mark files binary to hide them from the scan. The
        boundary commit of a shallow clone is diffed against the empty tree, so the scan also
        covers the content of the working tree."""
        assert ctx.git_dir is not None
        env = {
            "GIT_DIR": str(ctx.git_dir),
            "GIT_WORK_TREE": str(ctx.work_dir),
            "GIT_INDEX_FILE": str(ctx.tmp / "empty-index"),
            "GIT_ATTR_SOURCE": EMPTY_TREE,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": GITCONFIG,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
        argv = [str(TOOLS_ROOT / "bin" / "gitleaks"), "git", "--platform", "none",
                *self._common(ctx), str(ctx.work_dir)]  # fmt: skip
        return Command(argv=argv, env_extra=env)

    @staticmethod
    def _common(ctx: ToolContext) -> list[str]:
        """Flags of both modes, ending with ``--``: the caller appends the positional path."""
        return [
            "--no-banner",
            "--no-color",
            "--log-level",
            "warn",
            "--config",
            str(CONFIG_DIR / "gitleaks.toml"),
            "--gitleaks-ignore-path",
            str(CONFIG_DIR / "gitleaksignore"),
            "--redact",
            "--exit-code",
            "0",
            "--max-target-megabytes",
            str(GITLEAKS_MAX_MB),
            "--max-archive-depth",
            "0",
            "--report-format",
            "json",
            "--report-path",
            str(ctx.out_dir / REPORT),
            "--",
        ]

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        failure = self.exit_failure(outcome)
        if failure is not None:
            return failure
        data, error = load_json_output(ctx.out_dir / REPORT)
        if error is not None:
            return ParsedResult(valid=False, reason=error)
        if not isinstance(data, list):
            return ParsedResult(valid=False, reason="invalid output")
        findings: list[Finding] = []
        for item in data:
            if not isinstance(item, dict):
                return ParsedResult(valid=False, reason="invalid finding in output")
            findings.append(self._finding(ctx, item))
        findings, truncated = self.cap(findings, max_findings)
        coverage = self.coverage_plan(ctx.inventory, None)
        metadata = {"rules": "gitleaks default rules (pinned binary)"}
        if ctx.git_dir is not None:
            coverage.append(self.history_coverage(ctx.history_truncated))
            metadata["mode"] = "git history"
        return ParsedResult(
            valid=True,
            findings=findings,
            coverage=coverage,
            truncated=truncated,
            metadata=metadata,
        )

    @staticmethod
    def history_coverage(truncated: bool) -> CoverageEntry:
        if truncated:
            return CoverageEntry(
                subject="git-history",
                level=REDUCED,
                reason=f"history truncated at {HISTORY_DEPTH} commits: older commits were not "
                "scanned",
            )
        return CoverageEntry(subject="git-history", level=FULL)

    def _finding(self, ctx: ToolContext, item: dict[str, Any]) -> Finding:
        rule = str(item.get("RuleID") or "unknown")
        start = as_int(item.get("StartLine"))
        description = item.get("Description")
        commit = item.get("Commit")
        where = (
            f"added in commit {commit[:12]}"
            if isinstance(commit, str) and _COMMIT_RE.match(commit)
            else "in this file"
        )
        return make_finding(
            tool=self.id,
            version=self.version,
            rule=rule,
            category=Category.SECRETS,
            kind=FindingKind.SECRET,
            severity=Severity.HIGH,
            tool_severity=None,
            title=str(description) if isinstance(description, str) else f"Secret ({rule})",
            description=f"Gitleaks rule '{rule}' matched a value {where}. The value is "
            "withheld; rotate it if it is real.",
            path=relative_path(item.get("File", ""), ctx.src),
            start=start,
            end=as_int(item.get("EndLine")),
            secret_hint=f"{rule[:40]}: {secret_hint(None)}",
        )
