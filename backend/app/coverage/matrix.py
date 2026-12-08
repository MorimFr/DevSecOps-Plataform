"""Effective coverage matrix and limitation list of one analysis (ADR-023, COVERAGE-MATRIX).

A limited analysis is never presented as complete: every subject the inventory found appears
with what each tool did about it, and everything that reduces confidence becomes a sentence in
``limitations``:

* a tool that did not finish (``FAILED``/``TIMED_OUT``/``CANCELLED``): its planned subjects
  become ``UNAVAILABLE`` with the tool's reason;
* ``REDUCED``/``UNAVAILABLE`` subjects reported by a tool;
* *gaps*: a language, IaC type or dependency file no tool covered at all (no ``FULL`` or
  ``REDUCED`` row in its category), and tools left unselected;
* repository files that would have configured a tool, which were ignored (ADR-018);
* content a clone never fetches: declared submodules and Git LFS objects (Phase 04);
* *edition limitations* of each tool that ran (COVERAGE-MATRIX section 1): they hold for every
  analysis, so they are always listed but never change a tool's status.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from dsp_common.contracts import (
    AdapterInfo,
    Category,
    CoverageLevel,
    CoverageRow,
    InventorySummary,
    ToolState,
    ToolStatus,
)

ENDED_BADLY = frozenset({ToolStatus.FAILED, ToolStatus.TIMED_OUT, ToolStatus.CANCELLED})
RAN = frozenset({ToolStatus.SUCCEEDED, ToolStatus.LIMITED})
EDITION_LIMITATIONS: Final[dict[str, str]] = {
    "semgrep": "Semgrep CE analyses each file on its own: no cross-file (inter-file) dataflow.",
    "sonarqube": "SonarQube Community Build analyses the main branch only. Outside a Git working "
    "tree its secret detection reads only files of the languages it analysed (Gitleaks scans "
    "every file).",
    "trivy": "Trivy reports only the vulnerabilities its database knew at the DB date shown "
    "with the results.",
}
MAX_ROWS = 256
MAX_LIMITATIONS = 64
SECRET_SUBJECTS = frozenset({"working-tree", "oversized-files", "secrets", "inline-suppressions"})
# Subjects that are not content (no gap computation for them).
META_SUBJECTS = frozenset(
    {"parse-errors", "large-files", "vulnerability-db", "licenses", *SECRET_SUBJECTS}
)


def _category(subject: str, tool: str, inventory: InventorySummary | None,
              defaults: dict[str, Category]) -> Category:  # fmt: skip
    if inventory is not None:
        if subject in inventory.iac:
            return Category.IAC
        if subject in inventory.ecosystems:
            return Category.SCA
        if subject in inventory.languages:
            return Category.SAST
    if subject in SECRET_SUBJECTS and tool == "gitleaks":
        return Category.SECRETS
    if subject == "secrets":
        return Category.SECRETS
    return defaults.get(tool, Category.SAST)


def coverage_rows(
    tools: Iterable[ToolState],
    inventory: InventorySummary | None,
    adapters: Iterable[AdapterInfo],
) -> list[CoverageRow]:
    defaults = {a.id: a.categories[0] for a in adapters if a.categories}
    rows: list[CoverageRow] = []
    for tool in tools:
        if tool.status in (ToolStatus.NOT_SELECTED, ToolStatus.NOT_APPLICABLE):
            continue
        failed = tool.status in ENDED_BADLY
        for entry in tool.coverage:
            level, reason = entry.level, entry.reason
            if failed:
                level = CoverageLevel.UNAVAILABLE
                reason = f"{tool.status.value.lower()}: {tool.reason or 'tool did not finish'}"
            rows.append(
                CoverageRow(
                    tool=tool.id,
                    category=_category(entry.subject, tool.id, inventory, defaults),
                    subject=entry.subject,
                    level=level,
                    reason=str(reason)[:500] if reason else None,
                )
            )
    return rows[:MAX_ROWS]


def limitations(
    tools: Iterable[ToolState],
    rows: list[CoverageRow],
    inventory: InventorySummary | None,
    *,
    vulnerability_db_stale: bool = False,
) -> list[str]:
    tools = list(tools)
    names = {t.id: t.display_name for t in tools}
    out: list[str] = []
    for tool in tools:
        if tool.status in ENDED_BADLY:
            out.append(f"{tool.display_name} {tool.status.value}: {tool.reason or 'no reason'}")
        elif tool.status is ToolStatus.NOT_SELECTED:
            out.append(f"{tool.display_name} was not selected: its domain was not analysed.")
    failed = {t.id for t in tools if t.status in ENDED_BADLY}
    for row in rows:
        if row.level is not CoverageLevel.FULL and row.tool not in failed:
            out.append(
                f"{names.get(row.tool, row.tool)} - {row.subject}: {row.level.value}"
                + (f" ({row.reason})" if row.reason else "")
            )
    if inventory is not None:
        covered = {
            (row.category, row.subject)
            for row in rows
            if row.level is not CoverageLevel.UNAVAILABLE
        }
        groups = (
            (Category.SAST, inventory.languages, "no static analysis covered this language"),
            (Category.IAC, inventory.iac, "no IaC tool covered this content"),
            (Category.SCA, inventory.ecosystems, "no dependency analysis covered these files"),
        )
        for category, found, sentence in groups:
            for subject, count in sorted(found.items()):
                if (
                    count > 0
                    and subject not in META_SUBJECTS
                    and (category, subject) not in covered
                ):
                    out.append(f"Gap - {subject} ({count} file(s)): {sentence}.")
        ignored = {k: v for k, v in inventory.signals.items() if k.endswith("-file")}
        if ignored:
            listed = ", ".join(f"{k} ({v})" for k, v in sorted(ignored.items()))
            out.append(
                "Repository tool configuration was ignored (platform configuration only, "
                f"ADR-018): {listed}."
            )
        # A clone never fetches these (SECURITY section 5.2): say what was not analysed.
        submodules = inventory.signals.get("git-submodules", 0)
        if submodules > 0:
            out.append(
                f"Git submodules declared ({submodules}): their content was not fetched and was "
                "not analysed."
            )
        pointers = inventory.signals.get("lfs-pointers", 0)
        if pointers > 0:
            out.append(
                f"Git LFS pointer files ({pointers}): the stored objects were not fetched and "
                "were not analysed."
            )
    for tool in tools:
        if tool.status in RAN and tool.id in EDITION_LIMITATIONS:
            out.append(EDITION_LIMITATIONS[tool.id])
    if vulnerability_db_stale:
        out.append("The vulnerability DB is stale: recent advisories may be missing.")
    return list(dict.fromkeys(out))[:MAX_LIMITATIONS]
