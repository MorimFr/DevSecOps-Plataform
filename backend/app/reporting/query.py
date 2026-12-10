"""Filtering, sorting and paging of the consolidated findings (FR-RES-03/04).

Pure functions over the in-memory list: no index, no cache, nothing stored. Every filter is
exact over enumerated values except ``text``, a case-insensitive substring over the title, the
path and the rule identifiers (never a regular expression, so no user pattern is compiled).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Final

from dsp_common.contracts import Category, Finding, FindingKind, Severity
from dsp_common.report import SEVERITY_ORDER, FindingSort

MAX_TEXT: Final = 200
_RANK: Final = {s: i for i, s in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True, slots=True)
class FindingFilter:
    severity: frozenset[Severity] = field(default_factory=frozenset)
    kind: frozenset[FindingKind] = field(default_factory=frozenset)
    category: frozenset[Category] = field(default_factory=frozenset)
    tool: frozenset[str] = field(default_factory=frozenset)
    suppressed: bool | None = None
    multi_tool: bool | None = None
    cwe: str | None = None
    path_prefix: str | None = None
    text: str | None = None

    def matches(self, f: Finding) -> bool:
        tools = {s.tool for s in f.sources}
        checks = (
            not self.severity or f.severity in self.severity,
            not self.kind or f.kind in self.kind,
            not self.category or f.category in self.category,
            not self.tool or bool(tools & self.tool),
            self.suppressed is None or f.suppressed_in_source is self.suppressed,
            self.multi_tool is None or (len(tools) > 1) is self.multi_tool,
            self.cwe is None or self.cwe.upper() in (c.upper() for c in f.cwe),
            self.path_prefix is None or f.location.path.startswith(self.path_prefix),
            self.text is None or _contains(f, self.text),
        )
        return all(checks)


def _contains(f: Finding, text: str) -> bool:
    needle = text.casefold()
    haystack = (f.title, f.location.path, *(s.tool_rule_id for s in f.sources))
    return any(needle in value.casefold() for value in haystack)


def _location(f: Finding) -> tuple[str, int]:
    return (f.location.path, f.location.start_line or 0)


_KEYS: Final[dict[FindingSort, Callable[[Finding], tuple[object, ...]]]] = {
    FindingSort.SEVERITY: lambda f: (_RANK[f.severity], *_location(f)),
    FindingSort.PATH: lambda f: (*_location(f), _RANK[f.severity]),
    FindingSort.TOOL: lambda f: (f.sources[0].tool, _RANK[f.severity], *_location(f)),
    FindingSort.KIND: lambda f: (f.kind.value, _RANK[f.severity], *_location(f)),
    FindingSort.TITLE: lambda f: (f.title.casefold(), *_location(f)),
}


def select(
    findings: Iterable[Finding],
    flt: FindingFilter,
    sort: FindingSort = FindingSort.SEVERITY,
    descending: bool = False,
) -> list[Finding]:
    """Filtered and sorted. ``severity`` ascending means the most severe first (critical
    ranks 0); ties keep a stable path and line order."""
    chosen = [f for f in findings if flt.matches(f)]
    chosen.sort(key=lambda f: f.id)  # a deterministic base order for equal keys
    chosen.sort(key=_KEYS[sort], reverse=descending)
    return chosen
