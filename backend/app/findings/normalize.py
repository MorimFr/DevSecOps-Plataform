"""Conservative deduplication and the result summary (ARCHITECTURE section 6).

Two passes, never across kinds or categories:

1. **exact**: the same fingerprint (same tool, rule, path, line) is one finding;
2. **correlation**: findings of *different* tools on the same file and start line, of the same
   kind, that share a CWE or a CVE, or are both secrets, are one finding.

A merged finding keeps every source (tool, rule, version, tool severity, link), the union of
CWE/CVE/references and the highest severity; it is suppressed in source only if every source
says so. Nothing is merged on a guess: different lines, kinds or identifiers stay separate.
"""

from __future__ import annotations

from collections.abc import Iterable

from dsp_common.contracts import Finding, FindingKind, Severity

ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
MAX_SOURCES = 16


def _merge(into: Finding, other: Finding) -> Finding:
    seen = {(s.tool, s.tool_rule_id) for s in into.sources}
    sources = list(into.sources)
    for source in other.sources:
        if (source.tool, source.tool_rule_id) not in seen and len(sources) < MAX_SOURCES:
            sources.append(source)
            seen.add((source.tool, source.tool_rule_id))
    worst = max(into.severity, other.severity, key=ORDER.index)
    lead = into if ORDER.index(into.severity) >= ORDER.index(other.severity) else other
    references = list(dict.fromkeys([*into.references, *other.references]))[:8]
    return into.model_copy(
        update={
            "sources": sources,
            "severity": worst,
            "title": lead.title,
            "description": lead.description,
            "cwe": sorted(set(into.cwe) | set(other.cwe))[:16],
            "cve": sorted(set(into.cve) | set(other.cve))[:16],
            "references": references,
            "suppressed_in_source": into.suppressed_in_source and other.suppressed_in_source,
            "secret_hint": into.secret_hint or other.secret_hint,
            "package": into.package or other.package,
        }
    )


def _correlated(a: Finding, b: Finding) -> bool:
    if a.kind is not b.kind or a.category is not b.category:
        return False
    if {s.tool for s in a.sources} & {s.tool for s in b.sources}:
        return False  # one tool's two findings are never merged by correlation
    if a.kind is FindingKind.SECRET:
        return True
    return bool(set(a.cwe) & set(b.cwe)) or bool(set(a.cve) & set(b.cve))


def dedup(findings: Iterable[Finding]) -> list[Finding]:
    exact: dict[str, Finding] = {}
    for finding in findings:
        known = exact.get(finding.fingerprint)
        exact[finding.fingerprint] = finding if known is None else _merge(known, finding)
    merged: list[Finding] = []
    by_place: dict[tuple[str, int], list[int]] = {}
    for finding in exact.values():
        line = finding.location.start_line
        if line is None:
            merged.append(finding)
            continue
        place = (finding.location.path, line)
        for index in by_place.get(place, []):
            if _correlated(merged[index], finding):
                merged[index] = _merge(merged[index], finding)
                break
        else:
            by_place.setdefault(place, []).append(len(merged))
            merged.append(finding)
    merged.sort(
        key=lambda f: (-ORDER.index(f.severity), f.location.path, f.location.start_line or 0)
    )
    return merged


def summarize(findings: Iterable[Finding]) -> dict[str, dict[str, int]]:
    """Counts by severity, kind, category and tool (a merged finding counts once per tool)."""
    out: dict[str, dict[str, int]] = {
        "severity": {},
        "kind": {},
        "category": {},
        "tool": {},
        "flags": {"total": 0, "suppressed_in_source": 0, "multi_tool": 0},
    }
    for f in findings:
        out["severity"][f.severity.value] = out["severity"].get(f.severity.value, 0) + 1
        out["kind"][f.kind.value] = out["kind"].get(f.kind.value, 0) + 1
        out["category"][f.category.value] = out["category"].get(f.category.value, 0) + 1
        tools = {s.tool for s in f.sources}
        for tool in tools:
            out["tool"][tool] = out["tool"].get(tool, 0) + 1
        out["flags"]["total"] += 1
        out["flags"]["suppressed_in_source"] += int(f.suppressed_in_source)
        out["flags"]["multi_tool"] += int(len(tools) > 1)
    return out
