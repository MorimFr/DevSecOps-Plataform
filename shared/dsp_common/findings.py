"""Normalized finding construction, shared by the scanner adapters and the backend's SonarQube
collector (ARCHITECTURE section 6, Phase 03 section 6).

* every text a tool supplies is masked (:func:`dsp_common.masking.scrub`) and capped;
* the fingerprint is SHA-256 over (category, kind, tool, tool rule, path, start line, package):
  stable for the same finding in the same snapshot, different across tools (cross-tool
  duplicates are merged by correlation, never by fingerprint);
* no snippet, matched text or secret value is ever part of a finding.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from dsp_common.contracts import (
    Category,
    Finding,
    FindingKind,
    FindingSource,
    Location,
    PackageRef,
    Severity,
)
from dsp_common.masking import scrub

MAX_REFERENCES = 8


def fingerprint(*parts: str) -> str:
    """SHA-256 over the identifying parts of a finding (ARCHITECTURE section 6)."""
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8", "surrogateescape"))
        digest.update(b"\x1f")
    return digest.hexdigest()


def https_links(values: Iterable[object], limit: int = MAX_REFERENCES) -> list[str]:
    """Only ``https:`` links are kept (the UI renders nothing else)."""
    links: list[str] = []
    for value in values:
        is_link = isinstance(value, str) and value.startswith("https://") and len(value) <= 512
        if is_link and value not in links:
            links.append(str(value))
        if len(links) >= limit:
            break
    return links


def make_finding(
    *,
    tool: str,
    version: str,
    rule: str,
    category: Category,
    kind: FindingKind,
    severity: Severity,
    title: str,
    description: str = "",
    path: str,
    start: int | None = None,
    end: int | None = None,
    tool_severity: str | None = None,
    cwe: Iterable[str] = (),
    cve: Iterable[str] = (),
    package: PackageRef | None = None,
    references: Iterable[object] = (),
    suppressed: bool = False,
    secret_hint: str | None = None,
    url: str | None = None,
) -> Finding:
    rule_id = rule[:256] or "unknown"
    pkg_key = f"{package.ecosystem}:{package.name}:{package.version}" if package else ""
    fp = fingerprint(category.value, kind.value, tool, rule_id, path, str(start or 0), pkg_key)
    end_line = end if end is not None and start is not None and end >= start else start
    return Finding(
        id=fp[:16],
        fingerprint=fp,
        sources=[
            FindingSource(
                tool=tool,
                tool_rule_id=rule_id,
                tool_version=version[:64],
                tool_severity=str(tool_severity)[:32] if tool_severity else None,
                url=url,
            )
        ],
        category=category,
        kind=kind,
        severity=severity,
        title=scrub(title, 512) or rule_id,
        description=scrub(description, 4096),
        location=Location(path=path[:1024] or ".", start_line=start, end_line=end_line),
        cwe=sorted({c[:32] for c in cwe if c})[:16],
        cve=sorted({c[:32] for c in cve if c})[:16],
        package=package,
        references=https_links(references),
        suppressed_in_source=suppressed,
        secret_hint=secret_hint,
    )
