"""SonarQube issues and hotspots as normalized findings (Phase 03, section 4 and 6).

* kinds stay distinct: ``BUG``, ``CODE_SMELL``, ``VULNERABILITY`` as SonarQube types them, rules
  of the ``secrets`` repository as ``SECRET``, IaC repositories' vulnerabilities as
  ``MISCONFIGURATION``, hotspots as ``SECURITY_HOTSPOT`` (to review, not confirmed);
* SonarQube Community Build 26.x reports rules it formerly raised as hotspots as
  ``VULNERABILITY`` (rule tag ``former-hotspot``): the platform keeps the tool's classification;
* severity: the highest Multi-Quality-Rule impact (``BLOCKER`` critical ... ``INFO`` info), else
  the legacy severity (``BLOCKER`` critical, ``CRITICAL`` high, ``MAJOR`` medium, ``MINOR`` low);
* each finding links to the issue in the native UI on its own origin (ADR-028 option C).
"""

from __future__ import annotations

import re
from typing import Any, Final
from urllib.parse import quote

from dsp_common.contracts import Category, Finding, FindingKind, Severity
from dsp_common.findings import make_finding
from dsp_common.masking import secret_hint

TOOL: Final = "sonarqube"
IAC_REPOSITORIES: Final = frozenset(
    {"terraform", "cloudformation", "kubernetes", "docker", "azureresourcemanager", "ansible"}
)
IMPACT: Final = {
    "BLOCKER": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}
LEGACY: Final = {
    "BLOCKER": Severity.CRITICAL,
    "CRITICAL": Severity.HIGH,
    "MAJOR": Severity.MEDIUM,
    "MINOR": Severity.LOW,
    "INFO": Severity.INFO,
}
PROBABILITY: Final = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
ORDER: Final = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
_KEY: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _line(item: dict[str, Any]) -> tuple[int | None, int | None]:
    text_range = item.get("textRange")
    if isinstance(text_range, dict):
        start, end = text_range.get("startLine"), text_range.get("endLine")
        if isinstance(start, int) and start >= 1:
            return start, end if isinstance(end, int) and end >= start else start
    line = item.get("line")
    return (line, line) if isinstance(line, int) and line >= 1 else (None, None)


def _path(item: dict[str, Any], project_key: str) -> str:
    component = str(item.get("component", ""))
    prefix = f"{project_key}:"
    return component[len(prefix) :][:1024] if component.startswith(prefix) else "."


def _severity(item: dict[str, Any]) -> tuple[Severity, str]:
    impacts = [i for i in item.get("impacts") or [] if isinstance(i, dict)]
    found = [IMPACT[str(i.get("severity"))] for i in impacts if str(i.get("severity")) in IMPACT]
    if found:
        worst = max(found, key=ORDER.index)
        label = max(
            (str(i.get("severity")) for i in impacts if str(i.get("severity")) in IMPACT),
            key=lambda s: ORDER.index(IMPACT[s]),
        )
        return worst, label
    legacy = str(item.get("severity", ""))
    return LEGACY.get(legacy, Severity.MEDIUM), legacy


def _kind(rule: str, issue_type: str) -> tuple[Category, FindingKind]:
    repository = rule.split(":", 1)[0].lower()
    if repository == "secrets":
        return Category.SECRETS, FindingKind.SECRET
    if repository in IAC_REPOSITORIES:
        if issue_type == "VULNERABILITY":
            return Category.IAC, FindingKind.MISCONFIGURATION
        return Category.IAC, FindingKind.BUG if issue_type == "BUG" else FindingKind.CODE_SMELL
    if issue_type == "VULNERABILITY":
        return Category.SAST, FindingKind.VULNERABILITY
    if issue_type == "BUG":
        return Category.QUALITY, FindingKind.BUG
    return Category.QUALITY, FindingKind.CODE_SMELL


def issue_url(sonar_origin: str, project_key: str, issue_key: str) -> str | None:
    if not _KEY.match(issue_key):
        return None
    return (
        f"{sonar_origin}/sonarqube/project/issues?id={quote(project_key)}&open={quote(issue_key)}"
    )


def issue_finding(
    item: dict[str, Any], project_key: str, version: str, sonar_origin: str
) -> Finding:
    rule = str(item.get("rule") or "unknown")[:256]
    issue_type = str(item.get("type", "CODE_SMELL"))
    category, kind = _kind(rule, issue_type)
    severity, label = _severity(item)
    start, end = _line(item)
    message = item.get("message")
    tags = {str(t) for t in item.get("tags") or [] if isinstance(t, str)}
    description = "SonarQube issue."
    if "former-hotspot" in tags:
        description = "SonarQube issue (rule formerly raised as a security hotspot: review it)."
    return make_finding(
        tool=TOOL,
        version=version,
        rule=rule,
        category=category,
        kind=kind,
        severity=severity,
        tool_severity=label,
        title=message if isinstance(message, str) and message else rule,
        description=description,
        path=_path(item, project_key),
        start=start,
        end=end,
        secret_hint=secret_hint(None) if kind is FindingKind.SECRET else None,
        url=issue_url(sonar_origin, project_key, str(item.get("key", ""))),
    )


def hotspot_finding(
    item: dict[str, Any], project_key: str, version: str, sonar_origin: str
) -> Finding:
    rule = str(item.get("ruleKey") or "unknown")[:256]
    probability = str(item.get("vulnerabilityProbability", ""))
    start, end = _line(item)
    message = item.get("message")
    key = str(item.get("key", ""))
    url = None
    if _KEY.match(key):
        url = (
            f"{sonar_origin}/sonarqube/security_hotspots?id={quote(project_key)}"
            f"&hotspots={quote(key)}"
        )
    category = str(item.get("securityCategory", ""))[:64]
    return make_finding(
        tool=TOOL,
        version=version,
        rule=rule,
        category=Category.SAST,
        kind=FindingKind.SECURITY_HOTSPOT,
        severity=PROBABILITY.get(probability, Severity.LOW),
        tool_severity=probability,
        title=message if isinstance(message, str) and message else rule,
        description=f"Security hotspot to review (category: {category})."
        if category
        else "Security hotspot to review.",
        path=_path(item, project_key),
        start=start,
        end=end,
        url=url,
    )
