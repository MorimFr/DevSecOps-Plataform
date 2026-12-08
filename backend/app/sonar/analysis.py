"""SonarQube side of one analysis (ADR-007, ARCHITECTURE section 5.2 steps 6 and 8).

Synchronous Web API calls with the admin credential (run through ``asyncio.to_thread``):

* :func:`create_project` - the temporary public project ``dsp-<analysisId>`` and a *project
  analysis token* named after it (it can only submit analyses of that project); the token value
  goes to the scanner in the ``ScanRequest`` body and is revoked as soon as the scan ended;
* :func:`task_status` / :func:`cancel_task` - the Compute Engine task of the upload ([H-09]);
* :func:`fetch_issues`, :func:`fetch_hotspots`, :func:`summary` - results, normalized by
  :mod:`app.findings.sonar`.

SonarQube's own temporary files and the project's database rows are removed by the project
deletion (logical delete, RR-3): physical erasure is never claimed.
"""

from __future__ import annotations

import re
from typing import Any, Final

from app.sonar.admin import PREFIX, key_for
from app.sonar.bootstrap import BootstrapError, SonarClient

PAGE_SIZE: Final = 500
MAX_PAGES: Final = 20  # SonarQube serves at most 10,000 results per search
TASK_ID: Final = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MEASURES: Final = (
    "bugs",
    "vulnerabilities",
    "code_smells",
    "security_hotspots",
    "ncloc",
    "duplicated_lines_density",
    "reliability_rating",
    "security_rating",
    "sqale_rating",
    "security_review_rating",
)
TERMINAL_TASK: Final = frozenset({"SUCCESS", "FAILED", "CANCELED"})


def _admin(password: str) -> tuple[str, str]:
    return ("admin", password)


def create_project(client: SonarClient, password: str, analysis_id: str) -> str:
    """Create ``dsp-<id>`` and its analysis token; return the token value (never logged)."""
    key = key_for(analysis_id)
    resp = client.request(
        "POST", "api/projects/create", auth=_admin(password),
        params={"project": key, "name": key, "visibility": "public"},
    )  # fmt: skip
    if resp.status not in (200, 201):
        raise BootstrapError(f"project creation failed (HTTP {resp.status})")
    resp = client.request(
        "POST", "api/user_tokens/generate", auth=_admin(password),
        params={"name": key, "type": "PROJECT_ANALYSIS_TOKEN", "projectKey": key},
    )  # fmt: skip
    body = resp.json() if resp.status == 200 else None
    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str) or len(token) < 16:
        raise BootstrapError(f"analysis token creation failed (HTTP {resp.status})")
    return token


def task_status(client: SonarClient, password: str, task_id: str) -> str:
    """``PENDING``/``IN_PROGRESS``/``SUCCESS``/``FAILED``/``CANCELED`` or ``HTTP_<n>``."""
    if not TASK_ID.match(task_id):
        raise BootstrapError("invalid Compute Engine task id")
    resp = client.request("GET", "api/ce/task", auth=_admin(password), params={"id": task_id})
    if resp.status != 200:
        return f"HTTP_{resp.status}"
    task = (resp.json() or {}).get("task") or {}
    return str(task.get("status", "UNKNOWN"))[:16]


def cancel_task(client: SonarClient, password: str, task_id: str) -> bool:
    if not TASK_ID.match(task_id):
        return False
    resp = client.request("POST", "api/ce/cancel", auth=_admin(password), params={"id": task_id})
    return resp.status in (200, 204)


def _paged(
    client: SonarClient, password: str, path: str, params: dict[str, str], field: str, limit: int
) -> tuple[list[dict[str, Any]], bool]:
    items: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        resp = client.request(
            "GET",
            path,
            auth=_admin(password),
            params={**params, "ps": str(PAGE_SIZE), "p": str(page)},
        )
        if resp.status != 200:
            raise BootstrapError(f"{path} failed (HTTP {resp.status})")
        body = resp.json() or {}
        batch = [i for i in body.get(field, []) if isinstance(i, dict)]
        items.extend(batch)
        paging = body.get("paging") or {}
        total = int(paging.get("total", body.get("total", 0)) or 0)
        if len(items) >= limit:
            return items[:limit], True
        if not batch or page * PAGE_SIZE >= total:
            return items, False
    return items, True


def fetch_issues(
    client: SonarClient, password: str, project_key: str, limit: int
) -> tuple[list[dict[str, Any]], bool]:
    if not project_key.startswith(PREFIX):
        raise BootstrapError("not a platform project")
    return _paged(
        client, password, "api/issues/search",
        {"components": project_key, "s": "FILE_LINE"}, "issues", limit,
    )  # fmt: skip


def fetch_hotspots(
    client: SonarClient, password: str, project_key: str, limit: int
) -> tuple[list[dict[str, Any]], bool]:
    if not project_key.startswith(PREFIX):
        raise BootstrapError("not a platform project")
    return _paged(
        client, password, "api/hotspots/search", {"project": project_key}, "hotspots", limit
    )


def summary(client: SonarClient, password: str, project_key: str) -> dict[str, Any]:
    """Measures and quality gate status of the project."""
    measures: dict[str, str] = {}
    resp = client.request(
        "GET", "api/measures/component", auth=_admin(password),
        params={"component": project_key, "metricKeys": ",".join(MEASURES)},
    )  # fmt: skip
    if resp.status == 200:
        for item in ((resp.json() or {}).get("component") or {}).get("measures", []):
            if isinstance(item, dict) and item.get("metric") in MEASURES:
                value = item.get("value")
                if isinstance(value, str):
                    measures[str(item["metric"])] = value[:32]
    gate = None
    resp = client.request(
        "GET", "api/qualitygates/project_status", auth=_admin(password),
        params={"projectKey": project_key},
    )  # fmt: skip
    if resp.status == 200:
        status = ((resp.json() or {}).get("projectStatus") or {}).get("status")
        gate = str(status)[:16] if status else None
    version = None
    resp = client.request("GET", "api/server/version", auth=_admin(password))
    if resp.status == 200:
        version = resp.body.decode("ascii", "replace").strip()[:32] or None
    return {"measures": measures, "quality_gate": gate, "server_version": version}
