"""SonarQube Web API calls of one analysis (H-09) against a scripted client: project and
project-analysis-token creation, Compute Engine task status/cancel, paged issue and hotspot
search with the result cap, measures, quality gate and server version. Synthetic data only."""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.sonar import analysis
from app.sonar.bootstrap import BootstrapError, Response

PW = "synthetic-admin-password"
AID = "c" * 32
KEY = f"dsp-{AID}"


class Scripted:
    """``SonarClient.request`` stand-in: ``routes[(method, path)]`` is a Response or a callable
    taking the params. Every call is recorded."""

    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str, dict[str, str], tuple[str, str] | None]] = []

    def request(self, method: str, path: str, *, auth: tuple[str, str] | None = None,
                params: dict[str, str] | None = None) -> Response:  # fmt: skip
        self.calls.append((method, path, dict(params or {}), auth))
        route = self.routes.get((method, path), Response(404, b""))
        return route(params or {}) if callable(route) else route


def ok(body: Any) -> Response:
    return Response(200, json.dumps(body).encode())


def test_create_project_and_scoped_token() -> None:
    client = Scripted({
        ("POST", "api/projects/create"): ok({"project": {"key": KEY}}),
        ("POST", "api/user_tokens/generate"): ok({"token": "sqa_" + "9" * 40}),
    })  # fmt: skip
    token = analysis.create_project(client, PW, AID)  # type: ignore[arg-type]
    assert token == "sqa_" + "9" * 40
    (_, _, project, auth), (_, _, tok, _) = client.calls
    assert project == {"project": KEY, "name": KEY, "visibility": "public"}
    assert tok == {"name": KEY, "type": "PROJECT_ANALYSIS_TOKEN", "projectKey": KEY}
    assert auth == ("admin", PW)


@pytest.mark.parametrize(
    "routes",
    [
        {("POST", "api/projects/create"): Response(400, b"")},
        {("POST", "api/projects/create"): ok({}), ("POST", "api/user_tokens/generate"): ok({})},
        {("POST", "api/projects/create"): ok({}),
         ("POST", "api/user_tokens/generate"): ok({"token": "short"})},
    ],
)  # fmt: skip
def test_create_project_failures_raise(routes: dict[tuple[str, str], Any]) -> None:
    with pytest.raises(BootstrapError):
        analysis.create_project(Scripted(routes), PW, AID)  # type: ignore[arg-type]


def test_task_status_and_cancel() -> None:
    client = Scripted({
        ("GET", "api/ce/task"): lambda p: ok({"task": {"id": p["id"], "status": "IN_PROGRESS"}}),
        ("POST", "api/ce/cancel"): Response(204, b""),
    })  # fmt: skip
    assert analysis.task_status(client, PW, "AZ-task_1") == "IN_PROGRESS"  # type: ignore[arg-type]
    assert analysis.cancel_task(client, PW, "AZ-task_1")  # type: ignore[arg-type]
    with pytest.raises(BootstrapError):
        analysis.task_status(client, PW, "../../api/x")  # type: ignore[arg-type]
    assert not analysis.cancel_task(client, PW, "a b")  # type: ignore[arg-type]
    missing = Scripted({("GET", "api/ce/task"): Response(404, b"")})
    assert analysis.task_status(missing, PW, "AZ1") == "HTTP_404"  # type: ignore[arg-type]


def test_issue_search_is_paged_and_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(analysis, "PAGE_SIZE", 2)

    def page(params: dict[str, str]) -> Response:
        n = int(params["p"])
        items = [{"key": f"i{n}-{k}"} for k in range(2)] if n <= 3 else []
        return ok({"issues": items, "paging": {"total": 6}})

    client = Scripted({("GET", "api/issues/search"): page})
    issues, cut = analysis.fetch_issues(client, PW, KEY, 100)  # type: ignore[arg-type]
    assert [i["key"] for i in issues] == ["i1-0", "i1-1", "i2-0", "i2-1", "i3-0", "i3-1"]
    assert not cut
    assert client.calls[0][2] == {"components": KEY, "s": "FILE_LINE", "ps": "2", "p": "1"}
    capped, cut = analysis.fetch_issues(client, PW, KEY, 3)  # type: ignore[arg-type]
    assert len(capped) == 3 and cut


def test_searches_only_platform_projects_and_fail_loudly() -> None:
    client = Scripted({("GET", "api/hotspots/search"): Response(500, b"")})
    with pytest.raises(BootstrapError):
        analysis.fetch_issues(client, PW, "someone-elses-project", 10)  # type: ignore[arg-type]
    with pytest.raises(BootstrapError):
        analysis.fetch_hotspots(client, PW, "other", 10)  # type: ignore[arg-type]
    with pytest.raises(BootstrapError):
        analysis.fetch_hotspots(client, PW, KEY, 10)  # type: ignore[arg-type]


def test_summary() -> None:
    client = Scripted({
        ("GET", "api/measures/component"): ok({"component": {"measures": [
            {"metric": "ncloc", "value": "42"}, {"metric": "bugs", "value": "1"},
            {"metric": "not_requested", "value": "x"}, {"metric": "vulnerabilities"}]}}),
        ("GET", "api/qualitygates/project_status"): ok({"projectStatus": {"status": "ERROR"}}),
        ("GET", "api/server/version"): Response(200, b"26.12.0.1\n"),
    })  # fmt: skip
    out = analysis.summary(client, PW, KEY)  # type: ignore[arg-type]
    assert out == {"measures": {"ncloc": "42", "bugs": "1"}, "quality_gate": "ERROR",
                   "server_version": "26.12.0.1"}  # fmt: skip
    empty = analysis.summary(Scripted({}), PW, KEY)  # type: ignore[arg-type]
    assert empty == {"measures": {}, "quality_gate": None, "server_version": None}
