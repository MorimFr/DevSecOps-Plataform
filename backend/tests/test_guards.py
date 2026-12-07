"""ADR-024 request guards (ST-WEB-01..04 at unit level; full suite in Phase 02)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.guards import evaluate
from app.main import create_app

HOSTS = frozenset({"127.0.0.1:3000", "localhost:3000"})
ORIGINS = frozenset({"http://127.0.0.1:3000", "http://localhost:3000"})
GOOD_WRITE = {
    "host": "127.0.0.1:3000",
    "origin": "http://127.0.0.1:3000",
    "x-dsp-request": "1",
    "sec-fetch-site": "same-origin",
    "content-type": "application/json",
}


def check(method: str, path: str, headers: dict[str, str]) -> tuple[int, str] | None:
    return evaluate(method, path, headers, HOSTS, ORIGINS)


@pytest.mark.parametrize(
    "host", ["", "evil.example", "127.0.0.1", "127.0.0.1:3001", "0.0.0.0:3000"]
)
def test_host_not_allowlisted_is_400(host: str) -> None:  # ST-WEB-01
    assert check("GET", "/api/health", {"host": host}) == (400, "host_not_allowed")


def test_allowlisted_get_passes() -> None:
    assert check("GET", "/api/health", {"host": "localhost:3000"}) is None


def test_cross_site_get_refused() -> None:
    headers = {"host": "127.0.0.1:3000", "sec-fetch-site": "cross-site"}
    assert check("GET", "/api/health", headers) == (403, "cross_site")


def test_valid_json_write_passes() -> None:
    assert check("POST", "/api/analyses", GOOD_WRITE) is None


@pytest.mark.parametrize(
    ("drop", "expected"),
    [
        ("x-dsp-request", (403, "missing_custom_header")),
        ("origin", (403, "origin_not_allowed")),
        ("content-type", (415, "json_required")),
    ],
)
def test_json_write_missing_requirement(drop: str, expected: tuple[int, str]) -> None:  # ST-WEB-02
    headers = {k: v for k, v in GOOD_WRITE.items() if k != drop}
    assert check("POST", "/api/analyses", headers) == expected


@pytest.mark.parametrize("origin", ["http://evil.example", "null", "http://127.0.0.1:3000.evil"])
def test_cross_origin_write_refused(origin: str) -> None:
    assert check("DELETE", "/api/analyses/1", {**GOOD_WRITE, "origin": origin}) == (
        403,
        "origin_not_allowed",
    )


def test_sec_fetch_site_cross_site_write_refused() -> None:
    headers = {**GOOD_WRITE, "sec-fetch-site": "cross-site"}
    assert check("POST", "/api/analyses", headers) == (403, "cross_site")


@pytest.mark.parametrize(
    "ctype", ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]
)
def test_json_write_with_form_content_type(ctype: str) -> None:  # ST-WEB-03
    assert check("POST", "/api/analyses", {**GOOD_WRITE, "content-type": ctype}) == (
        415,
        "json_required",
    )


def test_upload_requires_multipart_and_custom_header() -> None:  # ST-WEB-04 / 05
    multipart = {**GOOD_WRITE, "content-type": "multipart/form-data; boundary=x"}
    assert check("POST", "/api/uploads", multipart) is None
    assert check("POST", "/api/uploads", GOOD_WRITE) == (415, "upload_requires_multipart")
    no_header = {k: v for k, v in multipart.items() if k != "x-dsp-request"}
    assert check("POST", "/api/uploads", no_header) == (403, "missing_custom_header")


def test_oauth_callback_exempt_from_origin_but_not_host() -> None:
    path = "/api/providers/github/callback"
    assert check("GET", path, {"host": "127.0.0.1:3000", "sec-fetch-site": "cross-site"}) is None
    assert check("GET", path, {"host": "evil:3000"}) == (400, "host_not_allowed")


def _client() -> TestClient:
    return TestClient(create_app(Settings(3000, "http://sonarqube:9000/sonarqube", "production")))


def test_health_endpoint_and_headers() -> None:
    resp = _client().get("/api/health", headers={"host": "127.0.0.1:3000"})
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "backend"}
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert "access-control-allow-origin" not in resp.headers  # ST-WEB-08 (partial)


def test_health_rejects_foreign_host_via_middleware() -> None:
    resp = _client().get("/api/health", headers={"host": "attacker.example"})
    assert resp.status_code == 400
    assert resp.headers["cache-control"] == "no-store"


def test_openapi_disabled_in_production() -> None:
    client = _client()
    assert client.get("/api/openapi.json", headers={"host": "127.0.0.1:3000"}).status_code == 404
    assert client.get("/api/docs", headers={"host": "127.0.0.1:3000"}).status_code == 404
