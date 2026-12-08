"""ADR-024 request guards, pure function (ST-WEB-01..04). HTTP-level checks: test_api.py."""

from __future__ import annotations

import pytest

from app.core.guards import evaluate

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
    "host",
    ["", "evil.example", "127.0.0.1", "127.0.0.1:3001", "0.0.0.0:3000", "sonar.localhost:3000"],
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


@pytest.mark.parametrize(
    "origin",
    ["http://evil.example", "null", "http://127.0.0.1:3000.evil", "http://sonar.localhost:3000"],
)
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
