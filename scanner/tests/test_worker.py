"""Scanner worker skeleton: shared-secret auth and process protections (H-23)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from engine.process_security import (
    SECRET_ENV,
    SecretError,
    is_dumpable,
    scrubbed_env,
    set_non_dumpable,
    take_secret,
)
from engine.worker_api.app import create_app

SECRET = "s" * 64


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(SECRET))


def test_livez_is_unauthenticated_and_empty(client: TestClient) -> None:
    resp = client.get("/livez")
    assert resp.status_code == 204
    assert resp.content == b""


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer", "Bearer wrong", f"Bearer {SECRET}x", f"bearer {SECRET}", SECRET],
)
def test_health_requires_exact_secret(client: TestClient, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    assert client.get("/health", headers=headers).status_code == 401


def test_health_with_secret(client: TestClient) -> None:
    resp = client.get("/health", headers={"Authorization": f"Bearer {SECRET}"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_openapi_disabled(client: TestClient) -> None:
    assert client.get("/openapi.json").status_code == 404


def test_take_secret_removes_it_from_environment() -> None:
    env = {SECRET_ENV: SECRET, "PATH": "/usr/bin"}
    assert take_secret(env) == SECRET
    assert SECRET_ENV not in env


@pytest.mark.parametrize("value", ["", "short"])
def test_take_secret_rejects_weak_values(value: str) -> None:
    with pytest.raises(SecretError):
        take_secret({SECRET_ENV: value})


def test_scrubbed_env_drops_everything_not_allowlisted() -> None:
    env = scrubbed_env({SECRET_ENV: SECRET, "PATH": "/bin", "HTTPS_PROXY": "x", "AWS_KEY": "y"})
    assert env == {"PATH": "/bin"}


def test_set_non_dumpable() -> None:
    set_non_dumpable()
    assert is_dumpable() is False
