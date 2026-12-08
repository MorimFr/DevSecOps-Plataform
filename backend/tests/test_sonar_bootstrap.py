"""SonarQube bootstrap logic against an in-process fake (no real SonarQube needed)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.sonar import bootstrap as bs
from app.sonar.bootstrap import BootstrapError, Response, SonarClient

NEW = "Dsp!generated-Secret-9a"


@dataclass
class FakeSonar:
    password: str = "admin"
    settings: dict[str, str] = field(default_factory=dict)
    # Environment-only settings: visible in api/system/info, absent from api/settings/values.
    env_settings: dict[str, str] = field(
        default_factory=lambda: {
            "sonar.telemetry.enable": "false",
            "sonar.updatecenter.activate": "false",
        }
    )
    visibility: str = "public"
    calls: list[tuple[str, str]] = field(default_factory=list)

    def handle(
        self, method: str, path: str, auth: tuple[str, str] | None, params: dict[str, str] | None
    ) -> Response:
        self.calls.append((method, path))
        is_admin = auth == ("admin", self.password)
        if auth is not None and not is_admin:
            return Response(401, b"")
        params = params or {}

        def ok(body: Any = None) -> Response:
            return Response(200, json.dumps(body).encode() if body is not None else b"")

        if path == "api/system/status":
            return ok({"status": "UP"})
        if path == "api/users/current":
            return ok({"isLoggedIn": is_admin, "login": "admin" if is_admin else None})
        if not is_admin:
            return Response(401, b"")
        if path == "api/users/change_password":
            assert params["previousPassword"] == self.password
            self.password = params["password"]
            return Response(204, b"")
        if path == "api/settings/set":
            self.settings[params["key"]] = params["value"]
            return Response(204, b"")
        if path == "api/projects/update_default_visibility":
            self.visibility = params["projectVisibility"]
            return Response(204, b"")
        if path == "api/system/info":
            effective = {**self.env_settings, **self.settings}
            effective["projects.default.visibility"] = self.visibility
            return ok({"System": {"Edition": "Community"}, "Settings": effective})
        if path == "api/settings/values":
            key = params["keys"]
            entries = [{"key": key, "value": self.settings[key]}] if key in self.settings else []
            return ok({"settings": entries})
        return Response(404, b"")


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeSonar:
    sonar = FakeSonar()

    def request(
        self: SonarClient,
        method: str,
        path: str,
        *,
        auth: tuple[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> Response:
        return sonar.handle(method, path, auth, params)

    monkeypatch.setattr(SonarClient, "request", request)
    monkeypatch.setattr(bs.time, "sleep", lambda _s: None)
    return sonar


def client() -> SonarClient:
    return SonarClient("http://sonarqube:9000/sonarqube")


def test_first_run_changes_password_and_configures(fake: FakeSonar) -> None:
    report = bs.run(client(), NEW)
    assert report["admin_password"] == "changed"
    assert report["passed"] is True
    assert fake.password == NEW
    assert fake.settings["sonar.forceAuthentication"] == "false"
    assert fake.visibility == "private"
    checks = report["checks"]
    assert isinstance(checks, dict)
    assert checks["default_admin_password_rejected"] is True


def test_second_run_is_idempotent(fake: FakeSonar) -> None:
    bs.run(client(), NEW)
    report = bs.run(client(), NEW)
    assert report["admin_password"] == "unchanged"
    assert report["passed"] is True
    assert ("POST", "api/users/change_password") in fake.calls  # only from the first run
    assert fake.calls.count(("POST", "api/users/change_password")) == 1


def test_unknown_password_state_fails(fake: FakeSonar) -> None:
    fake.password = "changed-elsewhere-123"
    with pytest.raises(BootstrapError, match="outside the platform"):
        bs.run(client(), NEW)


def test_verify_fails_when_anonymous_can_write() -> None:
    checks: dict[str, object] = {
        "default_admin_password_rejected": True,
        "force_authentication": "false",
        "telemetry_enable": "false",
        "updatecenter_activate": "false",
        "default_project_visibility": "private",
        "anonymous_logged_in": False,
        "anonymous_status_http": 200,
        "anonymous_project_create_http": 200,
        "anonymous_system_info_http": 403,
        "anonymous_token_generate_http": 401,
        "anonymous_settings_set_http": 401,
    }
    assert bs.verify_passes(checks) is False


def test_client_refuses_foreign_base_url() -> None:
    with pytest.raises(BootstrapError):
        SonarClient("http://evil.example:9000")


def test_verify_fails_when_telemetry_is_enabled(fake: FakeSonar) -> None:
    fake.env_settings["sonar.telemetry.enable"] = "true"
    report = bs.run(client(), NEW)
    assert report["passed"] is False


def test_verify_fails_when_telemetry_state_is_unknown(fake: FakeSonar) -> None:
    del fake.env_settings["sonar.telemetry.enable"]
    report = bs.run(client(), NEW)
    checks = report["checks"]
    assert isinstance(checks, dict)
    assert checks["telemetry_enable"] is None
    assert report["passed"] is False


def test_verify_reports_effective_settings(fake: FakeSonar) -> None:
    report = bs.run(client(), NEW)
    checks = report["checks"]
    assert isinstance(checks, dict)
    assert checks["telemetry_enable"] == "false"
    assert checks["updatecenter_activate"] == "false"
    assert checks["default_project_visibility"] == "private"
