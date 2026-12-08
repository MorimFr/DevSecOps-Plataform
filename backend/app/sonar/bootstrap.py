"""Idempotent SonarQube bootstrap (IMPLEMENTATION-PLAN Phase 01, task 9; ADR-008).

Since Phase 02 the backend runs it itself, continuously, through the SonarQube gate
(``app.sonar.gate``): the published ``/sonarqube/`` path stays closed until a pass succeeds. The
command below remains for diagnostics only::

    python -m app.sonar.bootstrap

Steps:
1. Wait for ``api/system/status`` = UP.
2. Replace the default ``admin``/``admin`` password with the generated secret (first run only).
3. ``sonar.forceAuthentication=false`` via the settings Web API (anonymous read-only of public
   projects, Q-01).
4. Default visibility of new projects = private.
5. Verify: default admin password rejected (ST-SQ-03), anonymous users cannot administer or
   create projects, telemetry disabled.

Only the standard library is used. Secrets are never printed.
"""

from __future__ import annotations

import base64
import json
import logging
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from app.core.config import load_settings, read_secret
from app.core.logging import configure_logging, register_secret

log = logging.getLogger("dsp.sonar.bootstrap")

DEFAULT_ADMIN_PASSWORD = "admin"  # noqa: S105 - SonarQube's documented factory default


class BootstrapError(RuntimeError):
    pass


@dataclass(slots=True)
class Response:
    status: int
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


@dataclass(slots=True)
class SonarClient:
    base_url: str
    timeout: float = 10.0
    _opener: urllib.request.OpenerDirector = field(init=False)

    def __post_init__(self) -> None:
        if not self.base_url.startswith("http://sonarqube:"):
            # The only allowed target is the internal service (no user-controlled URLs).
            raise BootstrapError("unexpected SonarQube URL")
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self,
        method: str,
        path: str,
        *,
        auth: tuple[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> Response:
        url = f"{self.base_url}/{path.lstrip('/')}"
        data: bytes | None = None
        headers = {"Accept": "application/json"}
        if params:
            encoded = urllib.parse.urlencode(params)
            if method == "GET":
                url = f"{url}?{encoded}"
            else:
                data = encoded.encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        if auth is not None:
            token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return Response(resp.status, resp.read())
        except urllib.error.HTTPError as exc:
            return Response(exc.code, exc.read())


def wait_until_up(client: SonarClient, timeout_s: float = 300, interval_s: float = 5) -> None:
    deadline = time.monotonic() + timeout_s
    last = "unknown"
    while time.monotonic() < deadline:
        try:
            resp = client.request("GET", "api/system/status")
            if resp.status == 200:
                last = str(resp.json().get("status"))
                if last == "UP":
                    return
        except (OSError, ValueError):
            last = "unreachable"
        time.sleep(interval_s)
    raise BootstrapError(f"SonarQube not UP within {timeout_s}s (last status: {last})")


def is_admin_login(client: SonarClient, password: str) -> bool:
    resp = client.request("GET", "api/users/current", auth=("admin", password))
    if resp.status != 200:
        return False
    body = resp.json() or {}
    return bool(body.get("isLoggedIn")) and body.get("login") == "admin"


def ensure_admin_password(client: SonarClient, new_password: str) -> str:
    """Return 'unchanged' or 'changed'. Raise if neither password works."""
    if is_admin_login(client, new_password):
        return "unchanged"
    if not is_admin_login(client, DEFAULT_ADMIN_PASSWORD):
        raise BootstrapError(
            "admin login fails with both the generated secret and the default password; "
            "the instance was changed outside the platform (see RUNBOOK: reset)"
        )
    resp = client.request(
        "POST",
        "api/users/change_password",
        auth=("admin", DEFAULT_ADMIN_PASSWORD),
        params={
            "login": "admin",
            "previousPassword": DEFAULT_ADMIN_PASSWORD,
            "password": new_password,
        },
    )
    if is_admin_login(client, new_password):
        # Changed now, or by a concurrent run whose response we did not see: both are fine.
        return "changed"
    raise BootstrapError(f"admin password change failed (HTTP {resp.status})")


def _expect_ok(resp: Response, what: str) -> None:
    if resp.status not in (200, 204):
        raise BootstrapError(f"{what} failed (HTTP {resp.status})")


def configure(client: SonarClient, admin: tuple[str, str]) -> None:
    _expect_ok(
        client.request(
            "POST",
            "api/settings/set",
            auth=admin,
            params={"key": "sonar.forceAuthentication", "value": "false"},
        ),
        "setting sonar.forceAuthentication",
    )
    _expect_ok(
        client.request(
            "POST",
            "api/projects/update_default_visibility",
            auth=admin,
            params={"projectVisibility": "private"},
        ),
        "setting default project visibility",
    )


def _setting(client: SonarClient, admin: tuple[str, str], key: str) -> str | None:
    resp = client.request("GET", "api/settings/values", auth=admin, params={"keys": key})
    if resp.status != 200:
        return None
    for entry in (resp.json() or {}).get("settings", []):
        if entry.get("key") == key:
            value = entry.get("value")
            return None if value is None else str(value)
    return None


def _effective_settings(client: SonarClient, admin: tuple[str, str]) -> dict[str, str]:
    """Effective server settings, including those set through the environment.

    `api/settings/values` does not return environment-only keys such as `sonar.telemetry.enable`,
    so they are read from the admin-only `api/system/info` "Settings" section.
    """
    resp = client.request("GET", "api/system/info", auth=admin)
    if resp.status != 200:
        return {}
    section = (resp.json() or {}).get("Settings", {})
    return {str(k): str(v) for k, v in section.items()} if isinstance(section, dict) else {}


def verify(client: SonarClient, admin: tuple[str, str]) -> dict[str, object]:
    checks: dict[str, object] = {}
    checks["default_admin_password_rejected"] = not is_admin_login(client, DEFAULT_ADMIN_PASSWORD)
    checks["force_authentication"] = _setting(client, admin, "sonar.forceAuthentication")
    effective = _effective_settings(client, admin)
    checks["telemetry_enable"] = effective.get("sonar.telemetry.enable")
    checks["updatecenter_activate"] = effective.get("sonar.updatecenter.activate")
    checks["default_project_visibility"] = effective.get("projects.default.visibility")

    anon_current = client.request("GET", "api/users/current")
    checks["anonymous_logged_in"] = bool((anon_current.json() or {}).get("isLoggedIn"))
    checks["anonymous_status_http"] = client.request("GET", "api/system/status").status
    # Administrative or write operations must be refused to anonymous users.
    checks["anonymous_project_create_http"] = client.request(
        "POST", "api/projects/create", params={"project": "dsp-probe", "name": "dsp-probe"}
    ).status
    checks["anonymous_system_info_http"] = client.request("GET", "api/system/info").status
    checks["anonymous_token_generate_http"] = client.request(
        "POST", "api/user_tokens/generate", params={"name": "dsp-probe"}
    ).status
    checks["anonymous_settings_set_http"] = client.request(
        "POST", "api/settings/set", params={"key": "sonar.forceAuthentication", "value": "true"}
    ).status
    return checks


def verify_passes(checks: dict[str, object]) -> bool:
    refused = (401, 403)
    return (
        checks["default_admin_password_rejected"] is True
        and checks["force_authentication"] == "false"
        and checks["telemetry_enable"] == "false"
        and checks["updatecenter_activate"] == "false"
        and checks["default_project_visibility"] == "private"
        and checks["anonymous_logged_in"] is False
        and checks["anonymous_status_http"] == 200
        and checks["anonymous_project_create_http"] in refused
        and checks["anonymous_system_info_http"] in refused
        and checks["anonymous_token_generate_http"] in refused
        and checks["anonymous_settings_set_http"] in refused
    )


def bootstrap_once(client: SonarClient, admin_password: str) -> dict[str, object]:
    """One idempotent pass on an UP instance: password, settings, verification."""
    password_state = ensure_admin_password(client, admin_password)
    admin = ("admin", admin_password)
    configure(client, admin)
    checks = verify(client, admin)
    return {"admin_password": password_state, "checks": checks, "passed": verify_passes(checks)}


def run(client: SonarClient, admin_password: str) -> dict[str, object]:
    wait_until_up(client)
    password_state = ensure_admin_password(client, admin_password)
    admin = ("admin", admin_password)
    configure(client, admin)
    checks = verify(client, admin)
    return {"admin_password": password_state, "checks": checks, "passed": verify_passes(checks)}


def main() -> int:
    configure_logging()
    settings = load_settings()
    try:
        admin_password = read_secret("sonarqube_admin_password")
        register_secret(admin_password)
        report = run(SonarClient(settings.sonar_url), admin_password)
    except (BootstrapError, OSError, ValueError) as exc:
        log.error("sonarqube bootstrap failed: %s", exc)
        return 1
    log.info("sonarqube bootstrap result: %s", json.dumps(report, sort_keys=True))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
