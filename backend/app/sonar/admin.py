"""SonarQube artefact cleanup with the admin credential (ARCHITECTURE section 5.5, FR-RET-05).

Platform projects are ``dsp-<analysisId>`` and platform tokens are named ``dsp-<analysisId>``
(ADR-007, Phase 03). The sweep removes every one of them; it runs whenever the SonarQube gate
opens (startup, SonarQube restart) and per analysis at purge.
"""

from __future__ import annotations

import logging
from typing import Final

from app.sonar.bootstrap import BootstrapError, SonarClient

log = logging.getLogger("dsp.sonar.admin")

PREFIX: Final = "dsp-"


def _admin(password: str) -> tuple[str, str]:
    return ("admin", password)


def delete_project(client: SonarClient, password: str, key: str) -> bool:
    if not key.startswith(PREFIX):
        raise BootstrapError("refusing to delete a project the platform does not own")
    resp = client.request(
        "POST", "api/projects/delete", auth=_admin(password), params={"project": key}
    )
    if resp.status in (200, 204):
        return True
    if resp.status == 404:
        return False
    raise BootstrapError(f"project delete failed (HTTP {resp.status})")


def revoke_token(client: SonarClient, password: str, name: str) -> bool:
    if not name.startswith(PREFIX):
        raise BootstrapError("refusing to revoke a token the platform does not own")
    resp = client.request(
        "POST", "api/user_tokens/revoke", auth=_admin(password),
        params={"login": "admin", "name": name},
    )  # fmt: skip
    if resp.status in (200, 204):
        return True
    if resp.status == 404:
        return False
    raise BootstrapError(f"token revoke failed (HTTP {resp.status})")


def cleanup_analysis(client: SonarClient, password: str, analysis_id: str) -> None:
    name = f"{PREFIX}{analysis_id}"
    revoke_token(client, password, name)
    delete_project(client, password, name)


def sweep(client: SonarClient, password: str) -> dict[str, int]:
    """Delete every ``dsp-*`` project and revoke every ``dsp-*`` admin token."""
    projects = 0
    resp = client.request(
        "GET", "api/projects/search", auth=_admin(password), params={"q": PREFIX, "ps": "500"}
    )
    if resp.status != 200:
        raise BootstrapError(f"project search failed (HTTP {resp.status})")
    for component in (resp.json() or {}).get("components", []):
        key = str(component.get("key", ""))
        if key.startswith(PREFIX) and delete_project(client, password, key):
            projects += 1
    tokens = 0
    resp = client.request(
        "GET", "api/user_tokens/search", auth=_admin(password), params={"login": "admin"}
    )
    if resp.status != 200:
        raise BootstrapError(f"token search failed (HTTP {resp.status})")
    for token in (resp.json() or {}).get("userTokens", []):
        name = str(token.get("name", ""))
        if name.startswith(PREFIX) and revoke_token(client, password, name):
            tokens += 1
    log.info("sonarqube sweep: %d project(s) deleted, %d token(s) revoked", projects, tokens)
    return {"projects": projects, "tokens": tokens}
