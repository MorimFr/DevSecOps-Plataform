"""SonarQube artefact cleanup with the admin credential (ARCHITECTURE section 5.5, FR-RET-05).

Platform projects are ``dsp-<analysisId>`` and platform tokens are named ``dsp-<analysisId>``
(ADR-007, Phase 03). Cleanup of one analysis revokes its token, deletes its project and then
**confirms** with a search that neither remains. The sweep removes every ``dsp-*`` artefact that
does not belong to a live analysis (``keep``); it runs before the SonarQube gate opens (startup,
SonarQube restart, recovery after unavailability).
"""

from __future__ import annotations

import logging
from collections.abc import Collection
from typing import Final

from app.sonar.bootstrap import BootstrapError, SonarClient

log = logging.getLogger("dsp.sonar.admin")

PREFIX: Final = "dsp-"


def _admin(password: str) -> tuple[str, str]:
    return ("admin", password)


def key_for(analysis_id: str) -> str:
    return f"{PREFIX}{analysis_id}"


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


def platform_projects(client: SonarClient, password: str) -> set[str]:
    resp = client.request(
        "GET", "api/projects/search", auth=_admin(password), params={"q": PREFIX, "ps": "500"}
    )
    if resp.status != 200:
        raise BootstrapError(f"project search failed (HTTP {resp.status})")
    keys = {str(c.get("key", "")) for c in (resp.json() or {}).get("components", [])}
    return {k for k in keys if k.startswith(PREFIX)}


def platform_tokens(client: SonarClient, password: str) -> set[str]:
    resp = client.request(
        "GET", "api/user_tokens/search", auth=_admin(password), params={"login": "admin"}
    )
    if resp.status != 200:
        raise BootstrapError(f"token search failed (HTTP {resp.status})")
    names = {str(t.get("name", "")) for t in (resp.json() or {}).get("userTokens", [])}
    return {n for n in names if n.startswith(PREFIX)}


def cleanup_analysis(client: SonarClient, password: str, analysis_id: str) -> None:
    """Revoke, delete, then confirm. Raises :class:`BootstrapError` unless confirmed absent."""
    name = key_for(analysis_id)
    revoke_token(client, password, name)
    delete_project(client, password, name)
    if name in platform_projects(client, password) or name in platform_tokens(client, password):
        raise BootstrapError("cleanup not confirmed: the artefact is still present")


def create_probe_project(client: SonarClient, password: str, analysis_id: str) -> None:
    """Test mode only: a public ``dsp-<id>`` project and its analysis token, as Phase 03 will
    create them (ADR-007), so cleanup can be verified end to end. The token value is discarded."""
    key = key_for(analysis_id)
    resp = client.request(
        "POST", "api/projects/create", auth=_admin(password),
        params={"project": key, "name": key, "visibility": "public"},
    )  # fmt: skip
    if resp.status not in (200, 201):
        raise BootstrapError(f"probe project creation failed (HTTP {resp.status})")
    resp = client.request(
        "POST", "api/user_tokens/generate", auth=_admin(password),
        params={"name": key, "type": "PROJECT_ANALYSIS_TOKEN", "projectKey": key},
    )  # fmt: skip
    if resp.status != 200:
        raise BootstrapError(f"probe token creation failed (HTTP {resp.status})")


def sweep(client: SonarClient, password: str, keep: Collection[str] = ()) -> dict[str, int]:
    """Delete every ``dsp-*`` project and token not owned by a live analysis, then confirm."""
    keep_keys = {key_for(k) for k in keep}
    projects = 0
    for key in sorted(platform_projects(client, password) - keep_keys):
        if delete_project(client, password, key):
            projects += 1
    tokens = 0
    for name in sorted(platform_tokens(client, password) - keep_keys):
        if revoke_token(client, password, name):
            tokens += 1
    left = (platform_projects(client, password) | platform_tokens(client, password)) - keep_keys
    if left:
        raise BootstrapError(f"sweep not confirmed: {len(left)} artefact(s) remain")
    log.info(
        "sonarqube sweep: %d project(s) deleted, %d token(s) revoked, %d kept",
        projects, tokens, len(keep_keys),
    )  # fmt: skip
    return {"projects": projects, "tokens": tokens}
