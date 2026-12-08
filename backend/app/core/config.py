"""Runtime configuration, read once from the environment.

Secrets are never read from environment variables here: they come from Compose secret files
(``/run/secrets/*``), see :func:`read_secret`.

The public port is the single source for every origin-derived value (correction 1.5): the Host
allowlist, the allowed Origins, the SonarQube origin (nginx renders the same values from the same
variable) and the future OAuth redirect URIs.

Two origins share the published port (ADR-028 option C): the platform (``127.0.0.1``/
``localhost``) and the native SonarQube UI (``sonar.localhost``). The backend accepts only the
platform's Host and Origin values; the SonarQube origin never reaches the API.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

SECRETS_DIR = Path("/run/secrets")
DEFAULT_GIT_HOSTS: Final = ("github.com", "dev.azure.com")
OAUTH_PROVIDERS: Final = ("github", "azure-devops")
_ANALYSIS_ID_RE: Final = re.compile(r"^[0-9a-f]{32}$")
_HOST_RE: Final = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
# GitHub App client IDs ("Iv1.<hex>", "Iv23li<alnum>"); Entra application (client) IDs are GUIDs.
_GITHUB_CLIENT_ID_RE: Final = re.compile(r"^[A-Za-z0-9.]{8,64}$")
_GUID: Final = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ENTRA_CLIENT_ID_RE: Final = re.compile(rf"^{_GUID}$", re.IGNORECASE)
_ENTRA_TENANT_RE: Final = re.compile(rf"^(organizations|{_GUID})$")


@dataclass(frozen=True, slots=True)
class Settings:
    public_port: int
    sonar_url: str
    environment: str
    test_mode: bool = False
    scanner_host: str = "scanner"
    scanner_port: int = 8080
    gateway_port: int = 3128
    egress_git_hosts: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_GIT_HOSTS))
    retention_seconds: int = 3600
    sonar_reverify_seconds: int = 300
    status_poll_seconds: float = 1.0
    upload_max_bytes: int = 200 * 1024 * 1024
    # Phase 04: provider registrations (public identifiers only; the client secrets are
    # Compose secrets). Empty means "not configured": the provider's login is refused.
    github_client_id: str | None = None
    entra_client_id: str | None = None
    entra_tenant: str = "organizations"

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """Host header values accepted (DNS-rebinding defence, SECURITY section 6)."""
        return frozenset({f"127.0.0.1:{self.public_port}", f"localhost:{self.public_port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"http://{host}" for host in self.allowed_hosts)

    @property
    def public_origin(self) -> str:
        """Canonical origin; the one registered with identity providers (ADR-015)."""
        return f"http://127.0.0.1:{self.public_port}"

    @property
    def sonar_origin(self) -> str:
        """The SonarQube UI's own origin (ADR-028 option C): never in the allowed Origins."""
        return f"http://sonar.localhost:{self.public_port}"

    @property
    def sonar_public_url(self) -> str:
        return f"{self.sonar_origin}/sonarqube/"

    def sonar_project_url(self, analysis_id: str) -> str:
        """Link to an analysis' SonarQube project (ADR-007 key ``dsp-<id>``), on its origin."""
        if not _ANALYSIS_ID_RE.match(analysis_id):
            raise ValueError("invalid analysis id")
        return f"{self.sonar_origin}/sonarqube/dashboard?id=dsp-{analysis_id}"

    def oauth_redirect_uri(self, provider: str) -> str:
        if provider not in OAUTH_PROVIDERS:
            raise ValueError("unknown provider")
        return f"{self.public_origin}/api/providers/{provider}/callback"


def _port(raw: str) -> int:
    if not raw.isdigit():
        raise ValueError("DSP_PUBLIC_PORT must be numeric")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("DSP_PUBLIC_PORT out of range")
    return port


def parse_git_hosts(raw: str | None) -> frozenset[str]:
    """``DSP_EGRESS_GIT_HOSTS``: comma-separated DNS names (no IPs, ports or wildcards)."""
    if raw is None or not raw.strip():
        return frozenset(DEFAULT_GIT_HOSTS)
    hosts = {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}
    for host in hosts:
        if len(host) > 253 or not _HOST_RE.match(host):
            raise ValueError(f"DSP_EGRESS_GIT_HOSTS: invalid host name {host!r}")
    return frozenset(hosts)


def _bounded(name: str, default: int, low: int, high: int, allowed: bool) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    if not allowed:
        raise ValueError(f"{name} may only be changed in test mode")
    value = int(raw)
    if not low <= value <= high:
        raise ValueError(f"{name} out of range [{low}, {high}]")
    return value


def _identifier(name: str, pattern: re.Pattern[str]) -> str | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    if not pattern.match(raw):
        raise ValueError(f"{name} is not a valid identifier")
    return raw


def load_settings() -> Settings:
    test_mode = os.environ.get("DSP_TEST_MODE", "") == "1"
    tenant = os.environ.get("DSP_ENTRA_TENANT", "").strip().lower() or "organizations"
    if not _ENTRA_TENANT_RE.match(tenant):
        raise ValueError("DSP_ENTRA_TENANT must be 'organizations' or a tenant GUID")
    return Settings(
        public_port=_port(os.environ.get("DSP_PUBLIC_PORT", "3000")),
        sonar_url=os.environ.get("DSP_SONAR_URL", "http://sonarqube:9000/sonarqube").rstrip("/"),
        environment=os.environ.get("DSP_ENV", "production"),
        test_mode=test_mode,
        egress_git_hosts=parse_git_hosts(os.environ.get("DSP_EGRESS_GIT_HOSTS")),
        # Shortened only by the test overlay, so the expiry path can be exercised end to end.
        retention_seconds=_bounded("DSP_RETENTION_SECONDS", 3600, 5, 3600, test_mode),
        sonar_reverify_seconds=_bounded("DSP_SONAR_REVERIFY_SECONDS", 300, 10, 3600, test_mode),
        github_client_id=_identifier("DSP_GITHUB_CLIENT_ID", _GITHUB_CLIENT_ID_RE),
        entra_client_id=_identifier("DSP_ENTRA_CLIENT_ID", _ENTRA_CLIENT_ID_RE),
        entra_tenant=tenant,
    )


def read_secret(name: str, directory: Path = SECRETS_DIR) -> str:
    """Read a Compose secret file. The value is never logged."""
    if not name.replace("_", "").isalnum():
        raise ValueError("invalid secret name")
    value = (directory / name).read_text(encoding="utf-8").strip()
    if not value:
        raise ValueError(f"secret {name} is empty")
    return value


def read_optional_secret(name: str, directory: Path = SECRETS_DIR) -> str | None:
    """An optional secret (provider client secrets): a missing or empty file means unset."""
    if not name.replace("_", "").isalnum():
        raise ValueError("invalid secret name")
    path = directory / name
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8").strip() or None
