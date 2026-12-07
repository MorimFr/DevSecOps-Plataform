"""Runtime configuration, read once from the environment.

Secrets are never read from environment variables here: they come from Compose secret files
(``/run/secrets/*``), see :func:`read_secret`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SECRETS_DIR = Path("/run/secrets")


@dataclass(frozen=True, slots=True)
class Settings:
    public_port: int
    sonar_url: str
    environment: str

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """Host header values accepted (DNS-rebinding defence, SECURITY section 6)."""
        return frozenset({f"127.0.0.1:{self.public_port}", f"localhost:{self.public_port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"http://{host}" for host in self.allowed_hosts)


def _port(raw: str) -> int:
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("DSP_PUBLIC_PORT out of range")
    return port


def load_settings() -> Settings:
    return Settings(
        public_port=_port(os.environ.get("DSP_PUBLIC_PORT", "3000")),
        sonar_url=os.environ.get("DSP_SONAR_URL", "http://sonarqube:9000/sonarqube").rstrip("/"),
        environment=os.environ.get("DSP_ENV", "production"),
    )


def read_secret(name: str, directory: Path = SECRETS_DIR) -> str:
    """Read a Compose secret file. The value is never logged."""
    if not name.replace("_", "").isalnum():
        raise ValueError("invalid secret name")
    value = (directory / name).read_text(encoding="utf-8").strip()
    if not value:
        raise ValueError(f"secret {name} is empty")
    return value
