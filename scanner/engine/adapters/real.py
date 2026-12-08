"""The five pinned tools, in their run order (ARCHITECTURE section 5.2, step 6)."""

from __future__ import annotations

from engine.adapters.base import ScannerAdapter
from engine.adapters.checkov import CheckovAdapter
from engine.adapters.gitleaks import GitleaksAdapter
from engine.adapters.semgrep import SemgrepAdapter
from engine.adapters.sonarqube import SonarQubeAdapter
from engine.adapters.trivy import TrivyAdapter
from engine.vulndb import VulnDbStore


def default_adapters(store: VulnDbStore) -> list[ScannerAdapter]:
    return [
        GitleaksAdapter(),
        SemgrepAdapter(),
        TrivyAdapter(store),
        CheckovAdapter(),
        SonarQubeAdapter(),
    ]
