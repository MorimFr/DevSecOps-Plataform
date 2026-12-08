"""FT-COV-01/02 and the scanner half of FT-CLS-02: the COVERAGE-MATRIX section 7 examples.

Each example is written to a snapshot, inventoried (FT-COV-01), and every real adapter decides
its applicability and coverage plan (FT-COV-02). The tool status follows from them as in the
executor (``status_from``): not applicable, ``LIMITED`` when any planned entry is not ``FULL``,
otherwise ``SUCCEEDED`` (each tool assumed to finish; a failure is injected where the example
says so). The backend half (statuses -> analysis state) is ``backend/tests/test_classification.py``
``test_coverage_matrix_examples``. The tools themselves run in ``deploy/tests/tools_check.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dsp_common.contracts import CoverageLevel, ToolStatus
from engine.adapters.real import default_adapters
from engine.inventory import build_inventory
from engine.vulndb import VulnDbStore

S, L, F = ToolStatus.SUCCEEDED, ToolStatus.LIMITED, ToolStatus.FAILED
NA, NS = ToolStatus.NOT_APPLICABLE, ToolStatus.NOT_SELECTED
TOOLS = ("gitleaks", "semgrep", "trivy", "checkov", "sonarqube")

PY = "def add(left: int, right: int) -> int:\n    return left + right\n"
JS = "function add(a, b) {\n  return a + b;\n}\nmodule.exports = { add };\n"
POETRY_LOCK = '[[package]]\nname = "requests"\nversion = "2.32.3"\n'
NPM_LOCK = '{"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}}}\n'
DOCKERFILE = 'FROM python:3.13-slim\nCOPY . /app\nCMD ["python", "-m", "app"]\n'
TERRAFORM = 'resource "aws_s3_bucket" "data" {\n  bucket = "dsp-synthetic"\n}\n'
POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - name: app\n"
POM = "<project><modelVersion>4.0.0</modelVersion><artifactId>app</artifactId></project>\n"
JAVA = "public class App {\n  public static void main(String[] args) {}\n}\n"
GO_MOD = "module example.com/svc\n\ngo 1.24\n"
GO = "package main\n\nfunc main() {}\n"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(64)

EXAMPLES: dict[str, dict[str, str | bytes]] = {
    "python-poetry-dockerfile": {
        "app/main.py": PY,
        "poetry.lock": POETRY_LOCK,
        "pyproject.toml": '[project]\nname = "app"\n',
        "Dockerfile": DOCKERFILE,
    },
    "python-only-clean": {"app/calc.py": PY},
    "polyglot-vulnerable": {
        "app/server.py": PY,
        "requirements.txt": "django==2.2.0\nrequests==2.19.1\n",
        "web/index.js": JS,
        "web/package.json": '{"name": "app"}\n',
        "web/package-lock.json": NPM_LOCK,
        "infra/main.tf": TERRAFORM,
        "deploy/pod.yaml": POD,
        "Dockerfile": DOCKERFILE,
    },
    "java-maven": {"pom.xml": POM, "src/main/java/App.java": JAVA},
    "node-manifest-only": {"package.json": '{"name": "app"}\n', "index.js": JS},
    "go-service": {"go.mod": GO_MOD, "main.go": GO},
    "terraform-only": {"main.tf": TERRAFORM},
    "images-only": {"logo.png": PNG, "assets/photo.png": PNG},
}

# (example, selected tools or None for all, tools forced to fail, expected statuses
#  gitleaks, semgrep, trivy, checkov, sonarqube) - COVERAGE-MATRIX section 7, in its order.
CASES = [
    ("python-poetry-dockerfile", None, (), (S, S, S, S, S)),
    ("python-only-clean", None, (), (S, S, NA, NA, S)),
    ("polyglot-vulnerable", None, (), (S, S, S, S, L)),
    ("java-maven", None, (), (S, L, L, NA, L)),
    ("node-manifest-only", None, (), (S, S, L, NA, L)),
    ("go-service", None, ("sonarqube",), (S, S, S, NA, F)),
    ("terraform-only", ("checkov",), (), (NS, NS, NS, S, NS)),
    ("images-only", None, (), (NA, NA, NA, NA, NA)),
]


def statuses(
    tmp_path: Path, example: str, selected: tuple[str, ...] | None, failed: tuple[str, ...]
) -> tuple[dict[str, ToolStatus], dict[str, dict[str, CoverageLevel]]]:
    src = tmp_path / "src"
    for rel, content in EXAMPLES[example].items():
        path = src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    inventory = build_inventory(src)
    result: dict[str, ToolStatus] = {}
    plans: dict[str, dict[str, CoverageLevel]] = {}
    for adapter in default_adapters(VulnDbStore(tmp_path / "cache")):
        if selected is not None and adapter.id not in selected:
            result[adapter.id] = NS
            continue
        verdict = adapter.applicability(inventory, None)
        if not verdict.applicable:
            result[adapter.id] = NA
            continue
        plan = adapter.coverage_plan(inventory, None)
        plans[adapter.id] = {entry.subject: entry.level for entry in plan}
        if adapter.id in failed:
            result[adapter.id] = F
        elif any(entry.level is not CoverageLevel.FULL for entry in plan):
            result[adapter.id] = L
        else:
            result[adapter.id] = S
    return result, plans


@pytest.mark.parametrize(("example", "selected", "failed", "expected"), CASES)
def test_coverage_matrix_examples(
    tmp_path: Path,
    example: str,
    selected: tuple[str, ...] | None,
    failed: tuple[str, ...],
    expected: tuple[ToolStatus, ...],
) -> None:
    got, plans = statuses(tmp_path, example, selected, failed)
    assert tuple(got[t] for t in TOOLS) == expected, plans


def test_inventory_of_the_examples(tmp_path: Path) -> None:
    """FT-COV-01: what the inventory detects in the section 7 examples."""
    expected = {
        "python-poetry-dockerfile": ({"python": 1}, {"python-lockfile": 1}, {"dockerfile": 1}),
        "polyglot-vulnerable": (
            {"python": 1, "javascript": 1},
            {"python-requirements": 1, "npm-lockfile": 1},
            {"terraform": 1, "kubernetes": 1, "dockerfile": 1},
        ),
        "java-maven": ({"java": 1, "xml": 1}, {"java-maven-pom": 1}, {}),
        "node-manifest-only": ({"javascript": 1}, {"npm-manifest-only": 1}, {}),
        "go-service": ({"go": 1}, {"go-modules": 1}, {}),
        "images-only": ({}, {}, {}),
    }
    for example, (languages, ecosystems, iac) in expected.items():
        src = tmp_path / example
        for rel, content in EXAMPLES[example].items():
            path = src / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = content if isinstance(content, bytes) else content.encode()
            path.write_bytes(data)
        inventory = build_inventory(src)
        assert (inventory.languages, inventory.ecosystems, inventory.iac) == (
            languages,
            ecosystems,
            iac,
        ), example
    assert build_inventory(tmp_path / "images-only").text_files == 0


def test_why_the_examples_are_limited(tmp_path: Path) -> None:
    """FT-COV-02: the planned entries behind each LIMITED status match the matrix cells."""
    _, plans = statuses(tmp_path / "a", "polyglot-vulnerable", None, ())
    assert plans["sonarqube"]["javascript"] is CoverageLevel.UNAVAILABLE  # ADR-030
    assert plans["trivy"] == {
        "python-requirements": CoverageLevel.FULL,
        "npm-lockfile": CoverageLevel.FULL,
    }
    _, plans = statuses(tmp_path / "b", "java-maven", None, ())
    assert plans["sonarqube"]["java"] is CoverageLevel.UNAVAILABLE
    assert plans["trivy"]["java-maven-pom"] is CoverageLevel.REDUCED
    _, plans = statuses(tmp_path / "c", "node-manifest-only", None, ())
    assert plans["trivy"]["npm-manifest-only"] is CoverageLevel.UNAVAILABLE
    assert plans["sonarqube"]["javascript"] is CoverageLevel.UNAVAILABLE
