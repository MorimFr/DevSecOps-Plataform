"""Shared contracts: validation rules and the exported JSON Schemas (contract tests)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from dsp_common import export_schemas
from dsp_common.contracts import (
    ACTIVE_STATES,
    NO_EGRESS_STATES,
    TERMINAL_STATES,
    AnalysisState,
    EgressGrant,
    JobRequest,
    SourceSpec,
    ToolSelection,
)

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"


def test_exported_schemas_are_current() -> None:
    rendered = export_schemas.render()
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in SCHEMAS.glob("*.schema.json")}
    assert set(rendered) == set(on_disk), "run: python -m dsp_common.export_schemas shared/schemas"
    for name, text in rendered.items():
        assert on_disk[name] == text, f"{name} is stale"


def test_export_main_writes_files(tmp_path: Path) -> None:
    assert export_schemas.main([str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} == set(export_schemas.render())


def test_state_sets_are_consistent() -> None:
    assert ACTIVE_STATES.isdisjoint(TERMINAL_STATES)
    assert set(AnalysisState) == ACTIVE_STATES | TERMINAL_STATES
    assert {AnalysisState.SCANNING, AnalysisState.FINALIZING} <= NO_EGRESS_STATES


def _job(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "job_id": "a" * 32,
        "source": {"kind": "synthetic", "files": [{"path": "a.py", "content": "x"}]},
        "tools": [{"id": "fake-alpha"}],
    }
    base.update(overrides)
    return base


def test_job_request_valid() -> None:
    req = JobRequest.model_validate(_job())
    assert req.global_timeout_seconds == 3600


@pytest.mark.parametrize(
    "overrides",
    [
        {"job_id": "../etc"},
        {"job_id": "A" * 32},
        {"tools": []},
        {"tools": [{"id": "Fake Alpha"}]},
        {"tools": [{"id": "fake-alpha", "timeout_seconds": 0}]},
        {"unexpected": 1},
        {"global_timeout_seconds": 0},
    ],
)
def test_job_request_rejects(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        JobRequest.model_validate(_job(**overrides))


@pytest.mark.parametrize(
    "host", ["10.0.0.1", "localhost", "github.com:443", "-bad.example", "a..b", "exa mple.com"]
)
def test_egress_grant_rejects_non_hostnames(host: str) -> None:
    with pytest.raises(ValidationError):
        EgressGrant(target_host=host, token="t" * 40)


def test_egress_grant_accepts_hostname() -> None:
    assert EgressGrant(target_host="github.com", token="t" * 40).target_port == 443


def test_source_spec_and_tool_selection_defaults() -> None:
    assert SourceSpec(kind="upload", upload_id="b" * 32).files == []
    assert ToolSelection(id="fake-beta").selected is True


def test_export_main_usage() -> None:
    assert export_schemas.main([]) == 2
