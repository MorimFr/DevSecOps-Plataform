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


@pytest.mark.parametrize(
    "spec",
    [
        {"kind": "upload", "upload_id": "b" * 32},
        {"kind": "git", "url": "https://github.com/o/r.git", "ref": "main", "history": True},
        {"kind": "git", "url": "https://github.com/o/r.git",
         "credential": {"mode": "bearer", "secret": "s"}},
        {"kind": "github", "owner": "octo-cat", "repo": "Hello.World", "ref": "main"},
        {"kind": "azure-devops", "organization": "org-1", "project": "My Project",
         "repository": "repo"},
        {"kind": "local", "alias": "projects", "path": "repo/sub"},
        {"kind": "synthetic"},
    ],
)  # fmt: skip
def test_source_spec_accepts_each_kind(spec: dict[str, object]) -> None:
    assert SourceSpec.model_validate(spec).kind == spec["kind"]


@pytest.mark.parametrize(
    "spec",
    [
        {"kind": "upload", "upload_id": "b" * 32},
        {"kind": "git", "url": "https://github.com/o/r.git", "ref": "main", "history": True,
         "credential": {"mode": "basic", "username": "x-access-token", "secret": "s"}},
        {"kind": "local", "alias": "projects", "path": "repo/sub"},
        {"kind": "synthetic", "files": [{"path": "a.py", "content": "x = 1\n"}]},
    ],
)  # fmt: skip
def test_source_spec_survives_the_wire(spec: dict[str, object]) -> None:
    """The backend sends ``model_dump_json()`` (every field, defaults included) to the worker:
    the receiving side must accept it (Phase 04 rehearsal: every job was refused with 422)."""
    source = SourceSpec.model_validate(spec)
    assert SourceSpec.model_validate_json(source.model_dump_json()) == source
    job = JobRequest(job_id="a" * 32, source=source, tools=[ToolSelection(id="semgrep")])
    assert JobRequest.model_validate_json(job.model_dump_json()).source == source
    stripped = source.model_copy(update={"credential": None})
    assert SourceSpec.model_validate_json(stripped.model_dump_json()).credential is None


def test_source_spec_explicit_defaults_of_other_kinds_are_accepted() -> None:
    spec = {"kind": "upload", "upload_id": "b" * 32, "url": None, "files": [], "path": "",
            "history": False}  # fmt: skip
    assert SourceSpec.model_validate(spec).upload_id == "b" * 32


@pytest.mark.parametrize(
    "spec",
    [
        {"kind": "upload"},
        {"kind": "upload", "upload_id": "b" * 32, "url": "https://github.com/o/r"},
        {"kind": "git"},
        {"kind": "git", "url": None},
        {"kind": "git", "url": "https://github.com/o/r.git", "alias": "x"},
        {"kind": "github", "owner": "octocat"},
        {"kind": "github", "owner": "-octocat", "repo": "r"},
        {"kind": "github", "owner": "o", "repo": ".."},
        {"kind": "github", "owner": "o", "repo": "a/b"},
        {"kind": "github", "owner": "o", "repo": "r", "credential": {"secret": "s"}},
        {"kind": "azure-devops", "organization": "org", "project": "p"},
        {"kind": "azure-devops", "organization": "org", "project": "../p", "repository": "r"},
        {"kind": "azure-devops", "organization": "o?x", "project": "p", "repository": "r"},
        {"kind": "local", "alias": "../etc"},
        {"kind": "local", "alias": "Projects"},
        {"kind": "local", "alias": "p", "upload_id": "b" * 32},
        {"kind": "synthetic", "url": "https://github.com/o/r"},
        {"kind": "ftp", "url": "ftp://x"},
    ],
)
def test_source_spec_fields_must_match_the_kind(spec: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        SourceSpec.model_validate(spec)


def test_clone_credential_is_never_in_repr() -> None:
    spec = SourceSpec.model_validate(
        {"kind": "git", "url": "https://github.com/o/r.git",
         "credential": {"username": "u", "secret": "canary-secret-value"}}
    )  # fmt: skip
    assert "canary-secret-value" not in repr(spec)
    assert "canary-secret-value" not in str(spec)
    assert spec.credential is not None and spec.credential.secret == "canary-secret-value"
