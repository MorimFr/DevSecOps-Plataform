"""Worker process protections and the bearer verifier (ADR-027, H-23)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from engine.process_security import (
    TOOL_ENV_ALLOWLIST,
    VerifierError,
    is_dumpable,
    load_verifier,
    scrubbed_env,
    set_child_subreaper,
    set_non_dumpable,
    verify_bearer,
)
from tests.conftest import SECRET, VERIFIER


def test_load_verifier(tmp_path: Path) -> None:
    path = tmp_path / "v"
    path.write_text(hashlib.sha256(SECRET.encode()).hexdigest().upper() + "\n")
    assert load_verifier(path) == VERIFIER


@pytest.mark.parametrize("content", ["", "abc", "z" * 64, "a" * 63, "a" * 65, SECRET + "x"])
def test_load_verifier_rejects_malformed(tmp_path: Path, content: str) -> None:
    path = tmp_path / "v"
    path.write_text(content)
    with pytest.raises(VerifierError):
        load_verifier(path)


def test_verify_bearer_accepts_the_secret() -> None:
    assert verify_bearer(f"Bearer {SECRET}", VERIFIER)


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer",
        "Bearer ",
        "bearer " + SECRET,
        SECRET,
        f"Bearer {SECRET}x",
        f"Basic {SECRET}",
        # The verifier itself is not a credential (a tool can read it, ST-ISO-SECRET).
        f"Bearer {VERIFIER.hex()}",
        "Bearer " + "x" * 300,
    ],
)
def test_verify_bearer_rejects(header: str | None) -> None:
    assert not verify_bearer(header, VERIFIER)


def test_scrubbed_env_drops_everything_not_allowlisted() -> None:
    env = scrubbed_env(
        {"DSP_WORKER_SECRET": SECRET, "PATH": "/bin", "HTTPS_PROXY": "x", "AWS_KEY": "y"}
    )
    assert env == {"PATH": "/bin", "LANG": "C.UTF-8"}
    assert set(env) <= TOOL_ENV_ALLOWLIST


def test_scrubbed_env_defaults_and_extra() -> None:
    env = scrubbed_env({}, extra={"HOME": "/w/home"})
    assert env["PATH"].startswith("/usr/local/bin")
    assert env["HOME"] == "/w/home"


def test_scrubbed_env_reads_process_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DSP_TEST_SENSITIVE_TOKEN", "x")
    assert "DSP_TEST_SENSITIVE_TOKEN" not in scrubbed_env()


def test_set_non_dumpable_and_subreaper() -> None:
    set_non_dumpable()
    assert is_dumpable() is False
    set_child_subreaper()
