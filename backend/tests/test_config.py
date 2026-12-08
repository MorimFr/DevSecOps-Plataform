"""Configuration: port override consistency (correction 1.5), allowlists, test-only knobs."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.config import load_settings, parse_git_hosts, read_secret
from app.core.ratelimit import RateLimiter, TokenBucket


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("DSP_PUBLIC_PORT", "DSP_TEST_MODE", "DSP_EGRESS_GIT_HOSTS",
                 "DSP_RETENTION_SECONDS", "DSP_SONAR_REVERIFY_SECONDS"):  # fmt: skip
        monkeypatch.delenv(name, raising=False)
    s = load_settings()
    assert s.public_port == 3000
    assert s.allowed_hosts == {"127.0.0.1:3000", "localhost:3000"}
    assert s.allowed_origins == {"http://127.0.0.1:3000", "http://localhost:3000"}
    assert s.egress_git_hosts == {"github.com", "dev.azure.com"}
    assert s.retention_seconds == 3600
    assert not s.test_mode


def test_port_override_drives_every_origin_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DSP_PUBLIC_PORT", "3100")
    s = load_settings()
    assert s.allowed_hosts == {"127.0.0.1:3100", "localhost:3100"}
    assert s.public_origin == "http://127.0.0.1:3100"
    assert s.oauth_redirect_uri("azure-devops") == (
        "http://127.0.0.1:3100/api/providers/azure-devops/callback"
    )
    with pytest.raises(ValueError, match="unknown provider"):
        s.oauth_redirect_uri("gitlab")


@pytest.mark.parametrize("port", ["0", "65536", "-1", "30x", " 3000", ""])
def test_invalid_ports(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    monkeypatch.setenv("DSP_PUBLIC_PORT", port)
    with pytest.raises(ValueError):
        load_settings()


def test_git_hosts() -> None:
    assert parse_git_hosts(" GitHub.com, git.example.org. ,") == {"github.com", "git.example.org"}
    assert parse_git_hosts("") == {"github.com", "dev.azure.com"}
    for bad in ("10.0.0.1", "localhost", "*.example.com", "github.com:443"):
        with pytest.raises(ValueError):
            parse_git_hosts(bad)


def test_test_only_knobs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DSP_RETENTION_SECONDS", "30")
    monkeypatch.delenv("DSP_TEST_MODE", raising=False)
    with pytest.raises(ValueError, match="test mode"):
        load_settings()
    monkeypatch.setenv("DSP_TEST_MODE", "1")
    assert load_settings().retention_seconds == 30
    monkeypatch.setenv("DSP_RETENTION_SECONDS", "4")
    with pytest.raises(ValueError, match="out of range"):
        load_settings()


def test_read_secret(tmp_path: Path) -> None:
    (tmp_path / "worker_secret").write_text("  value-123  \n")
    assert read_secret("worker_secret", tmp_path) == "value-123"
    (tmp_path / "empty").write_text("\n")
    with pytest.raises(ValueError):
        read_secret("empty", tmp_path)
    with pytest.raises(ValueError):
        read_secret("../etc/passwd", tmp_path)


def test_rate_limiter() -> None:
    now = [0.0]
    limiter = RateLimiter(clock=lambda: now[0])
    limiter.configure("k", per_minute=60, burst=2)
    assert limiter.allow("k") and limiter.allow("k")
    assert not limiter.allow("k")
    now[0] += 1.0
    assert limiter.allow("k")
    assert limiter.allow("unconfigured")
    bucket = TokenBucket(1, 1, clock=lambda: now[0])
    assert bucket.take() and not bucket.take()


def test_sonarqube_has_its_own_origin(monkeypatch: pytest.MonkeyPatch) -> None:  # ADR-028 C
    monkeypatch.setenv("DSP_PUBLIC_PORT", "3100")
    s = load_settings()
    assert s.sonar_origin == "http://sonar.localhost:3100"
    assert s.sonar_public_url == "http://sonar.localhost:3100/sonarqube/"
    # The SonarQube origin is never accepted by the platform API (Host or Origin).
    assert not any("sonar" in h for h in s.allowed_hosts)
    assert s.sonar_origin not in s.allowed_origins
    assert s.sonar_url == "http://sonarqube:9000/sonarqube", "internal URL unchanged"
    project = "ab" * 16
    assert s.sonar_project_url(project) == (
        f"http://sonar.localhost:3100/sonarqube/dashboard?id=dsp-{project}"
    )
    for bad in ("", "AB" * 16, "ab" * 15, "../x", "ab" * 16 + "&x=1"):
        with pytest.raises(ValueError, match="invalid analysis id"):
            s.sonar_project_url(bad)
