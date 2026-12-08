"""Central redaction (ST-SEC-04 at unit level)."""

from __future__ import annotations

import io
import json
import logging

import pytest

from app.core.logging import (
    REDACTED,
    JsonFormatter,
    RedactingFilter,
    configure_logging,
    redact,
    register_secret,
)


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("Authorization: Bearer abcdefghijkl", "abcdefghijkl"),
        ("proxy-authorization=Basic Zm9vOmJhcg==", "Zm9vOmJhcg=="),
        ("Cookie: dsp_session=s3cr3tvalue", "s3cr3tvalue"),
        ("clone https://user:hunter2pass@github.com/o/r.git", "hunter2pass"),
        ("/api/providers/github/callback?code=abc123&state=xyz789", "abc123"),
        ("/api/providers/github/callback?code=abc123&state=xyz789", "xyz789"),
        ("refresh_token=rt-1234567890", "rt-1234567890"),
        ("client_secret=cs-value-1", "cs-value-1"),
        ("token ghp_" + "a" * 36, "ghp_" + "a" * 36),
        ("pat github_pat_" + "B" * 40, "github_pat_" + "B" * 40),
        ("sonar sqp_" + "1" * 40, "sqp_" + "1" * 40),
        ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl", "eyJhbGciOiJIUzI1NiJ9"),
    ],
)
def test_patterns_are_redacted(raw: str, secret: str) -> None:
    out = redact(raw)
    assert secret not in out
    assert REDACTED in out


def test_registered_secret_exact_match() -> None:
    register_secret("Dsp!registered-secret-value")
    assert redact("value=Dsp!registered-secret-value end") == f"value={REDACTED} end"


def test_short_values_not_registered() -> None:
    register_secret("abc")
    assert redact("abc") == "abc"


def test_logger_emits_redacted_json() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("test.redaction")
    logger.handlers[:] = [handler]
    logger.propagate = False
    logger.warning("login with %s", "Authorization: Bearer supersecretvalue")
    record = json.loads(stream.getvalue())
    assert "supersecretvalue" not in record["msg"]
    assert record["level"] == "WARNING"


def test_no_backend_access_log_after_configuration() -> None:
    # Uvicorn emits access lines whenever `uvicorn.access` has a handler (own or propagated).
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    try:
        configure_logging()
        assert not logging.getLogger("uvicorn.access").hasHandlers()
        assert logging.getLogger("uvicorn.error").hasHandlers()
    finally:
        root.handlers[:], level = saved
        root.setLevel(level)
