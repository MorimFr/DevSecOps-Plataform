"""Central redacting JSON logger (SECURITY section 7).

Every record passes through :class:`RedactingFilter` before it is emitted. Redaction covers
authorization headers, cookies, URL userinfo, sensitive query parameters, known token formats and
every secret registered at runtime with :func:`register_secret`.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
from datetime import UTC, datetime
from typing import Final

REDACTED: Final = "[REDACTED]"

_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    # Authorization / Proxy-Authorization / Cookie header values.
    re.compile(r"(?i)\b((?:proxy-)?authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n,;]+"),
    # Userinfo in URLs: scheme://user:pass@host
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@"),
    # Sensitive query or form parameters.
    re.compile(
        r"(?i)\b(code|state|access_token|refresh_token|id_token|client_secret|password|token)"
        r"=[^&\s\"']+"
    ),
    # GitHub tokens (classic, fine-grained, app, OAuth, refresh).
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    # SonarQube tokens (user, project analysis, global analysis).
    re.compile(r"\bsq[upa]_[A-Za-z0-9]{20,}\b"),
    # JWT-like bearer tokens.
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)

_registered: set[str] = set()
_lock = threading.Lock()


def register_secret(value: str) -> None:
    """Register a runtime secret for exact-match redaction. Short values are ignored."""
    if len(value) >= 8:
        with _lock:
            _registered.add(value)


def forget_secret(value: str) -> None:
    """Drop a secret that no longer exists (a revoked analysis token)."""
    with _lock:
        _registered.discard(value)


def redact(text: str) -> str:
    with _lock:
        secrets = sorted(_registered, key=len, reverse=True)
    for secret in secrets:
        text = text.replace(secret, REDACTED)
    for index, pattern in enumerate(_PATTERNS):
        if index == 0:
            text = pattern.sub(lambda m: f"{m.group(1)}: {REDACTED}", text)
        elif index == 1:
            text = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}@", text)
        elif index == 2:
            text = pattern.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        if record.exc_info:
            record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_text:
            payload["exc"] = record.exc_text
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(RedactingFilter())
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # Uvicorn's own handlers are replaced so that every line is redacted and JSON.
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers[:] = []
        logger.propagate = True
    # No access log in the backend: nginx keeps one without query strings (SECURITY section 7).
    # Uvicorn logs requests whenever this logger has a handler, including through propagation,
    # so it must neither own a handler nor propagate (otherwise --no-access-log is bypassed).
    access = logging.getLogger("uvicorn.access")
    access.handlers[:] = []
    access.propagate = False
