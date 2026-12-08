"""Shared provider pieces: errors, PKCE, name and ref validation (ST-INJ-01/03)."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from typing import Final

# Git refs: the scanner applies the same rules again before git runs (engine.sources.git).
_REF_RE: Final = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
MAX_ITEMS: Final = 1000
PAGE_SIZE: Final = 100
MAX_PAGES: Final = 10


class ProviderError(Exception):
    """A provider failure shown to the user as a stable code (never the provider's text)."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def pkce_pair() -> tuple[str, str]:
    """``(verifier, S256 challenge)`` (RFC 7636): 64 random bytes, base64url without padding."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def valid_ref(ref: object) -> bool:
    if not isinstance(ref, str) or not _REF_RE.match(ref):
        return False
    if ref.startswith(("-", "/")) or ref.endswith(("/", ".", ".lock")):
        return False
    if ".." in ref or "//" in ref or "@{" in ref:
        return False
    return not any(p.startswith(".") or p.endswith(".lock") for p in ref.split("/"))


def matches(pattern: str, value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None
