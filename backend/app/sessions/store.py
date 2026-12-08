"""In-memory session store (SECURITY section 4, ADR-024, Phase 04 task 1).

* The session ID is 256 bits from the OS CSPRNG (``secrets.token_urlsafe(32)``), sent only in
  the ``dsp_session`` cookie (``HttpOnly; SameSite=Lax; Path=/``, no ``Secure``: plain http on
  loopback, ADR-015). It is never logged, never put in a URL and never returned in a body.
* A session holds the provider credentials of its user (OAuth tokens, PATs), the pending OAuth
  flows it started and the uploads it made. Nothing is written to disk; a backend restart drops
  every session (by design).
* Expiry: 8 h idle, 24 h absolute. A pending OAuth flow (``state`` + PKCE verifier) is single
  use and expires after 10 minutes; a session keeps at most 4 of them.
* The ID is rotated after a successful OAuth callback (session fixation).
* Python cannot scrub memory: dropping a session dereferences its tokens (RR-4) and removes them
  from the redacting logger.
"""

from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

from app.core.logging import forget_secret, register_secret

COOKIE: Final = "dsp_session"
IDLE_SECONDS: Final = 8 * 3600
ABSOLUTE_SECONDS: Final = 24 * 3600
PENDING_SECONDS: Final = 600
MAX_PENDING: Final = 4
MAX_SESSIONS: Final = 32
MAX_UPLOADS: Final = 8
_SID_RE: Final = re.compile(r"^[A-Za-z0-9_-]{43}$")


@dataclass(slots=True)
class ProviderToken:
    """A provider credential held for one session. Never serialized, never logged."""

    provider: str
    mode: str  # "oauth" or "pat"
    access_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    expires_at: float | None = None
    account: str | None = None
    organization: str | None = None
    # Provider-specific state (the per-session MSAL application and its token cache).
    client: Any = field(default=None, repr=False)

    def secrets(self) -> list[str]:
        return [v for v in (self.access_token, self.refresh_token) if v]


@dataclass(slots=True)
class PendingAuth:
    provider: str
    created: float
    # The PKCE verifier (GitHub) or the MSAL auth-code flow (Entra): server-side only.
    data: dict[str, Any] = field(repr=False)


@dataclass(slots=True)
class Session:
    id: str = field(repr=False)
    created: float
    last_seen: float
    tokens: dict[str, ProviderToken] = field(default_factory=dict)
    pending: dict[str, PendingAuth] = field(default_factory=dict, repr=False)
    uploads: set[str] = field(default_factory=set)


class SessionStore:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._sessions: dict[str, Session] = {}

    def __len__(self) -> int:
        return len(self._sessions)

    # ------------------------------------------------------------------ lifecycle
    def create(self) -> Session:
        self.sweep()
        while len(self._sessions) >= MAX_SESSIONS:
            oldest = min(self._sessions.values(), key=lambda s: s.last_seen)
            self.drop(oldest.id)
        now = self.clock()
        session = Session(id=secrets.token_urlsafe(32), created=now, last_seen=now)
        self._sessions[session.id] = session
        return session

    def get(self, sid: str | None) -> Session | None:
        """The live session for a cookie value, or None (unknown, malformed or expired)."""
        if not sid or not _SID_RE.match(sid):
            return None
        session = self._sessions.get(sid)
        if session is None:
            return None
        if self._expired(session):
            self.drop(sid)
            return None
        session.last_seen = self.clock()
        return session

    def _expired(self, session: Session) -> bool:
        now = self.clock()
        return now - session.last_seen > IDLE_SECONDS or now - session.created > ABSOLUTE_SECONDS

    def rotate(self, session: Session) -> str:
        """Give the session a new ID (after login); the old cookie value stops working."""
        self._sessions.pop(session.id, None)
        session.id = secrets.token_urlsafe(32)
        self._sessions[session.id] = session
        return session.id

    def drop(self, sid: str) -> None:
        session = self._sessions.pop(sid, None)
        if session is None:
            return
        for provider in list(session.tokens):
            self.forget_token(session, provider)
        session.pending.clear()
        session.uploads.clear()

    def sweep(self) -> int:
        stale = [sid for sid, s in self._sessions.items() if self._expired(s)]
        for sid in stale:
            self.drop(sid)
        return len(stale)

    # ------------------------------------------------------------------ tokens
    def store_token(self, session: Session, token: ProviderToken) -> None:
        self.forget_token(session, token.provider)
        for value in token.secrets():
            register_secret(value)
        session.tokens[token.provider] = token

    def forget_token(self, session: Session, provider: str) -> bool:
        token = session.tokens.pop(provider, None)
        if token is None:
            return False
        for value in token.secrets():
            forget_secret(value)
        token.access_token = ""
        token.refresh_token = None
        token.client = None
        return True

    # ------------------------------------------------------------------ OAuth flows
    def add_pending(self, session: Session, provider: str, data: dict[str, Any]) -> str:
        """Register a flow; returns its ``state`` (or keeps the one in ``data['state']``)."""
        now = self.clock()
        for state, pending in list(session.pending.items()):
            if now - pending.created > PENDING_SECONDS:
                del session.pending[state]
        while len(session.pending) >= MAX_PENDING:
            oldest = min(session.pending, key=lambda k: session.pending[k].created)
            del session.pending[oldest]
        state = str(data.get("state") or secrets.token_urlsafe(32))
        session.pending[state] = PendingAuth(provider=provider, created=now, data=data)
        return state

    def take_pending(self, session: Session, provider: str, state: str) -> PendingAuth | None:
        """Single use: the flow is removed whatever the outcome."""
        pending = session.pending.pop(state, None)
        if pending is None or pending.provider != provider:
            return None
        if self.clock() - pending.created > PENDING_SECONDS:
            return None
        return pending


def cookie_header(sid: str) -> str:
    return f"{COOKIE}={sid}; HttpOnly; SameSite=Lax; Path=/"


def clear_cookie_header() -> str:
    return f"{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"


def session_id_from_cookie(raw: str | None) -> str | None:
    """The ``dsp_session`` value of a ``Cookie`` header; a duplicated cookie is refused."""
    if not raw:
        return None
    found: list[str] = []
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            found.append(value)
    return found[0] if len(found) == 1 else None
