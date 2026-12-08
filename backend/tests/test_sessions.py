"""In-memory session store (Phase 04 task 1): CSPRNG IDs, expiry, rotation, single-use state."""

from __future__ import annotations

import logging

import pytest

from app.core.logging import REDACTED, RedactingFilter
from app.sessions.store import (
    ABSOLUTE_SECONDS,
    COOKIE,
    IDLE_SECONDS,
    MAX_PENDING,
    MAX_SESSIONS,
    PENDING_SECONDS,
    ProviderToken,
    SessionStore,
    clear_cookie_header,
    cookie_header,
    session_id_from_cookie,
)


class Ticker:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def ticker() -> Ticker:
    return Ticker()


@pytest.fixture
def store(ticker: Ticker) -> SessionStore:
    return SessionStore(clock=ticker)


def _redacted(text: str) -> str:
    record = logging.LogRecord("t", logging.INFO, __file__, 1, text, None, None)
    RedactingFilter().filter(record)
    return record.getMessage()


def test_ids_are_random_256_bit_and_opaque(store: SessionStore) -> None:
    ids = {store.create().id for _ in range(MAX_SESSIONS)}
    assert len(ids) == MAX_SESSIONS
    assert all(len(i) == 43 for i in ids)  # 32 bytes, base64url without padding
    session = store.create()
    assert session.id not in repr(session)


def test_unknown_and_malformed_ids_are_refused(store: SessionStore) -> None:
    store.create()
    assert store.get(None) is None
    assert store.get("") is None
    assert store.get("a" * 43) is None
    assert store.get("../" + "a" * 40) is None


def test_idle_and_absolute_expiry(store: SessionStore, ticker: Ticker) -> None:
    idle = store.create()
    ticker.t += IDLE_SECONDS + 1
    assert store.get(idle.id) is None
    active = store.create()
    for _ in range(ABSOLUTE_SECONDS // IDLE_SECONDS + 1):
        ticker.t += IDLE_SECONDS - 1
        store.get(active.id)  # keeps it from idling out
    assert store.get(active.id) is None  # absolute limit reached anyway


def test_rotation_invalidates_the_old_id(store: SessionStore) -> None:
    session = store.create()
    old = session.id
    new = store.rotate(session)
    assert new != old
    assert store.get(old) is None
    assert store.get(new) is session


def test_capacity_drops_the_least_recently_used(store: SessionStore, ticker: Ticker) -> None:
    first = store.create()
    for _ in range(MAX_SESSIONS - 1):
        ticker.t += 1
        store.create()
    ticker.t += 1
    store.create()
    assert len(store) == MAX_SESSIONS
    assert store.get(first.id) is None


def test_tokens_are_registered_for_redaction_and_forgotten(store: SessionStore) -> None:
    session = store.create()
    access, refresh = "canary-access-7f3a9c", "canary-refresh-2b8e1d"
    token = ProviderToken("github", "oauth", access_token=access, refresh_token=refresh)
    store.store_token(session, token)
    assert access not in repr(token) and refresh not in repr(token)
    assert _redacted(f"value {access} and {refresh}") == f"value {REDACTED} and {REDACTED}"
    assert store.forget_token(session, "github")  # ST-SEC-03
    assert session.tokens == {}
    assert token.access_token == "" and token.refresh_token is None
    assert access in _redacted(access)  # no longer a registered secret
    assert not store.forget_token(session, "github")


def test_drop_and_sweep_forget_every_token(store: SessionStore, ticker: Ticker) -> None:
    session = store.create()
    store.store_token(session, ProviderToken("github", "pat", access_token="canary-pat-1"))
    store.store_token(session, ProviderToken("azure-devops", "pat", access_token="canary-pat-2"))
    session.uploads.add("u1")
    store.drop(session.id)
    assert session.tokens == {} and session.uploads == set()
    store.drop(session.id)  # idempotent
    other = store.create()
    store.store_token(other, ProviderToken("github", "pat", access_token="canary-pat-3"))
    ticker.t += IDLE_SECONDS + 1
    assert store.sweep() == 1
    assert other.tokens == {}


def test_pending_state_is_single_use_bound_and_expiring(
    store: SessionStore, ticker: Ticker
) -> None:
    session = store.create()
    state = store.add_pending(session, "github", {"verifier": "v"})
    assert len(state) >= 43
    assert store.take_pending(session, "azure-devops", state) is None  # foreign provider
    assert store.take_pending(session, "github", state) is None  # consumed by the failed try
    state = store.add_pending(session, "github", {"state": "fixed-state-value", "verifier": "v"})
    assert state == "fixed-state-value"
    pending = store.take_pending(session, "github", state)
    assert pending is not None and pending.data["verifier"] == "v"
    assert store.take_pending(session, "github", state) is None  # reused
    state = store.add_pending(session, "github", {})
    ticker.t += PENDING_SECONDS + 1
    assert store.take_pending(session, "github", state) is None  # expired
    other = store.create()
    state = store.add_pending(session, "github", {})
    assert store.take_pending(other, "github", state) is None  # another session's state


def test_pending_flows_are_bounded(store: SessionStore, ticker: Ticker) -> None:
    session = store.create()
    states = []
    for _ in range(MAX_PENDING + 2):
        ticker.t += 1
        states.append(store.add_pending(session, "github", {}))
    assert len(session.pending) == MAX_PENDING
    assert store.take_pending(session, "github", states[0]) is None
    assert store.take_pending(session, "github", states[-1]) is not None
    ticker.t += PENDING_SECONDS + 1
    store.add_pending(session, "github", {})
    assert len(session.pending) == 1  # expired flows are pruned


def test_cookie_headers_and_parsing() -> None:
    header = cookie_header("a" * 43)
    assert header.startswith(f"{COOKIE}={'a' * 43};")
    assert "HttpOnly" in header and "SameSite=Lax" in header and "Path=/" in header
    assert "Max-Age=0" in clear_cookie_header()
    assert session_id_from_cookie(None) is None
    assert session_id_from_cookie("theme=dark; dsp_session=abc; x=y") == "abc"
    # A duplicated cookie (e.g. one planted for a parent path) is ambiguous: refused.
    assert session_id_from_cookie("dsp_session=abc; dsp_session=def") is None
    assert session_id_from_cookie("other=1") is None
