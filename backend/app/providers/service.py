"""Provider sessions and source resolution (ARCHITECTURE section 4.4, Phase 04).

* ``login`` starts a flow for the caller's session (JSON ``POST``, ADR-024) and returns the
  authorization URL; ``callback`` completes it once (``state`` single use, 10 minutes, bound to
  the session that started it) and rotates the session ID.
* ``pat`` stores a personal access token (fallback); ``disconnect`` forgets a provider's tokens.
* ``resolve`` turns the user's source into what the scanner receives: a ``git`` source (HTTPS URL
  on the Git-host allowlist, optional temporary credential) and the acquisition window's host.
  Provider sources take the session's token as the clone credential; the scanner never sees a
  provider kind.

Provider calls are synchronous (standard-library HTTPS, MSAL): they run in worker threads.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

from app.core.config import OAUTH_PROVIDERS
from app.core.logging import forget_secret
from app.egress.policy import PolicyError, check_git_host
from app.providers.azure_devops import AzureDevOpsProvider
from app.providers.common import ProviderError, valid_ref
from app.providers.github import GitHubProvider
from app.sessions.store import ProviderToken, Session, SessionStore
from dsp_common.contracts import SourceSpec

# Repository paths of a Git URL: letters, digits, . _ ~ - / and %20 (the scanner checks again).
_PATH_RE: Final = re.compile(r"^/(?:[A-Za-z0-9._~-]|%20)+(?:/(?:[A-Za-z0-9._~-]|%20)+)*$")
_CALLBACK_PARAMS: Final = {
    "github": frozenset({"code", "state", "installation_id", "setup_action"}),
    "azure-devops": frozenset({"code", "state", "session_state", "client_info"}),
}
_ERROR_PARAMS: Final = frozenset({"error", "error_description", "error_uri", "state"})


@dataclass(frozen=True, slots=True)
class ResolvedSource:
    source: SourceSpec  # may carry a credential: kept only until the job is created
    egress_host: str | None = None


def validate_git_url(url: str, allowlist: frozenset[str]) -> tuple[str, str]:
    """``(normalized URL, host)`` for an HTTPS Git URL on the allowlist (P-01, ST-INJ-01)."""
    if len(url) > 512 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise ProviderError(400, "GIT_URL_INVALID")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.query:
        raise ProviderError(400, "GIT_URL_INVALID")
    if parts.fragment or "@" in parts.netloc or ":" in parts.netloc:
        raise ProviderError(400, "GIT_URL_INVALID")
    try:
        host = check_git_host(parts.hostname or "", allowlist)
    except PolicyError as exc:
        code = exc.code if exc.code == "EGRESS_HOST_NOT_ALLOWED" else "GIT_URL_INVALID"
        raise ProviderError(400, code) from exc
    path = parts.path
    if not _PATH_RE.match(path) or "/../" in f"{path}/" or "/./" in f"{path}/":
        raise ProviderError(400, "GIT_URL_INVALID")
    return f"https://{host}{path}", host


class ProviderService:
    def __init__(
        self,
        sessions: SessionStore,
        github: GitHubProvider,
        azure: AzureDevOpsProvider,
        git_hosts: frozenset[str],
    ) -> None:
        self.sessions = sessions
        self.github = github
        self.azure = azure
        self.git_hosts = git_hosts

    def provider(self, pid: str) -> GitHubProvider | AzureDevOpsProvider:
        if pid == "github":
            return self.github
        if pid == "azure-devops":
            return self.azure
        raise ProviderError(404, "UNKNOWN_PROVIDER")

    # ------------------------------------------------------------------ status
    def status(self, session: Session | None) -> dict[str, dict[str, object]]:
        out: dict[str, dict[str, object]] = {}
        for pid in OAUTH_PROVIDERS:
            token = session.tokens.get(pid) if session is not None else None
            out[pid] = {
                "configured": self.provider(pid).configured,
                "connected": token is not None,
                "mode": token.mode if token is not None else None,
                "account": token.account if token is not None else None,
                "organization": token.organization if token is not None else None,
                "expires_at": token.expires_at if token is not None else None,
            }
        return out

    # ------------------------------------------------------------------ OAuth
    async def login(self, session: Session, pid: str) -> str:
        provider = self.provider(pid)
        url, data = await asyncio.to_thread(provider.start)
        self.sessions.add_pending(session, pid, data)
        return url

    @staticmethod
    def check_callback_query(pid: str, pairs: list[tuple[str, str]]) -> dict[str, str]:
        """The callback's parameters: no duplicate, nothing outside the provider's set."""
        names = [name for name, _ in pairs]
        query = dict(pairs)
        if len(names) != len(query) or len(pairs) > 8:
            raise ProviderError(400, "OAUTH_CALLBACK_INVALID")
        if "error" in query:
            if not set(query) <= _ERROR_PARAMS:
                raise ProviderError(400, "OAUTH_CALLBACK_INVALID")
            raise ProviderError(400, "OAUTH_DENIED")
        if not set(query) <= _CALLBACK_PARAMS[pid] or "code" not in query or "state" not in query:
            raise ProviderError(400, "OAUTH_CALLBACK_INVALID")
        if any(len(v) > 2048 for v in query.values()):
            raise ProviderError(400, "OAUTH_CALLBACK_INVALID")
        return query

    async def callback(self, session: Session, pid: str, query: dict[str, str]) -> None:
        provider = self.provider(pid)
        pending = self.sessions.take_pending(session, pid, query.get("state", ""))
        if pending is None:
            raise ProviderError(400, "OAUTH_STATE_INVALID")
        token = await asyncio.to_thread(provider.finish, pending.data, query)
        self.sessions.store_token(session, token)
        self.sessions.rotate(session)

    async def pat(self, session: Session, pid: str, value: str, organization: str | None) -> None:
        if pid == "github":
            token = await asyncio.to_thread(self.github.pat, value)
        elif pid == "azure-devops":
            token = await asyncio.to_thread(self.azure.pat, value, organization or "")
        else:
            raise ProviderError(404, "UNKNOWN_PROVIDER")
        self.sessions.store_token(session, token)

    def disconnect(self, session: Session, pid: str) -> bool:
        self.provider(pid)
        return self.sessions.forget_token(session, pid)

    async def token(self, session: Session | None, pid: str) -> ProviderToken:
        """The session's token for ``pid``, refreshed (rotation) when it is about to expire."""
        token = session.tokens.get(pid) if session is not None else None
        if session is None or token is None:
            raise ProviderError(401, "PROVIDER_NOT_CONNECTED")
        before = token.secrets()
        try:
            refreshed = await asyncio.to_thread(self.provider(pid).refresh, token)
        except ProviderError as exc:
            if exc.status == 401:
                self.sessions.forget_token(session, pid)
            raise
        if refreshed:
            # Re-register: the redacting logger knows the new values, forgets the old ones.
            session.tokens.pop(pid, None)
            for old in before:
                if old not in token.secrets():
                    forget_secret(old)
            self.sessions.store_token(session, token)
        return token

    # ------------------------------------------------------------------ listings
    async def call(self, session: Session | None, pid: str, method: str, *args: Any) -> Any:
        token = await self.token(session, pid)
        provider = self.provider(pid)
        return await asyncio.to_thread(getattr(provider, method), token, *args)

    # ------------------------------------------------------------------ sources
    async def resolve(self, spec: SourceSpec, session: Session | None) -> ResolvedSource:
        if spec.ref is not None and not valid_ref(spec.ref):
            raise ProviderError(400, "GIT_REF_INVALID")
        if spec.kind == "git":
            assert spec.url is not None
            url, host = validate_git_url(spec.url, self.git_hosts)
            source = SourceSpec(kind="git", url=url, ref=spec.ref, history=spec.history,
                                credential=spec.credential)  # fmt: skip
            return ResolvedSource(source, host)
        if spec.kind == "github":
            assert spec.owner is not None and spec.repo is not None
            url = self.github.clone_url(spec.owner, spec.repo)
            credential = self.github.credential(await self.token(session, "github"))
        elif spec.kind == "azure-devops":
            assert spec.organization and spec.project and spec.repository
            url = self.azure.clone_url(spec.organization, spec.project, spec.repository)
            credential = self.azure.credential(await self.token(session, "azure-devops"))
        else:
            return ResolvedSource(spec)
        url, host = validate_git_url(url, self.git_hosts)
        source = SourceSpec(kind="git", url=url, ref=spec.ref, history=spec.history,
                            credential=credential)  # fmt: skip
        return ResolvedSource(source, host)
