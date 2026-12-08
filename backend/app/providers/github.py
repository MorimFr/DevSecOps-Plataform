"""GitHub through a GitHub App (ADR-009): web flow with ``state`` + PKCE S256, read-only APIs.

* Authorization: ``https://github.com/login/oauth/authorize`` with the App's client ID, the exact
  redirect URI, a single-use ``state`` and the S256 challenge; the verifier stays server-side.
* Token exchange and refresh (rotation) at ``https://github.com/login/oauth/access_token``.
  The App's permissions (Contents: read, Metadata: read) cap what the user token can do.
* Listing: ``/user/installations`` -> ``/user/installations/{id}/repositories`` -> branches;
  with a fine-grained PAT (fallback): ``/user/repos``. GET only (ST-PRV-01).
* Names returned by GitHub are validated before they are used in a URL or shown (ST-INJ-03).
* Clone: username ``x-access-token`` and the token as password, through ``GIT_ASKPASS``.

The client is synchronous (standard library); the routes call it in a worker thread.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from typing import Any, Final
from urllib.parse import quote, urlencode

from app.providers.common import (
    MAX_ITEMS,
    MAX_PAGES,
    PAGE_SIZE,
    ProviderError,
    matches,
    pkce_pair,
    valid_ref,
)
from app.providers.http import AllowlistedClient, ProviderHttpError, Response, Rule, rule
from app.sessions.store import ProviderToken
from dsp_common.contracts import GITHUB_OWNER_PATTERN, GITHUB_REPO_PATTERN, GitCredential

ID: Final = "github"
AUTHORIZE_URL: Final = "https://github.com/login/oauth/authorize"
TOKEN_URL: Final = "https://github.com/login/oauth/access_token"  # noqa: S105 - an endpoint
API: Final = "https://api.github.com"
CLONE_HOST: Final = "github.com"
API_HEADERS: Final = {
    "accept": "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
}
REFRESH_MARGIN: Final = 120.0

RULES: Final[tuple[Rule, ...]] = (
    rule("POST", "github.com", r"/login/oauth/access_token"),
    rule("GET", "api.github.com", r"/user"),
    rule("GET", "api.github.com", r"/user/installations"),
    rule("GET", "api.github.com", r"/user/installations/[0-9]{1,20}/repositories"),
    rule("GET", "api.github.com", r"/user/repos"),
    rule("GET", "api.github.com", r"/repos/[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}/branches"),
)


def valid_owner(value: object) -> bool:
    return matches(GITHUB_OWNER_PATTERN, value)


def valid_repo(value: object) -> bool:
    return matches(GITHUB_REPO_PATTERN, value) and value not in (".", "..")


class GitHubProvider:
    id = ID

    def __init__(
        self,
        client_id: str | None,
        client_secret: str | None,
        redirect_uri: str,
        http: AllowlistedClient | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.http = http or AllowlistedClient(RULES)
        self.clock = clock

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self._client_secret)

    # ------------------------------------------------------------------ OAuth
    def start(self) -> tuple[str, dict[str, Any]]:
        """The authorization URL and the server-side flow data (``state``, verifier)."""
        if not self.configured or self.client_id is None:
            raise ProviderError(400, "PROVIDER_NOT_CONFIGURED")
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(32)
        query = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "allow_signup": "false",
        }
        return f"{AUTHORIZE_URL}?{urlencode(query)}", {"state": state, "verifier": verifier}

    def finish(self, data: dict[str, Any], query: dict[str, str]) -> ProviderToken:
        code = query.get("code", "")
        if not code or len(code) > 512:
            raise ProviderError(400, "OAUTH_CODE_MISSING")
        form = {
            "client_id": self.client_id or "",
            "client_secret": self._client_secret or "",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": str(data["verifier"]),
        }
        token = self._token_response(self._post(TOKEN_URL, form), "oauth")
        token.account = self._login(token.access_token)
        return token

    def refresh(self, token: ProviderToken) -> bool:
        """Refresh an expiring OAuth token (rotation: both tokens are replaced)."""
        if token.mode != "oauth" or token.expires_at is None:
            return False
        if token.expires_at - self.clock() > REFRESH_MARGIN:
            return False
        if not token.refresh_token:
            raise ProviderError(401, "PROVIDER_SESSION_EXPIRED")
        form = {
            "client_id": self.client_id or "",
            "client_secret": self._client_secret or "",
            "grant_type": "refresh_token",
            "refresh_token": token.refresh_token,
        }
        resp = self._post(TOKEN_URL, form)  # unreachable: 502, the token is kept
        try:
            fresh = self._token_response(resp, "oauth")
        except ProviderError as exc:  # refresh token rejected: the user must reconnect
            raise ProviderError(401, "PROVIDER_SESSION_EXPIRED") from exc
        token.access_token = fresh.access_token
        token.refresh_token = fresh.refresh_token
        token.expires_at = fresh.expires_at
        return True

    def pat(self, value: str) -> ProviderToken:
        """Fine-grained PAT fallback (Contents: read): checked with ``GET /user``."""
        if not value or len(value) > 512 or any(c.isspace() for c in value):
            raise ProviderError(400, "PAT_INVALID")
        token = ProviderToken(provider=ID, mode="pat", access_token=value)
        token.account = self._login(value)
        return token

    def _post(self, url: str, form: dict[str, str]) -> Response:
        try:
            return self.http.post(url, data=form, headers={"accept": "application/json"})
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc

    def _token_response(self, resp: Response, mode: str) -> ProviderToken:
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code != 200 or not isinstance(data, dict) or "error" in data:
            raise ProviderError(400, "OAUTH_EXCHANGE_FAILED")
        access = data.get("access_token")
        if not isinstance(access, str) or not access:
            raise ProviderError(400, "OAUTH_EXCHANGE_FAILED")
        refresh = data.get("refresh_token")
        expires_in = data.get("expires_in")
        return ProviderToken(
            provider=ID,
            mode=mode,
            access_token=access,
            refresh_token=refresh if isinstance(refresh, str) and refresh else None,
            expires_at=self.clock() + expires_in if isinstance(expires_in, int) else None,
        )

    # ------------------------------------------------------------------ read-only API
    def _get(self, token: str, path: str, params: dict[str, Any] | None = None) -> Any:
        try:
            resp = self.http.get(
                f"{API}{path}",
                params=params,
                headers={**API_HEADERS, "authorization": f"Bearer {token}"},
            )
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc
        if resp.status_code in (401, 403):
            raise ProviderError(401, "PROVIDER_AUTH_FAILED")
        if resp.status_code == 404:
            raise ProviderError(404, "PROVIDER_NOT_FOUND")
        if resp.status_code != 200:
            raise ProviderError(502, "PROVIDER_ERROR")
        try:
            return resp.json()
        except ValueError as exc:
            raise ProviderError(502, "PROVIDER_ERROR") from exc

    def _login(self, token: str) -> str | None:
        data = self._get(token, "/user")
        login = data.get("login") if isinstance(data, dict) else None
        return login if valid_owner(login) else None

    def repositories(self, token: ProviderToken) -> tuple[list[dict[str, object]], int]:
        """Readable repositories ``({owner, repo, private, default_branch}, skipped)``."""
        raw: list[Any] = []
        if token.mode == "oauth":
            found = self._get(token.access_token, "/user/installations", {"per_page": PAGE_SIZE})
            items = found.get("installations") if isinstance(found, dict) else None
            for inst in items if isinstance(items, list) else []:
                inst_id = inst.get("id") if isinstance(inst, dict) else None
                if not isinstance(inst_id, int) or isinstance(inst_id, bool):
                    continue
                path = f"/user/installations/{inst_id}/repositories"
                raw += self._pages(token.access_token, path, "repositories")
                if len(raw) >= MAX_ITEMS:
                    break
        else:
            raw = self._pages(token.access_token, "/user/repos", None)
        repos: list[dict[str, object]] = []
        skipped = 0
        seen: set[tuple[str, str]] = set()
        for item in raw[:MAX_ITEMS]:
            entry = _repo_entry(item)
            if entry is None:
                skipped += 1
                continue
            key = (str(entry["owner"]), str(entry["repo"]))
            if key not in seen:
                seen.add(key)
                repos.append(entry)
        return repos, skipped

    def _pages(self, token: str, path: str, key: str | None) -> list[Any]:
        out: list[Any] = []
        for page in range(1, MAX_PAGES + 1):
            data = self._get(token, path, {"per_page": PAGE_SIZE, "page": page})
            items = data.get(key) if key and isinstance(data, dict) else data
            if not isinstance(items, list):
                break
            out += items
            if len(items) < PAGE_SIZE or len(out) >= MAX_ITEMS:
                break
        return out

    def branches(self, token: ProviderToken, owner: str, repo: str) -> tuple[list[str], int]:
        if not valid_owner(owner) or not valid_repo(repo):
            raise ProviderError(400, "INVALID_REPOSITORY")
        path = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/branches"
        names: list[str] = []
        skipped = 0
        for item in self._pages(token.access_token, path, None):
            name = item.get("name") if isinstance(item, dict) else None
            if valid_ref(name):
                names.append(str(name))
            else:
                skipped += 1
        return names, skipped

    # ------------------------------------------------------------------ clone
    @staticmethod
    def clone_url(owner: str, repo: str) -> str:
        if not valid_owner(owner) or not valid_repo(repo):
            raise ProviderError(400, "INVALID_REPOSITORY")
        return f"https://{CLONE_HOST}/{owner}/{repo}.git"

    @staticmethod
    def credential(token: ProviderToken) -> GitCredential:
        return GitCredential(mode="basic", username="x-access-token", secret=token.access_token)


def _repo_entry(item: Any) -> dict[str, object] | None:
    if not isinstance(item, dict):
        return None
    owner = item.get("owner")
    login = owner.get("login") if isinstance(owner, dict) else None
    name = item.get("name")
    if not valid_owner(login) or not valid_repo(name):
        return None
    branch = item.get("default_branch")
    return {
        "owner": login,
        "repo": name,
        "private": bool(item.get("private")),
        "default_branch": branch if valid_ref(branch) else None,
    }
