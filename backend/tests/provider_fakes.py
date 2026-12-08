"""Scripted provider endpoints (synthetic data only; no network, no real account).

``FakeTransport`` stands in for the HTTPS transport *under* the allowlisted client, so every
request still goes through the allowlist. ``github_routes`` and ``entra_routes`` script the
provider APIs; ``FakeMsal`` replaces MSAL where a test does not need the real library.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Callable
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlsplit

from app.providers.http import Response

Handler = Callable[[str, str, dict[str, str], bytes | None], Response]

GH_CLIENT_ID = "Iv23liSyntheticId01"
ENTRA_CLIENT_ID = "11111111-2222-3333-4444-555555555555"
ENTRA_TENANT_ID = "66666666-7777-8888-9999-000000000000"
MEMBER_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
VSSPS = "https://app.vssps.visualstudio.com"


def json_response(status: int, data: Any, headers: dict[str, str] | None = None) -> Response:
    return Response(status, {"content-type": "application/json", **(headers or {})},
                    json.dumps(data).encode())  # fmt: skip


class FakeTransport:
    def __init__(self, routes: dict[tuple[str, str], Any] | None = None) -> None:
        self.routes: dict[tuple[str, str], Any] = dict(routes or {})
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.fail: str | None = None

    def __call__(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float
    ) -> Response:
        self.calls.append((method, url, dict(headers), body))
        if self.fail is not None:
            from app.providers.http import ProviderHttpError

            raise ProviderHttpError(self.fail)
        handler = self.routes.get((method, url.split("?", 1)[0]))
        if handler is None:
            return json_response(404, {"message": "Not Found"})
        if callable(handler):
            result: Response = handler(method, url, headers, body)
            return result
        status, data = handler
        return json_response(status, data)

    def form(self, index: int = -1) -> dict[str, str]:
        body = self.calls[index][3] or b""
        return {k: v[0] for k, v in parse_qs(body.decode(), keep_blank_values=True).items()}

    def query(self, index: int = -1) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(urlsplit(self.calls[index][1]).query).items()}


# --------------------------------------------------------------------------- GitHub
def github_routes(token: str = "gh-synthetic-access-1") -> dict[tuple[str, str], Any]:
    def exchange(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        form = {k: v[0] for k, v in parse_qs((body or b"").decode()).items()}
        if form.get("grant_type") == "refresh_token":
            if form.get("refresh_token") != "gh-synthetic-refresh-1":
                return json_response(200, {"error": "bad_refresh_token"})
            return json_response(200, {"access_token": "gh-synthetic-access-2",
                                       "refresh_token": "gh-synthetic-refresh-2",
                                       "expires_in": 28800})  # fmt: skip
        if form.get("code") != "synthetic-code" or not form.get("code_verifier"):
            return json_response(200, {"error": "bad_verification_code"})
        return json_response(200, {"access_token": token, "refresh_token": "gh-synthetic-refresh-1",
                                   "expires_in": 28800, "token_type": "bearer"})  # fmt: skip

    api = "https://api.github.com"
    return {
        ("POST", "https://github.com/login/oauth/access_token"): exchange,
        ("GET", f"{api}/user"): (200, {"login": "octo-synthetic"}),
        ("GET", f"{api}/user/installations"): (200, {"installations": [{"id": 42}, {"id": "x"}]}),
        ("GET", f"{api}/user/installations/42/repositories"): (200, {"repositories": [
            {"owner": {"login": "octo-synthetic"}, "name": "app", "private": True,
             "default_branch": "main"},
            # Hostile names returned by the provider are dropped (ST-INJ-03).
            {"owner": {"login": "octo-synthetic"}, "name": "../../etc", "default_branch": "main"},
            {"owner": {"login": "-oops"}, "name": "x"},
            {"owner": {"login": "octo-synthetic"}, "name": "lib",
             "default_branch": "--upload-pack=x"},
            "not-a-dict",
        ]}),
        ("GET", f"{api}/user/repos"): (200, [
            {"owner": {"login": "octo-synthetic"}, "name": "pat-repo", "default_branch": "dev"},
        ]),
        ("GET", f"{api}/repos/octo-synthetic/app/branches"): (200, [
            {"name": "main"}, {"name": "feature/x"}, {"name": "--upload-pack=evil"},
            {"name": "a..b"}, {"name": "ok\nno"}, {"x": 1},
        ]),
    }  # fmt: skip


# --------------------------------------------------------------------------- Entra / Azure DevOps
def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def entra_routes(
    nonces: dict[str, str], tenant: str = "organizations", expires_in: int = 3600
) -> dict[tuple[str, str], Any]:
    """The Entra endpoints MSAL calls, plus the Azure DevOps REST APIs (synthetic org).

    ``nonces["current"]`` is echoed in the id_token (see :func:`set_nonce`).
    """
    login = f"https://login.microsoftonline.com/{tenant}"

    def token(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        form = {k: v[0] for k, v in parse_qs((body or b"").decode()).items()}
        grant = form.get("grant_type")
        if grant == "authorization_code" and (
            form.get("code") != "entra-code" or not form.get("code_verifier")
        ):
            return json_response(400, {"error": "invalid_grant"})
        now = int(time.time())
        claims = {"aud": ENTRA_CLIENT_ID, "exp": now + 3600, "iat": now,
                  "iss": f"https://login.microsoftonline.com/{ENTRA_TENANT_ID}/v2.0",
                  "preferred_username": "dev@contoso.example", "oid": MEMBER_ID,
                  "tid": ENTRA_TENANT_ID}  # fmt: skip
        if nonces.get("current"):
            claims["nonce"] = nonces["current"]
        id_token = f"{_b64({'alg': 'none'})}.{_b64(claims)}.c2ln"
        return json_response(200, {
            "access_token": f"entra-access-{grant}", "refresh_token": f"entra-refresh-{grant}",
            "expires_in": expires_in, "token_type": "Bearer",
            "scope": "499b84ac-1321-427f-aa17-267ca6975798/.default",
            "id_token": id_token,
            "client_info": _b64({"uid": MEMBER_ID, "utid": ENTRA_TENANT_ID}),
        })  # fmt: skip

    def configuration(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> Response:
        return json_response(200, {
            "authorization_endpoint": f"{login}/oauth2/v2.0/authorize",
            "token_endpoint": f"{login}/oauth2/v2.0/token",
            "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
        })  # fmt: skip

    routes: dict[tuple[str, str], Any] = {
        ("GET", f"{login}/v2.0/.well-known/openid-configuration"): configuration,
        ("POST", f"{login}/oauth2/v2.0/token"): token,
        ("GET", f"{VSSPS}/_apis/profile/profiles/me"): (200, {"id": MEMBER_ID}),
        ("GET", f"{VSSPS}/_apis/accounts"): (200, {"value": [
            {"accountName": "contoso-synthetic"}, {"accountName": "bad org/.."}, {"x": 1},
        ]}),
        ("GET", "https://dev.azure.com/contoso-synthetic/_apis/git/repositories"): (200, {"value": [
            {"name": "Web App", "project": {"name": "Platform Team"},
             "defaultBranch": "refs/heads/main"},
            {"name": "../x", "project": {"name": "P"}},
            {"name": "ok", "project": {"name": "P"}, "defaultBranch": "refs/heads/--evil",
             "isDisabled": True},
        ]}),
        ("GET", "https://dev.azure.com/contoso-synthetic/Platform%20Team/_apis/git/repositories/"
                "Web%20App/refs"): (200, {"value": [
            {"name": "refs/heads/main"}, {"name": "refs/heads/release/1.0"},
            {"name": "refs/tags/v1"}, {"name": "refs/heads/-x"},
        ]}),
    }  # fmt: skip
    return routes


def set_nonce(nonces: dict[str, str], flow_nonce: str) -> None:
    """MSAL sends sha256(nonce) in the authorization URL and expects it back in the id_token."""
    nonces["current"] = hashlib.sha256(flow_nonce.encode()).hexdigest()


class FakeMsal:
    """A minimal ConfidentialClientApplication stand-in (records what it is asked)."""

    created: ClassVar[list[FakeMsal]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.scopes: list[list[str]] = []
        self.accounts: list[dict[str, str]] = []
        self.silent: dict[str, Any] | None = {"access_token": "entra-silent", "expires_in": 3600}
        FakeMsal.created.append(self)

    def initiate_auth_code_flow(self, scopes: list[str], **kwargs: Any) -> dict[str, Any]:
        self.scopes.append(list(scopes))
        return {
            "auth_uri": "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?x=1",
            "state": "fake-msal-state-0123456789",
            "code_verifier": "v",
            "nonce": "n",
        }

    def acquire_token_by_auth_code_flow(
        self, flow: dict[str, Any], query: dict[str, str], scopes: list[str]
    ) -> dict[str, Any]:
        self.scopes.append(list(scopes))
        if query.get("state") != flow["state"]:
            raise ValueError("state mismatch")
        if query.get("code") == "nonce-mismatch":
            raise RuntimeError("The nonce in id token should match our nonce")
        if query.get("code") != "entra-code":
            return {"error": "invalid_grant", "error_description": "AADSTS70000 synthetic"}
        self.accounts = [{"home_account_id": "synthetic"}]
        return {
            "access_token": "entra-access-0001",
            "refresh_token": "entra-refresh-0001",
            "expires_in": 3600,
            "id_token_claims": {"preferred_username": "dev@contoso.example"},
        }

    def get_accounts(self) -> list[dict[str, str]]:
        return self.accounts

    def acquire_token_silent(self, scopes: list[str], account: Any) -> dict[str, Any] | None:
        self.scopes.append(list(scopes))
        return self.silent
