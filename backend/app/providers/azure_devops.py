"""Azure DevOps through Microsoft Entra ID with MSAL (ADR-010); never the legacy Azure DevOps OAuth.

* Authorization code + PKCE through MSAL Python (``initiate_auth_code_flow`` /
  ``acquire_token_by_auth_code_flow``): MSAL generates ``state``, ``nonce`` and the PKCE
  verifier; the flow stays server-side in the session's pending store.
* One confidential-client application per session, with its own in-memory token cache: no token
  of one session is visible to another, nothing is written to disk, dropping the session drops
  the cache.
* Scope: ``499b84ac-1321-427f-aa17-267ca6975798/.default`` only (least privilege is enforced by
  the registration: ``vso.profile`` + ``vso.code``, H-12). ``user_impersonation`` is never
  requested (ST-PRV-02). Instance discovery is disabled; MSAL's HTTP goes through the
  allowlisted client.
* Listing (GET only): profile -> accounts (organizations) -> repositories -> refs. With a PAT
  (fallback, ``Code: Read``): the user names the organization.
* Clone: the Entra access token as a bearer header (H-11), or the PAT through ``GIT_ASKPASS``.
* ``response_mode=query``: the callback is a top-level GET (ADR-024) that carries the
  ``SameSite=Lax`` session cookie; ``form_post`` would be a cross-site POST without it. The code
  in the query is single use, bound to the server-side PKCE verifier, the client secret and the
  session's ``state``; it is never logged and the callback answers with a redirect to a fixed
  route. MSAL's generic warning about ``form_post`` is therefore filtered (ADR-033).
"""

from __future__ import annotations

import base64
import re
import time
import warnings
from collections.abc import Callable
from typing import Any, Final
from urllib.parse import quote

from app.providers.common import MAX_ITEMS, ProviderError, matches, valid_ref
from app.providers.http import AllowlistedClient, ProviderHttpError, Rule, rule
from app.sessions.store import ProviderToken
from dsp_common.contracts import ADO_NAME_PATTERN, ADO_ORG_PATTERN, GitCredential

ID: Final = "azure-devops"
ADO_RESOURCE: Final = "499b84ac-1321-427f-aa17-267ca6975798"
SCOPE: Final = f"{ADO_RESOURCE}/.default"
LOGIN_HOST: Final = "login.microsoftonline.com"
VSSPS: Final = "https://app.vssps.visualstudio.com"
DEV: Final = "https://dev.azure.com"
CLONE_HOST: Final = "dev.azure.com"
API_VERSION: Final = "7.1"
REFRESH_MARGIN: Final = 300.0
TENANT_RE: Final = re.compile(
    r"^(organizations|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
_ORG = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?"
_NAME = r"[A-Za-z0-9_-](?:[A-Za-z0-9 ._%-]{0,180}[A-Za-z0-9_-])?"
# MSAL warns on every non-form_post authorization URL; see the module docstring for why the
# query response mode is the right one here. Only this exact message is filtered.
FORM_POST_WARNING: Final = r"response_mode='form_post' is recommended"
warnings.filterwarnings("ignore", message=FORM_POST_WARNING, category=UserWarning)


def rules(tenant: str) -> tuple[Rule, ...]:
    tenant_re = re.escape(tenant)
    return (
        rule("GET", LOGIN_HOST, rf"/{tenant_re}/v2\.0/\.well-known/openid-configuration"),
        rule("POST", LOGIN_HOST, rf"/{tenant_re}/oauth2/v2\.0/token"),
        rule("GET", "app.vssps.visualstudio.com", r"/_apis/profile/profiles/me"),
        rule("GET", "app.vssps.visualstudio.com", r"/_apis/accounts"),
        rule("GET", "dev.azure.com", rf"/{_ORG}/_apis/git/repositories"),
        rule("GET", "dev.azure.com", rf"/{_ORG}/{_NAME}/_apis/git/repositories/{_NAME}/refs"),
    )


def valid_org(value: object) -> bool:
    return matches(ADO_ORG_PATTERN, value)


def valid_name(value: object) -> bool:
    return matches(ADO_NAME_PATTERN, value)


def _default_msal_factory(**kwargs: Any) -> Any:
    import msal

    return msal.ConfidentialClientApplication(**kwargs)


class AzureDevOpsProvider:
    id = ID

    def __init__(
        self,
        client_id: str | None,
        client_secret: str | None,
        redirect_uri: str,
        tenant: str = "organizations",
        http: AllowlistedClient | None = None,
        msal_factory: Callable[..., Any] = _default_msal_factory,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not TENANT_RE.match(tenant):
            raise ValueError("DSP_ENTRA_TENANT must be 'organizations' or a tenant GUID")
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.tenant = tenant
        self.http = http or AllowlistedClient(rules(tenant))
        self.msal_factory = msal_factory
        self.clock = clock

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self._client_secret)

    def _app(self) -> Any:
        """A fresh confidential client with its own in-memory cache (one per session)."""
        try:
            return self.msal_factory(
                client_id=self.client_id,
                client_credential=self._client_secret,
                authority=f"https://{LOGIN_HOST}/{self.tenant}",
                http_client=self.http,
                instance_discovery=False,
            )
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc
        except ValueError as exc:  # MSAL: unusable authority metadata
            raise ProviderError(502, "PROVIDER_ERROR") from exc

    # ------------------------------------------------------------------ OAuth (Entra)
    def start(self) -> tuple[str, dict[str, Any]]:
        if not self.configured:
            raise ProviderError(400, "PROVIDER_NOT_CONFIGURED")
        app = self._app()
        flow = app.initiate_auth_code_flow(
            scopes=[SCOPE], redirect_uri=self.redirect_uri, response_mode="query"
        )
        if not isinstance(flow, dict) or "auth_uri" not in flow or "state" not in flow:
            raise ProviderError(502, "PROVIDER_ERROR")
        return str(flow["auth_uri"]), {"state": flow["state"], "flow": flow, "app": app}

    def finish(self, data: dict[str, Any], query: dict[str, str]) -> ProviderToken:
        app, flow = data["app"], data["flow"]
        try:
            result = app.acquire_token_by_auth_code_flow(flow, dict(query), scopes=[SCOPE])
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc
        except (ValueError, RuntimeError) as exc:  # state, nonce or id_token mismatch
            raise ProviderError(400, "OAUTH_EXCHANGE_FAILED") from exc
        token = self._from_result(result)
        claims = result.get("id_token_claims") if isinstance(result, dict) else None
        name = claims.get("preferred_username") if isinstance(claims, dict) else None
        token.account = name[:128] if isinstance(name, str) else None
        token.client = app
        return token

    def _from_result(self, result: Any) -> ProviderToken:
        if not isinstance(result, dict) or "error" in result:
            raise ProviderError(400, "OAUTH_EXCHANGE_FAILED")
        access = result.get("access_token")
        if not isinstance(access, str) or not access:
            raise ProviderError(400, "OAUTH_EXCHANGE_FAILED")
        refresh = result.get("refresh_token")
        expires_in = result.get("expires_in")
        return ProviderToken(
            provider=ID,
            mode="oauth",
            access_token=access,
            refresh_token=refresh if isinstance(refresh, str) and refresh else None,
            expires_at=self.clock() + expires_in if isinstance(expires_in, int) else None,
        )

    def refresh(self, token: ProviderToken) -> bool:
        """Silent refresh through the session's MSAL cache when the token is about to expire."""
        if token.mode != "oauth" or token.expires_at is None:
            return False
        if token.expires_at - self.clock() > REFRESH_MARGIN:
            return False
        app = token.client
        accounts = app.get_accounts() if app is not None else []
        if not accounts:
            raise ProviderError(401, "PROVIDER_SESSION_EXPIRED")
        try:
            result = app.acquire_token_silent([SCOPE], account=accounts[0])
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc
        except (ValueError, RuntimeError) as exc:
            raise ProviderError(401, "PROVIDER_SESSION_EXPIRED") from exc
        if not result:
            raise ProviderError(401, "PROVIDER_SESSION_EXPIRED")
        fresh = self._from_result(result)
        token.access_token = fresh.access_token
        token.refresh_token = fresh.refresh_token or token.refresh_token
        token.expires_at = fresh.expires_at
        return True

    def pat(self, value: str, organization: str) -> ProviderToken:
        """PAT fallback (MSA accounts, H-11 failure): checked by listing the organization."""
        if not value or len(value) > 512 or any(c.isspace() for c in value):
            raise ProviderError(400, "PAT_INVALID")
        if not valid_org(organization):
            raise ProviderError(400, "INVALID_ORGANIZATION")
        token = ProviderToken(
            provider=ID, mode="pat", access_token=value, organization=organization
        )
        self.repositories(token, organization)
        return token

    # ------------------------------------------------------------------ read-only API
    def _get(self, token: ProviderToken, url: str, params: dict[str, str]) -> Any:
        if token.mode == "pat":
            basic = base64.b64encode(f":{token.access_token}".encode()).decode("ascii")
            auth = f"Basic {basic}"
        else:
            auth = f"Bearer {token.access_token}"
        try:
            resp = self.http.get(url, params={**params, "api-version": API_VERSION},
                                 headers={"authorization": auth})  # fmt: skip
        except ProviderHttpError as exc:
            raise ProviderError(502, "PROVIDER_UNREACHABLE") from exc
        # A rejected credential gets a 203 sign-in page or a 401/403.
        if resp.status_code in (203, 401, 403):
            raise ProviderError(401, "PROVIDER_AUTH_FAILED")
        if resp.status_code == 404:
            raise ProviderError(404, "PROVIDER_NOT_FOUND")
        if resp.status_code != 200:
            raise ProviderError(502, "PROVIDER_ERROR")
        try:
            return resp.json()
        except ValueError as exc:
            raise ProviderError(502, "PROVIDER_ERROR") from exc

    def organizations(self, token: ProviderToken) -> list[str]:
        if token.mode == "pat":
            return [token.organization] if token.organization else []
        profile = self._get(token, f"{VSSPS}/_apis/profile/profiles/me", {})
        member = profile.get("id") if isinstance(profile, dict) else None
        if not isinstance(member, str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", member):
            raise ProviderError(502, "PROVIDER_ERROR")
        accounts = self._get(token, f"{VSSPS}/_apis/accounts", {"memberId": member})
        values = accounts.get("value") if isinstance(accounts, dict) else None
        names = [a.get("accountName") for a in values if isinstance(a, dict)] if values else []
        return sorted({str(n) for n in names if valid_org(n)})[:MAX_ITEMS]

    def repositories(
        self, token: ProviderToken, organization: str
    ) -> tuple[list[dict[str, object]], int]:
        if not valid_org(organization):
            raise ProviderError(400, "INVALID_ORGANIZATION")
        data = self._get(token, f"{DEV}/{organization}/_apis/git/repositories", {})
        values = data.get("value") if isinstance(data, dict) else None
        repos: list[dict[str, object]] = []
        skipped = 0
        for item in values if isinstance(values, list) else []:
            entry = _repo_entry(organization, item)
            if entry is None:
                skipped += 1
            else:
                repos.append(entry)
        return repos[:MAX_ITEMS], skipped

    def branches(
        self, token: ProviderToken, organization: str, project: str, repository: str
    ) -> tuple[list[str], int]:
        if not valid_org(organization) or not valid_name(project) or not valid_name(repository):
            raise ProviderError(400, "INVALID_REPOSITORY")
        url = (
            f"{DEV}/{organization}/{quote(project, safe='')}/_apis/git/repositories/"
            f"{quote(repository, safe='')}/refs"
        )
        data = self._get(token, url, {"filter": "heads/"})
        values = data.get("value") if isinstance(data, dict) else None
        names: list[str] = []
        skipped = 0
        for item in values if isinstance(values, list) else []:
            name = item.get("name") if isinstance(item, dict) else None
            short = name[len("refs/heads/") :] if isinstance(name, str) else None
            if isinstance(name, str) and name.startswith("refs/heads/") and valid_ref(short):
                names.append(str(short))
            else:
                skipped += 1
        return names[:MAX_ITEMS], skipped

    # ------------------------------------------------------------------ clone
    @staticmethod
    def clone_url(organization: str, project: str, repository: str) -> str:
        if not valid_org(organization) or not valid_name(project) or not valid_name(repository):
            raise ProviderError(400, "INVALID_REPOSITORY")
        return (
            f"https://{CLONE_HOST}/{organization}/{quote(project, safe='')}/_git/"
            f"{quote(repository, safe='')}"
        )

    @staticmethod
    def credential(token: ProviderToken) -> GitCredential:
        if token.mode == "pat":
            return GitCredential(mode="basic", username="dsp", secret=token.access_token)
        return GitCredential(mode="bearer", secret=token.access_token)


def _repo_entry(organization: str, item: Any) -> dict[str, object] | None:
    if not isinstance(item, dict):
        return None
    name = item.get("name")
    project = item.get("project")
    project_name = project.get("name") if isinstance(project, dict) else None
    if not valid_name(name) or not valid_name(project_name):
        return None
    branch = item.get("defaultBranch")
    short = branch[len("refs/heads/") :] if isinstance(branch, str) else None
    return {
        "organization": organization,
        "project": project_name,
        "repository": name,
        "default_branch": short if isinstance(branch, str) and valid_ref(short) else None,
        "disabled": bool(item.get("isDisabled")),
    }
