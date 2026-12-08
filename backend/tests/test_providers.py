"""Provider clients with scripted endpoints: allowlist (ST-PRV-01/02), OAuth + PKCE, listings
(ST-INJ-03), PAT fallback, clone credentials and Git URL validation (ST-INJ-01, P-01).

Synthetic data only: no network, no real account, no real token (ST-PRV-03 stays manual).
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from app.providers.azure_devops import SCOPE, AzureDevOpsProvider, rules
from app.providers.common import ProviderError, pkce_pair, valid_ref
from app.providers.github import RULES, GitHubProvider
from app.providers.http import AllowlistedClient, ProviderHttpError, Response, https_transport
from app.providers.service import ProviderService, validate_git_url
from app.sessions.store import ProviderToken, SessionStore
from dsp_common.contracts import SourceSpec
from tests.provider_fakes import (
    ENTRA_CLIENT_ID,
    GH_CLIENT_ID,
    FakeMsal,
    FakeTransport,
    entra_routes,
    github_routes,
    set_nonce,
)

GH_REDIRECT = "http://127.0.0.1:3000/api/providers/github/callback"
ADO_REDIRECT = "http://127.0.0.1:3000/api/providers/azure-devops/callback"
HOSTS = frozenset({"github.com", "dev.azure.com"})


class Clock:
    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


def github(transport: FakeTransport, clock: Clock | None = None) -> GitHubProvider:
    return GitHubProvider(GH_CLIENT_ID, "gh-client-secret-synthetic", GH_REDIRECT,
                          http=AllowlistedClient(RULES, transport=transport),
                          clock=clock or Clock())  # fmt: skip


def azure(
    transport: FakeTransport, msal: Any = FakeMsal, clock: Clock | None = None
) -> AzureDevOpsProvider:
    return AzureDevOpsProvider(ENTRA_CLIENT_ID, "entra-client-secret-synthetic", ADO_REDIRECT,
                               http=AllowlistedClient(rules("organizations"), transport=transport),
                               msal_factory=msal, clock=clock or Clock())  # fmt: skip


# --------------------------------------------------------------------------- allowlisted client
@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("POST", "https://api.github.com/user/repos"),  # write call
        ("DELETE", "https://api.github.com/repos/o/r/branches"),
        ("PUT", "https://api.github.com/repos/o/r/contents/x"),
        ("GET", "https://api.github.com/repos/o/r/contents/x"),  # not listed
        ("GET", "https://api.github.com/repos/o/r/branches/../../admin"),
        ("GET", "http://api.github.com/user"),  # not HTTPS
        ("GET", "https://api.github.com:8443/user"),
        ("GET", "https://user:pw@api.github.com/user"),
        ("GET", "https://api.github.com.evil.example/user"),
        ("GET", "https://evil.example/user"),
        ("GET", "https://api.github.com/user#x"),
        ("POST", "https://github.com/login/oauth/authorize"),
    ],
)
def test_github_client_refuses_everything_off_the_allowlist(
    method: str, url: str
) -> None:  # ST-PRV-01
    transport = FakeTransport(github_routes())
    client = AllowlistedClient(RULES, transport=transport)
    with pytest.raises(ProviderHttpError) as err:
        client.request(method, url)
    assert err.value.code == "ENDPOINT_NOT_ALLOWED"
    assert transport.calls == []  # refused before any connection


def test_every_github_rule_is_read_only_except_the_token_exchange() -> None:  # ST-PRV-01
    writes = [(r.method, r.host, r.path.pattern) for r in RULES if r.method != "GET"]
    assert writes == [("POST", "github.com", "/login/oauth/access_token")]
    assert {r.host for r in RULES} == {"github.com", "api.github.com"}


def test_azure_rules_are_read_only_except_the_token_endpoint() -> None:  # ST-PRV-02
    table = rules("organizations")
    writes = [(r.method, r.host) for r in table if r.method != "GET"]
    assert writes == [("POST", "login.microsoftonline.com")]
    assert {r.host for r in table} == {
        "login.microsoftonline.com", "app.vssps.visualstudio.com", "dev.azure.com",
    }  # fmt: skip
    client = AllowlistedClient(table, transport=FakeTransport())
    for url in (
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",  # another tenant
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode",
        "https://login.microsoftonline.com/common/discovery/instance",  # instance discovery
    ):
        with pytest.raises(ProviderHttpError):
            client.request("POST" if "token" in url else "GET", url)


def test_client_sends_forms_params_and_bounded_headers() -> None:
    transport = FakeTransport(
        {("POST", "https://github.com/login/oauth/access_token"): (200, {"ok": 1})}
    )
    client = AllowlistedClient(RULES, transport=transport)
    resp = client.post("https://github.com/login/oauth/access_token", data={"a": "1 2"})
    assert resp.json() == {"ok": 1} and resp.text == '{"ok": 1}'
    _, _, headers, body = transport.calls[0]
    assert body == b"a=1+2"
    assert headers["content-type"] == "application/x-www-form-urlencoded"
    assert headers["user-agent"] == "dsp-backend"
    client.get("https://api.github.com/user", params={"page": 2})
    assert transport.calls[-1][1] == "https://api.github.com/user?page=2"
    Response(200).raise_for_status()
    with pytest.raises(ProviderHttpError):
        Response(503).raise_for_status()
    assert Response(204).json() is None
    client.close()


def test_https_transport_maps_connection_failures() -> None:
    # Nothing listens on the loopback's port 443 here: a refused connection is a stable code.
    with pytest.raises(ProviderHttpError) as err:
        https_transport()("GET", "https://localhost/x", {}, None, 2.0)
    assert err.value.code == "PROVIDER_UNREACHABLE"


def test_pkce_pair_is_s256() -> None:
    verifier, challenge = pkce_pair()
    assert 43 <= len(verifier) <= 128
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert pkce_pair()[0] != verifier


@pytest.mark.parametrize(
    "ref",
    ["main", "release/1.0", "feature/x-y_z.2"],
)
def test_valid_refs(ref: str) -> None:
    assert valid_ref(ref)


@pytest.mark.parametrize(
    "ref",
    ["", "-x", "--upload-pack=x", "a..b", "a b", "a\nb", "/x", "x/", "x.lock", "a//b", "@{x}",
     ".hidden", "a/.b", "x.", "a~1", "a^", "a:b", "a" * 201, None, 3],
)  # fmt: skip
def test_invalid_refs(ref: object) -> None:  # ST-INJ-01
    assert not valid_ref(ref)


# --------------------------------------------------------------------------- GitHub
def test_github_authorization_url_uses_state_and_s256() -> None:
    provider = github(FakeTransport(github_routes()))
    url, data = provider.start()
    parts = urlsplit(url)
    assert (parts.scheme, parts.netloc, parts.path) == (
        "https",
        "github.com",
        "/login/oauth/authorize",
    )
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert query["client_id"] == GH_CLIENT_ID
    assert query["redirect_uri"] == GH_REDIRECT
    assert query["code_challenge_method"] == "S256"
    assert query["state"] == data["state"] and len(data["state"]) >= 43
    digest = hashlib.sha256(data["verifier"].encode()).digest()
    assert query["code_challenge"] == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert data["verifier"] not in url  # the verifier never leaves the server
    assert "scope" not in query  # a GitHub App's permissions come from the registration


def test_github_exchange_refresh_and_pat() -> None:
    transport = FakeTransport(github_routes())
    clock = Clock()
    provider = github(transport, clock)
    _, data = provider.start()
    token = provider.finish(data, {"code": "synthetic-code", "state": data["state"]})
    assert token.mode == "oauth" and token.account == "octo-synthetic"
    form = transport.form(0)
    assert form["code_verifier"] == data["verifier"]
    assert form["redirect_uri"] == GH_REDIRECT
    assert transport.calls[1][2]["authorization"] == "Bearer gh-synthetic-access-1"
    assert not provider.refresh(token)  # not close to expiry
    clock.t += 28800 - 60
    assert provider.refresh(token)  # rotation: both tokens replaced
    assert token.access_token == "gh-synthetic-access-2"
    assert token.refresh_token == "gh-synthetic-refresh-2"
    token.refresh_token = None
    clock.t += 28800
    with pytest.raises(ProviderError) as err:
        provider.refresh(token)
    assert err.value.code == "PROVIDER_SESSION_EXPIRED"
    pat = provider.pat("github_pat_SyntheticFineGrained0001")
    assert pat.mode == "pat" and pat.account == "octo-synthetic"
    assert not provider.refresh(pat)
    for bad in ("", "a b", "x" * 513):
        with pytest.raises(ProviderError):
            provider.pat(bad)


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ({"code": "wrong-code"}, "OAUTH_EXCHANGE_FAILED"),
        ({}, "OAUTH_CODE_MISSING"),
        ({"code": "x" * 600}, "OAUTH_CODE_MISSING"),
    ],
)
def test_github_exchange_failures(query: dict[str, str], code: str) -> None:
    provider = github(FakeTransport(github_routes()))
    _, data = provider.start()
    with pytest.raises(ProviderError) as err:
        provider.finish(data, query)
    assert err.value.code == code


def test_github_unreachable_and_rejected_tokens() -> None:
    transport = FakeTransport(github_routes())
    provider = github(transport)
    transport.routes[("GET", "https://api.github.com/user")] = (401, {"message": "Bad credentials"})
    with pytest.raises(ProviderError) as err:
        provider.pat("github_pat_Revoked0001")
    assert (err.value.status, err.value.code) == (401, "PROVIDER_AUTH_FAILED")
    transport.fail = "PROVIDER_UNREACHABLE"
    with pytest.raises(ProviderError) as err:
        provider.pat("github_pat_Any0001")
    assert err.value.code == "PROVIDER_UNREACHABLE"
    _, data = provider.start()
    with pytest.raises(ProviderError):
        provider.finish(data, {"code": "synthetic-code"})


def test_github_listings_drop_hostile_names() -> None:  # ST-INJ-03
    provider = github(FakeTransport(github_routes()))
    token = ProviderToken("github", "oauth", access_token="gh-synthetic-access-1")
    repos, skipped = provider.repositories(token)
    assert repos == [
        {"owner": "octo-synthetic", "repo": "app", "private": True, "default_branch": "main"},
        {"owner": "octo-synthetic", "repo": "lib", "private": False, "default_branch": None},
    ]
    assert skipped == 3
    names, skipped = provider.branches(token, "octo-synthetic", "app")
    assert names == ["main", "feature/x"] and skipped == 4
    pat = ProviderToken("github", "pat", access_token="github_pat_x")
    assert provider.repositories(pat)[0][0]["repo"] == "pat-repo"
    for owner, repo in (("-x", "app"), ("o", ".."), ("o/../x", "r"), ("o", "r?x=1")):
        with pytest.raises(ProviderError):
            provider.branches(token, owner, repo)
        with pytest.raises(ProviderError):
            provider.clone_url(owner, repo)


def test_github_clone_url_and_credential() -> None:
    assert (
        GitHubProvider.clone_url("octo-synthetic", "app")
        == "https://github.com/octo-synthetic/app.git"
    )
    cred = GitHubProvider.credential(ProviderToken("github", "oauth", access_token="ghu_x"))
    assert (cred.mode, cred.username, cred.secret) == ("basic", "x-access-token", "ghu_x")
    assert "ghu_x" not in repr(cred)


def test_unconfigured_providers_refuse_login() -> None:
    for provider in (
        GitHubProvider(None, None, GH_REDIRECT, http=AllowlistedClient(RULES, FakeTransport())),
        AzureDevOpsProvider(ENTRA_CLIENT_ID, None, ADO_REDIRECT, msal_factory=FakeMsal),
    ):
        assert not provider.configured
        with pytest.raises(ProviderError) as err:
            provider.start()
        assert err.value.code == "PROVIDER_NOT_CONFIGURED"
    with pytest.raises(ValueError):
        AzureDevOpsProvider(ENTRA_CLIENT_ID, "s", ADO_REDIRECT, tenant="common")


# --------------------------------------------------------------------------- Azure DevOps (Entra)
def test_real_msal_flow_goes_through_the_allowlist_with_default_scope_only() -> None:  # ST-PRV-02
    nonces: dict[str, str] = {}
    transport = FakeTransport(entra_routes(nonces))
    provider = azure(transport, msal=_real_msal())
    url, data = provider.start()
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert urlsplit(url).netloc == "login.microsoftonline.com"
    assert query["code_challenge_method"] == "S256"
    assert query["response_mode"] == "query"
    assert query["redirect_uri"] == ADO_REDIRECT
    scopes = set(query["scope"].split())
    assert scopes == {SCOPE, "openid", "profile", "offline_access"}
    assert not any("user_impersonation" in s for s in scopes)
    assert data["state"] == query["state"]
    set_nonce(nonces, data["flow"]["nonce"])
    token = provider.finish(data, {"code": "entra-code", "state": data["state"]})
    assert token.access_token == "entra-access-authorization_code"
    assert token.account == "dev@contoso.example" and token.client is data["app"]
    form = transport.form()
    assert form["code_verifier"] == data["flow"]["code_verifier"]
    assert set(form["scope"].split()) == scopes
    hosts = {urlsplit(c[1]).netloc for c in transport.calls}
    assert hosts == {"login.microsoftonline.com"}  # no instance discovery, nothing else


def test_real_msal_refresh_and_state_mismatch() -> None:
    nonces: dict[str, str] = {}
    transport = FakeTransport(entra_routes(nonces, expires_in=60))
    clock = Clock()
    provider = azure(transport, msal=_real_msal(), clock=clock)
    _, data = provider.start()
    set_nonce(nonces, data["flow"]["nonce"])
    with pytest.raises(ProviderError) as err:
        provider.finish(data, {"code": "entra-code", "state": "forged-state"})
    assert err.value.code == "OAUTH_EXCHANGE_FAILED"
    _, data = provider.start()
    set_nonce(nonces, data["flow"]["nonce"])
    token = provider.finish(data, {"code": "entra-code", "state": data["state"]})
    assert provider.refresh(token)  # 60 s left: MSAL refreshes through the cache
    assert token.access_token == "entra-access-refresh_token"
    assert transport.form()["grant_type"] == "refresh_token"
    _, data = provider.start()
    set_nonce(nonces, "another-nonce")  # id_token nonce does not match the flow
    with pytest.raises(ProviderError) as err:
        provider.finish(data, {"code": "entra-code", "state": data["state"]})
    assert err.value.code == "OAUTH_EXCHANGE_FAILED"


def _real_msal() -> Any:
    import msal

    return msal.ConfidentialClientApplication


def test_azure_flow_with_fake_msal() -> None:
    FakeMsal.created.clear()
    provider = azure(FakeTransport(entra_routes({})))
    _, data = provider.start()
    app = FakeMsal.created[-1]
    assert app.kwargs["instance_discovery"] is False
    assert app.kwargs["authority"] == "https://login.microsoftonline.com/organizations"
    assert app.kwargs["http_client"] is provider.http
    token = provider.finish(data, {"code": "entra-code", "state": data["state"]})
    assert token.client is app
    assert all(s == [SCOPE] for s in app.scopes)
    for query in ({"code": "bad", "state": data["state"]}, {"code": "nonce-mismatch",
                  "state": data["state"]}, {"code": "entra-code", "state": "x"}):  # fmt: skip
        with pytest.raises(ProviderError) as err:
            provider.finish(data, query)
        assert err.value.code == "OAUTH_EXCHANGE_FAILED"
    clock_token = ProviderToken("azure-devops", "oauth", access_token="a", expires_at=0.0,
                                client=app)  # fmt: skip
    assert provider.refresh(clock_token) and clock_token.access_token == "entra-silent"
    assert not provider.refresh(clock_token)  # renewed: no longer close to expiry
    clock_token.expires_at = 0.0
    app.silent = None
    with pytest.raises(ProviderError) as err:
        provider.refresh(clock_token)
    assert err.value.code == "PROVIDER_SESSION_EXPIRED"
    app.accounts = []
    with pytest.raises(ProviderError):
        provider.refresh(clock_token)


def test_azure_listings_and_pat() -> None:  # ST-INJ-03
    transport = FakeTransport(entra_routes({}))
    provider = azure(transport)
    token = ProviderToken("azure-devops", "oauth", access_token="entra-access-0001")
    assert provider.organizations(token) == ["contoso-synthetic"]
    assert transport.calls[0][2]["authorization"] == "Bearer entra-access-0001"
    assert transport.query()["api-version"] == "7.1"
    repos, skipped = provider.repositories(token, "contoso-synthetic")
    assert repos == [
        {"organization": "contoso-synthetic", "project": "Platform Team", "repository": "Web App",
         "default_branch": "main", "disabled": False},
        {"organization": "contoso-synthetic", "project": "P", "repository": "ok",
         "default_branch": None, "disabled": True},
    ]  # fmt: skip
    assert skipped == 1
    names, skipped = provider.branches(token, "contoso-synthetic", "Platform Team", "Web App")
    assert names == ["main", "release/1.0"] and skipped == 2
    pat = provider.pat("ado-pat-synthetic-0001", "contoso-synthetic")
    assert pat.organization == "contoso-synthetic"
    basic = base64.b64encode(b":ado-pat-synthetic-0001").decode()
    assert transport.calls[-1][2]["authorization"] == f"Basic {basic}"
    assert provider.organizations(pat) == ["contoso-synthetic"]
    for org in ("bad org", "-x", "a/../b"):
        with pytest.raises(ProviderError):
            provider.pat("ado-pat", org)
        with pytest.raises(ProviderError):
            provider.repositories(token, org)
    with pytest.raises(ProviderError):
        provider.branches(token, "contoso-synthetic", "../x", "Web App")
    transport.routes[("GET", "https://dev.azure.com/contoso-synthetic/_apis/git/repositories")] = (
        203, {"html": "sign in"},
    )  # fmt: skip
    with pytest.raises(ProviderError) as err:
        provider.pat("ado-pat-wrong", "contoso-synthetic")
    assert err.value.code == "PROVIDER_AUTH_FAILED"


def test_azure_clone_url_and_credentials() -> None:
    url = AzureDevOpsProvider.clone_url("contoso-synthetic", "Platform Team", "Web App")
    assert url == "https://dev.azure.com/contoso-synthetic/Platform%20Team/_git/Web%20App"
    bearer = AzureDevOpsProvider.credential(
        ProviderToken("azure-devops", "oauth", access_token="t")
    )
    assert (bearer.mode, bearer.secret) == ("bearer", "t")
    basic = AzureDevOpsProvider.credential(ProviderToken("azure-devops", "pat", access_token="p"))
    assert (basic.mode, basic.username, basic.secret) == ("basic", "dsp", "p")


# --------------------------------------------------------------------------- Git URL and resolution
@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r.git",
        "ssh://github.com/o/r.git",
        "file:///etc/passwd",
        "https://user:pw@github.com/o/r.git",
        "https://token@github.com/o/r.git",
        "https://github.com:443/o/r.git",
        "https://github.com/o/r.git?x=1",
        "https://github.com/o/r.git#frag",
        "https://github.com/o/../r.git",
        "https://github.com/o/./r.git",
        "https://github.com/",
        "https://github.com/o/r .git",
        "https://github.com/o/r\n.git",
        "https://github.com/o/%2e%2e/r",
        "https://127.0.0.1/o/r.git",
        "https://[::1]/o/r.git",
        "https://169.254.169.254/latest",
        "https://github.com" + "/a" * 300,
    ],
)
def test_git_urls_refused(url: str) -> None:  # ST-INJ-01
    with pytest.raises(ProviderError) as err:
        validate_git_url(url, HOSTS)
    assert err.value.code in ("GIT_URL_INVALID", "EGRESS_HOST_NOT_ALLOWED")


def test_git_url_host_allowlist() -> None:  # P-01
    assert validate_git_url("https://GitHub.com/o/r.git", HOSTS) == (
        "https://github.com/o/r.git",
        "github.com",
    )
    with pytest.raises(ProviderError) as err:
        validate_git_url("https://gitlab.com/o/r.git", HOSTS)
    assert err.value.code == "EGRESS_HOST_NOT_ALLOWED"
    with pytest.raises(ProviderError) as err:
        validate_git_url("https://github.com.evil.example/o/r.git", HOSTS)
    assert err.value.code == "EGRESS_HOST_NOT_ALLOWED"


@pytest.mark.anyio
async def test_resolution_turns_provider_sources_into_git() -> None:
    sessions = SessionStore()
    session = sessions.create()
    service = ProviderService(sessions, github(FakeTransport(github_routes())),
                              azure(FakeTransport(entra_routes({}))), HOSTS)  # fmt: skip
    gh = SourceSpec(kind="github", owner="octo-synthetic", repo="app", ref="main", history=True)
    with pytest.raises(ProviderError) as err:
        await service.resolve(gh, session)
    assert err.value.code == "PROVIDER_NOT_CONNECTED"
    sessions.store_token(
        session, ProviderToken("github", "pat", access_token="github_pat_canary01")
    )
    resolved = await service.resolve(gh, session)
    assert resolved.egress_host == "github.com"
    src = resolved.source
    assert (src.kind, src.url, src.ref, src.history) == (
        "git", "https://github.com/octo-synthetic/app.git", "main", True,
    )  # fmt: skip
    assert src.credential is not None and src.credential.secret == "github_pat_canary01"
    assert "github_pat_canary01" not in repr(src)
    ado = SourceSpec(kind="azure-devops", organization="contoso-synthetic",
                     project="Platform Team", repository="Web App")  # fmt: skip
    sessions.store_token(session, ProviderToken("azure-devops", "oauth", access_token="entra-a"))
    resolved = await service.resolve(ado, session)
    assert (
        resolved.source.url
        == "https://dev.azure.com/contoso-synthetic/Platform%20Team/_git/Web%20App"
    )
    assert resolved.source.credential is not None and resolved.source.credential.mode == "bearer"
    plain = SourceSpec(kind="git", url="https://github.com/octocat/Hello-World.git")
    resolved = await service.resolve(plain, None)
    assert resolved.source.credential is None and resolved.egress_host == "github.com"
    local = SourceSpec(kind="local", alias="fixture")
    assert (await service.resolve(local, None)).source is local
    with pytest.raises(ProviderError) as err:
        await service.resolve(
            SourceSpec(kind="git", url="https://github.com/o/r.git", ref="-x"), None
        )
    assert err.value.code == "GIT_REF_INVALID"


@pytest.mark.anyio
async def test_rejected_refresh_drops_the_token() -> None:  # ST-SEC-03
    sessions = SessionStore()
    session = sessions.create()
    transport = FakeTransport(github_routes())
    service = ProviderService(sessions, github(transport), azure(FakeTransport()), HOSTS)
    token = ProviderToken("github", "oauth", access_token="gh-old", refresh_token="gh-unreachable",
                          expires_at=0.0)  # fmt: skip
    sessions.store_token(session, token)
    transport.fail = "PROVIDER_UNREACHABLE"
    with pytest.raises(ProviderError) as err:
        await service.token(session, "github")
    assert (err.value.status, err.value.code) == (502, "PROVIDER_UNREACHABLE")
    assert session.tokens["github"] is token  # a network failure keeps the connection
    transport.fail = None
    token.refresh_token = "gh-revoked"
    with pytest.raises(ProviderError) as err:
        await service.token(session, "github")
    assert (err.value.status, err.value.code) == (401, "PROVIDER_SESSION_EXPIRED")
    assert "github" not in session.tokens and token.access_token == ""
    with pytest.raises(ProviderError) as err:
        await service.token(session, "github")
    assert err.value.code == "PROVIDER_NOT_CONNECTED"


@pytest.mark.anyio
async def test_refresh_rotation_updates_the_redaction_registry() -> None:
    from app.core.logging import redact

    sessions = SessionStore()
    session = sessions.create()
    service = ProviderService(sessions, github(FakeTransport(github_routes())),
                              azure(FakeTransport()), HOSTS)  # fmt: skip
    token = ProviderToken("github", "oauth", access_token="gh-synthetic-access-old",
                          refresh_token="gh-synthetic-refresh-1", expires_at=0.0)  # fmt: skip
    sessions.store_token(session, token)
    fresh = await service.token(session, "github")
    assert fresh.access_token == "gh-synthetic-access-2"
    assert "gh-synthetic-access-2" not in redact("x gh-synthetic-access-2 x")
    assert "gh-synthetic-refresh-1" in redact("gh-synthetic-refresh-1")  # forgotten
    assert session.tokens["github"] is fresh
