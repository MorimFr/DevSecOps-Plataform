"""Sessions and providers over HTTP: session requirement, OAuth callback (ST-WEB-06/07), PAT and
disconnect (ST-SEC-03), listings (ST-INJ-03), provider sources resolved to git with a canary
credential that never leaves the scanner request (ST-SEC-01, unit level), upload binding.

Synthetic endpoints only (tests/provider_fakes.py); no network, no real account.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.analyses.manager import AnalysisManager
from app.core.ratelimit import RateLimiter
from app.egress.gateway import EgressGateway
from app.main import Components, create_app, default_limiter
from app.providers.azure_devops import AzureDevOpsProvider, rules
from app.providers.github import RULES, GitHubProvider
from app.providers.http import AllowlistedClient
from app.providers.service import ProviderService
from app.sessions.store import MAX_UPLOADS, PENDING_SECONDS, SessionStore
from dsp_common.contracts import AnalysisState
from dsp_common.netid import PeerIdentity
from tests.conftest import FRONTEND_IP, FakeClock, FakeScanner, settings
from tests.provider_fakes import (
    ENTRA_CLIENT_ID,
    GH_CLIENT_ID,
    FakeMsal,
    FakeTransport,
    entra_routes,
    github_routes,
)

HOST = "127.0.0.1:3000"
READ = {"Host": HOST}
WRITE = {**READ, "Origin": "http://127.0.0.1:3000", "X-DSP-Request": "1",
         "Sec-Fetch-Site": "same-origin"}  # fmt: skip
CANARY_PAT = "canary-pat-5d1f0e9b7a3c"
CANARY_URL_SECRET = "canary-url-secret-8e2b4c"


class Ticker:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


class OpenGate:
    def is_open(self) -> bool:
        return True

    def snapshot(self) -> dict[str, object]:
        return {"state": "ready", "open": True}


async def _frontend_only(name: str) -> frozenset[str]:
    return frozenset({FRONTEND_IP}) if name == "frontend" else frozenset()


async def _no_dns(_: str) -> frozenset[str]:
    return frozenset()


@dataclass
class Env:
    app: Any
    manager: AnalysisManager
    sessions: SessionStore
    ticker: Ticker
    github: FakeTransport
    azure: FakeTransport
    scanner: FakeScanner
    gateway: EgressGateway

    def client(self, cookie: str | None = None) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.app, client=(FRONTEND_IP, 50000))
        cookies = {"dsp_session": cookie} if cookie else None
        return httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000",
                                 cookies=cookies)  # fmt: skip


@pytest.fixture
async def env(scanner: FakeScanner, clock: FakeClock) -> AsyncIterator[Env]:
    cfg = settings(upload_max_bytes=1024)
    gateway = EgressGateway(PeerIdentity(["scanner"], resolver=_no_dns), lambda: False)
    manager = AnalysisManager(cfg, scanner, gateway, clock)  # type: ignore[arg-type]
    await manager.reconcile()
    ticker = Ticker()
    sessions = SessionStore(clock=ticker)
    gh, ado = FakeTransport(github_routes()), FakeTransport(entra_routes({}))
    providers = ProviderService(
        sessions,
        GitHubProvider(GH_CLIENT_ID, "gh-secret-synthetic", cfg.oauth_redirect_uri("github"),
                       http=AllowlistedClient(RULES, transport=gh)),
        AzureDevOpsProvider(ENTRA_CLIENT_ID, "entra-secret-synthetic",
                            cfg.oauth_redirect_uri("azure-devops"),
                            http=AllowlistedClient(rules("organizations"), transport=ado),
                            msal_factory=FakeMsal),
        cfg.egress_git_hosts,
    )  # fmt: skip
    components = Components(
        manager=manager,
        gate=OpenGate(),  # type: ignore[arg-type]
        gateway=gateway,
        frontend=PeerIdentity(["frontend"], resolver=_frontend_only),
        limiter=RateLimiter(),
        run_background=False,
        sessions=sessions,
        providers=providers,
    )
    app = create_app(cfg, components)
    yield Env(app, manager, sessions, ticker, gh, ado, scanner, gateway)
    await manager.shutdown()


def _app_logs(caplog: pytest.LogCaptureFixture) -> str:
    """What the backend logged (the test client's own httpx logger records the URLs it sends)."""
    return "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("dsp"))


async def _session(c: httpx.AsyncClient) -> str:
    resp = await c.post("/api/session", headers=WRITE, json={})
    assert resp.status_code == 201, resp.text
    return str(c.cookies["dsp_session"])


async def _finished(manager: AnalysisManager, analysis_id: str) -> AnalysisState:
    async with asyncio.timeout(10):
        while manager.analyses[analysis_id].state not in (
            AnalysisState.COMPLETED, AnalysisState.PARTIAL, AnalysisState.FAILED,
            AnalysisState.CANCELLED,
        ):  # fmt: skip
            await asyncio.sleep(0.01)
    return manager.analyses[analysis_id].state


# --------------------------------------------------------------------------- session
@pytest.mark.anyio
async def test_session_cookie_lifecycle(env: Env) -> None:
    async with env.client() as c:
        created = await c.post("/api/session", headers=WRITE, json={})
        assert created.status_code == 201
        cookie = created.headers["set-cookie"]
        sid = c.cookies["dsp_session"]
        assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Path=/" in cookie
        assert sid not in created.text  # the ID travels only in the cookie
        assert created.json()["providers"]["github"] == {
            "configured": True, "connected": False, "mode": None, "account": None,
            "organization": None, "expires_at": None,
        }  # fmt: skip
        again = await c.post("/api/session", headers=WRITE, json={})
        assert again.status_code == 200 and "set-cookie" not in again.headers
        assert (await c.get("/api/providers", headers=READ)).json()["session"] is True
        dropped = await c.request("DELETE", "/api/session", headers=WRITE, json={})
        assert dropped.status_code == 204
        assert "Max-Age=0" in dropped.headers["set-cookie"]
    assert env.sessions.get(sid) is None


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/analyses"),
        ("POST", "/api/uploads"),
        ("POST", "/api/providers/github/login"),
        ("POST", "/api/providers/github/pat"),
        ("POST", "/api/providers/azure-devops/disconnect"),
        ("POST", "/api/analyses/" + "a" * 32 + "/cancel"),
        ("POST", "/api/maintenance/vulnerability-db"),
    ],
)
async def test_writes_need_a_live_session(env: Env, method: str, path: str) -> None:
    content_type = "multipart/form-data; boundary=x" if path == "/api/uploads" else None
    headers = {**WRITE, **({"Content-Type": content_type} if content_type else {})}
    for cookie in (None, "A" * 43, "forged"):
        async with env.client(cookie) as c:
            body: dict[str, Any] = {"content": b"--x--"} if content_type else {"json": {}}
            resp = await c.request(method, path, headers=headers, **body)
        assert (resp.status_code, resp.json()) == (403, {"error": "session_required"})


@pytest.mark.anyio
async def test_session_creation_keeps_the_csrf_guards(env: Env) -> None:  # ST-WEB-02/03
    async with env.client() as c:
        no_header = {k: v for k, v in WRITE.items() if k != "X-DSP-Request"}
        assert (await c.post("/api/session", headers=no_header, json={})).status_code == 403
        foreign = {**WRITE, "Origin": "http://evil.example"}
        assert (await c.post("/api/session", headers=foreign, json={})).status_code == 403
        cross = {**WRITE, "Sec-Fetch-Site": "cross-site"}
        assert (await c.post("/api/session", headers=cross, json={})).status_code == 403
        assert len(env.sessions) == 0


@pytest.mark.anyio
async def test_auth_endpoints_are_rate_limited(env: Env) -> None:
    limited = create_app(settings(), Components(
        env.manager, OpenGate(), None, PeerIdentity(["frontend"], resolver=_frontend_only),  # type: ignore[arg-type]
        default_limiter(), run_background=False,
    ))  # fmt: skip
    transport = httpx.ASGITransport(app=limited, client=(FRONTEND_IP, 1))
    codes = []
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        for _ in range(14):
            c.cookies.clear()
            codes.append((await c.post("/api/session", headers=WRITE, json={})).status_code)
    assert codes[0] == 201 and 429 in codes


# --------------------------------------------------------------------------- OAuth (GitHub)
async def _login(c: httpx.AsyncClient, provider: str = "github") -> dict[str, str]:
    resp = await c.post(f"/api/providers/{provider}/login", headers=WRITE, json={})
    assert resp.status_code == 200, resp.text
    url = resp.json()["authorization_url"]
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


@pytest.mark.anyio
async def test_github_oauth_flow_rotates_the_session(  # ST-WEB-07
    env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with env.client() as c:
        old = await _session(c)
        query = await _login(c)
        assert query["code_challenge_method"] == "S256"
        callback = f"/api/providers/github/callback?code=synthetic-code&state={query['state']}"
        # A top-level navigation from github.com: cross-site, but a GET protected by state+PKCE.
        resp = await c.get(callback, headers={**READ, "Sec-Fetch-Site": "cross-site"})
        assert resp.status_code == 303
        assert resp.headers["location"] == "/#/sources?provider=github&result=connected"
        assert resp.headers["referrer-policy"] == "no-referrer"
        new = c.cookies["dsp_session"]
        assert new != old and env.sessions.get(old) is None
        status = (await c.get("/api/providers", headers=READ)).json()["providers"]["github"]
        assert status["connected"] and status["mode"] == "oauth"
        assert status["account"] == "octo-synthetic"
        # The verifier sent to the token endpoint matches the challenge of the login URL.
        import base64
        import hashlib

        verifier = env.github.form(0)["code_verifier"]
        digest = hashlib.sha256(verifier.encode()).digest()
        assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == query["code_challenge"]
        # Replaying the same callback: the state was single use.
        replay = await c.get(callback, headers=READ)
        assert replay.headers["location"].endswith("error=OAUTH_STATE_INVALID")
        assert "set-cookie" not in replay.headers
    logs = _app_logs(caplog)
    for value in ("synthetic-code", query["state"], "gh-synthetic-access-1", verifier, old, new):
        assert value not in logs


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tamper", "code"),
    [
        (lambda s: "code=synthetic-code", "OAUTH_CALLBACK_INVALID"),  # missing state
        (lambda s: f"state={s}", "OAUTH_CALLBACK_INVALID"),  # missing code
        (lambda s: f"code=synthetic-code&state={s}&redirect_uri=http://evil.example",
         "OAUTH_CALLBACK_INVALID"),  # extra parameter
        (lambda s: f"code=synthetic-code&state={s}&state={s}", "OAUTH_CALLBACK_INVALID"),
        (lambda s: "code=synthetic-code&state=forged-state-value", "OAUTH_STATE_INVALID"),
        (lambda s: f"code=wrong-code&state={s}", "OAUTH_EXCHANGE_FAILED"),  # wrong code/PKCE
        (lambda s: f"error=access_denied&state={s}", "OAUTH_DENIED"),
        (lambda s: f"error=<script>alert(1)</script>&state={s}", "OAUTH_DENIED"),
        (lambda s: f"error=x&state={s}&code=y", "OAUTH_CALLBACK_INVALID"),
        (lambda s: "&".join(f"p{i}=1" for i in range(12)), "OAUTH_CALLBACK_INVALID"),
        (lambda s: f"code={'c' * 9000}&state={s}", "OAUTH_CALLBACK_INVALID"),
    ],
)  # fmt: skip
async def test_callback_rejections_change_nothing(  # ST-WEB-06
    env: Env, tamper: Any, code: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with env.client() as c:
        sid = await _session(c)
        state = (await _login(c))["state"]
        resp = await c.get(f"/api/providers/github/callback?{tamper(state)}", headers=READ)
        assert resp.status_code == 303
        assert resp.headers["location"] == f"/#/sources?provider=github&error={code}"
        assert "set-cookie" not in resp.headers  # no session change
        session = env.sessions.get(sid)
        assert session is not None and session.tokens == {}
        # Whatever happened, the state cannot be used afterwards.
        late = await c.get(f"/api/providers/github/callback?code=synthetic-code&state={state}",
                           headers=READ)  # fmt: skip
        query = tamper(state)
        if f"state={state}" in query and len(query) <= 8192:  # a parseable state is consumed
            assert late.headers["location"].endswith("error=OAUTH_STATE_INVALID")
    assert "<script>" not in _app_logs(caplog) and state not in _app_logs(caplog)


@pytest.mark.anyio
async def test_callback_needs_the_session_that_started_it(env: Env) -> None:
    async with env.client() as c:
        await _session(c)
        state = (await _login(c))["state"]
    async with env.client() as other:
        await _session(other)
        foreign = await other.get(
            f"/api/providers/github/callback?code=synthetic-code&state={state}", headers=READ
        )
        assert foreign.headers["location"].endswith("error=OAUTH_STATE_INVALID")
    async with env.client() as anonymous:
        none = await anonymous.get(
            f"/api/providers/github/callback?code=synthetic-code&state={state}", headers=READ
        )
        assert none.headers["location"].endswith("error=OAUTH_STATE_INVALID")
        unknown = await anonymous.get("/api/providers/gitlab/callback?code=x&state=y", headers=READ)
        assert unknown.status_code == 404


@pytest.mark.anyio
async def test_expired_state_is_refused(env: Env) -> None:
    async with env.client() as c:
        await _session(c)
        state = (await _login(c))["state"]
        env.ticker.t += PENDING_SECONDS + 1
        resp = await c.get(f"/api/providers/github/callback?code=synthetic-code&state={state}",
                           headers=READ)  # fmt: skip
        assert resp.headers["location"].endswith("error=OAUTH_STATE_INVALID")


@pytest.mark.anyio
async def test_login_only_on_the_canonical_origin(env: Env) -> None:
    async with env.client() as c:
        sid = await _session(c)
    alias = {**WRITE, "Host": "localhost:3000", "Origin": "http://localhost:3000"}
    async with env.client(sid) as c:
        resp = await c.post("/api/providers/github/login", headers=alias, json={})
        assert (resp.status_code, resp.json()["error"]) == (400, "CANONICAL_ORIGIN_REQUIRED")
        unknown = await c.post("/api/providers/gitlab/login", headers=WRITE, json={})
        assert unknown.status_code == 404


@pytest.mark.anyio
async def test_unconfigured_providers(env: Env) -> None:
    app = create_app(settings(), Components(
        env.manager, OpenGate(), None, PeerIdentity(["frontend"], resolver=_frontend_only),  # type: ignore[arg-type]
        RateLimiter(), run_background=False,
    ))  # fmt: skip
    transport = httpx.ASGITransport(app=app, client=(FRONTEND_IP, 1))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:3000") as c:
        await _session(c)
        status = (await c.get("/api/providers", headers=READ)).json()["providers"]
        assert not status["github"]["configured"] and not status["azure-devops"]["configured"]
        for provider in ("github", "azure-devops"):
            resp = await c.post(f"/api/providers/{provider}/login", headers=WRITE, json={})
            assert (resp.status_code, resp.json()["error"]) == (400, "PROVIDER_NOT_CONFIGURED")


@pytest.mark.anyio
async def test_entra_flow_over_http(env: Env) -> None:
    async with env.client() as c:
        old = await _session(c)
        resp = await c.post("/api/providers/azure-devops/login", headers=WRITE, json={})
        assert resp.json()["authorization_url"].startswith("https://login.microsoftonline.com/")
        state = "fake-msal-state-0123456789"
        done = await c.get(
            f"/api/providers/azure-devops/callback?code=entra-code&state={state}"
            "&session_state=s1&client_info=e30", headers=READ,
        )  # fmt: skip
        assert done.headers["location"] == "/#/sources?provider=azure-devops&result=connected"
        assert c.cookies["dsp_session"] != old
        orgs = await c.get("/api/providers/azure-devops/organizations", headers=READ)
        assert orgs.json() == {"organizations": ["contoso-synthetic"]}


# --------------------------------------------------------------------------- PAT, disconnect
@pytest.mark.anyio
async def test_pat_connect_and_disconnect(  # ST-SEC-03
    env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with env.client() as c:
        sid = await _session(c)
        stored = await c.post(
            "/api/providers/github/pat", headers=WRITE, json={"token": CANARY_PAT}
        )
        assert stored.status_code == 204 and CANARY_PAT not in stored.text
        status = (await c.get("/api/providers", headers=READ)).json()
        assert status["providers"]["github"]["mode"] == "pat"
        assert CANARY_PAT not in str(status)
        assert env.github.calls[-1][2]["authorization"] == f"Bearer {CANARY_PAT}"
        extra = await c.post("/api/providers/github/pat", headers=WRITE,
                             json={"token": CANARY_PAT, "scope": "repo"})  # fmt: skip
        assert extra.status_code == 422 and CANARY_PAT not in extra.text
        ado_pat = {"token": CANARY_PAT, "organization": "contoso-synthetic"}
        ado = await c.post("/api/providers/azure-devops/pat", headers=WRITE, json=ado_pat)
        assert ado.status_code == 204
        bad_org = await c.post("/api/providers/azure-devops/pat", headers=WRITE,
                               json={"token": CANARY_PAT, "organization": "../x"})  # fmt: skip
        assert bad_org.status_code == 422
        env.github.routes[("GET", "https://api.github.com/user")] = (401, {"message": "Bad"})
        rejected = await c.post("/api/providers/github/pat", headers=WRITE, json={"token": "x-y"})
        assert (rejected.status_code, rejected.json()["error"]) == (401, "PROVIDER_AUTH_FAILED")
        session = env.sessions.get(sid)
        assert session is not None and session.tokens["github"].access_token == CANARY_PAT
        for provider in ("github", "azure-devops"):
            gone = await c.post(f"/api/providers/{provider}/disconnect", headers=WRITE, json={})
            assert gone.json() == {"disconnected": True}
        assert session.tokens == {}
        again = await c.post("/api/providers/github/disconnect", headers=WRITE, json={})
        assert again.json() == {"disconnected": False}
        listing = await c.get("/api/providers/github/repositories", headers=READ)
        assert (listing.status_code, listing.json()["error"]) == (401, "PROVIDER_NOT_CONNECTED")
    assert CANARY_PAT not in _app_logs(caplog)


# --------------------------------------------------------------------------- listings
@pytest.mark.anyio
async def test_listings(env: Env) -> None:  # ST-INJ-03
    async with env.client() as c:
        sid = await _session(c)
        async with env.client() as anonymous:
            nobody = await anonymous.get("/api/providers/github/repositories", headers=READ)
            assert nobody.status_code == 401
        await c.post("/api/providers/github/pat", headers=WRITE, json={"token": CANARY_PAT})
        repos = (await c.get("/api/providers/github/repositories", headers=READ)).json()
        assert [r["repo"] for r in repos["repositories"]] == ["pat-repo"] and repos["skipped"] == 0
        branches = await c.get("/api/providers/github/repositories/octo-synthetic/app/branches",
                               headers=READ)  # fmt: skip
        assert branches.json() == {"branches": ["main", "feature/x"], "skipped": 4}
        hostile = await c.get("/api/providers/github/repositories/-x/app/branches", headers=READ)
        assert (hostile.status_code, hostile.json()["error"]) == (400, "INVALID_REPOSITORY")
        await c.post("/api/providers/azure-devops/pat", headers=WRITE,
                     json={"token": CANARY_PAT, "organization": "contoso-synthetic"})  # fmt: skip
        org = "/api/providers/azure-devops/organizations/contoso-synthetic"
        repos = await c.get(f"{org}/repositories", headers=READ)
        assert repos.json()["skipped"] == 1
        refs = await c.get(
            "/api/providers/azure-devops/organizations/contoso-synthetic/projects/Platform%20Team"
            "/repositories/Web%20App/branches", headers=READ,
        )  # fmt: skip
        assert refs.json() == {"branches": ["main", "release/1.0"], "skipped": 2}
        bad = await c.get("/api/providers/azure-devops/organizations/bad%20org/repositories",
                          headers=READ)  # fmt: skip
        assert bad.status_code == 400
        assert env.sessions.get(sid) is not None
        local = await c.get("/api/sources/local", headers=READ)
        assert local.json() == {"aliases": ["fixture"]}
        env.scanner.unavailable = True
        assert (await c.get("/api/sources/local", headers=READ)).status_code == 502
        env.scanner.unavailable = False


# --------------------------------------------------------------------------- analyses
@pytest.mark.anyio
async def test_provider_source_reaches_the_scanner_as_git_with_the_session_token(  # ST-SEC-01
    env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with env.client() as c:
        await _session(c)
        await c.post("/api/providers/github/pat", headers=WRITE, json={"token": CANARY_PAT})
        body = {"source": {"kind": "github", "owner": "octo-synthetic", "repo": "app",
                           "ref": "main", "history": True}}  # fmt: skip
        created = await c.post("/api/analyses", headers=WRITE, json=body)
        assert created.status_code == 202, created.text
        analysis_id = created.json()["id"]
        assert await _finished(env.manager, analysis_id) is AnalysisState.COMPLETED
        job = env.scanner.job_requests[-1]
        assert job.job_id == analysis_id
        assert job.source.kind == "git" and job.source.history and job.source.ref == "main"
        assert job.source.url == "https://github.com/octo-synthetic/app.git"
        assert job.source.credential is not None
        assert (job.source.credential.username, job.source.credential.secret) == (
            "x-access-token", CANARY_PAT,
        )  # fmt: skip
        assert job.egress is not None and job.egress.target_host == "github.com"
        assert not job.egress.linger
        analysis = env.manager.analyses[analysis_id]
        assert analysis.request.source.kind == "github" and analysis.job_source is None
        assert any("egress window opened for github.com" in t for t in analysis.timeline)
        assert env.gateway.quiescent()
        view = await c.get(f"/api/analyses/{analysis_id}", headers=READ)
        listing = await c.get("/api/analyses", headers=READ)
        results = await c.get(f"/api/analyses/{analysis_id}/results", headers=READ)
        for text in (created.text, view.text, listing.text, results.text, _app_logs(caplog),
                     repr(analysis), str(analysis.timeline)):  # fmt: skip
            assert CANARY_PAT not in text


@pytest.mark.anyio
async def test_git_url_credential_is_not_kept_in_the_analysis(env: Env) -> None:  # ST-SEC-01
    async with env.client() as c:
        await _session(c)
        body = {"source": {"kind": "git", "url": "https://github.com/octocat/Hello-World.git",
                           "credential": {"secret": CANARY_URL_SECRET}}}  # fmt: skip
        created = await c.post("/api/analyses", headers=WRITE, json=body)
        assert created.status_code == 202, created.text
        analysis = env.manager.analyses[created.json()["id"]]
        assert analysis.request.source.credential is None
        await _finished(env.manager, analysis.id)
        job = env.scanner.job_requests[-1]
        assert (
            job.source.credential is not None and job.source.credential.secret == CANARY_URL_SECRET
        )
        assert CANARY_URL_SECRET not in created.text


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("source", "status", "code"),
    [
        ({"kind": "git", "url": "https://gitlab.com/o/r.git"}, 400, "EGRESS_HOST_NOT_ALLOWED"),
        ({"kind": "git", "url": "http://github.com/o/r.git"}, 400, "GIT_URL_INVALID"),
        ({"kind": "git", "url": "https://u:p@github.com/o/r.git"}, 400, "GIT_URL_INVALID"),
        ({"kind": "git", "url": "https://169.254.169.254/x/y"}, 400, "GIT_URL_INVALID"),
        ({"kind": "git", "url": "https://github.com/o/r.git", "ref": "--upload-pack=x"}, 400,
         "GIT_REF_INVALID"),
        ({"kind": "github", "owner": "octo-synthetic", "repo": "app"}, 401,
         "PROVIDER_NOT_CONNECTED"),
        ({"kind": "azure-devops", "organization": "contoso-synthetic", "project": "P",
          "repository": "R"}, 401, "PROVIDER_NOT_CONNECTED"),
        ({"kind": "upload", "upload_id": "f" * 32}, 400, "UPLOAD_NOT_FOUND"),
    ],
)  # fmt: skip
async def test_source_refusals(env: Env, source: dict[str, Any], status: int, code: str) -> None:
    async with env.client() as c:
        await _session(c)
        resp = await c.post("/api/analyses", headers=WRITE, json={"source": source})
        assert (resp.status_code, resp.json().get("error")) == (status, code)
    assert env.manager.analyses == {} and env.gateway.window is None


@pytest.mark.anyio
async def test_egress_probe_cannot_ride_a_git_source(env: Env) -> None:
    async with env.client() as c:
        await _session(c)
        body = {"source": {"kind": "git", "url": "https://github.com/o/r.git"},
                "egress_probe_host": "dev.azure.com"}  # fmt: skip
        resp = await c.post("/api/analyses", headers=WRITE, json=body)
        assert resp.json()["error"] == "EGRESS_PROBE_NOT_ALLOWED"


def _multipart(payload: bytes) -> bytes:
    return (
        b'--XyZ\r\nContent-Disposition: form-data; name="file"; filename="a.zip"\r\n'
        b"Content-Type: application/zip\r\n\r\n" + payload + b"\r\n--XyZ--\r\n"
    )


@pytest.mark.anyio
async def test_uploads_belong_to_their_session(env: Env) -> None:
    headers = {**WRITE, "Content-Type": "multipart/form-data; boundary=XyZ"}
    async with env.client() as owner, env.client() as other:
        await _session(owner)
        await _session(other)
        upload_id = (await owner.post("/api/uploads", headers=headers,
                                      content=_multipart(b"zip"))).json()["upload_id"]  # fmt: skip
        body = {"source": {"kind": "upload", "upload_id": upload_id}}
        stolen = await other.post("/api/analyses", headers=WRITE, json=body)
        assert (stolen.status_code, stolen.json()["error"]) == (400, "UPLOAD_NOT_FOUND")
        assert (await owner.post("/api/analyses", headers=WRITE, json=body)).status_code == 202
        await _finished(env.manager, next(iter(env.manager.analyses)))
        for _ in range(MAX_UPLOADS):
            ok = await other.post("/api/uploads", headers=headers, content=_multipart(b"z"))
            assert ok.status_code == 201
        full = await other.post("/api/uploads", headers=headers, content=_multipart(b"z"))
        assert (full.status_code, full.json()["error"]) == (429, "TOO_MANY_UPLOADS")
