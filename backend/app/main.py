"""FastAPI application: API, analysis lifecycle, SonarQube gate and egress gateway.

Middleware order (outermost first): peer guard (network identity, ADR-027) -> ADR-024 request
guards and session lookup -> routes. One Uvicorn worker (ADR-002): all state, sessions and
provider tokens included, lives in this process's memory.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

from fastapi import FastAPI

from app.analyses.manager import AnalysisManager
from app.api.providers import build_provider_router
from app.api.reports import build_report_router
from app.api.routes import build_router, install_error_handlers
from app.core.clock import Clock, SystemClock
from app.core.config import Settings, load_settings, read_optional_secret, read_secret
from app.core.guards import RequestGuardMiddleware
from app.core.logging import configure_logging, register_secret
from app.core.peers import PeerGuardMiddleware
from app.core.ratelimit import RateLimiter
from app.egress.gateway import EgressGateway
from app.internal.http import InternalHttpClient
from app.internal.scanner import ScannerClient
from app.providers.azure_devops import AzureDevOpsProvider
from app.providers.github import GitHubProvider
from app.providers.service import ProviderService
from app.reporting.service import ReportService
from app.sessions.store import SessionStore
from app.sonar.bootstrap import SonarClient
from app.sonar.gate import SonarGate
from dsp_common.netid import PeerIdentity

log = logging.getLogger("dsp.backend")


@dataclass(slots=True)
class Components:
    manager: AnalysisManager
    gate: SonarGate | None
    gateway: EgressGateway | None
    frontend: PeerIdentity
    limiter: RateLimiter
    run_background: bool = True
    sessions: SessionStore = field(default_factory=SessionStore)
    providers: ProviderService | None = None


def default_limiter() -> RateLimiter:
    limiter = RateLimiter()
    limiter.configure("analyses", per_minute=10, burst=5)
    limiter.configure("uploads", per_minute=10, burst=5)
    limiter.configure("actions", per_minute=60, burst=20)
    limiter.configure("maintenance", per_minute=2, burst=2)
    limiter.configure("auth", per_minute=20, burst=10)
    limiter.configure("listings", per_minute=60, burst=20)
    limiter.configure("exports", per_minute=20, burst=10)
    return limiter


def build_providers(
    settings: Settings,
    sessions: SessionStore,
    github_secret: str | None = None,
    entra_secret: str | None = None,
) -> ProviderService:
    """The provider service; a provider without its client ID and secret is "not configured"."""
    github = GitHubProvider(
        settings.github_client_id, github_secret, settings.oauth_redirect_uri("github")
    )
    azure = AzureDevOpsProvider(
        settings.entra_client_id,
        entra_secret,
        settings.oauth_redirect_uri("azure-devops"),
        tenant=settings.entra_tenant,
    )
    return ProviderService(sessions, github, azure, settings.egress_git_hosts)


def build_components(settings: Settings, clock: Clock | None = None) -> Components:
    clock = clock or SystemClock()
    worker_secret = read_secret("worker_secret")
    register_secret(worker_secret)
    admin_password = read_secret("sonarqube_admin_password")
    register_secret(admin_password)
    scanner = ScannerClient(
        InternalHttpClient(settings.scanner_host, settings.scanner_port), worker_secret
    )
    holder: list[AnalysisManager] = []
    gateway = EgressGateway(
        PeerIdentity([settings.scanner_host]),
        state_blocks_egress=lambda: bool(holder) and holder[0].blocks_egress(),
    )
    gate = SonarGate(
        SonarClient(settings.sonar_url),
        admin_password,
        reverify_seconds=settings.sonar_reverify_seconds,
        keep=lambda: holder[0].live_ids() if holder else set(),
    )
    manager = AnalysisManager(settings, scanner, gateway, clock, gate)
    holder.append(manager)
    github_secret = read_optional_secret("github_client_secret")
    entra_secret = read_optional_secret("entra_client_secret")
    for value in (github_secret, entra_secret):
        if value:
            register_secret(value)
    sessions = SessionStore()
    return Components(
        manager=manager,
        gate=gate,
        gateway=gateway,
        frontend=PeerIdentity(["frontend"]),
        limiter=default_limiter(),
        sessions=sessions,
        providers=build_providers(settings, sessions, github_secret, entra_secret),
    )


def create_app(settings: Settings, components: Components) -> FastAPI:
    development = settings.environment == "development"
    providers = components.providers or build_providers(settings, components.sessions)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        if components.run_background:
            if components.gateway is not None:
                await components.gateway.start(port=settings.gateway_port)
            if components.gate is not None:
                tasks.append(asyncio.create_task(components.gate.loop()))
            tasks.append(asyncio.create_task(components.manager.reconcile()))
            tasks.append(asyncio.create_task(components.manager.maintenance_loop()))
            tasks.append(asyncio.create_task(_sweep_sessions(components.sessions)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            for task in tasks:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            await components.manager.shutdown()
            if components.gateway is not None and components.run_background:
                await components.gateway.stop()

    app = FastAPI(
        title="DevSecOps Platform API",
        version="0.2.0",
        # OpenAPI UI disabled outside development (SECURITY section 6).
        docs_url="/api/docs" if development else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if development else None,
        lifespan=lifespan,
    )
    install_error_handlers(app)
    app.include_router(
        build_router(
            settings,
            components.manager,
            components.gate,
            components.gateway,
            components.limiter,
            providers,
        )
    )
    app.include_router(
        build_report_router(
            ReportService(components.manager, components.manager.clock), components.limiter
        )
    )
    app.include_router(
        build_provider_router(
            settings,
            providers,
            components.sessions,
            components.manager.scanner,
            components.limiter,
        )
    )
    app.add_middleware(
        RequestGuardMiddleware,
        allowed_hosts=settings.allowed_hosts,
        allowed_origins=settings.allowed_origins,
        sessions=components.sessions,
    )
    app.add_middleware(PeerGuardMiddleware, frontend=components.frontend)
    return app


async def _sweep_sessions(sessions: SessionStore, interval: float = 60.0) -> None:
    """Drop expired sessions (and their tokens) even when nobody presents their cookie."""
    while True:
        await asyncio.sleep(interval)
        dropped = sessions.sweep()
        if dropped:
            log.info("%d expired session(s) dropped", dropped)


def build() -> FastAPI:
    """Uvicorn factory entry point (``--factory app.main:build``)."""
    configure_logging()
    settings = load_settings()
    application = create_app(settings, build_components(settings))
    log.info(
        "backend started (public port %d, test mode %s)", settings.public_port, settings.test_mode
    )
    return application
