"""SonarQube gate: the published ``/sonarqube/`` path opens only after a verified bootstrap.

Correction 1.1 (Phase 01 gate). Startup security does not depend on ``make up``: nginx asks
``/internal/sonar-gate`` (``auth_request``) on every ``/sonarqube/`` request and answers 503 while
the gate is closed. The gate is **closed by default** and opens only after a bootstrap pass on the
running instance succeeded (default password replaced and rejected, anonymous write refused,
telemetry off...). The monitor keeps it honest:

* every ``poll_seconds`` it reads ``api/system/status`` (status and server id);
* not ``UP`` -> closed;
* first ``UP``, a new server id (SonarQube or its database was recreated) or the periodic
  re-verification -> a full bootstrap pass; failure -> closed (retried with backoff);
* no successful poll for ``3 * poll_seconds`` (backend stalled, SonarQube unreachable) -> closed.

This covers ``docker compose up`` without ``make``, container and Docker restarts, an interrupted
bootstrap and a failed initial configuration: in every case the gate is closed until a fresh pass
succeeds. nginx also strips credentials and blocks login endpoints, so even an open gate never
lets a browser authenticate (defence in depth).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable
from typing import Final, Literal

from app.sonar import admin
from app.sonar.bootstrap import BootstrapError, SonarClient, bootstrap_once

log = logging.getLogger("dsp.sonar.gate")

GateState = Literal["unavailable", "bootstrapping", "ready", "failed"]
FAILURE_BACKOFF: Final = (5.0, 10.0, 30.0, 60.0)


class SonarGate:
    def __init__(
        self,
        client: SonarClient,
        admin_password: str,
        reverify_seconds: float = 300.0,
        poll_seconds: float = 5.0,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client = client
        self._password = admin_password
        self.reverify_seconds = reverify_seconds
        self.poll_seconds = poll_seconds
        self.monotonic = monotonic
        self.state: GateState = "unavailable"
        self.server_id: str | None = None
        self.verified_at = float("-inf")
        self.last_poll_ok = float("-inf")
        self.failures = 0
        self.retry_at = float("-inf")
        self.attempt_id: str | None = None
        self.last_report: dict[str, object] | None = None
        self.swept = False

    def is_open(self) -> bool:
        fresh = self.monotonic() - self.last_poll_ok <= 3 * self.poll_seconds
        return self.state == "ready" and fresh

    def snapshot(self) -> dict[str, object]:
        return {"state": self.state, "open": self.is_open(), "failures": self.failures}

    def _status(self) -> tuple[str, str | None]:
        resp = self.client.request("GET", "api/system/status")
        if resp.status != 200:
            return "HTTP_" + str(resp.status), None
        body = resp.json() or {}
        return str(body.get("status")), (str(body["id"]) if body.get("id") else None)

    async def tick(self) -> None:
        try:
            status, server_id = await asyncio.to_thread(self._status)
        except (OSError, ValueError):
            status, server_id = "UNREACHABLE", None
        now = self.monotonic()
        if status != "UP":
            if self.state != "unavailable":
                log.warning("sonarqube is %s: gate closed", status)
            self.state = "unavailable"
            self.server_id = None
            return
        self.last_poll_ok = now
        changed = server_id != self.server_id
        due = now - self.verified_at >= self.reverify_seconds
        if self.state == "ready" and not changed and not due:
            return
        if self.state == "failed" and now < self.retry_at and server_id == self.attempt_id:
            return
        if self.state != "ready" or changed:
            # A first pass, or a new instance: closed until verified. A periodic re-check of an
            # already verified instance keeps it open unless the check fails.
            self.state = "bootstrapping"
        await self._bootstrap(server_id)

    async def _bootstrap(self, server_id: str | None) -> None:
        self.attempt_id = server_id
        try:
            report = await asyncio.to_thread(bootstrap_once, self.client, self._password)
        except (BootstrapError, OSError, ValueError) as exc:
            report = {"passed": False, "error": str(exc)[:300]}
        self.last_report = report
        if report.get("passed") is True:
            first = self.state != "ready"
            self.state = "ready"
            self.server_id = server_id
            self.verified_at = self.monotonic()
            self.failures = 0
            if first:
                log.info("sonarqube verified: gate open (%s)", report.get("admin_password"))
                await self._sweep()
            return
        self.state = "failed"
        self.failures += 1
        backoff = FAILURE_BACKOFF[min(self.failures - 1, len(FAILURE_BACKOFF) - 1)]
        self.retry_at = self.monotonic() + backoff
        log.error(
            "sonarqube verification failed (attempt %d): gate closed: %s",
            self.failures, json.dumps(report, sort_keys=True, default=str)[:1000],
        )  # fmt: skip

    async def _sweep(self) -> None:
        try:
            await asyncio.to_thread(admin.sweep, self.client, self._password)
            self.swept = True
        except (BootstrapError, OSError, ValueError) as exc:
            log.warning("sonarqube sweep failed: %s", exc)

    async def cleanup_analysis(self, analysis_id: str) -> None:
        if not self.is_open():
            raise BootstrapError("sonarqube not verified; cleanup left to the sweep")
        await asyncio.to_thread(admin.cleanup_analysis, self.client, self._password, analysis_id)

    async def loop(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("sonarqube gate tick failed")
                self.state = "failed"
            await asyncio.sleep(self.poll_seconds)
