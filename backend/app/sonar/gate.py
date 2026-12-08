"""SonarQube gate: the SonarQube origin opens only after a verified bootstrap and a clean state.

Correction 1.1 (Phase 01 gate). Startup security does not depend on ``make up``: nginx asks
``/internal/sonar-gate`` (``auth_request``) on every request to the SonarQube origin and answers
503 while the gate is closed. The gate is **closed by default** and opens only after a bootstrap
pass on the running instance succeeded (default password replaced and rejected, anonymous write
refused, telemetry off...). The monitor keeps it honest:

* every ``poll_seconds`` it reads ``api/system/status`` (status and server id);
* not ``UP`` -> closed;
* first ``UP``, a new server id (SonarQube or its database was recreated) or the periodic
  re-verification -> a full bootstrap pass; failure -> closed (retried with backoff);
* no successful poll for ``3 * poll_seconds`` (backend stalled, SonarQube unreachable) -> closed.

Cleanup reliability (Phase 02 review, 3.1). The gate also owns the SonarQube side of discard and
expiry, in memory only (ADR-002):

* every cleanup request is registered in ``pending`` **before** it is attempted; it leaves the
  registry only once the token and project are confirmed absent by a search;
* failed attempts are retried with backoff (``CLEANUP_BACKOFF``); after
  ``CLEANUP_FAILED_AFTER`` attempts the cleanup is reported as failed (still retried);
* while anything is pending the gate is **closed**: a discarded or expired project that still
  exists can never be browsed;
* each time the instance is (re)verified, before opening, a sweep deletes every ``dsp-*``
  artefact that does not belong to a live analysis (``keep``), then the registry is retried.
  This reconciles after SonarQube restarts or unavailability and after a backend restart (an
  empty registry and no live analysis: everything is swept).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Final, Literal

from app.core.logging import forget_secret, register_secret
from app.sonar import admin, analysis
from app.sonar.bootstrap import BootstrapError, SonarClient, bootstrap_once

log = logging.getLogger("dsp.sonar.gate")

GateState = Literal["unavailable", "bootstrapping", "ready", "failed"]
FAILURE_BACKOFF: Final = (5.0, 10.0, 30.0, 60.0)
CLEANUP_BACKOFF: Final = (2.0, 5.0, 10.0, 30.0, 60.0)
CLEANUP_FAILED_AFTER: Final = 8


@dataclass(slots=True)
class PendingCleanup:
    analysis_id: str
    since: float
    attempts: int = 0
    next_at: float = float("-inf")
    failed: bool = False
    busy: bool = False


class SonarGate:
    def __init__(
        self,
        client: SonarClient,
        admin_password: str,
        reverify_seconds: float = 300.0,
        poll_seconds: float = 5.0,
        monotonic: Callable[[], float] = time.monotonic,
        keep: Callable[[], Collection[str]] = lambda: (),
    ) -> None:
        self.client = client
        self._password = admin_password
        self.reverify_seconds = reverify_seconds
        self.poll_seconds = poll_seconds
        self.monotonic = monotonic
        # Analysis ids whose SonarQube artefacts must survive a sweep (live analyses).
        self.keep = keep
        self.state: GateState = "unavailable"
        self.server_id: str | None = None
        self.verified_at = float("-inf")
        self.last_poll_ok = float("-inf")
        self.failures = 0
        self.retry_at = float("-inf")
        self.attempt_id: str | None = None
        self.last_report: dict[str, object] | None = None
        self.pending: dict[str, PendingCleanup] = {}

    # ------------------------------------------------------------------ state
    def verified(self) -> bool:
        """The running instance passed the bootstrap checks and was polled recently."""
        fresh = self.monotonic() - self.last_poll_ok <= 3 * self.poll_seconds
        return self.state == "ready" and fresh

    def is_open(self) -> bool:
        """Verified, and no discarded or expired project is still waiting for deletion."""
        return self.verified() and not self.pending

    def is_pending(self, analysis_id: str) -> bool:
        return analysis_id in self.pending

    def has_failed(self, analysis_id: str) -> bool:
        record = self.pending.get(analysis_id)
        return record is not None and record.failed

    def snapshot(self) -> dict[str, object]:
        return {
            "state": self.state,
            "open": self.is_open(),
            "failures": self.failures,
            "cleanup_pending": len(self.pending),
            "cleanup_failed": sum(1 for r in self.pending.values() if r.failed),
        }

    def _status(self) -> tuple[str, str | None]:
        resp = self.client.request("GET", "api/system/status")
        if resp.status != 200:
            return "HTTP_" + str(resp.status), None
        body = resp.json() or {}
        return str(body.get("status")), (str(body["id"]) if body.get("id") else None)

    # ------------------------------------------------------------------ monitor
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
        needs_pass = self.state != "ready" or changed or due
        if self.state == "failed" and now < self.retry_at and server_id == self.attempt_id:
            needs_pass = False
        if needs_pass:
            if self.state != "ready" or changed:
                # A first pass, or a new instance: closed until verified. A periodic re-check of
                # an already verified instance keeps it open unless the check fails.
                self.state = "bootstrapping"
            await self._bootstrap(server_id)
        if self.verified() and self.pending:
            await self._retry_pending(force=False)

    async def _bootstrap(self, server_id: str | None) -> None:
        self.attempt_id = server_id
        first = self.state != "ready"
        try:
            report = await asyncio.to_thread(bootstrap_once, self.client, self._password)
        except (BootstrapError, OSError, ValueError) as exc:
            report = {"passed": False, "error": str(exc)[:300]}
        if report.get("passed") is True and first:
            # Reconcile before opening: nothing that is not a live analysis may stay visible.
            try:
                await asyncio.to_thread(admin.sweep, self.client, self._password, set(self.keep()))
            except (BootstrapError, OSError, ValueError) as exc:
                report = {"passed": False, "error": f"sweep: {str(exc)[:280]}"}
        self.last_report = report
        if report.get("passed") is True:
            self.state = "ready"
            self.server_id = server_id
            self.verified_at = self.monotonic()
            self.failures = 0
            if first:
                log.info("sonarqube verified and reconciled (%s)", report.get("admin_password"))
                await self._retry_pending(force=True)
            return
        self.state = "failed"
        self.failures += 1
        backoff = FAILURE_BACKOFF[min(self.failures - 1, len(FAILURE_BACKOFF) - 1)]
        self.retry_at = self.monotonic() + backoff
        log.error(
            "sonarqube verification failed (attempt %d): gate closed: %s",
            self.failures, json.dumps(report, sort_keys=True, default=str)[:1000],
        )  # fmt: skip

    # ------------------------------------------------------------------ cleanup
    async def cleanup_analysis(self, analysis_id: str) -> bool:
        """Remove an analysis' SonarQube artefacts. True only when confirmed absent.

        The request is registered first (closing the gate) and kept until confirmed, so a
        failure is retried in the background instead of being left to a future sweep.
        """
        record = self.pending.get(analysis_id)
        if record is None:
            record = PendingCleanup(analysis_id, since=self.monotonic())
            self.pending[analysis_id] = record
        return await self._attempt(record)

    async def _attempt(self, record: PendingCleanup) -> bool:
        if record.busy:
            return False
        if not self.verified():
            # SonarQube is down or unverified: nothing can be browsed (gate closed) and the
            # reconciliation at the next verification deletes the artefacts.
            return False
        record.busy = True
        try:
            await asyncio.to_thread(
                admin.cleanup_analysis, self.client, self._password, record.analysis_id
            )
        except (BootstrapError, OSError, ValueError) as exc:
            record.attempts += 1
            delay = CLEANUP_BACKOFF[min(record.attempts - 1, len(CLEANUP_BACKOFF) - 1)]
            record.next_at = self.monotonic() + delay
            if record.attempts >= CLEANUP_FAILED_AFTER and not record.failed:
                record.failed = True
                log.error(
                    "sonarqube cleanup of %s FAILED after %d attempts (%s); still retried, "
                    "gate kept closed", record.analysis_id, record.attempts, type(exc).__name__,
                )  # fmt: skip
            else:
                log.warning(
                    "sonarqube cleanup of %s not confirmed (attempt %d: %s); retry in %.0fs",
                    record.analysis_id, record.attempts, str(exc)[:200], delay,
                )  # fmt: skip
            return False
        finally:
            record.busy = False
        self.pending.pop(record.analysis_id, None)
        log.info("sonarqube artefacts of %s confirmed removed", record.analysis_id)
        return True

    async def _retry_pending(self, force: bool) -> None:
        now = self.monotonic()
        for record in list(self.pending.values()):
            if force or now >= record.next_at:
                await self._attempt(record)

    async def create_probe(self, analysis_id: str) -> None:
        """Test mode only: create the ``dsp-<id>`` project and token Phase 03 will create."""
        if not self.verified():
            raise BootstrapError("sonarqube not verified")
        await asyncio.to_thread(
            admin.create_probe_project, self.client, self._password, analysis_id
        )

    # ------------------------------------------------------------------ analyses (Phase 03)
    async def prepare_analysis(self, analysis_id: str) -> str:
        """Create ``dsp-<id>`` and its project analysis token; return the token value.

        The token is registered for log redaction and goes only to the scanner (ScanRequest).
        """
        if not self.verified():
            raise BootstrapError("sonarqube not verified")
        token = await asyncio.to_thread(
            analysis.create_project, self.client, self._password, analysis_id
        )
        register_secret(token)
        return token

    async def revoke_analysis_token(self, analysis_id: str, token: str | None) -> bool:
        """Revoke the analysis token as soon as the scan ended (the project stays browsable)."""
        try:
            done = await asyncio.to_thread(
                admin.revoke_token, self.client, self._password, admin.key_for(analysis_id)
            )
        except (BootstrapError, OSError, ValueError):
            done = False  # the purge revokes again and confirms
        if token is not None:
            forget_secret(token)
        return done

    async def task_status(self, task_id: str) -> str:
        try:
            return await asyncio.to_thread(
                analysis.task_status, self.client, self._password, task_id
            )
        except (OSError, ValueError):
            return "UNREACHABLE"

    async def cancel_task(self, task_id: str) -> bool:
        try:
            return await asyncio.to_thread(
                analysis.cancel_task, self.client, self._password, task_id
            )
        except (BootstrapError, OSError, ValueError):
            return False

    async def collect(
        self, analysis_id: str, limit: int
    ) -> tuple[list[dict[str, object]], list[dict[str, object]], dict[str, object], bool]:
        """Issues, hotspots and summary of ``dsp-<id>``; raises when SonarQube fails."""
        key = admin.key_for(analysis_id)

        def run() -> tuple[
            list[dict[str, object]], list[dict[str, object]], dict[str, object], bool
        ]:
            issues, cut_issues = analysis.fetch_issues(self.client, self._password, key, limit)
            hotspots, cut_hotspots = analysis.fetch_hotspots(
                self.client, self._password, key, max(limit - len(issues), 0) or 1
            )
            summary = analysis.summary(self.client, self._password, key)
            return issues, hotspots, summary, cut_issues or cut_hotspots

        return await asyncio.to_thread(run)

    async def loop(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("sonarqube gate tick failed")
                self.state = "failed"
            await asyncio.sleep(self.poll_seconds)
