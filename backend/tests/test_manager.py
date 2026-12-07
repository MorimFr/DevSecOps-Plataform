"""Analysis lifecycle with a scripted scanner: FT-CLS (end to end), FT-CAN-01, FT-RET-01,
ST-DATA-02 (backend side), ST-NET-09/10 (orchestration), single slot, restart detection."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest

from app.analyses.manager import AnalysisManager, ApiError
from app.egress.gateway import EgressGateway
from dsp_common.contracts import (
    AnalysisState,
    CreateAnalysisRequest,
    JobPhase,
    SourceSpec,
    SyntheticFile,
    ToolSelection,
    ToolStatus,
)
from dsp_common.netid import PeerIdentity
from tests.conftest import FakeClock, FakeScanner, settings

S = ToolStatus


def request(**kwargs: Any) -> CreateAnalysisRequest:
    base: dict[str, Any] = {
        "source": SourceSpec(kind="synthetic", files=[SyntheticFile(path="a.py", content="x")])
    }
    base.update(kwargs)
    return CreateAnalysisRequest(**base)


async def make(
    scanner: FakeScanner,
    clock: FakeClock,
    gateway: EgressGateway | None = None,
    cleanup: Any = None,
    **overrides: Any,
) -> AnalysisManager:
    manager = AnalysisManager(settings(**overrides), scanner, gateway, clock, cleanup)  # type: ignore[arg-type]
    await manager.reconcile()
    return manager


async def finished(manager: AnalysisManager, analysis_id: str, limit: float = 10) -> AnalysisState:
    async with asyncio.timeout(limit):
        while manager.analyses[analysis_id].state not in (
            AnalysisState.COMPLETED, AnalysisState.PARTIAL, AnalysisState.FAILED,
            AnalysisState.CANCELLED,
        ):  # fmt: skip
            await asyncio.sleep(0.01)
    return manager.analyses[analysis_id].state


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        ({}, AnalysisState.COMPLETED),
        ({"fake-alpha": S.LIMITED}, AnalysisState.PARTIAL),
        ({"fake-alpha": S.FAILED}, AnalysisState.PARTIAL),
        ({"fake-alpha": S.TIMED_OUT, "fake-beta": S.FAILED}, AnalysisState.FAILED),
        ({"fake-alpha": S.NOT_APPLICABLE, "fake-beta": S.NOT_APPLICABLE}, AnalysisState.FAILED),
    ],
)
async def test_lifecycle_and_classification(
    scanner: FakeScanner, clock: FakeClock, outcome: dict[str, ToolStatus], expected: AnalysisState
) -> None:
    scanner.outcome = outcome
    manager = await make(scanner, clock)
    a = await manager.create(request())
    assert a.state is AnalysisState.QUEUED
    assert await finished(manager, a.id) is expected
    states = [entry.split(" ", 1)[1] for entry in a.timeline]
    assert states[:4] == ["QUEUED", "ACQUIRING", "SCANNING", "FINALIZING"]
    assert a.terminal_at == clock.now()
    assert a.retention_expires_at == clock.now() + 3600
    assert scanner.purged == [a.id], "the scanner copy is freed as soon as results are in"
    results = manager.results(a.id)
    assert "coverage report" in results.notice
    assert results.state is expected
    if expected is AnalysisState.FAILED:
        assert a.error_code == "NO_VALID_RESULTS"


@pytest.mark.anyio
async def test_scanner_notes_reach_the_timeline_once(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    # Acquisition and scan both poll the same growing notes list: no note may be copied twice.
    scanner.hold_acquiring = asyncio.Event()
    manager = await make(scanner, clock)
    a = await manager.create(request())
    async with asyncio.timeout(5):
        while a.id not in scanner.jobs:
            await asyncio.sleep(0.01)
    scanner.jobs[a.id].notes.extend(["egress:tunnel=established", "egress:linger=true"])
    scanner.on_scan = lambda: scanner.jobs[a.id].notes.append("egress:scan_started_at=1")
    scanner.hold_acquiring.set()
    assert await finished(manager, a.id) is AnalysisState.COMPLETED
    notes = [entry.split(" ", 1)[1] for entry in a.timeline if " egress:" in entry]
    assert notes == ["egress:tunnel=established", "egress:linger=true", "egress:scan_started_at=1"]


@pytest.mark.anyio
async def test_acquisition_failure(scanner: FakeScanner, clock: FakeClock) -> None:
    scanner.acquire = JobPhase.FAILED
    scanner.acquire_error = "WORKSPACE_CAPACITY_EXCEEDED"
    manager = await make(scanner, clock)
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.FAILED
    assert a.error_code == "WORKSPACE_CAPACITY_EXCEEDED"
    assert "scan" not in scanner.events
    assert {t.status for t in a.tools} == {S.FAILED}


@pytest.mark.anyio
async def test_single_slot(scanner: FakeScanner, clock: FakeClock) -> None:
    scanner.hold_acquiring = asyncio.Event()
    manager = await make(scanner, clock)
    a = await manager.create(request())
    with pytest.raises(ApiError) as exc:
        await manager.create(request())
    assert (exc.value.status, exc.value.code) == (409, "ANALYSIS_ACTIVE")
    scanner.hold_acquiring.set()
    await finished(manager, a.id)
    # A retained result does not block a new analysis.
    b = await manager.create(request())
    await finished(manager, b.id)
    assert len(manager.analyses) == 2


@pytest.mark.anyio
async def test_not_ready_until_reconciled(scanner: FakeScanner, clock: FakeClock) -> None:
    manager = AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]
    with pytest.raises(ApiError) as exc:
        await manager.create(request())
    assert exc.value.code == "NOT_READY"
    scanner.purge_all_failures = 2
    await manager.reconcile(max_backoff=0.01)
    assert manager.ready
    assert scanner.purge_all_calls == 3
    assert [a.id for a in manager.adapters] == ["fake-alpha", "fake-beta"]


@pytest.mark.anyio
async def test_validation(scanner: FakeScanner, clock: FakeClock) -> None:
    gateway = EgressGateway(PeerIdentity(["scanner"], resolver=_no_dns), lambda: False)
    manager = await make(scanner, clock, gateway=gateway)
    cases = [
        (request(tools=[ToolSelection(id="semgrep")]), "UNKNOWN_TOOL"),
        (request(tools=[ToolSelection(id="fake-alpha"), ToolSelection(id="fake-alpha")]),
         "DUPLICATE_TOOL"),
        (request(tools=[ToolSelection(id="fake-alpha", selected=False)]), "NO_TOOL_SELECTED"),
        (request(source=SourceSpec(kind="upload", upload_id="ab" * 16)), "UPLOAD_NOT_FOUND"),
        (request(egress_probe_host="gitlab.com"), "EGRESS_HOST_NOT_ALLOWED"),
    ]  # fmt: skip
    for req, code in cases:
        with pytest.raises(ApiError) as exc:
            await manager.create(req)
        assert exc.value.code == code
    assert manager.analyses == {}


@pytest.mark.anyio
async def test_production_mode_refuses_test_features(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    manager = await make(scanner, clock, test_mode=False)
    for req, code in [
        (request(), "SOURCE_NOT_AVAILABLE"),
        (request(source=SourceSpec(kind="upload", upload_id="ab" * 16),
                 tools=[ToolSelection(id="fake-alpha", scenario="fail")]), "TEST_MODE_ONLY"),
        (request(source=SourceSpec(kind="upload", upload_id="ab" * 16),
                 egress_probe_host="github.com"), "TEST_MODE_ONLY"),
    ]:  # fmt: skip
        with pytest.raises(ApiError) as exc:
            await manager.create(req)
        assert exc.value.code == code


@pytest.mark.anyio
async def test_upload_source_is_single_use_and_expires(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    manager = await make(scanner, clock)
    manager.register_upload("ab" * 16)
    a = await manager.create(request(source=SourceSpec(kind="upload", upload_id="ab" * 16)))
    await finished(manager, a.id)
    with pytest.raises(ApiError):
        await manager.create(request(source=SourceSpec(kind="upload", upload_id="ab" * 16)))
    manager.register_upload("cd" * 16)
    clock.advance(901)
    assert manager.expire_uploads() == ["cd" * 16]


@pytest.mark.anyio
@pytest.mark.parametrize("phase", ["queued", "acquiring", "scanning"])
async def test_cancel_in_each_phase(scanner: FakeScanner, clock: FakeClock, phase: str) -> None:
    # FT-CAN-01 (orchestration side; process-group timing is covered by the scanner tests).
    manager = await make(scanner, clock)
    if phase == "acquiring":
        scanner.hold_acquiring = asyncio.Event()
    if phase == "scanning":
        scanner.scan_polls = 10_000
    a = await manager.create(request())
    if phase == "acquiring":
        async with asyncio.timeout(5):
            while "create" not in scanner.events:
                await asyncio.sleep(0.01)
    if phase == "scanning":
        async with asyncio.timeout(5):
            while a.state is not AnalysisState.SCANNING:
                await asyncio.sleep(0.01)
    await manager.cancel(a.id)
    assert await finished(manager, a.id) is AnalysisState.CANCELLED
    assert all(t.status in (S.CANCELLED, S.NOT_SELECTED) for t in a.tools)
    assert (await manager.cancel(a.id)).state is AnalysisState.CANCELLED  # idempotent
    if phase != "queued":
        assert "cancel" in scanner.events


@pytest.mark.anyio
async def test_retention_with_fake_clock(scanner: FakeScanner, clock: FakeClock) -> None:
    # FT-RET-01: available at 59:59, purged at 60:00.
    removed: list[str] = []

    async def cleanup(analysis_id: str) -> None:
        removed.append(analysis_id)

    manager = await make(scanner, clock, cleanup=cleanup)
    a = await manager.create(request())
    await finished(manager, a.id)
    clock.advance(3599)
    assert await manager.expire_due() == []
    assert manager.view(manager.get(a.id)).retention_seconds_left == 1
    clock.advance(1)
    assert await manager.expire_due() == [a.id]
    assert a.id not in manager.analyses
    assert removed == [a.id]
    with pytest.raises(ApiError) as exc:
        manager.get(a.id)
    assert exc.value.status == 404


@pytest.mark.anyio
async def test_discard_and_idempotent_purge(scanner: FakeScanner, clock: FakeClock) -> None:
    async def failing_cleanup(_: str) -> None:
        raise RuntimeError("sonarqube down")

    manager = await make(scanner, clock, cleanup=failing_cleanup)
    scanner.hold_acquiring = asyncio.Event()
    a = await manager.create(request())
    with pytest.raises(ApiError) as exc:
        await manager.discard(a.id)
    assert exc.value.code == "ANALYSIS_ACTIVE"
    scanner.hold_acquiring.set()
    await finished(manager, a.id)
    scanner.purge_failures = 1
    await manager.discard(a.id)
    assert a.id not in manager.analyses
    assert a.findings == []
    assert manager.pending_scanner_purges == {a.id}
    assert not await manager.purge(a.id, "again")
    await manager.expire_due()
    assert manager.pending_scanner_purges == set()


@pytest.mark.anyio
async def test_scanner_restart_is_detected(scanner: FakeScanner, clock: FakeClock) -> None:
    scanner.scan_polls = 10_000
    manager = await make(scanner, clock)
    a = await manager.create(request())
    async with asyncio.timeout(5):
        while a.state is not AnalysisState.SCANNING:
            await asyncio.sleep(0.01)
    scanner.instance_id = "inst-2"
    assert await finished(manager, a.id) is AnalysisState.FAILED
    assert a.error_code == "SCANNER_RESTARTED"


@pytest.mark.anyio
async def test_job_lost_by_scanner(scanner: FakeScanner, clock: FakeClock) -> None:
    scanner.hold_acquiring = asyncio.Event()
    manager = await make(scanner, clock)
    a = await manager.create(request())
    async with asyncio.timeout(5):
        while not scanner.jobs:
            await asyncio.sleep(0.01)
    scanner.jobs.clear()
    assert await finished(manager, a.id) is AnalysisState.FAILED
    assert a.error_code == "SCANNER_RESTARTED"


@pytest.mark.anyio
async def test_scanner_unavailable(scanner: FakeScanner, clock: FakeClock) -> None:
    manager = await make(scanner, clock)
    scanner.unavailable = True
    a = await manager.create(request())
    assert await finished(manager, a.id) is AnalysisState.FAILED
    assert a.error_code == "SCANNER_UNAVAILABLE"
    scanner.unavailable = False


@pytest.mark.anyio
async def test_poll_timeout(scanner: FakeScanner, clock: FakeClock) -> None:
    scanner.scan_polls = 10_000
    manager = await make(scanner, clock)
    a = await manager.create(request(global_timeout_seconds=1))
    async with asyncio.timeout(5):
        while a.state is not AnalysisState.SCANNING:
            await asyncio.sleep(0.01)
    clock.advance(200)
    assert await finished(manager, a.id) is AnalysisState.FAILED
    assert "cancel" in scanner.events


async def _no_dns(_: str) -> frozenset[str]:
    return frozenset()


@pytest.mark.anyio
async def test_egress_window_is_closed_before_scanning(
    scanner: FakeScanner, clock: FakeClock
) -> None:
    holder: list[AnalysisManager] = []
    gateway = EgressGateway(PeerIdentity(["scanner"], resolver=_no_dns),
                            lambda: holder[0].blocks_egress())  # fmt: skip
    observed: list[tuple[object, int]] = []
    scanner.on_scan = lambda: observed.append((gateway.window, gateway.open_tunnels))
    manager = await make(scanner, clock, gateway=gateway)
    holder.append(manager)
    a = await manager.create(request(egress_probe_host="github.com", egress_probe_linger=True))
    async with asyncio.timeout(5):
        while not scanner.jobs:
            await asyncio.sleep(0.01)
    grant = scanner.jobs[a.id].request.egress
    assert grant is not None and grant.target_host == "github.com" and grant.linger
    assert await finished(manager, a.id) is AnalysisState.COMPLETED
    assert observed == [(None, 0)], "SCANNING only after the window closed with zero tunnels"
    assert any("egress window closed" in entry for entry in a.timeline)
    assert gateway.window is None


@pytest.mark.anyio
async def test_events_stream(scanner: FakeScanner, clock: FakeClock) -> None:
    manager = await make(scanner, clock)
    scanner.hold_acquiring = asyncio.Event()
    a = await manager.create(request())
    stream: AsyncIterator[str] = manager.events(a.id)
    first = await anext(stream)
    assert first.startswith("event: analysis\ndata: ")
    scanner.hold_acquiring.set()
    seen = [first]
    async with asyncio.timeout(10):
        async for event in stream:
            seen.append(event)
            if '"state":"COMPLETED"' in event:
                break
    await manager.discard(a.id)
    assert await anext(stream) == "event: removed\ndata: {}\n\n"
    with pytest.raises(StopAsyncIteration):
        await anext(stream)
    assert manager.subscribers == 0


@pytest.mark.anyio
async def test_events_are_bounded(scanner: FakeScanner, clock: FakeClock) -> None:
    manager = await make(scanner, clock)
    scanner.hold_acquiring = asyncio.Event()
    a = await manager.create(request())
    streams = [manager.events(a.id) for _ in range(8)]
    for s in streams:
        await anext(s)
    with pytest.raises(ApiError) as exc:
        await anext(manager.events(a.id))
    assert exc.value.status == 429
    for s in streams:
        await s.aclose()
    scanner.hold_acquiring.set()
    await finished(manager, a.id)


@pytest.mark.anyio
async def test_shutdown_cancels_running_tasks(scanner: FakeScanner, clock: FakeClock) -> None:
    manager = await make(scanner, clock)
    scanner.hold_acquiring = asyncio.Event()
    a = await manager.create(request())
    await manager.shutdown()
    assert a.task is not None and a.task.done()
