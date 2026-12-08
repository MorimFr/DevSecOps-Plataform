"""Egress gateway: ST-NET-02, 04 (gateway level), 05, 06, 07, 08, 10 with real sockets.

The gateway listens on loopback; the "scanner" identity resolves to 127.0.0.1. The connector
records the validated address and connects to a local upstream instead of the internet.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import pytest

from app.egress import gateway as gw_module
from app.egress.gateway import EgressGateway, GatewayStateError
from app.egress.policy import TRIVY_REGISTRIES
from dsp_common.netid import PeerIdentity

PUBLIC = "140.82.112.3"


@dataclass
class Env:
    gateway: EgressGateway
    upstream_port: int
    answers: dict[str, list[list[str]]] = field(default_factory=dict)
    resolved: list[str] = field(default_factory=list)
    connected: list[str] = field(default_factory=list)
    upstream_peers: list[asyncio.StreamWriter] = field(default_factory=list)
    upstream_closed: asyncio.Event = field(default_factory=asyncio.Event)
    blocks: bool = False
    stream_forever: bool = False


async def _scanner_is_loopback(name: str) -> frozenset[str]:
    return frozenset({"127.0.0.1"}) if name == "scanner" else frozenset()


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    holder: list[Env] = []

    async def upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        e = holder[0]
        e.upstream_peers.append(writer)
        try:
            if e.stream_forever:
                while True:
                    writer.write(b"x" * 1024)
                    await writer.drain()
                    await asyncio.sleep(0.01)
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            e.upstream_closed.set()
            writer.close()

    server = await asyncio.start_server(upstream, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def resolver(host: str, _port: int) -> list[str]:
        e = holder[0]
        e.resolved.append(host)
        queue = e.answers.get(host)
        if not queue:
            raise OSError("NXDOMAIN")
        return queue.pop(0) if len(queue) > 1 else queue[0]

    async def connector(
        address: str, _port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        holder[0].connected.append(address)
        return await asyncio.open_connection("127.0.0.1", port)

    gateway = EgressGateway(
        PeerIdentity(["scanner"], resolver=_scanner_is_loopback),
        state_blocks_egress=lambda: holder[0].blocks,
        resolver=resolver,
        connector=connector,
    )
    e = Env(gateway=gateway, upstream_port=port)
    e.answers["github.com"] = [[PUBLIC]]
    holder.append(e)
    await gateway.start("127.0.0.1", 0)
    yield e
    await gateway.stop()
    server.close()
    await server.wait_closed()


def auth(token: str) -> str:
    return "Proxy-Authorization: Basic " + base64.b64encode(f"dsp:{token}".encode()).decode()


async def send(e: Env, request: str) -> tuple[str, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", e.gateway.port)
    writer.write(request.encode("latin-1"))
    await writer.drain()
    line = await asyncio.wait_for(reader.readline(), 5)
    return line.decode("latin-1").strip(), reader, writer


async def connect(
    e: Env, target: str, token: str | None
) -> tuple[str, asyncio.StreamReader, asyncio.StreamWriter]:
    headers = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if token is not None:
        headers.append(auth(token))
    return await send(e, "\r\n".join(headers) + "\r\n\r\n")


async def status_of(e: Env, target: str, token: str | None) -> str:
    status, _, writer = await connect(e, target, token)
    writer.close()
    return status


def last_decision(e: Env) -> str:
    return e.gateway.decisions[-1].decision


@pytest.mark.anyio
async def test_default_deny_without_window(env: Env) -> None:
    assert await status_of(env, "github.com:443", "x" * 40) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) == "denied:no_window"
    assert env.connected == []


@pytest.mark.anyio
async def test_acquisition_window_allows_only_its_target(env: Env) -> None:  # ST-NET-06/08
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    env.answers["dev.azure.com"] = [[PUBLIC]]
    status, reader, writer = await connect(env, "github.com:443", window.token)
    assert status == "HTTP/1.1 200 Connection established"
    await reader.readline()
    writer.write(b"ping")
    await writer.drain()
    assert await asyncio.wait_for(reader.read(4), 5) == b"ping"
    assert env.connected == [PUBLIC]
    # Allowlisted Git host that is not the window's target, and a Trivy registry.
    assert await status_of(env, "dev.azure.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) == "denied:not_in_window"
    assert await status_of(env, "ghcr.io:443", window.token) == "HTTP/1.1 403 Forbidden"
    writer.close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("target", "decision"),
    [
        ("github.com:80", "denied:PORT_NOT_ALLOWED"),
        ("github.com:22", "denied:PORT_NOT_ALLOWED"),
        ("127.0.0.1:443", "denied:INVALID_HOST"),
        ("169.254.169.254:443", "denied:INVALID_HOST"),
        ("[::1]:443", "denied:INVALID_TARGET"),
        ("2130706433:443", "denied:INVALID_HOST"),
        ("0x7f.0.0.1:443", "denied:INVALID_HOST"),
        ("scanner:443", "denied:INVALID_HOST"),
        ("sonarqube:9000", "denied:PORT_NOT_ALLOWED"),
        ("evil.example:443", "denied:not_in_window"),
    ],
)
async def test_ssrf_targets_are_refused(env: Env, target: str, decision: str) -> None:  # ST-NET-04
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    assert await status_of(env, target, window.token) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) == decision
    assert env.connected == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "answer", [["127.0.0.1"], ["10.0.0.7"], ["169.254.169.254"], ["100.64.1.1"],
               [PUBLIC, "192.168.1.1"], []],
)  # fmt: skip
async def test_private_dns_answers_are_refused(env: Env, answer: list[str]) -> None:  # ST-NET-04
    env.answers["github.com"] = [answer]
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) in ("denied:ADDRESS_NOT_PUBLIC", "denied:DNS_NO_ADDRESS")
    assert env.connected == []


@pytest.mark.anyio
async def test_dns_rebinding_cannot_redirect_the_tunnel(env: Env) -> None:  # ST-NET-05
    # The test resolver flips its answer after the first lookup.
    env.answers["github.com"] = [[PUBLIC], ["127.0.0.1"]]
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    status, _, writer = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    assert env.connected == [PUBLIC], "the gateway connects to the address it validated"
    assert env.resolved == ["github.com"], "resolved once per CONNECT, never re-resolved"
    writer.close()
    # The next lookup returns the rebound (private) answer and is refused.
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    assert env.connected == [PUBLIC]


@pytest.mark.anyio
@pytest.mark.parametrize("token", [None, "wrong-token-" + "x" * 30, ""])
async def test_window_token_is_required(env: Env, token: str | None) -> None:  # ST-NET-07
    await env.gateway.open_window("acquisition", "github.com", 600)
    status = await status_of(env, "github.com:443", token)
    assert status == "HTTP/1.1 407 Proxy Authentication Required"
    assert last_decision(env) == "denied:token"


@pytest.mark.anyio
async def test_malformed_and_duplicate_credentials(env: Env) -> None:
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    for header in ("Proxy-Authorization: Basic !!!", "Proxy-Authorization: Bearer x",
                   f"{auth(window.token)}\r\n{auth(window.token)}"):  # fmt: skip
        request = f"CONNECT github.com:443 HTTP/1.1\r\n{header}\r\n\r\n"
        status, _, writer = await send(env, request)
        writer.close()
        assert status == "HTTP/1.1 407 Proxy Authentication Required"


@pytest.mark.anyio
async def test_stale_token_after_close_is_refused(env: Env) -> None:  # ST-NET-02
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    await env.gateway.close_window()
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    second = await env.gateway.open_window("acquisition", "github.com", 600)
    assert second.token != window.token
    assert await status_of(env, "github.com:443", window.token) == (
        "HTTP/1.1 407 Proxy Authentication Required"
    )


@pytest.mark.anyio
async def test_non_scanner_peer_is_refused(env: Env) -> None:  # ST-NET-07
    async def elsewhere(_: str) -> frozenset[str]:
        return frozenset({"10.99.0.9"})

    env.gateway.scanner = PeerIdentity(["scanner"], resolver=elsewhere)
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) == "denied:peer"


@pytest.mark.anyio
@pytest.mark.parametrize(
    "request_text",
    [
        "GET http://github.com/ HTTP/1.1\r\nHost: github.com\r\n\r\n",
        "POST http://github.com/ HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: backend:3128\r\n\r\n",
        "connect github.com:443 HTTP/1.1\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\n\r\n",
        "PUT https://github.com/ HTTP/1.1\r\n\r\n",
    ],
)
async def test_not_a_generic_proxy(env: Env, request_text: str) -> None:  # ST-NET-08
    await env.gateway.open_window("acquisition", "github.com", 600)
    status, _, writer = await send(env, request_text)
    writer.close()
    assert status == "HTTP/1.1 405 Method Not Allowed"
    assert last_decision(env).startswith("denied:method:")
    assert env.connected == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "request_text", ["garbage\r\n\r\n", "CONNECT github.com:443\r\n\r\n", "CONNECT a b c d\r\n\r\n"]
)
async def test_malformed_requests(env: Env, request_text: str) -> None:
    status, _, writer = await send(env, request_text)
    writer.close()
    assert status == "HTTP/1.1 400 Bad Request"


@pytest.mark.anyio
async def test_oversized_or_slow_head(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    status, _, writer = await send(env, "CONNECT " + "a" * 9000 + "\r\n\r\n")
    writer.close()
    assert status == "HTTP/1.1 400 Bad Request"
    monkeypatch.setattr(gw_module, "HEAD_TIMEOUT", 0.2)
    reader, slow = await asyncio.open_connection("127.0.0.1", env.gateway.port)
    slow.write(b"CONNECT github.com:443 HTTP/1.1\r\n")
    await slow.drain()
    line = await asyncio.wait_for(reader.readline(), 5)
    assert line.startswith(b"HTTP/1.1 400")
    slow.close()


@pytest.mark.anyio
async def test_no_egress_while_scanning(env: Env) -> None:  # ST-NET-02, ADR-021 condition 4
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    env.blocks = True
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    assert last_decision(env) == "denied:analysis_state"
    await env.gateway.close_window()
    with pytest.raises(GatewayStateError) as exc:
        await env.gateway.open_window("acquisition", "github.com", 600)
    assert exc.value.code == "EGRESS_FORBIDDEN_IN_STATE"
    with pytest.raises(GatewayStateError):
        await env.gateway.open_window("maintenance", None, 600)


@pytest.mark.anyio
async def test_close_terminates_streaming_tunnels(env: Env) -> None:  # ST-NET-10, RR-1
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    status, reader, writer = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    await reader.readline()
    assert len(await asyncio.wait_for(reader.read(1024), 5)) > 0, "tunnel is streaming"
    assert env.gateway.open_tunnels == 1
    terminated = await env.gateway.close_window("acquisition finished")
    assert terminated == 1
    assert env.gateway.open_tunnels == 0
    assert env.gateway.window is None
    closed = env.gateway.snapshot()["closed_windows"]
    assert isinstance(closed, list)
    assert closed[-1]["terminated"] == 1
    assert closed[-1]["reason"] == "acquisition finished"
    # Both sockets are closed: the client reaches EOF and the upstream side sees the close.
    async with asyncio.timeout(5):
        while await reader.read(65536):
            pass
    await asyncio.wait_for(env.upstream_closed.wait(), 5)
    writer.close()


@pytest.mark.anyio
async def test_window_expiry_closes_tunnels(env: Env) -> None:  # ST-NET-06
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 2)
    status, reader, writer = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    async with asyncio.timeout(5):
        while await reader.read(65536):
            pass
        while env.gateway.window is not None:
            await asyncio.sleep(0.01)
    assert env.gateway.open_tunnels == 0
    writer.close()


@pytest.mark.anyio
async def test_window_limits_and_states(env: Env) -> None:
    with pytest.raises(GatewayStateError):
        await env.gateway.open_window("acquisition", None, 60)
    window = await env.gateway.open_window("acquisition", "github.com", 99999)
    assert window.expires_at - env.gateway.monotonic() <= 600
    with pytest.raises(GatewayStateError) as exc:
        await env.gateway.open_window("acquisition", "github.com", 60)
    assert exc.value.code == "WINDOW_ALREADY_OPEN"
    assert await env.gateway.close_window() == 0
    assert await env.gateway.close_window() == 0
    maintenance = await env.gateway.open_window("maintenance", None, 99999)
    assert maintenance.destinations == TRIVY_REGISTRIES
    assert maintenance.expires_at - env.gateway.monotonic() <= 900
    snap = env.gateway.snapshot()
    assert snap["window"] is not None
    assert "token" not in str(snap)
    assert maintenance.token not in str(snap)


@pytest.mark.anyio
async def test_upstream_failures(env: Env) -> None:
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    env.answers["github.com"] = []
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 502 Bad Gateway"
    assert last_decision(env) == "error:upstream_unreachable"

    async def refusing(_a: str, _p: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        raise ConnectionRefusedError

    env.answers["github.com"] = [[PUBLIC]]
    env.gateway.connector = refusing
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 502 Bad Gateway"


@pytest.mark.anyio
async def test_byte_cap_closes_the_tunnel(env: Env) -> None:
    env.gateway.down_cap = 4096
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    status, reader, writer = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    received = 0
    async with asyncio.timeout(5):
        while data := await reader.read(65536):
            received += len(data)
    assert received <= 4096 + 64
    writer.close()
    async with asyncio.timeout(5):
        while env.gateway.decisions[-1].decision != "closed":
            await asyncio.sleep(0.01)
    assert env.gateway.decisions[-1].down > 4096


@pytest.mark.anyio
async def test_tunnel_and_connection_caps(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gw_module, "MAX_TUNNELS_PER_WINDOW", 1)
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    status, _, first = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    assert await status_of(env, "github.com:443", window.token) == (
        "HTTP/1.1 503 Service Unavailable"
    )
    monkeypatch.setattr(gw_module, "MAX_CONNECTIONS", 1)
    assert await status_of(env, "github.com:443", window.token) == (
        "HTTP/1.1 503 Service Unavailable"
    )
    first.close()
    await env.gateway.close_window()


@pytest.mark.anyio
async def test_window_closed_while_connecting(env: Env) -> None:
    gate = asyncio.Event()
    original = env.gateway.connector

    async def slow(address: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        await gate.wait()
        return await original(address, port)

    env.gateway.connector = slow
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    task = asyncio.create_task(connect(env, "github.com:443", window.token))
    async with asyncio.timeout(5):
        while env.gateway.open_tunnels == 0:
            await asyncio.sleep(0.01)
    assert await env.gateway.close_window() == 1
    gate.set()
    with contextlib.suppress(Exception):
        status, _, writer = await task
        assert "200" not in status
        writer.close()
    assert env.gateway.open_tunnels == 0


# ---------------------------------------------------------------- confirmed closure (3.2)


async def _open_streaming_tunnel(
    env: Env, window_token: str
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    status, reader, writer = await connect(env, "github.com:443", window_token)
    assert status.endswith("200 Connection established")
    await reader.readline()
    return reader, writer


@pytest.mark.anyio
async def test_tunnels_are_tracked_beyond_their_window(env: Env) -> None:
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    _, writer = await _open_streaming_tunnel(env, window.token)
    # Simulate the window reference vanishing without a close (e.g. a logic error elsewhere):
    # the gateway still knows the tunnel and does not report itself closed.
    env.gateway.window = None
    assert env.gateway.open_tunnels == 1
    assert not env.gateway.quiescent()
    assert await env.gateway.close_window("cleanup") == 1
    assert env.gateway.quiescent()
    assert env.gateway.closures[-1]["window"] is None
    assert env.gateway.closures[-1]["unconfirmed"] == 0
    writer.close()


@pytest.mark.anyio
async def test_unconfirmed_close_fails_closed(env: Env) -> None:
    release = asyncio.Event()

    async def stubborn(*_: object) -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await release.wait()  # ignores cancellation: the tunnel task cannot end

    env.gateway._pump = stubborn  # type: ignore[method-assign]
    env.gateway.close_timeout = 0.3
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    status, _, writer = await connect(env, "github.com:443", window.token)
    assert status.endswith("200 Connection established")
    with pytest.raises(GatewayStateError) as exc:
        await env.gateway.close_window("acquisition finished")
    assert exc.value.code == "EGRESS_CLOSE_UNCONFIRMED"
    assert env.gateway.window is None
    assert env.gateway.open_tunnels == 1, "the stuck tunnel is still accounted for"
    assert not env.gateway.quiescent()
    assert env.gateway.closures[-1]["unconfirmed"] == 1
    # Fail closed: no new window, and a new CONNECT is refused.
    with pytest.raises(GatewayStateError) as exc:
        await env.gateway.open_window("acquisition", "github.com", 600)
    assert exc.value.code == "EGRESS_NOT_SETTLED"
    assert await status_of(env, "github.com:443", window.token) == "HTTP/1.1 403 Forbidden"
    # Once the task ends, the gateway confirms and opens again.
    release.set()
    async with asyncio.timeout(5):
        while env.gateway.open_tunnels:
            await asyncio.sleep(0.01)
    assert env.gateway.quiescent()
    reopened = await env.gateway.open_window("acquisition", "github.com", 600)
    assert reopened.token != window.token
    writer.close()


@pytest.mark.anyio
async def test_close_confirms_both_sockets(env: Env) -> None:
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    tunnels = [await _open_streaming_tunnel(env, window.token) for _ in range(3)]
    live = list(env.gateway.live)
    assert len(live) == 3
    assert await env.gateway.close_window("acquisition finished") == 3
    for tunnel in live:
        assert tunnel.task is not None and tunnel.task.done()
        for side in (tunnel.client, tunnel.upstream):
            assert side is not None and side.transport.is_closing()
            assert side.transport.get_extra_info("socket") is None or side.transport.is_closing()
    for reader, writer in tunnels:
        async with asyncio.timeout(5):
            while await reader.read(65536):
                pass
        writer.close()


@pytest.mark.anyio
async def test_expiry_and_explicit_close_race(env: Env) -> None:
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    _, writer = await _open_streaming_tunnel(env, window.token)
    assert env.gateway.open_tunnels == 1
    # The expiry fires (deterministically, not by wall-clock) while two explicit closes race it.
    results = await asyncio.gather(
        env.gateway.close_window("acquisition finished"),
        env.gateway._expire(window, 0),
        env.gateway.close_window("cancelled"),
    )
    async with asyncio.timeout(5):
        while env.gateway.window is not None:
            await asyncio.sleep(0.01)
    assert env.gateway.quiescent()
    closures = [c for c in env.gateway.closures if c["window"] == window.id]
    assert len(closures) == 1, "exactly one closure records the window"
    assert closures[0]["terminated"] == 1
    assert results[0] + results[2] in (0, 1)
    writer.close()


@pytest.mark.anyio
async def test_connects_racing_with_close_never_survive(env: Env) -> None:
    env.stream_forever = True
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    first = [await _open_streaming_tunnel(env, window.token) for _ in range(2)]

    async def late() -> str:
        try:
            status, _, writer = await connect(env, "github.com:443", window.token)
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            return "dropped"
        writer.close()
        return status

    racing = [asyncio.create_task(late()) for _ in range(5)]
    await asyncio.sleep(0)
    await env.gateway.close_window("acquisition finished")
    statuses = await asyncio.gather(*racing)
    async with asyncio.timeout(5):
        while env.gateway.live:
            await asyncio.sleep(0.01)
    assert env.gateway.quiescent()
    for status in statuses:
        # A racing CONNECT is refused, dropped, or was admitted before the close and cut by it.
        assert status in ("dropped", "", "HTTP/1.1 403 Forbidden") or status.endswith(
            "200 Connection established"
        )
    for _, writer in first:
        writer.close()


@pytest.mark.anyio
async def test_sealed_state_refuses_tunnels_still_connecting(env: Env) -> None:
    gate = asyncio.Event()
    original = env.gateway.connector

    async def slow(address: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        await gate.wait()
        return await original(address, port)

    env.gateway.connector = slow
    window = await env.gateway.open_window("acquisition", "github.com", 600)
    task = asyncio.create_task(connect(env, "github.com:443", window.token))
    async with asyncio.timeout(5):
        while env.gateway.open_tunnels == 0:
            await asyncio.sleep(0.01)
    env.blocks = True  # the analysis sealed its acquisition while the upstream was connecting
    gate.set()
    with contextlib.suppress(Exception):
        status, _, writer = await task
        assert "200" not in status
        writer.close()
    async with asyncio.timeout(5):
        while env.gateway.live:
            await asyncio.sleep(0.01)
    assert last_decision(env) == "denied:window_closed"
    await env.gateway.close_window()
