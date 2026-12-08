"""Egress gateway: ``CONNECT``-only, scanner-only, deny by default (ADR-021, owner conditions P-01).

* Listens on ``backend:3128`` (reachable on ``core``). Connections whose peer address is not the
  scanner's are closed with ``403`` before anything is read.
* Default deny: without an open window every ``CONNECT`` is refused. A window is opened only by
  the backend's own state machine, for one purpose and its destinations:
  * acquisition: exactly one host (the analysis' validated Git host), at most 10 minutes;
  * maintenance: the fixed Trivy registries, at most 15 minutes, only with no active analysis.
* ``Proxy-Authorization: Basic dsp:<window token>`` (constant-time compare).
* Port 443 only; the host must be a DNS name in the window's destinations. The gateway resolves
  it itself, refuses if any answer is not a public address, and connects to the validated
  address (pinning: a DNS rebinding after the check cannot redirect the tunnel).
* No TLS interception. Per-tunnel byte and duration caps. Logs host, port, decision and bytes.
* Every tunnel is tracked by the gateway itself (``live``) from the moment it is admitted until
  its task has ended **and** both of its sockets are confirmed closed, independently of the
  window it belonged to. A window that is ``None`` therefore does not mean "closed": only
  :meth:`EgressGateway.quiescent` (no window and no live tunnel) does.
* ``close_window`` aborts every live tunnel and waits for that confirmation (RR-1, ST-NET-10).
  If it cannot confirm within ``close_timeout`` it raises ``EGRESS_CLOSE_UNCONFIRMED`` and the
  gateway stays fail closed: no window can be opened and the analysis never enters
  ``SCANNING`` until every remaining tunnel has settled.
* While an analysis is ``SCANNING``/``FINALIZING`` (or has sealed its acquisition) no window
  can be opened and every ``CONNECT`` is refused, whatever the window state (condition 4).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hmac
import logging
import secrets
import socket
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Final, Literal

from app.egress.policy import (
    TRIVY_REGISTRIES,
    PolicyError,
    choose_address,
    parse_connect_target,
)
from dsp_common.netid import PeerIdentity, normalize_ip

log = logging.getLogger("dsp.backend.egress")

Purpose = Literal["acquisition", "maintenance"]
Resolver = Callable[[str, int], Awaitable[list[str]]]
Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]

ACQUISITION_MAX_SECONDS: Final = 600
MAINTENANCE_MAX_SECONDS: Final = 900
HEAD_LIMIT: Final = 8192
HEAD_TIMEOUT: Final = 10.0
CONNECT_TIMEOUT: Final = 10.0
MAX_CONNECTIONS: Final = 16
MAX_TUNNELS_PER_WINDOW: Final = 8
DEFAULT_DOWN_CAP: Final = 1024 * 1024 * 1024 + 64 * 1024 * 1024  # repository cap + protocol
DEFAULT_UP_CAP: Final = 64 * 1024 * 1024
LOG_SIZE: Final = 200
CLOSE_TIMEOUT: Final = 5.0


class GatewayStateError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


async def system_connector(
    address: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(address, port)


@dataclass(slots=True, eq=False)  # identity semantics: tunnels live in a set
class Tunnel:
    window_id: str
    host: str
    client: asyncio.StreamWriter
    upstream: asyncio.StreamWriter | None = None
    task: asyncio.Task[None] | None = None
    up_bytes: int = 0
    down_bytes: int = 0
    opened: float = field(default_factory=time.monotonic)


@dataclass(slots=True, eq=False)
class Window:
    id: str
    purpose: Purpose
    destinations: frozenset[str]
    token: str
    expires_at: float
    tunnels: set[Tunnel] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class Decision:
    ts: float
    peer: str
    host: str
    port: int
    decision: str
    up: int = 0
    down: int = 0


class EgressGateway:
    def __init__(
        self,
        scanner: PeerIdentity,
        state_blocks_egress: Callable[[], bool],
        resolver: Resolver = system_resolver,
        connector: Connector = system_connector,
        monotonic: Callable[[], float] = time.monotonic,
        up_cap: int = DEFAULT_UP_CAP,
        down_cap: int = DEFAULT_DOWN_CAP,
        close_timeout: float = CLOSE_TIMEOUT,
    ) -> None:
        self.scanner = scanner
        self.state_blocks_egress = state_blocks_egress
        self.resolver = resolver
        self.connector = connector
        self.monotonic = monotonic
        self.up_cap = up_cap
        self.down_cap = down_cap
        self.close_timeout = close_timeout
        self.window: Window | None = None
        # Every admitted tunnel until its task ended and both sockets are confirmed closed.
        self.live: set[Tunnel] = set()
        self.connections = 0
        self.decisions: deque[Decision] = deque(maxlen=LOG_SIZE)
        # Window closures with the number of tunnels cut (RR-1 / ST-NET-10 evidence).
        self.closures: deque[dict[str, object]] = deque(maxlen=32)
        self._server: asyncio.Server | None = None
        self._expiry: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ windows
    @property
    def open_tunnels(self) -> int:
        """Tunnels not yet confirmed closed, whatever window they belonged to."""
        return len(self.live)

    def quiescent(self) -> bool:
        """True only when no window is open and every tunnel is confirmed closed."""
        return self.window is None and not self.live

    async def open_window(self, purpose: Purpose, target: str | None, seconds: int) -> Window:
        async with self._lock:
            if self.state_blocks_egress():
                raise GatewayStateError("EGRESS_FORBIDDEN_IN_STATE")
            if self.window is not None:
                raise GatewayStateError("WINDOW_ALREADY_OPEN")
            # A previous close could not be confirmed: stay closed until it settles.
            if self.live and await self._settle(list(self.live), 0.5):
                raise GatewayStateError("EGRESS_NOT_SETTLED")
            if purpose == "acquisition":
                if target is None:
                    raise GatewayStateError("TARGET_REQUIRED")
                destinations = frozenset({target})
                limit = ACQUISITION_MAX_SECONDS
            else:
                destinations = TRIVY_REGISTRIES
                limit = MAINTENANCE_MAX_SECONDS
            seconds = max(1, min(seconds, limit))
            window = Window(
                id=secrets.token_hex(8),
                purpose=purpose,
                destinations=destinations,
                token=secrets.token_urlsafe(32),
                expires_at=self.monotonic() + seconds,
            )
            self.window = window
            self._expiry = asyncio.create_task(self._expire(window, seconds))
            log.info(
                "egress window %s opened: purpose=%s destinations=%s ttl=%ss",
                window.id, purpose, ",".join(sorted(destinations)), seconds,
            )  # fmt: skip
            return window

    async def _expire(self, window: Window, seconds: float) -> None:
        await asyncio.sleep(seconds)
        if self.window is window:
            log.info("egress window %s expired", window.id)
            # An unconfirmed close is logged at error level by close_window and leaves the
            # gateway fail closed; the expiry task has nothing more to do.
            with contextlib.suppress(GatewayStateError):
                await self.close_window(reason="expired")

    async def close_window(self, reason: str = "closed") -> int:
        """Close the window and terminate every live tunnel; return the number terminated.

        Returns only once every tunnel's task has ended and both its sockets are confirmed
        closed. Raises ``GatewayStateError("EGRESS_CLOSE_UNCONFIRMED")`` otherwise.
        """
        async with self._lock:
            window = self.window
            self.window = None
            expiry, self._expiry = self._expiry, None
            if expiry is not None and expiry is not asyncio.current_task():
                expiry.cancel()
            tunnels = list(self.live)
            if window is None and not tunnels:
                return 0
            for tunnel in tunnels:
                self._abort(tunnel)
            unconfirmed = await self._settle(tunnels, self.close_timeout)
            if window is not None:
                window.tunnels.clear()
            self.closures.append(
                {"ts": time.time(), "window": window.id if window else None,
                 "purpose": window.purpose if window else None, "reason": reason,
                 "terminated": len(tunnels), "unconfirmed": len(unconfirmed)}
            )  # fmt: skip
            if unconfirmed:
                log.error(
                    "egress close (%s): %d of %d tunnel(s) not confirmed closed: gateway stays "
                    "fail closed", reason, len(unconfirmed), len(tunnels),
                )  # fmt: skip
                raise GatewayStateError("EGRESS_CLOSE_UNCONFIRMED")
            log.info(
                "egress window %s closed (%s): %d tunnel(s) terminated",
                window.id if window else "-", reason, len(tunnels),
            )  # fmt: skip
            return len(tunnels)

    async def _settle(self, tunnels: list[Tunnel], timeout: float) -> list[Tunnel]:
        """Wait until each tunnel's task ended and its sockets closed; return the unconfirmed."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        unconfirmed: list[Tunnel] = []
        for tunnel in tunnels:
            if await self._settled(tunnel, max(deadline - loop.time(), 0.0)):
                self.live.discard(tunnel)
            else:
                unconfirmed.append(tunnel)
        return unconfirmed

    @staticmethod
    async def _settled(tunnel: Tunnel, timeout: float) -> bool:
        task = tunnel.task
        if task is not None and task is not asyncio.current_task() and not task.done():
            # asyncio.wait never raises the task's exception or cancellation into the caller.
            await asyncio.wait({task}, timeout=timeout)
            if not task.done():
                return False
        for writer in (tunnel.client, tunnel.upstream):
            if writer is None:
                continue
            if not writer.transport.is_closing():
                return False
            try:
                # Completes when the transport has closed its socket (connection_lost).
                await asyncio.wait_for(writer.wait_closed(), timeout=max(timeout, 0.1))
            except TimeoutError:
                return False
            except OSError:
                pass  # the socket closed with an error: it is closed
        return True

    @staticmethod
    def _abort_sockets(tunnel: Tunnel) -> None:
        for writer in (tunnel.client, tunnel.upstream):
            if writer is not None:
                writer.transport.abort()

    def _abort(self, tunnel: Tunnel) -> None:
        self._abort_sockets(tunnel)
        if tunnel.task is not None and not tunnel.task.done():
            tunnel.task.cancel()

    @staticmethod
    async def _sockets_closed(tunnel: Tunnel) -> bool:
        for writer in (tunnel.client, tunnel.upstream):
            if writer is None:
                continue
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except TimeoutError:
                return False
            except OSError:
                pass
            except asyncio.CancelledError:
                return False
        return True

    # ------------------------------------------------------------------ server
    async def start(self, host: str = "0.0.0.0", port: int = 3128) -> None:  # noqa: S104 - core only
        self._server = await asyncio.start_server(self._handle, host, port, limit=HEAD_LIMIT)
        log.info("egress gateway listening on %s:%d", host, port)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        try:
            await self.close_window(reason="shutdown")
        except GatewayStateError:
            log.error("egress gateway stopped with unconfirmed tunnels")
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _record(
        self, peer: str, host: str, port: int, decision: str, up: int = 0, down: int = 0
    ) -> None:
        self.decisions.append(Decision(time.time(), peer, host[:253], port, decision, up, down))
        log.info(
            "egress decision=%s host=%s port=%d up=%d down=%d",
            decision, host[:253], port, up, down,
        )  # fmt: skip

    async def _reply(self, writer: asyncio.StreamWriter, status: str, extra: str = "") -> None:
        writer.write(
            f"HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
        )
        with contextlib.suppress(OSError):
            await writer.drain()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peername = writer.get_extra_info("peername")
        peer = normalize_ip(peername[0] if peername else None) or "unknown"
        self.connections += 1
        try:
            if self.connections > MAX_CONNECTIONS:
                self._record(peer, "-", 0, "denied:too_many_connections")
                await self._reply(writer, "503 Service Unavailable")
                return
            if not await self.scanner.matches(peer):
                self._record(peer, "-", 0, "denied:peer")
                await self._reply(writer, "403 Forbidden")
                return
            await self._serve(peer, reader, writer)
        except Exception as exc:  # noqa: BLE001 - one connection must never affect the gateway
            log.warning("egress connection error: %s", type(exc).__name__)
        finally:
            self.connections -= 1
            writer.transport.abort()

    async def _serve(
        self, peer: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            async with asyncio.timeout(HEAD_TIMEOUT):
                head = await reader.readuntil(b"\r\n\r\n")
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            self._record(peer, "-", 0, "denied:malformed")
            await self._reply(writer, "400 Bad Request")
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            self._record(peer, "-", 0, "denied:malformed")
            await self._reply(writer, "400 Bad Request")
            return
        method, target, _ = parts
        if method != "CONNECT":
            # Not a generic proxy: absolute-URI GET/POST and every other method (ST-NET-08).
            self._record(peer, target[:100], 0, f"denied:method:{method[:16]}")
            await self._reply(writer, "405 Method Not Allowed", "Allow: CONNECT\r\n")
            return
        if self.state_blocks_egress():
            self._record(peer, target[:100], 0, "denied:analysis_state")
            await self._reply(writer, "403 Forbidden")
            return
        window = self.window
        if window is None or self.monotonic() >= window.expires_at:
            self._record(peer, target[:100], 0, "denied:no_window")
            await self._reply(writer, "403 Forbidden")
            return
        if not self._authorized(lines[1:], window):
            self._record(peer, target[:100], 0, "denied:token")
            await self._reply(
                writer,
                "407 Proxy Authentication Required",
                'Proxy-Authenticate: Basic realm="dsp"\r\n',
            )
            return
        try:
            host, port = parse_connect_target(target)
        except PolicyError as exc:
            self._record(peer, target[:100], 0, f"denied:{exc.code}")
            await self._reply(writer, "403 Forbidden")
            return
        if host not in window.destinations:
            self._record(peer, host, port, "denied:not_in_window")
            await self._reply(writer, "403 Forbidden")
            return
        if len(window.tunnels) >= MAX_TUNNELS_PER_WINDOW:
            self._record(peer, host, port, "denied:too_many_tunnels")
            await self._reply(writer, "503 Service Unavailable")
            return
        tunnel = Tunnel(window.id, host, writer)
        tunnel.task = asyncio.current_task()
        # No await since the window and state checks above: admission is atomic.
        window.tunnels.add(tunnel)
        self.live.add(tunnel)
        try:
            await self._open(peer, window, tunnel, reader, host, port)
        finally:
            window.tunnels.discard(tunnel)
            self._abort_sockets(tunnel)
            # The tunnel leaves `live` only after confirmation (close_window or the next open).
            if await self._sockets_closed(tunnel):
                self.live.discard(tunnel)

    @staticmethod
    def _authorized(header_lines: list[str], window: Window) -> bool:
        values = [
            line.split(":", 1)[1].strip()
            for line in header_lines
            if line.lower().startswith("proxy-authorization:")
        ]
        if len(values) != 1 or not values[0].startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(values[0][6:], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return False
        expected = f"dsp:{window.token}"
        return hmac.compare_digest(decoded.encode(), expected.encode())

    async def _open(
        self,
        peer: str,
        window: Window,
        tunnel: Tunnel,
        reader: asyncio.StreamReader,
        host: str,
        port: int,
    ) -> None:
        writer = tunnel.client
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                address = choose_address(await self.resolver(host, port))
                up_reader, up_writer = await self.connector(address, port)
        except PolicyError as exc:
            self._record(peer, host, port, f"denied:{exc.code}")
            await self._reply(writer, "403 Forbidden")
            return
        except (OSError, TimeoutError):
            self._record(peer, host, port, "error:upstream_unreachable")
            await self._reply(writer, "502 Bad Gateway")
            return
        tunnel.upstream = up_writer
        if self.window is not window or self.state_blocks_egress():
            # The window closed while connecting: never hand out a tunnel from a closed window.
            up_writer.transport.abort()
            self._record(peer, host, port, "denied:window_closed")
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        self._record(peer, host, port, "allowed")
        remaining = max(window.expires_at - self.monotonic(), 0.0)
        try:
            async with asyncio.timeout(remaining):
                await asyncio.gather(
                    self._pump(reader, up_writer, tunnel, "up", self.up_cap),
                    self._pump(up_reader, writer, tunnel, "down", self.down_cap),
                )
        except TimeoutError:
            pass
        finally:
            up_writer.transport.abort()
            writer.transport.abort()
            self._record(peer, host, port, "closed", tunnel.up_bytes, tunnel.down_bytes)

    @staticmethod
    async def _pump(
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        tunnel: Tunnel,
        direction: str,
        cap: int,
    ) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                if direction == "up":
                    tunnel.up_bytes += len(data)
                    total = tunnel.up_bytes
                else:
                    tunnel.down_bytes += len(data)
                    total = tunnel.down_bytes
                if total > cap:
                    log.warning(
                        "egress tunnel to %s exceeded the %s byte cap", tunnel.host, direction
                    )
                    break
                dst.write(data)
                await dst.drain()
        except OSError:
            pass
        finally:
            dst.transport.abort()

    def snapshot(self) -> dict[str, object]:
        window = self.window
        return {
            "window": None
            if window is None
            else {
                "id": window.id,
                "purpose": window.purpose,
                "destinations": sorted(window.destinations),
                "expires_in": round(max(window.expires_at - self.monotonic(), 0), 1),
            },
            "open_tunnels": self.open_tunnels,
            "quiescent": self.quiescent(),
            "decisions": [
                {"ts": d.ts, "host": d.host, "port": d.port, "decision": d.decision,
                 "up": d.up, "down": d.down}
                for d in list(self.decisions)[-50:]
            ],
            "closed_windows": list(self.closures)[-10:],
        }  # fmt: skip
