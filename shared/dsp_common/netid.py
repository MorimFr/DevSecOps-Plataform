"""Network identity of internal peers (ADR-027, T-25, H-23).

Every container in the stack drops all capabilities (``cap_drop: ALL``, verified by
ST-HARD-01). Without ``NET_RAW``/``NET_ADMIN`` no container can forge its source address or
change its own, so the TCP peer address of an internal connection identifies the sending
container. A peer is named by its Compose service; its addresses are resolved through Docker's
embedded DNS and cached briefly. Nothing here reads a request header.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable, Iterable

Resolver = Callable[[str], Awaitable[frozenset[str]]]
Clock = Callable[[], float]


async def docker_dns_resolver(name: str) -> frozenset[str]:
    """IPv4 addresses of a Compose service, as seen from this container's networks."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(name, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return frozenset()
    return frozenset(str(info[4][0]) for info in infos)


def normalize_ip(raw: str | None) -> str | None:
    """Canonical text form of an IP address; IPv4-mapped IPv6 becomes IPv4. ``None`` if invalid."""
    if not raw:
        return None
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def is_loopback(raw: str | None) -> bool:
    ip = normalize_ip(raw)
    return ip is not None and ipaddress.ip_address(ip).is_loopback


class PeerIdentity:
    """Answers "is this source address one of these Compose services?" (fail closed)."""

    def __init__(
        self,
        names: Iterable[str],
        resolver: Resolver = docker_dns_resolver,
        ttl: float = 10.0,
        min_refresh_interval: float = 1.0,
        clock: Clock = time.monotonic,
    ) -> None:
        self.names = tuple(names)
        if not self.names:
            raise ValueError("at least one peer name is required")
        self._resolver = resolver
        self._ttl = ttl
        self._min_refresh = min_refresh_interval
        self._clock = clock
        self._addresses: frozenset[str] = frozenset()
        self._resolved_at = float("-inf")
        self._last_attempt = float("-inf")
        self._lock = asyncio.Lock()

    @property
    def addresses(self) -> frozenset[str]:
        return self._addresses

    async def _refresh(self) -> None:
        async with self._lock:
            now = self._clock()
            if now - self._last_attempt < self._min_refresh:
                return
            self._last_attempt = now
            found: set[str] = set()
            for name in self.names:
                found |= await self._resolver(name)
            self._addresses = frozenset(found)
            self._resolved_at = now

    async def matches(self, raw_ip: str | None) -> bool:
        ip = normalize_ip(raw_ip)
        if ip is None:
            return False
        if self._clock() - self._resolved_at > self._ttl:
            await self._refresh()
        if ip in self._addresses:
            return True
        # The peer may have been recreated with a new address: re-resolve, rate-limited.
        await self._refresh()
        return ip in self._addresses
