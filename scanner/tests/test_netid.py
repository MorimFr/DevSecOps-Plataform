"""Network identity of internal peers (ADR-027, ST-NET-11 unit level)."""

from __future__ import annotations

import pytest

from dsp_common.netid import PeerIdentity, docker_dns_resolver, is_loopback, normalize_ip


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FakeResolver:
    def __init__(self, table: dict[str, set[str]]) -> None:
        self.table = table
        self.calls = 0

    async def __call__(self, name: str) -> frozenset[str]:
        self.calls += 1
        return frozenset(self.table.get(name, set()))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("10.0.0.1", "10.0.0.1"),
        ("::ffff:10.0.0.1", "10.0.0.1"),
        ("::1", "::1"),
        ("", None),
        (None, None),
        ("backend", None),
        ("10.0.0.256", None),
    ],
)
def test_normalize_ip(raw: str | None, expected: str | None) -> None:
    assert normalize_ip(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("127.0.0.1", True), ("::1", True), ("::ffff:127.0.0.1", True), ("10.0.0.1", False),
     (None, False), ("localhost", False)],
)  # fmt: skip
def test_is_loopback(raw: str | None, expected: bool) -> None:
    assert is_loopback(raw) is expected


@pytest.mark.anyio
async def test_matches_only_resolved_addresses() -> None:
    resolver = FakeResolver({"backend": {"10.0.0.5"}})
    peers = PeerIdentity(["backend"], resolver=resolver, clock=FakeClock())
    assert await peers.matches("10.0.0.5")
    assert await peers.matches("::ffff:10.0.0.5")
    assert not await peers.matches("10.0.0.6")
    assert not await peers.matches("127.0.0.1")
    assert not await peers.matches(None)
    assert not await peers.matches("not-an-ip")
    assert peers.addresses == frozenset({"10.0.0.5"})


@pytest.mark.anyio
async def test_fails_closed_when_resolution_fails() -> None:
    peers = PeerIdentity(["backend"], resolver=FakeResolver({}), clock=FakeClock())
    assert not await peers.matches("10.0.0.5")


@pytest.mark.anyio
async def test_reresolves_after_ttl_and_on_miss_rate_limited() -> None:
    clock = FakeClock()
    resolver = FakeResolver({"backend": {"10.0.0.5"}})
    peers = PeerIdentity(["backend"], resolver=resolver, ttl=10, min_refresh_interval=1,
                         clock=clock)  # fmt: skip
    assert await peers.matches("10.0.0.5")
    assert resolver.calls == 1
    # Peer recreated with a new address: a miss triggers one re-resolve (after the interval).
    resolver.table["backend"] = {"10.0.0.9"}
    clock.now += 2
    assert await peers.matches("10.0.0.9")
    assert resolver.calls == 2
    # Repeated misses inside the interval do not hammer DNS.
    for _ in range(5):
        assert not await peers.matches("10.0.0.77")
    assert resolver.calls == 2
    # The old address is no longer accepted once re-resolved.
    assert not await peers.matches("10.0.0.5")
    clock.now += 11
    assert await peers.matches("10.0.0.9")
    assert resolver.calls == 3


@pytest.mark.anyio
async def test_union_of_several_names() -> None:
    resolver = FakeResolver({"a": {"10.0.0.1"}, "b": {"10.0.0.2"}})
    peers = PeerIdentity(["a", "b"], resolver=resolver, clock=FakeClock())
    assert await peers.matches("10.0.0.1")
    assert await peers.matches("10.0.0.2")


def test_requires_a_name() -> None:
    with pytest.raises(ValueError, match="peer name"):
        PeerIdentity([])


@pytest.mark.anyio
async def test_docker_dns_resolver_handles_unknown_names() -> None:
    assert await docker_dns_resolver("dsp-name-that-does-not-exist.invalid") == frozenset()
    assert "127.0.0.1" in await docker_dns_resolver("localhost")
