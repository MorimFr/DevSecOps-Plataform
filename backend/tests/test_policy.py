"""Egress policy: ST-NET-04 SSRF matrix, ST-NET-08 ports, ST-NET-09 Git host allowlist."""

from __future__ import annotations

import pytest

from app.egress.policy import (
    PolicyError,
    check_git_host,
    choose_address,
    is_public_address,
    normalize_host,
    parse_connect_target,
)


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1", "10.0.0.1", "169.254.169.254", "2130706433", "0x7f.0.0.1", "0177.0.0.1",
        "017700000001", "[::1]", "::1", "localhost", "scanner", "backend", "sonarqube",
        "postgres", "", ".", "-x.example", "x-.example", "a..b", "exa mple.com", "github.com:22",
        "user@github.com", "github.com/x", "*.github.com", "x" * 64 + ".com",
        "github.com\x00.evil",
    ],
)  # fmt: skip
def test_invalid_hosts_are_refused(host: str) -> None:
    with pytest.raises(PolicyError) as exc:
        normalize_host(host)
    assert exc.value.code == "INVALID_HOST"


@pytest.mark.parametrize(("raw", "expected"), [("GitHub.com.", "github.com"),
                                               ("dev.azure.com", "dev.azure.com")])  # fmt: skip
def test_hosts_are_normalized(raw: str, expected: str) -> None:
    assert normalize_host(raw) == expected


@pytest.mark.parametrize(
    "target",
    ["github.com:80", "github.com:22", "github.com:8443", "github.com:0", "github.com:4430"],
)
def test_only_port_443(target: str) -> None:
    with pytest.raises(PolicyError) as exc:
        parse_connect_target(target)
    assert exc.value.code == "PORT_NOT_ALLOWED"


@pytest.mark.parametrize(
    "target", ["github.com", "github.com:", "[::1]:443", "github.com:443:1", "github.com:abc",
               "github.com:000443x"],
)  # fmt: skip
def test_malformed_targets(target: str) -> None:
    with pytest.raises(PolicyError):
        parse_connect_target(target)


def test_valid_target() -> None:
    assert parse_connect_target("GitHub.com:443") == ("github.com", 443)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
        "0.0.0.0", "255.255.255.255",  # noqa: S104 - test data "224.0.0.1", "240.0.0.1", "192.0.2.1", "198.18.0.1",
        "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2002:7f00:1::1",
        "2001::1", "64:ff9b::a00:1", "not-an-ip", "",
    ],
)  # fmt: skip
def test_non_public_addresses(address: str) -> None:
    assert not is_public_address(address)


@pytest.mark.parametrize("address", ["140.82.112.3", "8.8.8.8", "2606:4700::1111",
                                     "::ffff:8.8.8.8", "64:ff9b::808:808"])  # fmt: skip
def test_public_addresses(address: str) -> None:
    assert is_public_address(address)


def test_choose_address_fails_closed_on_any_private_answer() -> None:
    assert choose_address(["140.82.112.3", "140.82.112.3"]) == "140.82.112.3"
    with pytest.raises(PolicyError) as exc:
        choose_address(["140.82.112.3", "10.0.0.5"])
    assert exc.value.code == "ADDRESS_NOT_PUBLIC"
    with pytest.raises(PolicyError) as exc:
        choose_address([])
    assert exc.value.code == "DNS_NO_ADDRESS"


def test_git_host_allowlist() -> None:  # ST-NET-09
    allow = frozenset({"github.com", "dev.azure.com"})
    assert check_git_host("GitHub.com", allow) == "github.com"
    for host in ("gitlab.com", "evil.github.com.attacker.net", "api.github.com"):
        with pytest.raises(PolicyError) as exc:
            check_git_host(host, allow)
        assert exc.value.code == "EGRESS_HOST_NOT_ALLOWED"
