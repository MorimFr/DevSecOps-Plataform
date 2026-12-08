"""Egress policy: destination names, address classes, allowlists (ADR-021, SECURITY section 5.5).

Pure functions, unit-tested against the ST-NET-04 SSRF matrix.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Final

# Trivy vulnerability-DB registries (fixed in code, ADR-021 condition 3; ARCHITECTURE section 9).
# Used by maintenance windows only. Confirmed in Phase 03 (H-06) against Trivy 0.76.2's default
# DB repositories: mirror.gcr.io serves the layer itself (relative redirect on the same host);
# ghcr.io redirects blobs to pkg-containers.githubusercontent.com.
TRIVY_REGISTRIES: Final = frozenset(
    {
        "mirror.gcr.io",
        "ghcr.io",
        "pkg-containers.githubusercontent.com",
    }
)

ALLOWED_PORT: Final = 443
_HOST_RE: Final = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


class PolicyError(Exception):
    """A refused destination. ``code`` is safe to log and to return."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def normalize_host(raw: str) -> str:
    """Lower-case DNS name; rejects IP literals, numeric encodings, dotless names and ports.

    The last label must start with a letter, so ``127.0.0.1``, ``2130706433``,
    ``0x7f.0.0.1``, ``[::1]`` and Docker service names (``scanner``) are all refused.
    """
    host = raw.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        raise PolicyError("INVALID_HOST")
    return host


def parse_connect_target(target: str) -> tuple[str, int]:
    """``host:port`` from a CONNECT request line. Only port 443 is accepted."""
    if target.count(":") != 1:
        raise PolicyError("INVALID_TARGET")
    raw_host, raw_port = target.rsplit(":", 1)
    if not raw_port.isdigit() or len(raw_port) > 5:
        raise PolicyError("INVALID_TARGET")
    port = int(raw_port)
    if port != ALLOWED_PORT:
        raise PolicyError("PORT_NOT_ALLOWED")
    return normalize_host(raw_host), port


def is_public_address(raw: str) -> bool:
    """Only globally routable unicast addresses (no loopback, private, CGNAT, link-local...)."""
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            return is_public_address(str(mapped))
        if ip.teredo is not None:
            return False
        if ip in _NAT64:
            return is_public_address(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
    return (
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_private
        and not ip.is_unspecified
        and not (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT)
    )


_CGNAT: Final = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64: Final = ipaddress.IPv6Network("64:ff9b::/96")


def choose_address(addresses: Iterable[str]) -> str:
    """Pick the address to connect to. Every resolved address must be public (fail closed)."""
    found = list(dict.fromkeys(addresses))
    if not found:
        raise PolicyError("DNS_NO_ADDRESS")
    if not all(is_public_address(a) for a in found):
        raise PolicyError("ADDRESS_NOT_PUBLIC")
    return found[0]


def check_git_host(host: str, allowlist: frozenset[str]) -> str:
    """ST-NET-09: a Git host outside ``DSP_EGRESS_GIT_HOSTS`` is refused before any window."""
    name = normalize_host(host)
    if name not in allowlist:
        raise PolicyError("EGRESS_HOST_NOT_ALLOWED")
    return name
