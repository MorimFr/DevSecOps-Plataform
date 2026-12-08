"""Allowlisted HTTPS client for the provider APIs (SECURITY section 4, ST-PRV-01/02).

Every request is checked against an explicit list of ``(method, host, path pattern)`` rules
before any connection is made: a write call to a provider API, another host, a redirect target
or a non-HTTPS URL is impossible by construction. Standard library only (``http.client`` with the
system CA bundle):

* HTTPS on port 443 only, no userinfo in URLs, certificate and host name verified;
* no redirect is followed and no proxy is taken from the environment;
* bounded response size and timeouts;
* the same interface MSAL expects from its ``http_client`` (``get``/``post`` returning an object
  with ``status_code``, ``text`` and ``headers``), so the Entra flow goes through the allowlist too.

Tokens travel in headers or form bodies only, never in URLs; nothing here logs a request.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urlencode, urlsplit

MAX_BODY: Final = 4 * 1024 * 1024
TIMEOUT: Final = 20.0
USER_AGENT: Final = "dsp-backend"


class ProviderHttpError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Rule:
    method: str
    host: str
    path: re.Pattern[str]


def rule(method: str, host: str, path: str) -> Rule:
    return Rule(method, host, re.compile(path))


@dataclass(slots=True)
class Response:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.content) if self.content else None

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise ProviderHttpError(f"HTTP_{self.status_code}")


# (method, url, headers, body, timeout) -> Response
Transport = Callable[[str, str, dict[str, str], bytes | None, float], Response]


def https_transport(max_body: int = MAX_BODY) -> Transport:
    context = ssl.create_default_context()

    def send(
        method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float
    ) -> Response:
        parts = urlsplit(url)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        conn = http.client.HTTPSConnection(parts.hostname or "", 443, timeout=timeout,
                                           context=context)  # fmt: skip
        try:
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
            content = resp.read(max_body + 1)
            if len(content) > max_body:
                raise ProviderHttpError("RESPONSE_TOO_LARGE")
            return Response(resp.status, {k.lower(): v for k, v in resp.getheaders()}, content)
        except (OSError, http.client.HTTPException) as exc:
            raise ProviderHttpError("PROVIDER_UNREACHABLE") from exc
        finally:
            conn.close()

    return send


class AllowlistedClient:
    def __init__(
        self,
        rules: Sequence[Rule],
        transport: Transport | None = None,
        timeout: float = TIMEOUT,
    ) -> None:
        self.rules = tuple(rules)
        self.transport = transport or https_transport()
        self.timeout = timeout

    def check(self, method: str, url: str) -> None:
        """Raise ``ENDPOINT_NOT_ALLOWED`` unless the request matches a rule."""
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.username or parts.password or parts.fragment:
            raise ProviderHttpError("ENDPOINT_NOT_ALLOWED")
        if parts.port not in (None, 443) or "@" in parts.netloc:
            raise ProviderHttpError("ENDPOINT_NOT_ALLOWED")
        host = (parts.hostname or "").lower()
        method = method.upper()
        for item in self.rules:
            if item.method == method and item.host == host and item.path.fullmatch(parts.path):
                return
        raise ProviderHttpError("ENDPOINT_NOT_ALLOWED")

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | bytes | str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Response:
        if params:
            url = f"{url}{'&' if '?' in url else '?'}{urlencode(params)}"
        self.check(method, url)
        body: bytes | None
        sent = {"user-agent": USER_AGENT, "accept": "application/json"}
        sent.update({k.lower(): v for k, v in (headers or {}).items()})
        if data is None:
            body = None
        elif isinstance(data, bytes):
            body = data
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = urlencode(data).encode("ascii")
            sent.setdefault("content-type", "application/x-www-form-urlencoded")
        return self.transport(method.upper(), url, sent, body, self.timeout)

    # MSAL's http_client interface ------------------------------------------------------
    def get(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        **_: Any,
    ) -> Response:
        return self.request("GET", url, params=params, headers=headers)

    def post(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | bytes | str | None = None,
        headers: Mapping[str, str] | None = None,
        **_: Any,
    ) -> Response:
        return self.request("POST", url, params=params, data=data, headers=headers)

    def close(self) -> None:
        return None
