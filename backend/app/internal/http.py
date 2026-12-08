"""Minimal asyncio HTTP/1.1 client for internal services (standard library only).

Used for the scanner worker API, whose host and port are fixed by configuration (never taken
from a request). One connection per request, no redirects, no proxies, bounded response size.
Request bodies are bytes (``Content-Length``) or an async iterator (chunked transfer encoding).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

MAX_HEADER_BYTES: Final = 32 * 1024
DEFAULT_MAX_BODY: Final = 64 * 1024 * 1024


class InternalHttpError(Exception):
    """Transport-level failure (connect, timeout, malformed response)."""


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None


def _check_token(value: str, what: str) -> None:
    if any(c in value for c in "\r\n\x00") or not value:
        raise InternalHttpError(f"invalid {what}")


async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str], max_body: int) -> bytes:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        parts: list[bytes] = []
        total = 0
        while True:
            line = await reader.readuntil(b"\r\n")
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                break
            total += size
            if total > max_body:
                raise InternalHttpError("response too large")
            parts.append(await reader.readexactly(size))
            await reader.readexactly(2)
        return b"".join(parts)
    if "content-length" in headers:
        length = int(headers["content-length"])
        if length > max_body:
            raise InternalHttpError("response too large")
        return await reader.readexactly(length)
    data = await reader.read(max_body + 1)
    if len(data) > max_body:
        raise InternalHttpError("response too large")
    return data


class InternalHttpClient:
    def __init__(self, host: str, port: int, timeout: float = 30.0) -> None:
        _check_token(host, "host")
        self.host = host
        self.port = port
        self.timeout = timeout

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | AsyncIterator[bytes] | None = None,
        timeout: float | None = None,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> HttpResponse:
        _check_token(method, "method")
        _check_token(path, "path")
        if not path.startswith("/"):
            raise InternalHttpError("path must be absolute")
        try:
            async with asyncio.timeout(timeout or self.timeout):
                return await self._request(method, path, headers or {}, body, max_body)
        except TimeoutError as exc:
            raise InternalHttpError("timeout") from exc
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            raise InternalHttpError(type(exc).__name__) from exc
        except ValueError as exc:
            raise InternalHttpError("malformed response") from exc

    async def _request(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes | AsyncIterator[bytes] | None,
        max_body: int,
    ) -> HttpResponse:
        reader, writer = await asyncio.open_connection(self.host, self.port, limit=MAX_HEADER_BYTES)
        try:
            lines = [f"{method} {path} HTTP/1.1", f"Host: {self.host}:{self.port}"]
            lines.append("Connection: close")
            for name, value in headers.items():
                _check_token(name, "header name")
                if any(c in value for c in "\r\n\x00"):
                    raise InternalHttpError("invalid header value")
                lines.append(f"{name}: {value}")
            if isinstance(body, bytes):
                lines.append(f"Content-Length: {len(body)}")
            elif body is not None:
                lines.append("Transfer-Encoding: chunked")
            elif method in ("POST", "PUT", "PATCH"):
                lines.append("Content-Length: 0")
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            if isinstance(body, bytes):
                writer.write(body)
            elif body is not None:
                async for chunk in body:
                    if chunk:
                        writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                        await writer.drain()
                writer.write(b"0\r\n\r\n")
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            status_line, *header_lines = head.decode("latin-1").split("\r\n")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
                raise ValueError("bad status line")
            status = int(parts[1])
            response_headers: dict[str, str] = {}
            for line in header_lines:
                if ":" in line:
                    name, value = line.split(":", 1)
                    response_headers[name.strip().lower()] = value.strip()
            data = (
                b""
                if method == "HEAD" or status in (204, 304)
                else await _read_body(reader, response_headers, max_body)
            )
            return HttpResponse(status, response_headers, data)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
