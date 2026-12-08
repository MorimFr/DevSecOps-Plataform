"""Internal HTTP client and scanner client against a local asyncio server."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

import pytest

from app.internal.http import InternalHttpClient, InternalHttpError
from app.internal.scanner import ScannerClient, ScannerError
from dsp_common.contracts import JobRequest

Handler = Callable[[str, str, dict[str, str], bytes], Awaitable[bytes]]


@dataclass
class Server:
    port: int
    seen: list[tuple[str, str, dict[str, str], bytes]] = field(default_factory=list)


async def _read_request(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str], bytes]:
    head = (await reader.readuntil(b"\r\n\r\n")).decode()
    line, *rest = head.split("\r\n")
    method, path, _ = line.split(" ")
    headers = {k.lower(): v.strip() for k, v in (h.split(":", 1) for h in rest if h)}
    body = b""
    if "content-length" in headers:
        body = await reader.readexactly(int(headers["content-length"]))
    elif headers.get("transfer-encoding") == "chunked":
        while True:
            size = int((await reader.readuntil(b"\r\n")).strip(), 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                break
            body += await reader.readexactly(size)
            await reader.readexactly(2)
    return method, path, headers, body


@pytest.fixture
async def server() -> AsyncIterator[tuple[Server, list[Handler]]]:
    handlers: list[Handler] = []
    holder: list[Server] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_request(reader)
            holder[0].seen.append(req)
            writer.write(await handlers[0](*req))
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass  # client aborted on purpose (error-path tests)
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    s = Server(srv.sockets[0].getsockname()[1])
    holder.append(s)
    yield s, handlers
    srv.close()
    await srv.wait_closed()


def response(status: int, body: object = None, chunked: bool = False) -> bytes:
    data = b"" if body is None else json.dumps(body).encode()
    if chunked:
        mid = len(data) // 2
        parts = [data[:mid], data[mid:]]
        payload = b"".join(f"{len(p):x}\r\n".encode() + p + b"\r\n" for p in parts if p)
        return (f"HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
                + payload + b"0\r\n\r\n")  # fmt: skip
    return f"HTTP/1.1 {status} X\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data


@pytest.mark.anyio
async def test_content_length_and_chunked_responses(server: tuple[Server, list[Handler]]) -> None:
    srv, handlers = server
    client = InternalHttpClient("127.0.0.1", srv.port)

    async def h1(*_: object) -> bytes:
        return response(200, {"a": 1})

    handlers[:] = [h1]
    assert (await client.request("GET", "/x")).json() == {"a": 1}

    async def h2(*_: object) -> bytes:
        return response(200, {"b": [1, 2, 3]}, chunked=True)

    handlers[:] = [h2]
    assert (await client.request("GET", "/y", headers={"X-A": "1"})).json() == {"b": [1, 2, 3]}
    assert srv.seen[-1][2]["x-a"] == "1"

    async def h3(*_: object) -> bytes:
        return b"HTTP/1.1 200 OK\r\n\r\nraw-until-close"

    handlers[:] = [h3]
    assert (await client.request("GET", "/z")).body == b"raw-until-close"

    async def h4(*_: object) -> bytes:
        return b"HTTP/1.1 204 No Content\r\n\r\n"

    handlers[:] = [h4]
    assert (await client.request("POST", "/w")).status == 204
    assert srv.seen[-1][2]["content-length"] == "0"


@pytest.mark.anyio
async def test_streamed_request_body(server: tuple[Server, list[Handler]]) -> None:
    srv, handlers = server

    async def echo(_m: str, _p: str, _h: dict[str, str], body: bytes) -> bytes:
        return response(201, {"bytes": len(body)})

    handlers[:] = [echo]

    async def gen() -> AsyncIterator[bytes]:
        for _ in range(10):
            yield b"z" * 1000
        yield b""

    resp = await InternalHttpClient("127.0.0.1", srv.port).request("PUT", "/u", body=gen())
    assert resp.json() == {"bytes": 10_000}
    assert srv.seen[-1][2]["transfer-encoding"] == "chunked"


@pytest.mark.anyio
async def test_errors(server: tuple[Server, list[Handler]]) -> None:
    srv, handlers = server
    client = InternalHttpClient("127.0.0.1", srv.port, timeout=0.5)
    for bad in [("GET", "relative"), ("GET", "/a\r\nX: y"), ("GE T\n", "/")]:
        with pytest.raises(InternalHttpError):
            await client.request(*bad)
    with pytest.raises(InternalHttpError):
        await client.request("GET", "/", headers={"X": "a\r\nb"})

    async def slow(*_: object) -> bytes:
        await asyncio.sleep(5)
        return b""

    handlers[:] = [slow]
    with pytest.raises(InternalHttpError, match="timeout"):
        await client.request("GET", "/slow")

    async def garbage(*_: object) -> bytes:
        return b"NOT HTTP\r\n\r\n"

    handlers[:] = [garbage]
    with pytest.raises(InternalHttpError, match="malformed"):
        await client.request("GET", "/g")

    async def huge(*_: object) -> bytes:
        return b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n"

    handlers[:] = [huge]
    with pytest.raises(InternalHttpError, match="too large"):
        await client.request("GET", "/h", max_body=10)
    with pytest.raises(InternalHttpError):
        await InternalHttpClient("127.0.0.1", 1).request("GET", "/")
    with pytest.raises(InternalHttpError):
        InternalHttpClient("bad\nhost", 1)


@pytest.mark.anyio
async def test_scanner_client(server: tuple[Server, list[Handler]]) -> None:
    srv, handlers = server
    scanner = ScannerClient(InternalHttpClient("127.0.0.1", srv.port), "s" * 64)

    async def route(method: str, path: str, headers: dict[str, str], body: bytes) -> bytes:
        assert headers["authorization"] == "Bearer " + "s" * 64
        if path == "/purge-all":
            return response(200, {"purged": 2})
        if path == "/jobs" and method == "POST":
            return response(409, {"error": "SCANNER_BUSY"})
        if path.startswith("/uploads/") and method == "PUT":
            return response(201, {"upload_id": path[9:], "bytes": len(body)})
        if path.startswith("/uploads/"):
            return response(204)
        if path.endswith("/purge"):
            return b"HTTP/1.1 204 No Content\r\n\r\n"
        return b"HTTP/1.1 500 X\r\nContent-Length: 4\r\n\r\nnope"

    handlers[:] = [route]
    assert await scanner.purge_all() == 2
    with pytest.raises(ScannerError) as exc:
        await scanner.create_job(JobRequest.model_validate(
            {"job_id": "a" * 32, "source": {"kind": "synthetic"}, "tools": [{"id": "fake-alpha"}]}
        ))  # fmt: skip
    assert (exc.value.status, exc.value.code) == (409, "SCANNER_BUSY")

    async def body() -> AsyncIterator[bytes]:
        yield b"abc"

    assert await scanner.put_upload("b" * 32, body()) == 3
    await scanner.purge("a" * 32)
    with pytest.raises(ScannerError) as exc:
        await scanner.status("a" * 32)
    assert exc.value.code == "SCANNER_ERROR"
