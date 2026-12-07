"""Streaming multipart reader: single file part, exact cap, split boundaries (ST-WEB-05,
ST-ZIP-04 upload cap at unit level)."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from app.api.multipart import MultipartError, boundary_from, single_file

CT = "multipart/form-data; boundary=b0und"
HEAD = (
    b'--b0und\r\nContent-Disposition: form-data; name="file"; filename="x.zip"\r\n'
    b"Content-Type: application/zip\r\n\r\n"
)
TAIL = b"\r\n--b0und--\r\n"


async def chunks(data: bytes, size: int) -> AsyncIterator[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


async def read(data: bytes, size: int = 7, cap: int = 10_000, ct: str = CT) -> bytes:
    out = bytearray()
    async for piece in single_file(chunks(data, size), ct, cap):
        out += piece
    return bytes(out)


@pytest.mark.anyio
@pytest.mark.parametrize("size", [1, 2, 3, 7, 13, 64, 100_000])
async def test_any_chunking_yields_the_exact_payload(size: int) -> None:
    payload = b"PK\x03\x04" + bytes(range(256)) * 3 + b"\r\n--b0un" + b"\r\n-"
    assert await read(HEAD + payload + TAIL, size) == payload


@pytest.mark.anyio
async def test_cap_is_exact() -> None:
    assert len(await read(HEAD + b"a" * 100 + TAIL, cap=100)) == 100
    with pytest.raises(MultipartError) as exc:
        await read(HEAD + b"a" * 101 + TAIL, cap=100)
    assert exc.value.status == 413


@pytest.mark.anyio
async def test_quoted_boundary_and_preamble() -> None:
    data = b"preamble\r\n" + HEAD + b"abc" + TAIL + b"epilogue"
    assert await read(data, ct='multipart/form-data; boundary="b0und"') == b"abc"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("data", "code"),
    [
        (HEAD + b"abc" + b"\r\n--b0und\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\ny"
         + TAIL, "MULTIPART_SINGLE_FILE_ONLY"),
        (HEAD + b"abc", "MULTIPART_MALFORMED"),
        (b"x" * 2000 + HEAD + TAIL, "MULTIPART_MALFORMED"),
        (b"--b0und\r\nContent-Disposition: form-data; name=\"other\"; filename=\"a\"\r\n\r\nx"
         + TAIL, "MULTIPART_FILE_FIELD_REQUIRED"),
        (b"--b0und\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nx" + TAIL,
         "MULTIPART_FILE_FIELD_REQUIRED"),
        (b"--b0und\r\nContent-Type: text/plain\r\n\r\nx" + TAIL, "MULTIPART_MALFORMED"),
        (b"--b0und\r\nbroken header\r\n\r\nx" + TAIL, "MULTIPART_MALFORMED"),
        (b"--b0und\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n"
         b"Content-Disposition: form-data; name=\"file\"; filename=\"b\"\r\n\r\nx" + TAIL,
         "MULTIPART_MALFORMED"),
        (b"--b0undX" + HEAD[7:] + b"x" + TAIL, "MULTIPART_MALFORMED"),
        (b"--b0und\r\n" + b"X-Long: " + b"a" * 9000 + b"\r\n\r\nx" + TAIL, "MULTIPART_MALFORMED"),
        (HEAD + b"x" + TAIL + b"e" * 2000, "MULTIPART_MALFORMED"),
        (HEAD + b"x\r\n--b0und", "MULTIPART_MALFORMED"),
    ],
)  # fmt: skip
async def test_malformed_envelopes(data: bytes, code: str) -> None:
    with pytest.raises(MultipartError) as exc:
        await read(data)
    assert exc.value.code == code


@pytest.mark.parametrize(
    ("ct", "status"),
    [("application/json", 415), ("multipart/form-data", 400),
     ("multipart/form-data; boundary=" + "x" * 80, 400)],
)  # fmt: skip
def test_boundary_errors(ct: str, status: int) -> None:
    with pytest.raises(MultipartError) as exc:
        boundary_from(ct)
    assert exc.value.status == status
