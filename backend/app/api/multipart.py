"""Streaming ``multipart/form-data`` reader for ``POST /api/uploads`` (ADR-024, ST-WEB-05).

Standard library only. Accepts exactly one part, a file field named ``file``; anything else is
refused. The file bytes are yielded as they arrive (never buffered whole, never written to the
backend's disk) and counted: one byte past the cap raises :class:`MultipartError` with 413.
The client's file name is ignored.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Final

MAX_PART_HEADERS: Final = 8192
MAX_PREAMBLE: Final = 1024
_BOUNDARY_RE: Final = re.compile(
    r'boundary=(?:"([^"]{1,70})"|([^;\s"]{1,70}))(?=;|\s|$)', re.IGNORECASE
)
_DISPOSITION_NAME_RE: Final = re.compile(r'(?:^|;)\s*name="([^"]*)"', re.IGNORECASE)


class MultipartError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def boundary_from(content_type: str) -> bytes:
    media = content_type.split(";", 1)[0].strip().lower()
    if media != "multipart/form-data":
        raise MultipartError(415, "upload_requires_multipart")
    match = _BOUNDARY_RE.search(content_type)
    if match is None:
        raise MultipartError(400, "MULTIPART_NO_BOUNDARY")
    return (match.group(1) or match.group(2)).encode("latin-1")


class _Buffer:
    def __init__(self, source: AsyncIterator[bytes]) -> None:
        self.source = source
        self.data = bytearray()
        self.eof = False

    async def fill(self) -> bool:
        if self.eof:
            return False
        try:
            chunk = await anext(self.source)
        except StopAsyncIteration:
            self.eof = True
            return False
        self.data += chunk
        return True


async def single_file(
    source: AsyncIterator[bytes], content_type: str, max_bytes: int
) -> AsyncIterator[bytes]:
    """Yield the bytes of the single ``file`` part; validate the whole envelope."""
    boundary = boundary_from(content_type)
    opening = b"--" + boundary
    delimiter = b"\r\n--" + boundary
    buf = _Buffer(source)

    # Preamble and opening delimiter.
    while opening not in buf.data:
        if len(buf.data) > MAX_PREAMBLE or not await buf.fill():
            raise MultipartError(400, "MULTIPART_MALFORMED")
    start = buf.data.index(opening)
    if start > MAX_PREAMBLE:
        raise MultipartError(400, "MULTIPART_MALFORMED")
    del buf.data[: start + len(opening)]

    # Part headers.
    while b"\r\n\r\n" not in buf.data:
        if len(buf.data) > MAX_PART_HEADERS or not await buf.fill():
            raise MultipartError(400, "MULTIPART_MALFORMED")
    end = buf.data.index(b"\r\n\r\n")
    raw_headers = bytes(buf.data[:end])
    del buf.data[: end + 4]
    if not raw_headers.startswith(b"\r\n"):
        raise MultipartError(400, "MULTIPART_MALFORMED")
    _check_part_headers(raw_headers[2:].decode("latin-1"))

    # Part body, streamed. Keep a tail that could hold a split delimiter.
    total = 0
    keep = len(delimiter) - 1
    while True:
        index = buf.data.find(delimiter)
        if index >= 0:
            piece = bytes(buf.data[:index])
            del buf.data[: index + len(delimiter)]
            total += len(piece)
            if total > max_bytes:
                raise MultipartError(413, "UPLOAD_TOO_LARGE")
            if piece:
                yield piece
            break
        if len(buf.data) > keep:
            cut = len(buf.data) - keep
            piece = bytes(buf.data[:cut])
            del buf.data[:cut]
            total += len(piece)
            if total > max_bytes:
                raise MultipartError(413, "UPLOAD_TOO_LARGE")
            yield piece
        if not await buf.fill():
            raise MultipartError(400, "MULTIPART_MALFORMED")

    # After the delimiter: "--" closes the body; anything else means a second part.
    while len(buf.data) < 2:
        if not await buf.fill():
            raise MultipartError(400, "MULTIPART_MALFORMED")
    if bytes(buf.data[:2]) != b"--":
        raise MultipartError(400, "MULTIPART_SINGLE_FILE_ONLY")
    # Epilogue is ignored but bounded.
    epilogue = len(buf.data) - 2
    while await buf.fill():
        epilogue = len(buf.data) - 2
        if epilogue > MAX_PREAMBLE:
            raise MultipartError(400, "MULTIPART_MALFORMED")


def _check_part_headers(text: str) -> None:
    disposition = None
    for line in text.split("\r\n"):
        if ":" not in line:
            raise MultipartError(400, "MULTIPART_MALFORMED")
        name, value = line.split(":", 1)
        if name.strip().lower() == "content-disposition":
            if disposition is not None:
                raise MultipartError(400, "MULTIPART_MALFORMED")
            disposition = value.strip()
    if disposition is None or not disposition.lower().startswith("form-data"):
        raise MultipartError(400, "MULTIPART_MALFORMED")
    match = _DISPOSITION_NAME_RE.search(disposition[len("form-data") :])
    if match is None or match.group(1) != "file" or "filename=" not in disposition.lower():
        raise MultipartError(400, "MULTIPART_FILE_FIELD_REQUIRED")
