"""Upload intake on the workspace tmpfs (ADR-024 upload path, SECURITY section 5.1).

The backend streams the uploaded file here; bytes are counted while they are written and the
upload is aborted (partial file deleted) one byte past the cap. Uploads are single-use and
expire. The intake archive is deleted right after its extraction (Phase 04, ST-ZIP-06).
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from engine.workspace import WorkspaceManager

UPLOAD_ID_RE: Final = re.compile(r"^[0-9a-f]{32}$")


class UploadError(Exception):
    status_code = 400
    code = "UPLOAD_INVALID"


class UploadTooLargeError(UploadError):
    status_code = 413
    code = "UPLOAD_TOO_LARGE"


class UploadBusyError(UploadError):
    status_code = 409
    code = "UPLOAD_SLOTS_EXHAUSTED"


class UploadConflictError(UploadError):
    status_code = 409
    code = "UPLOAD_EXISTS"


@dataclass(slots=True)
class StoredUpload:
    path: Path
    size: int
    created: float


class UploadStore:
    def __init__(
        self,
        workspaces: WorkspaceManager,
        max_bytes: int,
        ttl_seconds: int,
        max_pending: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.workspaces = workspaces
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_seconds
        self.max_pending = max_pending
        self.clock = clock
        self.entries: dict[str, StoredUpload] = {}
        self.receiving: set[str] = set()

    async def receive(self, upload_id: str, chunks: AsyncIterator[bytes]) -> int:
        if not UPLOAD_ID_RE.match(upload_id):
            raise UploadError("invalid upload id")
        if upload_id in self.entries or upload_id in self.receiving:
            raise UploadConflictError("upload id already used")
        self.expire()
        if len(self.entries) + len(self.receiving) >= self.max_pending:
            raise UploadBusyError("too many pending uploads")
        self.receiving.add(upload_id)
        directory = self.workspaces.uploads_dir()
        partial = directory / f"{upload_id}.part"
        final = directory / f"{upload_id}.bin"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        total = 0
        complete = False
        try:
            fd = os.open(partial, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                async for chunk in chunks:
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise UploadTooLargeError(f"upload exceeds {self.max_bytes} bytes")
                    handle.write(chunk)
            os.replace(partial, final)
            self.entries[upload_id] = StoredUpload(final, total, self.clock())
            complete = True
            return total
        finally:
            self.receiving.discard(upload_id)
            if not complete:
                partial.unlink(missing_ok=True)

    def exists(self, upload_id: str) -> bool:
        return upload_id in self.entries

    def path_of(self, upload_id: str) -> Path | None:
        entry = self.entries.get(upload_id)
        return entry.path if entry is not None else None

    def discard(self, upload_id: str) -> bool:
        entry = self.entries.pop(upload_id, None)
        if entry is None:
            return False
        entry.path.unlink(missing_ok=True)
        return True

    def expire(self) -> int:
        now = self.clock()
        stale = [k for k, v in self.entries.items() if now - v.created > self.ttl_seconds]
        for key in stale:
            self.discard(key)
        return len(stale)

    def clear(self) -> None:
        for key in list(self.entries):
            self.discard(key)
