"""Upload intake: streaming cap, single use, expiry (SECURITY section 5.1)."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from engine.uploads import (
    UploadBusyError,
    UploadConflictError,
    UploadError,
    UploadStore,
    UploadTooLargeError,
)
from engine.workspace import WorkspaceManager

UID = "e" * 32


async def chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.anyio
async def test_receive_exact_cap(uploads: UploadStore) -> None:
    cap = uploads.max_bytes
    assert await uploads.receive(UID, chunks(b"a" * (cap - 10), b"b" * 10)) == cap
    assert uploads.exists(UID)
    path = uploads.entries[UID].path
    assert path.stat().st_size == cap
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.anyio
async def test_one_byte_over_cap_is_rejected_and_removed(uploads: UploadStore) -> None:
    with pytest.raises(UploadTooLargeError):
        await uploads.receive(UID, chunks(b"a" * uploads.max_bytes, b"b"))
    assert not uploads.exists(UID)
    assert list(uploads.workspaces.uploads_dir().iterdir()) == []


@pytest.mark.anyio
async def test_ids_are_validated_and_single_use(uploads: UploadStore) -> None:
    with pytest.raises(UploadError):
        await uploads.receive("../../etc", chunks(b"x"))
    await uploads.receive(UID, chunks(b"x"))
    with pytest.raises(UploadConflictError):
        await uploads.receive(UID, chunks(b"x"))


@pytest.mark.anyio
async def test_pending_slots_are_bounded(uploads: UploadStore) -> None:
    await uploads.receive("1" * 32, chunks(b"x"))
    await uploads.receive("2" * 32, chunks(b"x"))
    with pytest.raises(UploadBusyError):
        await uploads.receive("3" * 32, chunks(b"x"))
    assert uploads.discard("1" * 32)
    assert not uploads.discard("1" * 32)
    await uploads.receive("3" * 32, chunks(b"x"))


@pytest.mark.anyio
async def test_expiry_with_fake_clock(workspaces: WorkspaceManager) -> None:
    clock = Clock()
    store = UploadStore(workspaces, 1024, ttl_seconds=900, max_pending=2, clock=clock)
    await store.receive(UID, chunks(b"x"))
    path = store.entries[UID].path
    clock.now = 900
    assert store.expire() == 0
    clock.now = 901
    assert store.expire() == 1
    assert not path.exists()
    await store.receive("f" * 32, chunks(b"x"))
    store.clear()
    assert store.entries == {}


@pytest.mark.anyio
async def test_stream_error_removes_partial(uploads: UploadStore) -> None:
    async def broken() -> AsyncIterator[bytes]:
        yield b"x"
        raise ConnectionResetError

    with pytest.raises(ConnectionResetError):
        await uploads.receive(UID, broken())
    assert list(uploads.workspaces.uploads_dir().iterdir()) == []
    assert uploads.receiving == set()
