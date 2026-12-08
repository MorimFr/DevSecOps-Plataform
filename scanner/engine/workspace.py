"""Per-analysis workspaces on the ``/workspaces`` tmpfs (ADR-022).

Layout of ``/workspaces/<job_id>/`` (mode 0700): ``src/`` snapshot, ``out/<tool>/`` raw tool
output, ``work/<tool>/`` tool cwd (outside the snapshot, ADR-018), ``home/`` and ``tmp/``.
Capacity is accounted on bytes actually written; exceeding the quota fails the analysis with
``WORKSPACE_CAPACITY_EXCEEDED`` (ST-DATA-04).
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

JOB_ID_RE: Final = re.compile(r"^[0-9a-f]{32}$")
MAX_DEPTH: Final = 64
MAX_PATH_CHARS: Final = 512
MAX_COMPONENT_CHARS: Final = 255
CHUNK: Final = 1024 * 1024
UPLOADS_DIR: Final = ".uploads"


class WorkspaceError(ValueError):
    pass


class WorkspaceCapacityExceededError(RuntimeError):
    code = "WORKSPACE_CAPACITY_EXCEEDED"


def validate_relative_path(raw: str) -> PurePosixPath:
    """Reject absolute paths, drive letters, ``..``, backslashes, NUL and overlong names."""
    if not raw or len(raw) > MAX_PATH_CHARS or "\x00" in raw or "\\" in raw:
        raise WorkspaceError("invalid path")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise WorkspaceError("absolute path")
    # Check the raw components: PurePosixPath would silently drop "", "." and trailing "/".
    parts = raw.split("/")
    if len(parts) > MAX_DEPTH:
        raise WorkspaceError("invalid path depth")
    for part in parts:
        if part in ("", ".", "..") or len(part) > MAX_COMPONENT_CHARS:
            raise WorkspaceError("invalid path component")
    return PurePosixPath(raw)


@dataclass(frozen=True, slots=True)
class ToolDirs:
    out: Path
    work: Path
    home: Path
    tmp: Path


class Workspace:
    def __init__(self, root: Path, quota_bytes: int) -> None:
        self.root = root
        self.src = root / "src"
        self.out = root / "out"
        self.work = root / "work"
        self.home = root / "home"
        self.tmp = root / "tmp"
        self.quota_bytes = quota_bytes
        self.used_bytes = 0

    def create(self) -> None:
        self.root.mkdir(mode=0o700)
        for directory in (self.src, self.out, self.work, self.home, self.tmp):
            directory.mkdir(mode=0o700)

    def charge(self, size: int) -> None:
        if self.used_bytes + size > self.quota_bytes:
            raise WorkspaceCapacityExceededError(
                f"snapshot exceeds the workspace quota of {self.quota_bytes} bytes"
            )
        self.used_bytes += size

    def tool_dirs(self, tool_id: str) -> ToolDirs:
        """Per-tool directories: a tool can write only these (Landlock), never another tool's
        (no shared HOME/TMPDIR through which one tool could plant configuration for the next)."""
        dirs = ToolDirs(
            out=self.out / tool_id,
            work=self.work / tool_id,
            home=self.home / tool_id,
            tmp=self.tmp / tool_id,
        )
        for directory in (dirs.out, dirs.work, dirs.home, dirs.tmp):
            directory.mkdir(mode=0o700, exist_ok=True)
        return dirs

    def write_file(self, relative: str, content: bytes, repeat: int = 1) -> int:
        """Create ``src/<relative>`` (never following symlinks), charging the quota per chunk."""
        rel = validate_relative_path(relative)
        parent = self.src
        for part in rel.parts[:-1]:
            parent = parent / part
            try:
                parent.mkdir(mode=0o700)
            except FileExistsError:
                if not stat.S_ISDIR(parent.lstat().st_mode):
                    raise WorkspaceError("path component is not a directory") from None
        target = parent / rel.parts[-1]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(target, flags, 0o600)
        written = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                for _ in range(repeat):
                    for start in range(0, max(len(content), 1), CHUNK):
                        piece = content[start : start + CHUNK]
                        if not piece:
                            break
                        self.charge(len(piece))
                        handle.write(piece)
                        written += len(piece)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return written


def tree_bytes(*paths: Path) -> int:
    """Bytes of the regular files under ``paths`` (links never followed). Used to charge what an
    acquisition helper wrote: its own report is not trusted."""
    total = 0
    for path in paths:
        for dirpath, _, filenames in os.walk(path, followlinks=False):
            for name in filenames:
                with contextlib.suppress(OSError):
                    st = os.lstat(os.path.join(dirpath, name))
                    if stat.S_ISREG(st.st_mode):
                        total += st.st_size
    return total


def remove_unsafe_entries(root: Path) -> int:
    """Delete symbolic links and special files (FIFO, socket, device) under ``root``.

    Defence in depth after an acquisition: the helpers never create them (the extractor rejects
    them, the copy skips them, git checks links out as plain files), so a non-zero count means a
    helper misbehaved; the worker reports it.
    """
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames) + filenames:
            path = os.path.join(dirpath, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
                continue
            os.unlink(path)
            removed += 1
            if name in dirnames:
                dirnames.remove(name)
    return removed


class WorkspaceWipeError(RuntimeError):
    """A workspace (or a startup leftover) could not be confirmed removed."""

    code = "WORKSPACE_WIPE_FAILED"

    def __init__(self, path: Path, residual: int, errors: list[str]) -> None:
        super().__init__(f"{path.name}: {residual} entr(ies) left after wipe ({'; '.join(errors)})")
        self.residual = residual


WIPE_ATTEMPTS: Final = 3


def _count_entries(path: Path) -> int:
    """Entries left under ``path`` (without following symlinks); 0 when it is gone."""
    if not os.path.lexists(path):
        return 0
    if path.is_symlink() or not path.is_dir():
        return 1
    count = 1
    for _, dirnames, filenames in os.walk(path, followlinks=False):
        count += len(dirnames) + len(filenames)
    return count


def remove_tree(path: Path, attempts: int = WIPE_ATTEMPTS) -> bool:
    """Remove ``path`` and confirm it is gone. Returns False if it did not exist.

    Never follows symlinks: a symlink (even as ``path`` itself) is unlinked, not its target
    (``shutil.rmtree`` uses ``openat``/``unlinkat`` on Linux, ``avoids_symlink_attacks``).
    Directories a tool made read-only or untraversable get their owner bits back before a
    retry. Raises :class:`WorkspaceWipeError` when entries remain after every attempt; errors
    are collected, never silently ignored.
    """
    if not os.path.lexists(path):
        return False
    errors: list[str] = []

    def on_error(function: object, failed: str, exc: BaseException) -> None:
        del function
        # Exception types only: file names come from the repository and are never logged.
        errors.append(type(exc).__name__)
        with contextlib.suppress(OSError):
            os.chmod(os.path.dirname(failed), 0o700, follow_symlinks=False)
        with contextlib.suppress(OSError):
            if os.path.isdir(failed) and not os.path.islink(failed):
                os.chmod(failed, 0o700)

    for _ in range(attempts):
        if path.is_symlink() or (os.path.lexists(path) and not path.is_dir()):
            with contextlib.suppress(OSError):
                path.unlink()
        elif path.is_dir():
            shutil.rmtree(path, onexc=on_error)
        if not os.path.lexists(path):
            return True
    raise WorkspaceWipeError(path, _count_entries(path), errors[-5:])


class WorkspaceManager:
    def __init__(self, root: Path, quota_bytes: int) -> None:
        self.root = root
        self.quota_bytes = quota_bytes

    def path_for(self, job_id: str) -> Path:
        if not JOB_ID_RE.match(job_id):
            raise WorkspaceError("invalid job id")
        return self.root / job_id

    def create(self, job_id: str) -> Workspace:
        workspace = Workspace(self.path_for(job_id), self.quota_bytes)
        workspace.create()
        return workspace

    def exists(self, job_id: str) -> bool:
        return os.path.lexists(self.path_for(job_id))

    def wipe(self, job_id: str) -> bool:
        """Delete a workspace and confirm it is gone (raises :class:`WorkspaceWipeError`)."""
        return remove_tree(self.path_for(job_id))

    def leftovers(self, keep: set[str]) -> list[Path]:
        """Entries under the root that belong to no live job (``.uploads`` excepted)."""
        if not self.root.is_dir():
            return []
        return sorted(
            entry
            for entry in self.root.iterdir()
            if entry.name != UPLOADS_DIR and entry.name not in keep
        )

    def wipe_leftovers(self, keep: set[str]) -> int:
        """Remove every leftover; raises if any cannot be confirmed removed."""
        removed = 0
        failures: list[WorkspaceWipeError] = []
        for entry in self.leftovers(keep):
            try:
                remove_tree(entry)
                removed += 1
            except WorkspaceWipeError as exc:
                failures.append(exc)
        if failures:
            raise failures[0]
        return removed

    def wipe_all(self) -> int:
        """Startup sweep / purge-all: remove every workspace and pending upload, confirmed."""
        removed = self.wipe_leftovers(keep=set())
        uploads = self.root / UPLOADS_DIR
        if os.path.lexists(uploads):
            remove_tree(uploads)
            removed += 1
        return removed

    def list_workspaces(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(p.name for p in self.root.iterdir() if JOB_ID_RE.match(p.name))

    def free_bytes(self) -> int:
        try:
            stats = os.statvfs(self.root)
        except OSError:
            return 0
        return stats.f_bavail * stats.f_frsize

    def uploads_dir(self) -> Path:
        path = self.root / UPLOADS_DIR
        path.mkdir(mode=0o700, exist_ok=True)
        return path
