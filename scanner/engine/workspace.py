"""Per-analysis workspaces on the ``/workspaces`` tmpfs (ADR-022).

Layout of ``/workspaces/<job_id>/`` (mode 0700): ``src/`` snapshot, ``out/<tool>/`` raw tool
output, ``work/<tool>/`` tool cwd (outside the snapshot, ADR-018), ``home/`` and ``tmp/``.
Capacity is accounted on bytes actually written; exceeding the quota fails the analysis with
``WORKSPACE_CAPACITY_EXCEEDED`` (ST-DATA-04).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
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

    def tool_dirs(self, tool_id: str) -> tuple[Path, Path]:
        out = self.out / tool_id
        work = self.work / tool_id
        out.mkdir(mode=0o700, exist_ok=True)
        work.mkdir(mode=0o700, exist_ok=True)
        return out, work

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


def _on_rmtree_error(function: object, path: str, exc: BaseException) -> None:
    # Restore owner permissions on directories a tool made read-only, then retry once.
    del function, exc
    try:
        parent = os.path.dirname(path)
        os.chmod(parent, 0o700)
        if os.path.isdir(path) and not os.path.islink(path):
            os.chmod(path, 0o700)
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.unlink(path)
    except OSError:
        pass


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
        return self.path_for(job_id).exists()

    def wipe(self, job_id: str) -> bool:
        """Delete a workspace. ``shutil.rmtree`` never follows symlinks on Linux."""
        path = self.path_for(job_id)
        if not path.exists():
            return False
        shutil.rmtree(path, onexc=_on_rmtree_error)
        return not path.exists()

    def wipe_all(self) -> int:
        """Startup sweep / purge-all: remove every workspace and pending upload."""
        removed = 0
        if not self.root.is_dir():
            return 0
        for entry in self.root.iterdir():
            if entry.is_symlink() or entry.is_file():
                entry.unlink(missing_ok=True)
            else:
                shutil.rmtree(entry, onexc=_on_rmtree_error)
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
