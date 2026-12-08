"""Local-directory snapshot copy (SECURITY section 5.3, FR-SRC-04).

Run by the worker as a confined process (Landlock: read the alias mount, write the snapshot
directory only, no network)::

    python -I localcopy.py --root /mnt/sources/<alias> --path <relative> --dest SRC --result R

* the operator mounts each allowlisted host directory **read-only** at ``/mnt/sources/<alias>``;
  a mount that is not read-only is refused (fail closed);
* the user's relative path is validated (no absolute path, drive letter, ``..``, ``.``, empty
  component, backslash or control character) and must resolve inside the alias root;
* the tree is walked without following any symbolic link: links, devices, FIFOs and sockets are
  skipped and counted (reported to the user), never copied or dereferenced;
* the same limits as a ZIP: <= 100,000 entries, <= 1 GiB (or the remaining workspace quota),
  depth <= 64; files are opened with ``O_NOFOLLOW`` and re-checked with ``fstat``.

Standard library only; it imports nothing from the engine.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_ENTRIES: Final = 100_000
MAX_BYTES: Final = 1024**3
MAX_DEPTH: Final = 64
MAX_PATH_CHARS: Final = 512
MAX_COMPONENT_CHARS: Final = 255
CHUNK: Final = 1024 * 1024
ALIAS_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE: Final = re.compile(r"^[A-Za-z]:")


class CopyError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(slots=True)
class Stats:
    files: int = 0
    directories: int = 0
    bytes: int = 0
    skipped_links: int = 0
    skipped_special: int = 0


def check_relative(raw: str) -> tuple[str, ...]:
    """Components of the user's relative path ("" or "." = the alias root)."""
    if raw in ("", "."):
        return ()
    if len(raw) > MAX_PATH_CHARS or "\\" in raw or _CONTROL.search(raw) or "%" in raw:
        raise CopyError("LOCAL_PATH_INVALID", "invalid character")
    if raw.startswith("/") or _DRIVE.match(raw):
        raise CopyError("LOCAL_PATH_INVALID", "absolute path")
    parts = tuple(raw.rstrip("/").split("/"))
    if len(parts) > MAX_DEPTH:
        raise CopyError("LOCAL_PATH_INVALID", "too deep")
    for part in parts:
        if part in ("", ".", "..") or len(part) > MAX_COMPONENT_CHARS:
            raise CopyError("LOCAL_PATH_INVALID", "invalid component")
    return parts


def is_read_only_mount(path: Path) -> bool:
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def resolve_start(root: Path, parts: tuple[str, ...]) -> Path:
    """The start directory, reached without following links and kept inside the root."""
    try:
        real_root = root.resolve(strict=True)
    except OSError as exc:
        raise CopyError("LOCAL_SOURCE_NOT_FOUND", "alias root missing") from exc
    current = real_root
    for part in parts:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError as exc:
            raise CopyError("LOCAL_PATH_NOT_FOUND", "path not found") from exc
        if stat.S_ISLNK(mode):
            raise CopyError("LOCAL_PATH_INVALID", "path goes through a symbolic link")
        if not stat.S_ISDIR(mode):
            raise CopyError("LOCAL_PATH_INVALID", "not a directory")
    if os.path.commonpath([str(real_root), str(current.resolve(strict=True))]) != str(real_root):
        raise CopyError("LOCAL_PATH_INVALID", "outside the alias root")
    return current


def copy_tree(root: Path, rel: str, dest: Path, max_entries: int = MAX_ENTRIES,
              max_bytes: int = MAX_BYTES, require_read_only: bool = True) -> Stats:  # fmt: skip
    if require_read_only and not is_read_only_mount(root):
        raise CopyError("LOCAL_SOURCE_NOT_READ_ONLY", "the alias is not mounted read-only")
    start = resolve_start(root, check_relative(rel))
    stats = Stats()
    _copy_dir(start, dest, 0, stats, max_entries, max_bytes)
    return stats


def _copy_dir(src: Path, dst: Path, depth: int, stats: Stats, max_entries: int,
              max_bytes: int) -> None:  # fmt: skip
    if depth > MAX_DEPTH:
        raise CopyError("LOCAL_TOO_DEEP", "directory depth over the limit")
    with os.scandir(src) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            if stats.files + stats.directories + 1 > max_entries:
                raise CopyError("LOCAL_TOO_MANY_ENTRIES", f"more than {max_entries} entries")
            name = entry.name
            if len(name) > MAX_COMPONENT_CHARS or _CONTROL.search(name) or "\\" in name:
                stats.skipped_special += 1
                continue
            st = entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                stats.skipped_links += 1
            elif stat.S_ISDIR(st.st_mode):
                target = dst / name
                target.mkdir(mode=0o700)
                stats.directories += 1
                _copy_dir(Path(entry.path), target, depth + 1, stats, max_entries, max_bytes)
            elif stat.S_ISREG(st.st_mode):
                stats.bytes += _copy_file(Path(entry.path), dst / name, stats.bytes, max_bytes)
                stats.files += 1
            else:
                stats.skipped_special += 1


def _copy_file(src: Path, dst: Path, total: int, max_bytes: int) -> int:
    in_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(in_fd).st_mode):
            raise CopyError("LOCAL_PATH_INVALID", "entry changed type during the copy")
        out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600)  # fmt: skip
        written = 0
        with os.fdopen(out_fd, "wb") as out:
            while chunk := os.read(in_fd, CHUNK):
                written += len(chunk)
                if total + written > max_bytes:
                    raise CopyError("LOCAL_TOO_LARGE", "snapshot size over the limit")
                out.write(chunk)
        return written
    finally:
        os.close(in_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--path", default="")
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--result", required=True, type=Path)
    parser.add_argument("--max-entries", type=int, default=MAX_ENTRIES)
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    args = parser.parse_args(argv)
    result: dict[str, object]
    try:
        stats = copy_tree(args.root, args.path, args.dest, min(args.max_entries, MAX_ENTRIES),
                          min(args.max_bytes, MAX_BYTES))  # fmt: skip
        result = {"ok": True, "files": stats.files, "directories": stats.directories,
                  "bytes": stats.bytes, "skipped_links": stats.skipped_links,
                  "skipped_special": stats.skipped_special}  # fmt: skip
    except CopyError as exc:
        result = {"ok": False, "code": exc.code, "detail": exc.detail}
    except OSError:
        result = {"ok": False, "code": "LOCAL_READ_FAILED", "detail": "read error"}
    fd = os.open(args.result, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(result, handle)
    return 0 if result["ok"] else 3


if __name__ == "__main__":
    sys.exit(main())
