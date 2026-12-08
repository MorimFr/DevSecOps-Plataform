"""Snapshot metadata guard (Phase 02 review, 3.3).

Landlock keeps tools from writing, truncating, creating, removing, renaming or hard-linking
anything in the snapshot, but it does not control ``chmod``/``utimes``/xattrs: a tool of the same
UID could ``chmod 000`` files so that the next tool silently skips them. The worker records each
entry's type, permission bits, size and inode after acquisition and, after every tool, restores
changed permission bits (parents first) and reports any difference. The tool that caused it is
marked ``FAILED`` and its output is discarded.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Entry:
    kind: int
    mode: int
    size: int
    inode: int


def _entry(st: os.stat_result) -> Entry:
    return Entry(stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), st.st_size, st.st_ino)


def manifest(root: Path) -> dict[str, Entry]:
    """Every entry under ``root`` (``"."`` is the root), symlinks not followed."""
    result = {".": _entry(os.lstat(root))}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in (*dirnames, *filenames):
            path = base / name
            try:
                result[path.relative_to(root).as_posix()] = _entry(os.lstat(path))
            except OSError:
                continue
    return result


def verify_and_restore(root: Path, expected: dict[str, Entry]) -> int:
    """Restore changed permission bits and return the number of differences found."""
    differences = 0
    for rel in sorted(expected, key=lambda r: (0 if r == "." else r.count("/") + 1, r)):
        want = expected[rel]
        path = root if rel == "." else root / rel
        try:
            st = os.lstat(path)
        except OSError:
            continue  # counted below, once the tree is readable again
        if want.kind == stat.S_IFLNK:
            continue  # symlink permission bits are meaningless on Linux
        if stat.S_IMODE(st.st_mode) != want.mode:
            differences += 1
            os.chmod(path, want.mode, follow_symlinks=False)
    current = manifest(root)
    for rel, want in expected.items():
        have = current.get(rel)
        if have is None or (have.kind, have.inode) != (want.kind, want.inode):
            differences += 1
        elif want.kind == stat.S_IFREG and have.size != want.size:
            differences += 1  # directory sizes are file-system specific: files only
    differences += len(set(current) - set(expected))
    return differences


class SnapshotGuard:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.expected = manifest(root)

    def check(self) -> int:
        return verify_and_restore(self.root, self.expected)
