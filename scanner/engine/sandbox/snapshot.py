"""Snapshot integrity guard (Phase 02 review, 3.3; Phase 03 preliminary correction).

Landlock keeps tools from writing, truncating, creating, removing, renaming or hard-linking
anything in the snapshot, but it does not control ``chmod``, ``utimes`` or extended attributes: a
tool of the same UID could ``chmod 000`` files so that the next tool silently skips them, back-date
them, or attach ``user.*`` attributes. The worker therefore records, after acquisition, every
entry's type, owner, permission bits, size, inode, modification time, change time and extended
attributes, and after every tool:

1. compares the tree with that manifest;
2. restores what it can (permission bits parents first, modification times, extended attributes);
3. compares again. Anything still different, or any structural change (an entry added, removed,
   replaced or resized), means the snapshot **cannot** be restored: :meth:`SnapshotGuard.check`
   reports it as ``unrestorable`` and the executor stops the analysis (no later tool may read a
   snapshot whose integrity is not proven).

The change time (``ctime``) cannot be set from user space. It is the tamper evidence for anything
the other fields would miss (a ``chmod`` undone by the tool itself, an attribute set then removed):
a changed ``ctime`` with nothing else different still counts as a change, so the tool is failed,
but nothing needs repairing. After a repair the guard re-baselines ``ctime`` (its own repair
changed it). Access times are ignored: reading a file legitimately updates them.
"""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final

# Extended attributes of a snapshot entry are recorded up to these bounds; beyond them the entry
# is treated as unrestorable (a snapshot never legitimately carries large attributes: acquisition
# writes plain files).
MAX_XATTRS_PER_ENTRY: Final = 32
MAX_XATTR_VALUE: Final = 64 * 1024
_NO_XATTR_ERRNOS: Final = frozenset(
    {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM, errno.ENODATA, errno.ENOENT}
)
# Reading user.* attributes needs read permission: a tool that did ``chmod 000`` also hides
# them. The marker (a name no attribute can have) makes the entry differ until its mode is
# repaired and the attributes are read again.
UNREADABLE: Final = (("\x00unreadable", b""),)


@dataclass(frozen=True, slots=True)
class Entry:
    kind: int
    mode: int
    size: int
    inode: int
    uid: int = 0
    gid: int = 0
    mtime_ns: int = 0
    ctime_ns: int = 0
    xattrs: tuple[tuple[str, bytes], ...] = ()

    def same_content_identity(self, other: Entry) -> bool:
        """Type, inode and (for files) size: what a repair can never restore."""
        if (self.kind, self.inode) != (other.kind, other.inode):
            return False
        return self.kind != stat.S_IFREG or self.size == other.size


@dataclass(slots=True)
class GuardReport:
    """Outcome of one check. ``changes`` counts entries found different before any repair."""

    changes: int = 0
    restored: int = 0
    unrestorable: int = 0
    kinds: dict[str, int] = field(default_factory=dict)

    @property
    def intact(self) -> bool:
        return self.changes == 0

    def note(self, kind: str) -> None:
        self.kinds[kind] = self.kinds.get(kind, 0) + 1

    def summary(self) -> str:
        detail = ",".join(f"{k}:{v}" for k, v in sorted(self.kinds.items()))
        return (
            f"changes={self.changes};restored={self.restored};"
            f"unrestorable={self.unrestorable};{detail}"
        )[:280]


class SnapshotIntegrityError(RuntimeError):
    """The snapshot differs from its manifest and could not be restored."""

    code = "SNAPSHOT_INTEGRITY_LOST"


def _xattrs(path: str, kind: int) -> tuple[tuple[str, bytes], ...]:
    if kind == stat.S_IFLNK:
        return ()  # user.* attributes are not allowed on symlinks
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in _NO_XATTR_ERRNOS:
            return ()
        if exc.errno == errno.EACCES:
            return UNREADABLE
        raise
    values: list[tuple[str, bytes]] = []
    for name in sorted(names)[: MAX_XATTRS_PER_ENTRY + 1]:
        try:
            value = os.getxattr(path, name, follow_symlinks=False)
        except OSError as exc:
            if exc.errno in _NO_XATTR_ERRNOS:
                continue
            if exc.errno == errno.EACCES:
                return UNREADABLE
            raise
        values.append((name, value[: MAX_XATTR_VALUE + 1]))
    return tuple(values)


def _entry(path: str) -> Entry:
    st = os.lstat(path)
    kind = stat.S_IFMT(st.st_mode)
    return Entry(
        kind=kind,
        mode=stat.S_IMODE(st.st_mode),
        size=st.st_size,
        inode=st.st_ino,
        uid=st.st_uid,
        gid=st.st_gid,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
        xattrs=_xattrs(path, kind),
    )


def manifest(root: Path) -> dict[str, Entry]:
    """Every entry under ``root`` (``"."`` is the root), symlinks not followed."""
    result = {".": _entry(str(root))}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in (*dirnames, *filenames):
            path = base / name
            try:
                result[path.relative_to(root).as_posix()] = _entry(str(path))
            except OSError:
                continue
    return result


def _depth_order(rel: str) -> tuple[int, str]:
    return (0 if rel == "." else rel.count("/") + 1, rel)


def _restore_xattrs(path: str, want: Entry, have: Entry) -> None:
    if have.xattrs == UNREADABLE:
        raise PermissionError(errno.EACCES, "extended attributes unreadable")
    wanted = dict(want.xattrs)
    current = dict(have.xattrs)
    for name in current.keys() - wanted.keys():
        os.removexattr(path, name, follow_symlinks=False)
    for name, value in wanted.items():
        if current.get(name) != value:
            os.setxattr(path, name, value, follow_symlinks=False)


def _repair(path: str, want: Entry, have: Entry, report: GuardReport) -> None:
    """Restore permission bits, modification time and extended attributes of one entry."""
    if want.kind != stat.S_IFLNK and have.mode != want.mode:
        os.chmod(path, want.mode, follow_symlinks=False)
        have = _entry(path)  # attributes may be readable only now
    if want.xattrs != have.xattrs:
        _restore_xattrs(path, want, have)
    if have.mtime_ns != want.mtime_ns:
        # Keep the current access time; only the modification time is part of the manifest.
        atime_ns = os.lstat(path).st_atime_ns
        os.utime(path, ns=(atime_ns, want.mtime_ns), follow_symlinks=False)
    report.restored += 1


def _differences(want: Entry, have: Entry) -> list[str]:
    kinds: list[str] = []
    if not want.same_content_identity(have):
        kinds.append("replaced")
        return kinds
    if want.kind != stat.S_IFLNK and want.mode != have.mode:
        kinds.append("mode")
    if (want.uid, want.gid) != (have.uid, have.gid):
        kinds.append("owner")
    if want.mtime_ns != have.mtime_ns:
        kinds.append("mtime")
    if want.xattrs != have.xattrs:
        kinds.append("xattr")
    if want.ctime_ns != have.ctime_ns and not kinds:
        kinds.append("ctime")
    return kinds


REPAIRABLE: Final = frozenset({"mode", "mtime", "xattr"})


def verify_and_restore(root: Path, expected: Mapping[str, Entry]) -> GuardReport:
    """Compare ``root`` with ``expected``, repair what can be repaired, report the rest."""
    report = GuardReport()
    # Pass 1: repair, parents first (a directory made untraversable hides its children).
    for rel in sorted(expected, key=_depth_order):
        want = expected[rel]
        path = str(root) if rel == "." else str(root / rel)
        try:
            have = _entry(path)
        except OSError:
            report.changes += 1
            report.note("missing")
            continue  # counted as unrestorable below
        kinds = _differences(want, have)
        if not kinds:
            continue
        report.changes += 1
        for kind in kinds:
            report.note(kind)
        if set(kinds) & REPAIRABLE and "replaced" not in kinds:
            try:
                _repair(path, want, have, report)
            except OSError:
                report.note("repair_error")
    # Pass 2: what is still different (or was never there) cannot be restored.
    current = manifest(root)
    for rel, want in expected.items():
        now = current.get(rel)
        if now is None:
            report.unrestorable += 1
            continue
        remaining = [k for k in _differences(want, now) if k != "ctime"]
        if remaining:
            report.unrestorable += 1
    added = set(current) - set(expected)
    if added:
        report.changes += len(added)
        report.unrestorable += len(added)
        report.note("added")
    return report


class SnapshotGuard:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.expected = manifest(root)

    def check(self) -> GuardReport:
        """Verify, repair, and re-baseline the change times after a successful repair."""
        report = verify_and_restore(self.root, self.expected)
        if report.changes and not report.unrestorable:
            current = manifest(self.root)
            # Every other field matches again (checked above); the repair itself moved ctime.
            self.expected = {
                rel: replace(want, ctime_ns=current[rel].ctime_ns)
                for rel, want in self.expected.items()
            }
        return report
