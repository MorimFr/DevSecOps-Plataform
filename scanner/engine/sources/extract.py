"""Safe ZIP extractor (SECURITY section 5.1, Q-05, FR-SRC-05).

Run by the worker as a confined process (Landlock: read the intake archive, write the snapshot
directory only, no network; rlimits and a 120 s timeout)::

    python -I extract.py --archive A --dest SRC --result R [--max-bytes N] ...

Never ``extractall``: every entry is checked, then streamed with its bytes counted as they are
written (sizes in the headers are not trusted).

* rejected entries: absolute paths, drive letters, ``..``, ``.``, empty components, backslashes,
  NUL and control characters, overlong names, more than 64 levels, duplicate names, symbolic
  links, devices, FIFOs, sockets, encrypted entries, unsupported compression methods;
* limits: entries <= 100,000; bytes written <= 1 GiB (or the workspace's remaining quota);
  compression ratio <= 100:1 for the whole archive (bytes written / archive size) and per entry
  (bytes written / compressed size) once an entry has produced more than 1 MiB (smaller entries
  cannot form a bomb under the total cap; ADR-033 item 1);
* nested archives are files like any other: never opened;
* the first violation stops the extraction; the worker then wipes the partial snapshot.

Standard library only; it imports nothing from the engine.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_ENTRIES: Final = 100_000
MAX_BYTES: Final = 1024**3
MAX_RATIO: Final = 100
RATIO_FLOOR_BYTES: Final = 1024**2
MAX_DEPTH: Final = 64
MAX_PATH_CHARS: Final = 512
MAX_COMPONENT_CHARS: Final = 255
CHUNK: Final = 1024 * 1024
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE: Final = re.compile(r"^[A-Za-z]:")
SUPPORTED_METHODS: Final = frozenset(
    {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA}
)


class ExtractError(Exception):
    """A rejected archive. ``code`` is reported to the user; ``detail`` never contains data."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class Limits:
    max_entries: int = MAX_ENTRIES
    max_bytes: int = MAX_BYTES
    max_ratio: int = MAX_RATIO
    ratio_floor_bytes: int = RATIO_FLOOR_BYTES


@dataclass(slots=True)
class Stats:
    files: int = 0
    directories: int = 0
    bytes: int = 0


def check_name(name: str) -> tuple[str, ...]:
    """Return the path components of a safe entry name (a trailing ``/`` marks a directory)."""
    if not name or len(name) > MAX_PATH_CHARS:
        raise ExtractError("ZIP_UNSAFE_PATH", "empty or overlong name")
    if "\\" in name or _CONTROL.search(name):
        raise ExtractError("ZIP_UNSAFE_PATH", "backslash or control character")
    if name.startswith("/") or _DRIVE.match(name):
        raise ExtractError("ZIP_UNSAFE_PATH", "absolute path")
    parts = tuple(name[:-1].split("/") if name.endswith("/") else name.split("/"))
    if len(parts) > MAX_DEPTH:
        raise ExtractError("ZIP_UNSAFE_PATH", "too deep")
    for part in parts:
        if part in ("", ".", "..") or len(part) > MAX_COMPONENT_CHARS:
            raise ExtractError("ZIP_UNSAFE_PATH", "invalid component")
    return parts


def check_type(info: zipfile.ZipInfo) -> None:
    if info.flag_bits & 0x1:
        raise ExtractError("ZIP_ENCRYPTED", "encrypted entry")
    if info.compress_type not in SUPPORTED_METHODS:
        raise ExtractError("ZIP_UNSUPPORTED_ENTRY", "unsupported compression method")
    mode = info.external_attr >> 16
    kind = stat.S_IFMT(mode)
    # Only Unix-made archives carry a file type; 0 means "no type recorded" (a regular file).
    if info.create_system == 3 and kind not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise ExtractError("ZIP_UNSUPPORTED_ENTRY", "link, device, FIFO or socket entry")


def _mkdir(root: Path, parts: tuple[str, ...]) -> Path:
    current = root
    for part in parts:
        current = current / part
        try:
            current.mkdir(mode=0o700)
        except FileExistsError:
            if not stat.S_ISDIR(current.lstat().st_mode):
                raise ExtractError("ZIP_UNSAFE_PATH", "path conflict") from None
    return current


def extract(archive: Path, dest: Path, limits: Limits = Limits()) -> Stats:
    archive_size = max(archive.stat().st_size, 1)
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ExtractError("ZIP_INVALID", "not a readable ZIP archive") from exc
    stats = Stats()
    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_entries:
            raise ExtractError("ZIP_TOO_MANY_ENTRIES", f"more than {limits.max_entries} entries")
        seen: set[str] = set()
        for info in infos:
            parts = check_name(info.filename)
            key = "/".join(parts)
            if key in seen:
                raise ExtractError("ZIP_DUPLICATE_ENTRY", "duplicate entry name")
            seen.add(key)
            check_type(info)
            if info.is_dir():
                _mkdir(dest, parts)
                stats.directories += 1
                continue
            parent = _mkdir(dest, parts[:-1])
            stats.bytes += _write_entry(zf, info, parent / parts[-1], stats.bytes, limits)
            stats.files += 1
            if stats.bytes > limits.max_ratio * archive_size:
                raise ExtractError("ZIP_RATIO_EXCEEDED", "archive compression ratio over the limit")
    return stats


def _write_entry(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, total: int, limits: Limits
) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError:
        raise ExtractError("ZIP_UNSAFE_PATH", "path conflict") from None
    written = 0
    compressed = max(info.compress_size, 1)
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info) as src:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if total + written > limits.max_bytes:
                    raise ExtractError("ZIP_TOO_LARGE", "extracted size over the limit")
                if written > limits.ratio_floor_bytes and written > limits.max_ratio * compressed:
                    raise ExtractError(
                        "ZIP_RATIO_EXCEEDED", "entry compression ratio over the limit"
                    )
                out.write(chunk)
    except ExtractError:
        raise
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, NotImplementedError) as exc:
        # CRC mismatch, truncated data, overlapping entries, bad compressed stream.
        raise ExtractError("ZIP_INVALID", "corrupt entry") from exc
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--result", required=True, type=Path)
    parser.add_argument("--max-entries", type=int, default=MAX_ENTRIES)
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    parser.add_argument("--max-ratio", type=int, default=MAX_RATIO)
    args = parser.parse_args(argv)
    limits = Limits(args.max_entries, min(args.max_bytes, MAX_BYTES), args.max_ratio)
    result: dict[str, object]
    try:
        stats = extract(args.archive, args.dest, limits)
        result = {"ok": True, "files": stats.files, "directories": stats.directories,
                  "bytes": stats.bytes}  # fmt: skip
    except ExtractError as exc:
        result = {"ok": False, "code": exc.code, "detail": exc.detail}
    fd = os.open(args.result, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(result, handle)
    return 0 if result["ok"] else 3


if __name__ == "__main__":
    sys.exit(main())
