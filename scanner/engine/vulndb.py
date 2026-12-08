"""Trivy vulnerability database in the scanner's tool cache (ADR-013, ADR-021).

Layout on the ``tool_cache`` volume (``/cache``, the only persistent path of the scanner; it holds
public, non-sensitive data only: never source code, results or credentials)::

    /cache/trivy-db/
      current                 # name of the live version directory (written by rename: atomic)
      v-<digest12>/db/trivy.db
      v-<digest12>/db/metadata.json
      v-<digest12>/dsp.json   # what the fetcher verified: layer digest, size, fetch time
      staging-<random>/       # a fetch in progress (removed if it fails)

* Scans read ``v-<…>`` **read-only** (Landlock) with ``--skip-db-update --offline-scan``; they
  never write the cache and never reach the network (ADR-021).
* Updates run only in a maintenance egress window, with no active analysis: the fetcher
  (``vulndb_fetch.py``, confined, gateway port only) writes a staging directory; the worker
  validates it (bolt magic, metadata schema 2) and switches ``current`` by rename. Old versions
  are removed after the switch.
* Freshness comes from Trivy's own metadata (``UpdatedAt``): older than ``STALE_AFTER`` is
  *stale* (the analysis says so, coverage ``REDUCED``); missing or unreadable is *absent* (Trivy
  fails, the analysis says how to update).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from dsp_common.contracts import VulnDbInfo

CACHE_ROOT: Final = Path(os.environ.get("DSP_TOOL_CACHE", "/cache"))
STALE_AFTER_HOURS: Final = 7 * 24
SCHEMA_VERSION: Final = 2
BOLT_MAGIC: Final = b"\xed\xda\x0c\xed"
BOLT_MAGIC_OFFSET: Final = 16
MAX_METADATA_BYTES: Final = 64 * 1024
_VERSION_DIR: Final = re.compile(r"^v-[0-9a-f]{12}$")
_STAGING_DIR: Final = re.compile(r"^staging-[0-9a-f]{16}$")


class VulnDbError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class DbLocation:
    """A validated DB version: ``cache_dir`` is what Trivy gets as ``--cache-dir``."""

    cache_dir: Path
    info: VulnDbInfo


def _parse_time(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _read_small(path: Path, limit: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        data = handle.read(limit + 1)
    return data if len(data) <= limit else None


def validate(version_dir: Path, now: datetime | None = None) -> VulnDbInfo:
    """Check one version directory and describe it. Never raises."""
    db_dir = version_dir / "db"
    raw_meta = _read_small(db_dir / "metadata.json", MAX_METADATA_BYTES)
    if raw_meta is None:
        return VulnDbInfo(present=False, error="metadata.json missing")
    try:
        meta = json.loads(raw_meta)
    except ValueError:
        return VulnDbInfo(present=False, error="metadata.json unreadable")
    if not isinstance(meta, dict):
        return VulnDbInfo(present=False, error="metadata.json unreadable")
    version = meta.get("Version")
    if version != SCHEMA_VERSION:
        return VulnDbInfo(
            present=False,
            schema_version=version if isinstance(version, int) else None,
            error=f"incompatible DB schema (expected {SCHEMA_VERSION})",
        )
    head = _read_small_prefix(db_dir / "trivy.db", BOLT_MAGIC_OFFSET + len(BOLT_MAGIC))
    if head is None or head[BOLT_MAGIC_OFFSET:] != BOLT_MAGIC:
        return VulnDbInfo(present=False, schema_version=version, error="trivy.db invalid")
    updated = _parse_time(meta.get("UpdatedAt"))
    extra: dict[str, object] = {}
    raw_extra = _read_small(version_dir / "dsp.json", MAX_METADATA_BYTES)
    if raw_extra is not None:
        try:
            loaded = json.loads(raw_extra)
            extra = loaded if isinstance(loaded, dict) else {}
        except ValueError:
            extra = {}
    current = now or datetime.now(UTC)
    age = (current - updated).total_seconds() / 3600 if updated else None
    digest = extra.get("digest")
    downloaded = extra.get("downloaded_at")
    return VulnDbInfo(
        present=True,
        schema_version=version,
        updated_at=updated.isoformat() if updated else None,
        next_update=str(meta.get("NextUpdate"))[:64] if meta.get("NextUpdate") else None,
        downloaded_at=str(downloaded)[:64] if isinstance(downloaded, str) else None,
        age_hours=round(age, 1) if age is not None else None,
        stale=age is None or age > STALE_AFTER_HOURS,
        digest=str(digest)[:80] if isinstance(digest, str) else None,
    )


def _read_small_prefix(path: Path, size: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        return handle.read(size)


class VulnDbStore:
    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or CACHE_ROOT) / "trivy-db"

    def ensure(self) -> bool:
        try:
            self.root.mkdir(mode=0o755, parents=False, exist_ok=True)
        except OSError:
            return False
        return self.root.is_dir() and not self.root.is_symlink()

    def _current_name(self) -> str | None:
        raw = _read_small(self.root / "current", 64)
        if raw is None:
            return None
        name = raw.decode("ascii", "replace").strip()
        return name if _VERSION_DIR.match(name) else None

    def current(self, now: datetime | None = None) -> DbLocation | None:
        name = self._current_name()
        if name is None:
            return None
        version_dir = self.root / name
        if version_dir.is_symlink() or not version_dir.is_dir():
            return None
        info = validate(version_dir, now)
        if not info.present:
            return None
        return DbLocation(cache_dir=version_dir, info=info)

    def info(self, now: datetime | None = None) -> VulnDbInfo:
        if not self.root.parent.is_dir():
            return VulnDbInfo(present=False, error="tool cache not mounted")
        name = self._current_name()
        if name is None:
            return VulnDbInfo(present=False, error="no vulnerability DB: run the update")
        version_dir = self.root / name
        if version_dir.is_symlink() or not version_dir.is_dir():
            return VulnDbInfo(present=False, error="vulnerability DB missing: run the update")
        return validate(version_dir, now)

    # --- update -------------------------------------------------------------------------
    def new_staging(self) -> Path:
        if not self.ensure():
            raise VulnDbError("CACHE_UNAVAILABLE")
        self.remove_stale_staging()
        path = self.root / f"staging-{secrets.token_hex(8)}"
        path.mkdir(mode=0o700)
        return path

    def promote(self, staging: Path, digest: str) -> VulnDbInfo:
        """Validate a fetched staging directory and make it current (rename: atomic)."""
        info = validate(staging)
        if not info.present:
            shutil.rmtree(staging, ignore_errors=True)
            raise VulnDbError("DB_INVALID")
        name = f"v-{digest.removeprefix('sha256:')[:12]}"
        if not _VERSION_DIR.match(name):
            shutil.rmtree(staging, ignore_errors=True)
            raise VulnDbError("DB_INVALID")
        target = self.root / name
        if target.exists():
            shutil.rmtree(staging, ignore_errors=True)
        else:
            # Same UID as the tools: 0700 lets them read it (Landlock keeps it read-only).
            os.rename(staging, target)
        pointer = self.root / f".current-{secrets.token_hex(4)}"
        pointer.write_text(name + "\n", encoding="ascii")
        os.rename(pointer, self.root / "current")
        self.remove_old(keep=name)
        return validate(target)

    def remove_stale_staging(self) -> None:
        for entry in self.root.iterdir():
            if _STAGING_DIR.match(entry.name) and not entry.is_symlink():
                shutil.rmtree(entry, ignore_errors=True)

    def remove_old(self, keep: str) -> None:
        for entry in self.root.iterdir():
            if _VERSION_DIR.match(entry.name) and entry.name != keep and not entry.is_symlink():
                shutil.rmtree(entry, ignore_errors=True)
            elif entry.name.startswith(".current-"):
                entry.unlink(missing_ok=True)
