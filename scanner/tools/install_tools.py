"""Build-time installer of the pinned scanner tools (Phase 03, ADR-013/014). Never runs at runtime.

Downloads each artefact over HTTPS, verifies its SHA-256 against the pin passed on the command line
(``VERSIONS.md``), and extracts it with the safe ``tarfile`` data filter or a checked zip walk:
no absolute path, no ``..``, no link escaping the destination. A mismatch fails the image build.

Standard library only (the slim base image has no curl/unzip).

    python -I install_tools.py tar  URL SHA256 DEST [MEMBER...]
    python -I install_tools.py zip  URL SHA256 DEST
    python -I install_tools.py rules URL SHA256 DEST DIR...
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

MAX_BYTES = 512 * 1024 * 1024
RULE_SUFFIXES = (".yaml", ".yml")
NOT_RULES = (".test.yaml", ".test.yml", ".fixed.yaml", ".fixed.yml")


def fetch(url: str, sha256: str) -> bytes:
    if not url.startswith("https://"):
        raise SystemExit(f"refusing a non-HTTPS URL: {url}")
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310 - https only, pinned digest
        data: bytes = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SystemExit(f"{url}: larger than {MAX_BYTES} bytes")
    digest = hashlib.sha256(data).hexdigest()
    if digest != sha256.lower():
        raise SystemExit(f"{url}: SHA-256 mismatch (got {digest}, pinned {sha256})")
    print(f"verified {url} ({len(data)} bytes, sha256 {digest})")
    return data


def _safe_relative(name: str, strip: int) -> PurePosixPath | None:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise SystemExit(f"unsafe archive member: {name}")
    parts = path.parts[strip:]
    return PurePosixPath(*parts) if parts else None


def install_tar(data: bytes, dest: Path, members: list[str]) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        wanted = [m for m in archive.getmembers() if not members or m.name in members]
        if members and {m.name for m in wanted} != set(members):
            raise SystemExit(f"members missing from archive: {members}")
        archive.extractall(dest, members=wanted, filter="data")
    for name in members:
        os.chmod(dest / name, 0o755)


def install_zip(data: bytes, dest: Path) -> None:
    """Extract a zip whose single top-level directory is stripped. Symlinks are skipped (the
    SonarScanner archive uses them only for duplicate licence texts); modes are kept for regular
    files, without setuid/setgid/sticky bits."""
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            rel = _safe_relative(info.filename, 1)
            if rel is None:
                continue
            mode = info.external_attr >> 16
            target = dest / rel
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if stat.S_ISLNK(mode):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, open(target, "xb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, (stat.S_IMODE(mode) & 0o755) or 0o644)


def install_rules(data: bytes, dest: Path, dirs: list[str]) -> None:
    """Vendor the Semgrep rule directories named in ``dirs``: rule files only (YAML, no tests,
    no autofix fixtures, no examples), plus the licence."""
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            rel = _safe_relative(member.name, 1)
            if rel is None or not member.isfile():
                continue
            if rel.as_posix() == "LICENSE":
                target = dest / "LICENSE"
            elif rel.parts[0] in dirs and rel.name.endswith(RULE_SUFFIXES):
                if rel.name.endswith(NOT_RULES):
                    continue
                target = dest / rel
                count += 1
            else:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            assert source is not None
            with source, open(target, "xb") as out:
                shutil.copyfileobj(source, out)
            os.chmod(target, 0o644)
    if count == 0:
        raise SystemExit("no rule file vendored")
    print(f"vendored {count} rule files from {len(dirs)} directories")


def write_manifest(dest: Path, pairs: list[str]) -> None:
    """Pinned versions read by the adapters (no tool is run just to print its version)."""
    versions = dict(pair.split("=", 1) for pair in pairs)
    dest.write_text(json.dumps(versions, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(dest, 0o644)


def main(argv: list[str]) -> int:
    if argv[0] == "manifest":
        write_manifest(Path(argv[1]), argv[2:])
        return 0
    kind, url, sha256, dest, *rest = argv
    data = fetch(url, sha256)
    if kind == "tar":
        install_tar(data, Path(dest), rest)
    elif kind == "zip":
        install_zip(data, Path(dest))
    elif kind == "rules":
        install_rules(data, Path(dest), rest)
    else:
        raise SystemExit(f"unknown kind {kind}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
