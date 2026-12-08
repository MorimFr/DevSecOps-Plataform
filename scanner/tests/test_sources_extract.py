"""Safe ZIP extractor (SECURITY section 5.1): ST-ZIP-01...05 and the limits at their boundaries.

Every archive is generated here (synthetic data only). The worker-level tests (confined run,
intake removal ST-ZIP-06) are in ``test_sources_jobs.py``.
"""

from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from pathlib import Path

import pytest

from engine.sources import extract
from engine.sources.extract import ExtractError, Limits


def make_zip(
    path: Path, entries: list[tuple[str, bytes]], method: int = zipfile.ZIP_DEFLATED
) -> Path:
    with zipfile.ZipFile(path, "w", compression=method) as zf:
        for name, data in entries:
            zf.writestr(zipfile.ZipInfo(name), data, compress_type=method)
    return path


def raw_zip(path: Path, infos: list[tuple[zipfile.ZipInfo, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for info, data in infos:
            zf.writestr(info, data)
    return path


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    path = tmp_path / "src"
    path.mkdir()
    return path


@pytest.fixture
def sentinel(tmp_path: Path) -> Path:
    """A directory next to the destination that no entry may touch."""
    path = tmp_path / "sentinel"
    path.mkdir()
    (path / "keep.txt").write_text("unchanged")
    return path


def test_extracts_files_and_directories(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(
        tmp_path / "ok.zip",
        [("app/", b""), ("app/main.py", b"print('hi')\n"), ("README.md", b"# demo\n")],
    )
    stats = extract.extract(archive, dest)
    assert (stats.files, stats.directories, stats.bytes) == (2, 1, 19)
    assert (dest / "app" / "main.py").read_bytes() == b"print('hi')\n"
    assert stat.S_IMODE((dest / "README.md").stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "name",
    [
        "../escape.txt",
        "a/../../escape.txt",
        "/etc/passwd",
        "C:/Windows/evil.txt",
        "c:evil.txt",
        "a\\..\\escape.txt",
        "dir\\file.txt",
        "a/\x00b.txt",
        "a/\x1fb.txt",
        "./a.txt",
        "a//b.txt",
        "a/./b.txt",
        "x" * 256,
        "/".join(["d"] * 65) + "/f",
    ],
)
def test_st_zip_01_unsafe_names_are_rejected(name: str) -> None:
    # zipfile rewrites some names when it writes or reads an archive (backslashes, drive
    # letters): the name check is tested on the raw value, the extraction below on real archives.
    with pytest.raises(ExtractError) as exc:
        extract.check_name(name)
    assert exc.value.code == "ZIP_UNSAFE_PATH"


@pytest.mark.parametrize(
    "name", ["../sentinel/keep.txt", "a/../../sentinel/x.txt", "/abs.txt", "a//b"]
)
def test_st_zip_01_unsafe_names_in_real_archives(
    tmp_path: Path, dest: Path, sentinel: Path, name: str
) -> None:
    info = zipfile.ZipInfo("placeholder-name-00000000")
    archive = raw_zip(tmp_path / "slip.zip", [(info, b"pwned")])
    # Write the hostile name into both headers, as a crafted archive would carry it.
    raw = archive.read_bytes().replace(
        b"placeholder-name-00000000", name.encode().ljust(25, b"x")[:25]
    )
    archive.write_bytes(raw)
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_UNSAFE_PATH"
    assert sorted(p.name for p in sentinel.iterdir()) == ["keep.txt"]
    assert (sentinel / "keep.txt").read_text() == "unchanged"
    assert list(dest.iterdir()) == []


def test_st_zip_01_traversal_entry_in_a_real_archive(
    tmp_path: Path, dest: Path, sentinel: Path
) -> None:
    # writestr keeps "../" in the stored name: the archive really carries the traversal.
    archive = make_zip(tmp_path / "slip.zip", [("ok.txt", b"1"), ("../sentinel/keep.txt", b"x")])
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_UNSAFE_PATH"
    assert (sentinel / "keep.txt").read_text() == "unchanged"


def _typed(name: str, file_type: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (file_type | 0o777) << 16
    return info


@pytest.mark.parametrize(
    "file_type", [stat.S_IFLNK, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK]
)
def test_st_zip_02_links_and_special_entries_are_rejected(
    tmp_path: Path, dest: Path, file_type: int
) -> None:
    archive = raw_zip(tmp_path / "typed.zip", [(_typed("link", file_type), b"/etc/passwd")])
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_UNSUPPORTED_ENTRY"
    assert not os.path.lexists(dest / "link")


def test_st_zip_02_windows_entries_without_type_are_plain_files(tmp_path: Path, dest: Path) -> None:
    info = zipfile.ZipInfo("plain.txt")
    info.create_system = 0
    info.external_attr = 0x20  # MS-DOS archive bit
    archive = raw_zip(tmp_path / "dos.zip", [(info, b"text")])
    extract.extract(archive, dest)
    assert (dest / "plain.txt").read_bytes() == b"text"


def test_st_zip_03_ratio_bomb_is_rejected_at_the_threshold(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "bomb.zip", [("zeros.bin", b"\0" * (8 * 1024 * 1024))])
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_RATIO_EXCEEDED"
    # Stopped as soon as the entry passed the floor: never the whole 8 MiB.
    written = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file())
    assert written <= 2 * 1024 * 1024


def test_st_zip_03_whole_archive_ratio(tmp_path: Path, dest: Path) -> None:
    # Many entries, each under the per-entry floor, together far over 100:1.
    entries = [(f"f{i}.txt", b"a" * 200_000) for i in range(60)]
    archive = make_zip(tmp_path / "many.zip", entries)
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_RATIO_EXCEEDED"


def test_st_zip_03_nested_archives_are_never_opened(tmp_path: Path, dest: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inner.txt", b"inside")
    archive = make_zip(
        tmp_path / "outer.zip", [("nested.zip", inner.getvalue())], zipfile.ZIP_STORED
    )
    stats = extract.extract(archive, dest)
    assert stats.files == 1
    assert (dest / "nested.zip").read_bytes() == inner.getvalue()
    assert not (dest / "inner.txt").exists()


def test_st_zip_03_ratio_accepted_at_its_value(tmp_path: Path, dest: Path) -> None:
    # A STORED archive has a ratio below 1: accepted whatever its size under the cap.
    archive = make_zip(
        tmp_path / "stored.zip", [("data.bin", os.urandom(2 * 1024 * 1024))], zipfile.ZIP_STORED
    )
    assert extract.extract(archive, dest).bytes == 2 * 1024 * 1024


def test_st_zip_04_entry_count_boundary(tmp_path: Path) -> None:
    entries = [(f"f{i}.txt", b"") for i in range(10)]
    archive = make_zip(tmp_path / "ten.zip", entries, zipfile.ZIP_STORED)
    accepted = tmp_path / "accepted"
    accepted.mkdir()
    assert extract.extract(archive, accepted, Limits(max_entries=10)).files == 10
    refused = tmp_path / "refused"
    refused.mkdir()
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, refused, Limits(max_entries=9))
    assert exc.value.code == "ZIP_TOO_MANY_ENTRIES"
    assert list(refused.iterdir()) == []  # refused before anything is written


def test_st_zip_04_real_entry_limit(tmp_path: Path, dest: Path) -> None:
    """100,001 entries are refused with the default limit (100,000)."""
    archive = tmp_path / "huge.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(extract.MAX_ENTRIES + 1):
            zf.writestr(f"d{i % 100}/f{i}", b"")
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_TOO_MANY_ENTRIES"
    assert list(dest.iterdir()) == []


def test_st_zip_04_extracted_size_boundary(tmp_path: Path) -> None:
    data = os.urandom(1000)
    archive = make_zip(
        tmp_path / "size.zip", [("a.bin", data), ("b.bin", data)], zipfile.ZIP_STORED
    )
    accepted = tmp_path / "accepted"
    accepted.mkdir()
    assert extract.extract(archive, accepted, Limits(max_bytes=2000)).bytes == 2000
    refused = tmp_path / "refused"
    refused.mkdir()
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, refused, Limits(max_bytes=1999))
    assert exc.value.code == "ZIP_TOO_LARGE"
    # The last byte was never written.
    assert sum(p.stat().st_size for p in refused.rglob("*") if p.is_file()) <= 1999


def test_st_zip_04_understated_sizes_are_not_trusted(tmp_path: Path, dest: Path) -> None:
    """Headers that understate an entry's size: the entry is refused as corrupt, never written
    in part as if it were complete."""
    archive = make_zip(tmp_path / "liar.zip", [("a.bin", b"x" * 5000)], zipfile.ZIP_STORED)
    # Patch the local and central "compressed/uncompressed size" fields (5000 -> 10).
    raw = archive.read_bytes().replace((5000).to_bytes(4, "little"), (10).to_bytes(4, "little"))
    archive.write_bytes(raw)
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_INVALID"


def test_defaults_match_the_documented_limits() -> None:
    limits = Limits()
    assert (limits.max_entries, limits.max_bytes, limits.max_ratio) == (100_000, 1024**3, 100)


def test_st_zip_05_encrypted_entry(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "enc.zip", [("secret.txt", b"ciphertext")], zipfile.ZIP_STORED)
    # zipfile never writes encrypted entries: set the "encrypted" flag bit in both headers.
    raw = bytearray(archive.read_bytes())
    raw[6] |= 0x1  # local file header, general purpose flag
    cd = bytes(raw).rfind(b"PK\x01\x02")
    raw[cd + 8] |= 0x1  # central directory header, general purpose flag
    archive.write_bytes(bytes(raw))
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_ENCRYPTED"


def test_st_zip_05_unsupported_method(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "m.zip", [("a.txt", b"abc")], zipfile.ZIP_STORED)
    raw = bytearray(archive.read_bytes())
    # Local header compression method (offset 8) and central directory method -> 99 (AES).
    raw[8:10] = (99).to_bytes(2, "little")
    cd = bytes(raw).rfind(b"PK\x01\x02")
    raw[cd + 10 : cd + 12] = (99).to_bytes(2, "little")
    archive.write_bytes(bytes(raw))
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_UNSUPPORTED_ENTRY"


@pytest.mark.parametrize(
    "content", [b"", b"not a zip at all", b"PK\x03\x04truncated", b"\x7fELF\x02\x01"]
)
def test_st_zip_05_non_zip_and_truncated(tmp_path: Path, dest: Path, content: bytes) -> None:
    archive = tmp_path / "bad.zip"
    archive.write_bytes(content)
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_INVALID"


def test_st_zip_05_corrupt_data(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "crc.zip", [("a.txt", b"hello world" * 100)], zipfile.ZIP_STORED)
    raw = bytearray(archive.read_bytes())
    index = bytes(raw).find(b"hello world")
    raw[index] ^= 0xFF
    archive.write_bytes(bytes(raw))
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_INVALID"


def test_duplicate_names_are_rejected(tmp_path: Path, dest: Path) -> None:
    archive = tmp_path / "dup.zip"
    with zipfile.ZipFile(archive, "w") as zf, pytest.warns(UserWarning):
        zf.writestr("a.txt", b"first")
        zf.writestr("a.txt", b"second")
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_DUPLICATE_ENTRY"


def test_file_then_directory_with_the_same_name(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "conflict.zip", [("a", b"file"), ("a/b.txt", b"x")])
    with pytest.raises(ExtractError) as exc:
        extract.extract(archive, dest)
    assert exc.value.code == "ZIP_UNSAFE_PATH"


def test_existing_symlink_in_the_destination_is_never_followed(tmp_path: Path, dest: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("original")
    (dest / "a.txt").symlink_to(outside)
    archive = make_zip(tmp_path / "over.zip", [("a.txt", b"overwrite")])
    with pytest.raises(ExtractError):
        extract.extract(archive, dest)
    assert outside.read_text() == "original"


def test_cli_writes_a_result_without_data(tmp_path: Path, dest: Path) -> None:
    archive = make_zip(tmp_path / "ok.zip", [("a.txt", b"abc")])
    result = tmp_path / "result.json"
    assert (
        extract.main(["--archive", str(archive), "--dest", str(dest), "--result", str(result)]) == 0
    )
    assert json.loads(result.read_text()) == {"ok": True, "files": 1, "directories": 0, "bytes": 3}
    bad = make_zip(tmp_path / "bad.zip", [("../x", b"abc")])
    dest2 = tmp_path / "dest2"
    dest2.mkdir()
    result2 = tmp_path / "result2.json"
    assert (
        extract.main(["--archive", str(bad), "--dest", str(dest2), "--result", str(result2)]) == 3
    )
    data = json.loads(result2.read_text())
    assert data["ok"] is False and data["code"] == "ZIP_UNSAFE_PATH"
    assert "../x" not in json.dumps(data)  # names from the archive are never echoed
