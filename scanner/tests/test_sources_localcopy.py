"""Local-directory snapshot copy (SECURITY section 5.3): ST-PATH-01/02, ST-LINK-02.

The alias roots here are temporary directories (not read-only mounts): the read-only
requirement is tested by its refusal, and with a real read-only volume in the integration check
(``deploy/tests/sources_check.py``, ST-PATH-03).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from engine.sources import localcopy
from engine.sources.localcopy import CopyError


@pytest.fixture
def alias(tmp_path: Path) -> Path:
    root = tmp_path / "alias"
    (root / "repo" / "pkg").mkdir(parents=True)
    (root / "repo" / "main.py").write_text("print('ok')\n")
    (root / "repo" / "pkg" / "mod.py").write_text("x = 1\n")
    (root / "other").mkdir()
    (root / "other" / "notes.txt").write_text("other project\n")
    return root


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    path = tmp_path / "src"
    path.mkdir()
    return path


def copy(
    alias: Path,
    rel: str,
    dest: Path,
    max_entries: int = localcopy.MAX_ENTRIES,
    max_bytes: int = localcopy.MAX_BYTES,
) -> localcopy.Stats:
    return localcopy.copy_tree(alias, rel, dest, max_entries, max_bytes, require_read_only=False)


def test_copies_the_selected_directory_only(alias: Path, dest: Path) -> None:
    stats = copy(alias, "repo", dest)
    assert (stats.files, stats.directories) == (2, 1)
    assert sorted(str(p.relative_to(dest)) for p in dest.rglob("*")) == [
        "main.py", "pkg", "pkg/mod.py",
    ]  # fmt: skip
    assert not (dest / "notes.txt").exists()


def test_root_of_the_alias(alias: Path, dest: Path) -> None:
    stats = copy(alias, "", dest)
    assert stats.files == 3


@pytest.mark.parametrize(
    "rel",
    [
        "..",
        "../alias",
        "repo/../../etc",
        "/etc",
        "/",
        "C:/Users",
        "c:",
        "repo\\..\\..",
        "..\\..",
        "%2e%2e/%2e%2e",
        "repo/%2e%2e",
        "repo//pkg",
        "./repo",
        "repo/./pkg",
        "repo/\x00",
        "repo\n",
        "x" * 600,
    ],
)
def test_st_path_01_traversal_payloads_are_rejected(alias: Path, dest: Path, rel: str) -> None:
    with pytest.raises(CopyError) as exc:
        copy(alias, rel, dest)
    assert exc.value.code == "LOCAL_PATH_INVALID"
    assert list(dest.iterdir()) == []


def test_st_path_01_missing_path(alias: Path, dest: Path) -> None:
    with pytest.raises(CopyError) as exc:
        copy(alias, "nope", dest)
    assert exc.value.code == "LOCAL_PATH_NOT_FOUND"


def test_st_path_02_start_path_through_a_link_is_refused(
    alias: Path, dest: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("host data")
    (alias / "escape").symlink_to(outside)
    with pytest.raises(CopyError) as exc:
        copy(alias, "escape", dest)
    assert exc.value.code == "LOCAL_PATH_INVALID"
    assert list(dest.iterdir()) == []


def test_st_path_02_and_st_link_02_links_inside_are_skipped_and_reported(
    alias: Path, dest: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("host data")
    repo = alias / "repo"
    (repo / "to_etc").symlink_to("/etc/passwd")
    (repo / "to_dir").symlink_to(outside)
    (repo / "to_parent").symlink_to("../..")
    (repo / "dangling").symlink_to("/nonexistent")
    (repo / "pkg" / "to_proc").symlink_to("/proc/self/environ")
    os.mkfifo(repo / "pipe")
    stats = copy(alias, "repo", dest)
    assert stats.skipped_links == 5
    assert stats.skipped_special == 1
    assert stats.files == 2
    for path in dest.rglob("*"):
        assert not path.is_symlink()
        assert path.is_dir() or path.is_file()
    copied = b"".join(p.read_bytes() for p in dest.rglob("*") if p.is_file())
    assert b"host data" not in copied and b"root:" not in copied


def test_st_path_03_a_writable_alias_is_refused(alias: Path, dest: Path) -> None:
    # A temporary directory is not a read-only mount: fail closed.
    with pytest.raises(CopyError) as exc:
        localcopy.copy_tree(alias, "repo", dest)
    assert exc.value.code == "LOCAL_SOURCE_NOT_READ_ONLY"
    assert list(dest.iterdir()) == []


def test_limits(alias: Path, tmp_path: Path) -> None:
    for index, (kwargs, code) in enumerate(
        [
            ({"max_entries": 2}, "LOCAL_TOO_MANY_ENTRIES"),
            ({"max_bytes": 10}, "LOCAL_TOO_LARGE"),
        ]
    ):
        dest = tmp_path / f"d{index}"
        dest.mkdir()
        with pytest.raises(CopyError) as exc:
            copy(alias, "repo", dest, **kwargs)  # type: ignore[arg-type]
        assert exc.value.code == code
    exact = tmp_path / "exact"
    exact.mkdir()
    assert copy(alias, "repo", exact, max_entries=3, max_bytes=18).bytes == 18


def test_depth_limit(alias: Path, dest: Path) -> None:
    deep = alias / "deep"
    current = deep
    for _ in range(localcopy.MAX_DEPTH + 2):
        current = current / "d"
    current.mkdir(parents=True)
    with pytest.raises(CopyError) as exc:
        copy(alias, "deep", dest)
    assert exc.value.code == "LOCAL_TOO_DEEP"


def test_cli_result(alias: Path, dest: Path, tmp_path: Path) -> None:
    result = tmp_path / "r.json"
    code = localcopy.main(
        ["--root", str(alias), "--path=repo", "--dest", str(dest), "--result", str(result)]
    )
    # The CLI always requires a read-only mount: a temporary directory is refused.
    assert code == 3
    assert json.loads(result.read_text())["code"] == "LOCAL_SOURCE_NOT_READ_ONLY"
