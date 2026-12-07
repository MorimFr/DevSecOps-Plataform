"""Workspace Manager: path safety, quota, wipe (SECURITY section 5.1, FR-ANL-11)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from engine.inventory import build_inventory
from engine.workspace import (
    WorkspaceCapacityExceededError,
    WorkspaceError,
    WorkspaceManager,
    validate_relative_path,
)

JOB = "c" * 32


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/etc/passwd",
        "../x",
        "a/../../x",
        "a//b",
        "./a",
        "a/./b",
        "a/",
        "x" * 300,
        "a/" * 65,
        "C:/x",
        "a\\b",
        "a\x00b",
        "y" * 600,
    ],
)
def test_rejects_unsafe_paths(raw: str) -> None:
    with pytest.raises(WorkspaceError):
        validate_relative_path(raw)


def test_accepts_nested_relative_path() -> None:
    assert str(validate_relative_path("src/app/main.py")) == "src/app/main.py"


@pytest.mark.parametrize("job_id", ["../x", "C" * 32, "c" * 31, "", ".uploads"])
def test_rejects_invalid_job_ids(workspaces: WorkspaceManager, job_id: str) -> None:
    with pytest.raises(WorkspaceError):
        workspaces.path_for(job_id)


def test_create_layout_and_modes(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    for directory in (ws.root, ws.src, ws.out, ws.work, ws.home, ws.tmp):
        assert directory.is_dir()
        assert directory.stat().st_mode & 0o777 == 0o700
    assert workspaces.exists(JOB)
    assert workspaces.list_workspaces() == [JOB]
    with pytest.raises(FileExistsError):
        workspaces.create(JOB)


def test_write_file_and_quota(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    assert ws.write_file("a/b.py", b"x" * 10, repeat=3) == 30
    assert (ws.src / "a" / "b.py").read_bytes() == b"x" * 30
    assert ws.used_bytes == 30
    with pytest.raises(WorkspaceCapacityExceededError):
        ws.write_file("big.bin", b"y" * 1024 * 1024, repeat=8)
    assert not (ws.src / "big.bin").exists(), "partial file must be removed"


def test_write_file_never_follows_symlinks(workspaces: WorkspaceManager, tmp_path: Path) -> None:
    ws = workspaces.create(JOB)
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws.src / "link").symlink_to(outside)
    (ws.src / "file-link").symlink_to(outside / "target")
    with pytest.raises(WorkspaceError):
        ws.write_file("link/x.py", b"x")
    with pytest.raises(OSError):
        ws.write_file("file-link", b"x")
    assert list(outside.iterdir()) == []


def test_write_file_refuses_existing_file(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("a.py", b"1")
    with pytest.raises(FileExistsError):
        ws.write_file("a.py", b"2")
    assert ws.write_file("empty.txt", b"") == 0


def test_wipe_removes_read_only_trees(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("d/e/f.py", b"x")
    os.chmod(ws.src / "d" / "e", 0o500)
    os.chmod(ws.src / "d", 0o500)
    assert workspaces.wipe(JOB)
    assert not ws.root.exists()
    assert not workspaces.wipe(JOB)


def test_wipe_does_not_follow_symlinks(workspaces: WorkspaceManager, tmp_path: Path) -> None:
    outside = tmp_path / "keep"
    outside.mkdir()
    (outside / "precious").write_text("keep")
    ws = workspaces.create(JOB)
    (ws.src / "escape").symlink_to(outside)
    workspaces.wipe(JOB)
    assert (outside / "precious").read_text() == "keep"


def test_wipe_all_sweeps_everything(workspaces: WorkspaceManager) -> None:
    workspaces.create(JOB)
    workspaces.create("d" * 32)
    (workspaces.uploads_dir() / "x.bin").write_bytes(b"1")
    (workspaces.root / "stray-file").write_bytes(b"1")
    (workspaces.root / "stray-link").symlink_to("/etc")
    assert workspaces.wipe_all() == 5
    assert list(workspaces.root.iterdir()) == []
    assert workspaces.free_bytes() > 0


def test_wipe_all_without_root(tmp_path: Path) -> None:
    manager = WorkspaceManager(tmp_path / "missing", 1024)
    assert manager.wipe_all() == 0
    assert manager.list_workspaces() == []
    assert manager.free_bytes() == 0


def test_inventory_counts_regular_files_only(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("a.py", b"print(1)")
    ws.write_file("infra/main.tf", b"x")
    ws.write_file("README", b"x")
    (ws.src / "link.py").symlink_to("/etc/passwd")
    (ws.src / "dirlink").symlink_to(ws.src / "infra")
    inv = build_inventory(ws.src)
    assert inv.files == 3
    assert inv.extensions == {".py": 1, ".tf": 1, "": 1}
    assert inv.subjects == {"python": 1, "terraform": 1, "other": 1}
    assert inv.has_extension(frozenset({".tf"}))
    assert not inv.has_extension(frozenset({".go"}))
