"""Workspace Manager: path safety, quota, wipe (SECURITY section 5.1, FR-ANL-11)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from engine import workspace as workspace_module
from engine.inventory import build_inventory
from engine.workspace import (
    WorkspaceCapacityExceededError,
    WorkspaceError,
    WorkspaceManager,
    WorkspaceWipeError,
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
    assert inv.subjects == {"python": 1, "terraform": 1}
    assert (inv.languages, inv.iac, inv.text_files) == ({"python": 1}, {"terraform": 1}, 3)
    assert inv.has_extension(frozenset({".tf"}))
    assert not inv.has_extension(frozenset({".go"}))


def test_inventory_counts_content_that_was_never_fetched(tmp_path: Path) -> None:
    """Submodules and LFS objects are never fetched (SECURITY section 5.2): the inventory counts
    what the repository declares so the analysis can say what it did not analyse."""
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    modules = ('[submodule "lib"]\n\tpath = lib\n\turl = https://x/y.git\n'
               '[submodule "ext"]\n\tpath = ext\n\turl = https://x/z.git\n')  # fmt: skip
    (src / ".gitmodules").write_text(modules)
    pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 9\n"
    (src / "model.bin").write_text(pointer)
    (src / "sub" / "data.csv").write_text(pointer)
    (src / "notes.md").write_text("see version https://git-lfs.github.com/spec/v1 later\n")
    inv = build_inventory(src)
    assert inv.signals.get("git-submodules") == 2
    assert inv.signals.get("lfs-pointers") == 2
    assert build_inventory(tmp_path / "src" / "sub").signals.get("git-submodules") is None


# ---------------------------------------------------------------- confirmed wipe (3.4)


def test_wipe_failure_is_reported_never_ignored(
    workspaces: WorkspaceManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("a/b.py", b"x")
    monkeypatch.setattr(workspace_module.shutil, "rmtree", lambda *_a, **_k: None)
    with pytest.raises(WorkspaceWipeError) as exc:
        workspaces.wipe(JOB)
    assert exc.value.code == "WORKSPACE_WIPE_FAILED"
    assert exc.value.residual >= 3
    assert workspaces.leftovers(keep=set()) == [ws.root]


def test_wipe_errors_carry_no_file_names(
    workspaces: WorkspaceManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("secret-name-of-a-repository-file.py", b"x")
    real = os.unlink

    def refuse(path: str | os.PathLike[str], *args: object, **kwargs: object) -> None:
        raise PermissionError(13, "denied", str(path))

    monkeypatch.setattr(os, "unlink", refuse)
    with pytest.raises(WorkspaceWipeError) as exc:
        workspaces.wipe(JOB)
    monkeypatch.setattr(os, "unlink", real)
    assert "secret-name" not in str(exc.value)
    assert workspaces.wipe(JOB)


def test_untraversable_tree_is_removed(workspaces: WorkspaceManager) -> None:
    ws = workspaces.create(JOB)
    ws.write_file("d/e/f.py", b"x")
    (ws.out / "tool").mkdir()
    (ws.out / "tool" / "x").write_bytes(b"1")
    os.chmod(ws.out / "tool" / "x", 0)
    os.chmod(ws.out / "tool", 0)
    os.chmod(ws.src / "d", 0)
    assert workspaces.wipe(JOB)
    assert not os.path.lexists(ws.root)


def test_symlinked_workspace_is_unlinked_not_followed(
    workspaces: WorkspaceManager, tmp_path: Path
) -> None:
    outside = tmp_path / "target"
    outside.mkdir()
    (outside / "precious").write_text("keep")
    (workspaces.root / JOB).symlink_to(outside)
    assert workspaces.exists(JOB)
    assert workspaces.wipe(JOB)
    assert not os.path.lexists(workspaces.root / JOB)
    assert (outside / "precious").read_text() == "keep"
    (workspaces.root / JOB).symlink_to(tmp_path / "dangling")
    assert workspaces.wipe(JOB)


def test_leftovers_keep_live_jobs_and_uploads(workspaces: WorkspaceManager) -> None:
    live = workspaces.create(JOB)
    stale = workspaces.create("d" * 32)
    (workspaces.uploads_dir() / "u.bin").write_bytes(b"1")
    (workspaces.root / "stray").write_bytes(b"1")
    assert workspaces.leftovers(keep={JOB}) == sorted([stale.root, workspaces.root / "stray"])
    assert workspaces.wipe_leftovers(keep={JOB}) == 2
    assert live.root.is_dir() and (workspaces.root / ".uploads" / "u.bin").exists()
