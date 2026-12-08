"""Hardened git clone (SECURITY section 5.2): ST-INJ-01/02, ST-EXEC-01...03, ST-LINK-01, depth.

Real git (the image's pinned package) with the platform configuration, confined by Landlock
like in production. Origins are local repositories built here and reached through ``file://``
(``test_file_url``: the only way the transport is allowed, tests only); every hostile input is
synthetic. A bait configuration in ``$HOME`` (hooks, filters, templates) proves that the clone
ignores user configuration: the same bait fires with an unhardened git (positive control).
"""

from __future__ import annotations

import os
import random
import string
import subprocess
from pathlib import Path

import pytest

from dsp_common.contracts import JobPhase, JobRequest, SourceSpec, ToolSelection
from engine.adapters.base import ToolContext
from engine.adapters.gitleaks import EMPTY_TREE, GitleaksAdapter
from engine.inventory import Inventory
from engine.jobs import AcquisitionError, Job, JobManager
from engine.process_security import scrubbed_env
from engine.sources import git as gitsrc
from engine.workspace import WorkspaceCapacityExceededError

from .conftest import TEST_LIMITS

GIT = gitsrc.GIT
JOB = "e0" * 16


def run_git(*args: str, cwd: Path, home: Path) -> str:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Synthetic",
        "GIT_AUTHOR_EMAIL": "synthetic@example.invalid",
        "GIT_COMMITTER_NAME": "Synthetic",
        "GIT_COMMITTER_EMAIL": "synthetic@example.invalid",
        "GIT_ALLOW_PROTOCOL": "file",
    }
    proc = subprocess.run(  # noqa: S603 - fixed binary, test-built arguments
        [GIT, *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    )
    return proc.stdout


@pytest.fixture
def plain_home(tmp_path: Path) -> Path:
    path = tmp_path / "plain-home"
    path.mkdir()
    return path


def make_origin(base: Path, home: Path, commits: int = 1, name: str = "origin") -> Path:
    origin = base / name
    origin.mkdir()
    run_git("init", "--quiet", "--initial-branch=main", cwd=origin, home=home)
    for index in range(commits):
        (origin / f"file{index}.txt").write_text(f"commit {index}\n")
        run_git("add", "-A", cwd=origin, home=home)
        run_git("commit", "--quiet", "-m", f"c{index}", cwd=origin, home=home)
    return origin


def commit_all(origin: Path, home: Path, message: str) -> None:
    run_git("add", "-A", cwd=origin, home=home)
    run_git("commit", "--quiet", "-m", message, cwd=origin, home=home)


@pytest.fixture
def bait_home(tmp_path: Path) -> tuple[Path, Path]:
    """A ``$HOME`` whose git configuration would run code: hooks, a filter and a template."""
    home = tmp_path / "bait-home"
    hooks = home / "hooks"
    template_hooks = home / "template" / "hooks"
    hooks.mkdir(parents=True)
    template_hooks.mkdir(parents=True)
    sentinel = tmp_path / "sentinel"
    script = f"#!/bin/sh\necho ran >> {sentinel}\n"
    for directory in (hooks, template_hooks):
        for hook in ("post-checkout", "post-merge", "pre-commit", "reference-transaction"):
            (directory / hook).write_text(script)
            (directory / hook).chmod(0o755)
    smudge = home / "smudge.sh"
    smudge.write_text(f"#!/bin/sh\necho ran >> {sentinel}\ncat\n")
    smudge.chmod(0o755)
    config = (
        f"[core]\n\thooksPath = {hooks}\n"
        f"[init]\n\ttemplateDir = {home / 'template'}\n"
        f'[filter "evil"]\n\tsmudge = {smudge}\n\trequired = true\n'
        f'[filter "lfs"]\n\tsmudge = {smudge}\n'
        '[protocol "file"]\n\tallow = always\n'
    )
    (home / ".gitconfig").write_text(config)
    (home / ".config" / "git").mkdir(parents=True)
    (home / ".config" / "git" / "config").write_text(config)
    return home, sentinel


def hostile_origin(tmp_path: Path, home: Path) -> Path:
    """Symlinks to host files, a filtered file, an LFS pointer and a submodule."""
    sub = make_origin(tmp_path, home, name="submodule-origin")
    origin = make_origin(tmp_path, home)
    (origin / "to_passwd").symlink_to("/etc/passwd")
    (origin / "to_environ").symlink_to("/proc/self/environ")
    (origin / "to_parent").symlink_to("../..")
    (origin / ".gitattributes").write_text(
        "*.evil filter=evil\n*.bin filter=lfs diff=lfs merge=lfs -text\n"
    )
    (origin / "data.evil").write_text("filtered content\n")
    pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 12\n"
    (origin / "model.bin").write_text(pointer)
    commit_all(origin, home, "hostile")
    run_git(
        "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
        f"file://{sub}", "vendor/sub", cwd=origin, home=home,
    )  # fmt: skip
    commit_all(origin, home, "submodule")
    return origin


def make_job(manager: JobManager) -> Job:
    req = JobRequest(
        job_id=JOB, source=SourceSpec(kind="synthetic"), tools=[ToolSelection(id="fake-alpha")]
    )
    workspace = manager.workspaces.create(JOB)
    job = Job(request=req, workspace=workspace, phase=JobPhase.ACQUIRING, tools=[])
    manager.jobs[JOB] = job
    return job


def file_plan(
    job: Job, origin: Path, *, depth: int = 1, home: Path | None = None, ref: str | None = None
) -> tuple[gitsrc.ClonePlan, Path]:
    git_parent = job.workspace.root / "git"
    git_parent.mkdir(exist_ok=True)
    plan = gitsrc.clone_plan(
        url=f"file://{origin}",
        ref=ref,
        depth=depth,
        dest=job.workspace.src,
        git_dir=git_parent / "repo",
        home=home or job.workspace.home,
        proxy=None,
        credential=None,
        base_env=scrubbed_env(),
        test_file_url=True,
    )
    return plan, git_parent


async def confined_clone(manager: JobManager, job: Job, origin: Path, **kwargs: object) -> Path:
    plan, git_parent = file_plan(job, origin, **kwargs)  # type: ignore[arg-type]
    await manager.clone(job, plan, git_parent, connect_ports=(), read_only=(str(origin.parent),))
    return git_parent / "repo"


# --------------------------------------------------------------------------- validation
@pytest.mark.parametrize(
    "ref",
    [
        "--upload-pack=touch /tmp/x", "-b", "-", "a..b", "a b", "a\tb", "a\nb", "a\x00b",
        "a@{1}", "x.lock", "a/.hidden", "/abs", "end/", "end.", "a//b", "~1", "a^", "a:b",
        "a?", "a*", "a[", "a\\b", "x" * 201, "",
    ],
)  # fmt: skip
def test_st_inj_01_malicious_refs_are_rejected(ref: str) -> None:
    with pytest.raises(gitsrc.GitSourceError) as exc:
        gitsrc.validate_ref(ref)
    assert exc.value.code == "GIT_REF_INVALID"


@pytest.mark.parametrize("ref", ["main", "release/1.2", "feature/x_y-z", "v1.0.0", "HEAD"])
def test_valid_refs(ref: str) -> None:
    assert gitsrc.validate_ref(ref) == ref


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("ext::sh -c touch% /tmp/pwned", "GIT_URL_INVALID"),
        ("file:///etc/passwd", "GIT_URL_INVALID"),
        ("ssh://git@github.com/org/repo.git", "GIT_URL_INVALID"),
        ("git://github.com/org/repo.git", "GIT_URL_INVALID"),
        ("http://github.com/org/repo.git", "GIT_URL_INVALID"),
        ("https://user:pw@github.com/org/repo.git", "GIT_URL_INVALID"),
        ("https://token@github.com/org/repo.git", "GIT_URL_INVALID"),
        ("https://github.com:8443/org/repo.git", "GIT_URL_INVALID"),
        ("https://github.com/org/repo.git?x=1", "GIT_URL_INVALID"),
        ("https://github.com/org/repo.git#frag", "GIT_URL_INVALID"),
        ("https://github.com/org/../../etc", "GIT_URL_INVALID"),
        ("https://github.com/-oProxyCommand=x", "GIT_URL_INVALID"),
        ("https://github.com/org/repo .git", "GIT_URL_INVALID"),
        ("https://github.com/org/re\npo", "GIT_URL_INVALID"),
        ("https://github.com", "GIT_URL_INVALID"),
        ("https://gitlab.com/org/repo.git", "EGRESS_HOST_NOT_ALLOWED"),
        ("https://github.com.evil.example/org/repo.git", "EGRESS_HOST_NOT_ALLOWED"),
        ("https://127.0.0.1/org/repo.git", "EGRESS_HOST_NOT_ALLOWED"),
        ("https://[::1]/org/repo.git", "GIT_URL_INVALID"),
        ("https://backend/org/repo.git", "EGRESS_HOST_NOT_ALLOWED"),
        ("-https://github.com/org/repo.git", "GIT_URL_INVALID"),
    ],
)
def test_st_inj_01_malicious_urls_are_rejected(url: str, code: str) -> None:
    with pytest.raises(gitsrc.GitSourceError) as exc:
        gitsrc.validate_url(url, "github.com")
    assert exc.value.code == code


def test_valid_urls_are_normalized() -> None:
    assert gitsrc.validate_url("https://GitHub.com/Org/Repo.git", "github.com") == (
        "https://github.com/Org/Repo.git"
    )
    assert gitsrc.validate_url(
        "https://dev.azure.com/org/My%20Project/_git/My%20Repo", "dev.azure.com"
    ) == ("https://dev.azure.com/org/My%20Project/_git/My%20Repo")


def test_st_inj_02_no_user_value_becomes_an_option(tmp_path: Path) -> None:
    """Fuzz: whatever passes validation lands after ``--`` or inside ``--branch=``."""
    rng = random.Random(20261208)  # noqa: S311 - deterministic fuzzing, not cryptography
    alphabet = string.ascii_letters + string.digits + "-._/~@{}:^?*[]\\ \t%"
    accepted = 0
    for _ in range(3000):
        ref = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
        path = "/" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 16)))
        try:
            url = gitsrc.validate_url(f"https://github.com{path}", "github.com")
            plan = gitsrc.clone_plan(
                url=url, ref=ref, depth=1, dest=tmp_path / "src", git_dir=tmp_path / "g",
                home=tmp_path, proxy=None, credential=None, base_env={},
            )  # fmt: skip
        except gitsrc.GitSourceError:
            continue
        accepted += 1
        separator = plan.argv.index("--")
        assert plan.argv[:2] == [GIT, "clone"]
        options = plan.argv[2:separator]
        assert all(o.startswith("--") for o in options)
        assert f"--branch={ref}" in options
        assert plan.argv[separator + 1 :] == [url, str(tmp_path / "src")]
        assert not ref.startswith("-")
    assert accepted > 100


def test_credentials_never_reach_argv(tmp_path: Path) -> None:
    secret = "canary-" + "s" * 40
    common = {
        "url": "https://github.com/org/repo.git", "ref": "main", "depth": 1,
        "dest": tmp_path / "src", "git_dir": tmp_path / "g", "home": tmp_path,
        "proxy": "http://dsp:" + "t" * 43 + "@backend:3128", "base_env": {"PATH": "/usr/bin"},
    }  # fmt: skip
    basic = gitsrc.clone_plan(
        credential=gitsrc.CloneCredential("basic", "x-access-token", secret),
        **common,  # type: ignore[arg-type]
    )
    assert not any(secret in arg or "t" * 43 in arg for arg in basic.argv)
    assert basic.env["DSP_GIT_PASSWORD"] == secret
    assert basic.env["DSP_GIT_USERNAME"] == "x-access-token"
    assert basic.env["GIT_ASKPASS"] == gitsrc.ASKPASS
    assert basic.env["GIT_TERMINAL_PROMPT"] == "0"
    assert basic.env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert basic.env["GIT_CONFIG_GLOBAL"] == gitsrc.GITCONFIG
    bearer = gitsrc.clone_plan(
        credential=gitsrc.CloneCredential("bearer", "dsp", secret),
        **common,  # type: ignore[arg-type]
    )
    assert not any(secret in arg for arg in bearer.argv)
    assert "DSP_GIT_PASSWORD" not in bearer.env
    headers = [v for k, v in bearer.env.items() if k.startswith("GIT_CONFIG_VALUE_")]
    assert f"Authorization: Bearer {secret}" in headers
    keys = [v for k, v in bearer.env.items() if k.startswith("GIT_CONFIG_KEY_")]
    assert "http.https://github.com/.extraHeader" in keys
    with pytest.raises(gitsrc.GitSourceError):
        gitsrc.clone_plan(
            credential=gitsrc.CloneCredential("basic", "bad user", secret),
            **common,  # type: ignore[arg-type]
        )
    with pytest.raises(gitsrc.GitSourceError):
        gitsrc.clone_plan(credential=None, **{**common, "depth": 7})  # type: ignore[arg-type]


def test_askpass_helper_answers_from_its_environment() -> None:
    env = {"PATH": "/usr/bin:/bin", "DSP_GIT_USERNAME": "user", "DSP_GIT_PASSWORD": "pass word"}

    def ask(prompt: str, environ: dict[str, str]) -> str:
        return subprocess.run(  # noqa: S603 - the platform helper, fixed path
            [gitsrc.ASKPASS, prompt], env=environ, check=True, capture_output=True, text=True
        ).stdout

    assert ask("Username for 'https://github.com': ", env) == "user\n"
    assert ask("Password for 'https://user@github.com': ", env) == "pass word\n"
    # No credential set: an empty answer, never a prompt.
    assert ask("Password for 'https://github.com': ", {"PATH": "/usr/bin:/bin"}) == "\n"


def test_classify_failure() -> None:
    assert (
        gitsrc.classify_failure("fatal: Authentication failed for 'https://x'") == "GIT_AUTH_FAILED"
    )
    assert gitsrc.classify_failure("fatal: could not read Username for 'https://x'") == (
        "GIT_AUTH_FAILED"
    )
    assert gitsrc.classify_failure("warning: Could not find remote branch nope to clone.\n"
                                   "fatal: Remote branch nope not found in upstream origin") == (
        "GIT_REF_NOT_FOUND"
    )  # fmt: skip
    assert gitsrc.classify_failure("remote: Repository not found.") == "GIT_REPO_NOT_FOUND"
    assert gitsrc.classify_failure("Received HTTP code 407 from proxy after CONNECT") == (
        "GIT_NETWORK_FAILED"
    )
    assert gitsrc.classify_failure("something else") == "GIT_CLONE_FAILED"


# --------------------------------------------------------------------------- real clones
@pytest.mark.anyio
async def test_platform_config_refuses_the_file_transport(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home)
    job = make_job(manager)
    plan, git_parent = file_plan(job, origin)
    # Drop the test-only "protocol.file.allow": the platform configuration alone applies.
    env = {
        k: v
        for k, v in plan.env.items()
        if not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    env["GIT_CONFIG_COUNT"] = "0"
    with pytest.raises(AcquisitionError) as exc:
        await manager.clone(
            job, gitsrc.ClonePlan(plan.argv, env), git_parent, connect_ports=(),
            read_only=(str(tmp_path),),
        )  # fmt: skip
    assert exc.value.code == "GIT_CLONE_FAILED"
    assert "not allowed" in (job.workspace.tmp / "git.err").read_text()
    assert list(job.workspace.src.iterdir()) == []


def control_clone(origin: Path, dest: Path, home: Path) -> None:
    """An unhardened clone: git with the user's own configuration in ``home``."""
    env = {
        "PATH": "/usr/bin:/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "file",
    }  # fmt: skip
    proc = subprocess.run(  # noqa: S603 - fixed binary, test-built arguments
        [GIT, "clone", "--quiet", f"file://{origin}", str(dest)],
        env=env, check=False, capture_output=True, text=True,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr


def assert_hostile_tree_is_inert(src: Path, git_dir: Path) -> None:
    # ST-EXEC-02: the filtered file and the LFS pointer are checked out as stored.
    assert (src / "data.evil").read_text() == "filtered content\n"
    assert (src / "model.bin").read_text().startswith("version https://git-lfs.github.com/spec/v1")
    # ST-EXEC-03: the submodule is not fetched.
    sub = src / "vendor" / "sub"
    assert not sub.exists() or list(sub.iterdir()) == []
    assert not (git_dir / "modules").exists()
    # ST-LINK-01: links are plain files holding the target path, never the target's content.
    for name, target in (
        ("to_passwd", "/etc/passwd"), ("to_environ", "/proc/self/environ"), ("to_parent", "../.."),
    ):  # fmt: skip
        path = src / name
        assert not path.is_symlink()
        assert path.read_text() == target
    for path in src.rglob("*"):
        assert not path.is_symlink()


@pytest.mark.anyio
async def test_st_exec_01_02_hardened_configuration_runs_no_repository_or_user_code(
    manager: JobManager, tmp_path: Path, plain_home: Path, bait_home: tuple[Path, Path]
) -> None:
    """The platform git configuration alone (no Landlock here, so the bait could run and write
    its sentinel): hooks, templates and filters from the user's configuration never run."""
    home, sentinel = bait_home
    origin = hostile_origin(tmp_path, plain_home)
    # Positive control: an unhardened git with the same $HOME runs the bait.
    control_clone(origin, tmp_path / "control", home)
    assert sentinel.exists(), "the bait must fire without the platform configuration"
    sentinel.unlink()

    job = make_job(manager)
    plan, git_parent = file_plan(job, origin, home=home)
    subprocess.run(  # noqa: S603 - the clone plan under test
        plan.argv, env=plan.env, cwd=job.workspace.work, check=True, capture_output=True
    )
    assert not sentinel.exists()
    git_dir = git_parent / "repo"
    hooks = git_dir / "hooks"
    assert not hooks.exists() or list(hooks.iterdir()) == []
    assert_hostile_tree_is_inert(job.workspace.src, git_dir)


@pytest.mark.anyio
async def test_st_exec_03_and_st_link_01_confined_clone_of_a_hostile_repository(
    manager: JobManager, tmp_path: Path, plain_home: Path, bait_home: tuple[Path, Path]
) -> None:
    """The production path: the same hostile repository through the confined clone."""
    home, sentinel = bait_home
    origin = hostile_origin(tmp_path, plain_home)
    job = make_job(manager)
    git_dir = await confined_clone(manager, job, origin, home=home)
    assert not sentinel.exists()
    assert_hostile_tree_is_inert(job.workspace.src, git_dir)


@pytest.mark.anyio
async def test_depth_one_by_default_and_history_truncation(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home, commits=3)
    job = make_job(manager)
    git_dir = await confined_clone(manager, job, origin)
    assert gitsrc.history_truncated(git_dir)
    env = {
        "GIT_DIR": str(git_dir),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": gitsrc.GITCONFIG,
    }
    count = subprocess.run(  # noqa: S603
        [GIT, "rev-list", "--count", "HEAD"], env={**env, "PATH": "/usr/bin"},
        check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip
    assert count == "1"
    assert sorted(p.name for p in job.workspace.src.iterdir()) == [
        ".git", "file0.txt", "file1.txt", "file2.txt",
    ]  # fmt: skip
    await manager._finish_clone(job, git_dir, keep_history=False)
    assert not (job.workspace.root / "git").exists()
    assert not (job.workspace.src / ".git").exists()
    assert job.acquisition_notes[-1].startswith("source:git;depth=1;bytes=")


@pytest.mark.anyio
async def test_history_within_the_cap_is_complete(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home, commits=3)
    job = make_job(manager)
    git_dir = await confined_clone(manager, job, origin, depth=5)
    assert not gitsrc.history_truncated(git_dir)
    await manager._finish_clone(job, git_dir, keep_history=True)
    assert job.git_dir == git_dir and not job.history_truncated
    assert git_dir.is_dir()
    assert not (job.workspace.src / ".git").exists()


@pytest.mark.anyio
async def test_history_over_the_cap_is_reported(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home, commits=4)
    job = make_job(manager)
    git_dir = await confined_clone(manager, job, origin, depth=2)
    await manager._finish_clone(job, git_dir, keep_history=True)
    assert job.history_truncated
    assert job.acquisition_notes[-1].endswith(f"history_truncated_at={gitsrc.HISTORY_DEPTH}")


@pytest.mark.anyio
async def test_missing_ref_is_classified(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home)
    job = make_job(manager)
    with pytest.raises(AcquisitionError) as exc:
        await confined_clone(manager, job, origin, ref="nope")
    assert exc.value.code == "GIT_REF_NOT_FOUND"


@pytest.mark.anyio
async def test_size_watchdog_kills_an_oversized_clone(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    origin = make_origin(tmp_path, plain_home)
    (origin / "big.bin").write_bytes(os.urandom(6 * 1024 * 1024))  # quota: 4 MiB
    commit_all(origin, plain_home, "big")
    job = make_job(manager)
    with pytest.raises(WorkspaceCapacityExceededError):
        await confined_clone(manager, job, origin)


@pytest.mark.anyio
async def test_history_scan_ignores_repository_attributes(
    manager: JobManager, tmp_path: Path, plain_home: Path
) -> None:
    """A ``.gitattributes`` marking files binary cannot hide them from ``git log -p`` as Gitleaks
    runs it (the environment of the adapter's history command)."""
    origin = make_origin(tmp_path, plain_home)
    (origin / ".gitattributes").write_text("*.env binary\n* -diff\n")
    (origin / "app.env").write_text("TOKEN=synthetic-canary-value\n")
    commit_all(origin, plain_home, "attrs")
    job = make_job(manager)
    git_dir = await confined_clone(manager, job, origin, depth=5)
    dirs = job.workspace.tool_dirs("gitleaks")
    ctx = ToolContext(
        job_id=JOB, tool_id="gitleaks", src=job.workspace.src, out_dir=dirs.out,
        work_dir=dirs.work, home=dirs.home, tmp=dirs.tmp, inventory=Inventory(),
        limits=TEST_LIMITS, timeout=60, git_dir=git_dir,
    )  # fmt: skip
    command = GitleaksAdapter().build_command(ctx)
    assert command.argv[1:4] == ["git", "--platform", "none"]
    assert command.argv[-2:] == ["--", str(dirs.work)]
    assert command.env_extra["GIT_ATTR_SOURCE"] == EMPTY_TREE
    assert str(git_dir) in GitleaksAdapter().extra_read_only(ctx)
    env = {**scrubbed_env(), **command.env_extra}
    patch = subprocess.run(  # noqa: S603 - what gitleaks runs (sources/git.go)
        [GIT, "-C", str(dirs.work), "log", "-p", "-U0", "--full-history", "--all",
         "--diff-filter=tuxdb"],
        env=env, cwd=dirs.work, check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    assert "synthetic-canary-value" in patch
    assert "Binary files" not in patch
    # Control: with the repository's attributes the value is hidden.
    hidden = subprocess.run(  # noqa: S603
        [GIT, "-C", str(job.workspace.src), "log", "-p"],
        env={**scrubbed_env(), "GIT_DIR": str(git_dir), "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_CONFIG_GLOBAL": gitsrc.GITCONFIG},
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    assert "synthetic-canary-value" not in hidden
