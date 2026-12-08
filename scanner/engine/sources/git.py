"""Hardened ``git clone`` (SECURITY section 5.2, ADR-009/010/021, FR-SRC-03/10).

The clone is a confined process like every tool (Landlock: write the snapshot and its own
directories only, TCP to the gateway port only). This module builds its argv and environment and
reads the outcome; :mod:`engine.jobs` runs it.

* HTTPS only, through the backend's egress gateway: ``http.proxy`` carries the window token
  (Basic proxy authentication); DNS is resolved by the gateway, never by the scanner;
* platform git configuration only (``GIT_CONFIG_NOSYSTEM``, ``GIT_CONFIG_GLOBAL`` =
  ``/etc/dsp/gitconfig``): no hooks, no templates, no symlinks (checked out as plain files), no
  submodules, no redirects, no credential helper, ``fsckObjects``; LFS is not installed and its
  smudge is skipped;
* the credential never appears in the URL, argv or a file: Basic credentials reach git through
  ``GIT_ASKPASS`` (a platform helper reading two variables of the git process), a bearer token
  through an ``http.<origin>.extraHeader`` entry in ``GIT_CONFIG_*`` (H-11);
* every user value is validated before git runs (ST-INJ-01/02): the URL and the ref become
  single argv elements after ``--`` or as ``--branch=<ref>``, never an option;
* ``--depth 1`` by default; ``--depth 500`` when the history scan is requested (Q-02); a
  ``shallow`` file left by a history clone means the history was truncated at 500 commits;
* ``--separate-git-dir``: the snapshot holds the working tree only; the git directory stays
  outside it (kept for the Gitleaks history scan, deleted otherwise).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

GIT: Final = "/usr/bin/git"
GITCONFIG: Final = "/etc/dsp/gitconfig"
ASKPASS: Final = "/usr/local/libexec/dsp-git-askpass"
DEFAULT_DEPTH: Final = 1
HISTORY_DEPTH: Final = 500
CLONE_TIMEOUT: Final = 540.0

_HOST_RE: Final = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
# Repository paths: letters, digits and . _ ~ - / (Azure DevOps project and repository names may
# also contain spaces, sent percent-encoded as %20 by the backend).
_PATH_RE: Final = re.compile(r"^/(?:[A-Za-z0-9._~-]|%20)+(?:/(?:[A-Za-z0-9._~-]|%20)+)*$")
_REF_RE: Final = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_USER_RE: Final = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")


class GitSourceError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def validate_ref(ref: str) -> str:
    """``git check-ref-format``-style rules, stricter: no leading ``-``, no ``..``, no ``@{``,
    no control characters or spaces, no ``.lock`` suffix, no empty or dot-leading component."""
    if not _REF_RE.match(ref) or ref.startswith(("-", "/")) or ref.endswith(("/", ".", ".lock")):
        raise GitSourceError("GIT_REF_INVALID")
    if ".." in ref or "//" in ref or "@{" in ref:
        raise GitSourceError("GIT_REF_INVALID")
    if any(part.startswith(".") or part.endswith(".lock") for part in ref.split("/")):
        raise GitSourceError("GIT_REF_INVALID")
    return ref


def validate_url(url: str, allowed_host: str) -> str:
    """``https://<allowed_host>/<path>``: no userinfo, port, query or fragment."""
    if len(url) > 512 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise GitSourceError("GIT_URL_INVALID")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.query or parts.fragment:
        raise GitSourceError("GIT_URL_INVALID")
    if parts.port not in (None, 443) or "@" in parts.netloc or ":" in parts.netloc:
        raise GitSourceError("GIT_URL_INVALID")
    host = (parts.hostname or "").lower()
    if not _HOST_RE.match(host) or host != allowed_host:
        raise GitSourceError("EGRESS_HOST_NOT_ALLOWED")
    if not _PATH_RE.match(parts.path) or "/../" in f"{parts.path}/" or "/./" in f"{parts.path}/":
        raise GitSourceError("GIT_URL_INVALID")
    return f"https://{host}{parts.path}"


@dataclass(frozen=True, slots=True)
class CloneCredential:
    mode: str  # "basic" or "bearer"
    username: str
    secret: str


@dataclass(frozen=True, slots=True)
class ClonePlan:
    argv: list[str]
    env: dict[str, str]


def clone_plan(
    *,
    url: str,
    ref: str | None,
    depth: int,
    dest: Path,
    git_dir: Path,
    home: Path,
    proxy: str | None,
    credential: CloneCredential | None,
    base_env: Mapping[str, str],
    test_file_url: bool = False,
) -> ClonePlan:
    """argv and environment of the clone. ``proxy`` is ``http://dsp:<token>@host:port``.

    ``test_file_url`` (scanner unit tests only) allows ``file://`` for a local origin built by
    the test; production URLs are always validated https URLs.
    """
    if depth not in (DEFAULT_DEPTH, HISTORY_DEPTH) and not test_file_url:
        raise GitSourceError("GIT_DEPTH_INVALID")
    argv = [
        GIT, "clone", "--quiet", "--no-tags", "--single-branch", "--no-recurse-submodules",
        f"--depth={depth}", "--template=", f"--separate-git-dir={git_dir}",
    ]  # fmt: skip
    if ref is not None:
        argv.append(f"--branch={validate_ref(ref)}")
    argv += ["--", url, str(dest)]
    config: list[tuple[str, str]] = []
    if proxy is not None:
        config += [("http.proxy", proxy), ("http.proxyAuthMethod", "basic")]
    if test_file_url:
        config.append(("protocol.file.allow", "always"))
    env = dict(base_env)
    env.update(
        {
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": GITCONFIG,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_PROTOCOL_FROM_USER": "0",
            "GIT_ASKPASS": ASKPASS,
        }
    )
    if credential is not None:
        if credential.mode == "bearer":
            origin = f"{urlsplit(url).scheme}://{urlsplit(url).hostname}/"
            config.append(
                (f"http.{origin}.extraHeader", f"Authorization: Bearer {credential.secret}")
            )
        else:
            if not _USER_RE.match(credential.username):
                raise GitSourceError("GIT_CREDENTIAL_INVALID")
            env["DSP_GIT_USERNAME"] = credential.username
            env["DSP_GIT_PASSWORD"] = credential.secret
    env["GIT_CONFIG_COUNT"] = str(len(config))
    for index, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return ClonePlan(argv, env)


def classify_failure(stderr: str) -> str:
    """Error code for a failed clone. git's message itself is never shown to the user."""
    text = stderr.lower()
    # The tmpfs is full or a file hit the size limit (SIGXFSZ, signal 25): the quota.
    if "no space left on device" in text or "signal 25" in text or "file size limit" in text:
        return "WORKSPACE_CAPACITY_EXCEEDED"
    if "authentication failed" in text or "could not read username" in text or "403" in text:
        return "GIT_AUTH_FAILED"
    if "remote branch" in text and "not found" in text:
        return "GIT_REF_NOT_FOUND"
    if "repository not found" in text or "not found" in text or "404" in text:
        return "GIT_REPO_NOT_FOUND"
    if "proxy" in text or "could not resolve" in text or "connect" in text:
        return "GIT_NETWORK_FAILED"
    return "GIT_CLONE_FAILED"


def history_truncated(git_dir: Path) -> bool:
    """A depth-limited clone records its boundary commits in ``shallow``: older history exists."""
    shallow = git_dir / "shallow"
    try:
        return shallow.stat().st_size > 0
    except OSError:
        return False
