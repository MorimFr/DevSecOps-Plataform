"""Worker process protections (H-23 fallback).

The scanner runs every process under one UID: a separate tool UID would need ``CAP_SETUID``,
which ``cap_drop: ALL`` and ``no-new-privileges`` forbid. Instead:

* the worker secret is delivered only through the worker's environment (no secret file is
  mounted in the scanner);
* it is removed from ``os.environ`` at start, so child processes never inherit it;
* the worker marks itself non-dumpable (``PR_SET_DUMPABLE=0``): ``/proc/<pid>/environ``,
  ``/proc/<pid>/mem`` and ptrace become inaccessible to other processes of the same UID;
* tool processes get an explicit environment allowlist (:func:`scrubbed_env`).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from collections.abc import Mapping
from typing import Final

SECRET_ENV: Final = "DSP_WORKER_SECRET"  # noqa: S105 - variable name, not a value
MIN_SECRET_LEN: Final = 32
PR_SET_DUMPABLE: Final = 4
PR_GET_DUMPABLE: Final = 3

# Variables a tool process may receive. Everything else (including the secret) is dropped.
TOOL_ENV_ALLOWLIST: Final = frozenset({"PATH", "LANG", "LC_ALL", "TZ", "HOME", "TMPDIR"})


class SecretError(RuntimeError):
    pass


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def set_non_dumpable() -> None:
    libc = _libc()
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")


def is_dumpable() -> bool:
    return bool(_libc().prctl(PR_GET_DUMPABLE, 0, 0, 0, 0))


def take_secret(environ: dict[str, str] | None = None) -> str:
    """Remove the worker secret from the environment and return it."""
    env = os.environ if environ is None else environ
    secret = env.pop(SECRET_ENV, "")
    if len(secret) < MIN_SECRET_LEN:
        raise SecretError(f"{SECRET_ENV} missing or shorter than {MIN_SECRET_LEN} characters")
    return secret


def scrubbed_env(source: Mapping[str, str] | None = None) -> dict[str, str]:
    """Environment for tool subprocesses: allowlisted keys only."""
    src = os.environ if source is None else source
    return {k: v for k, v in src.items() if k in TOOL_ENV_ALLOWLIST}
