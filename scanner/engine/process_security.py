"""Worker process protections (H-23, ADR-027).

Every process in the scanner runs under one UID: a separate tool UID would need ``CAP_SETUID``,
which ``cap_drop: ALL`` and ``no-new-privileges`` forbid. So the scanner holds **no secret**:

* The backend authenticates to the worker with a bearer secret. The scanner only has its
  SHA-256 *verifier* (``/run/secrets/worker_secret_sha256``). A tool that reads the verifier,
  the environment, ``/proc`` or the container metadata learns nothing that authenticates it.
* In addition, the worker serves only connections whose peer address is the backend's
  (network identity, :mod:`dsp_common.netid`). A tool connecting from inside the scanner has the
  scanner's own or the loopback address.
* The worker marks itself non-dumpable, so same-UID processes cannot ptrace it or read its
  memory, and it becomes the child subreaper, so orphaned tool processes stay visible to it.
* Tool processes get an explicit environment allowlist (:func:`scrubbed_env`).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Final

PR_SET_DUMPABLE: Final = 4
PR_GET_DUMPABLE: Final = 3
PR_SET_CHILD_SUBREAPER: Final = 36
VERIFIER_HEX_LEN: Final = 64

# Variables a tool process may receive from the worker's environment. Everything else is dropped.
TOOL_ENV_ALLOWLIST: Final = frozenset({"PATH", "LANG", "LC_ALL", "TZ"})


class VerifierError(RuntimeError):
    pass


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def _prctl(option: int, arg: int) -> int:
    return int(_libc().prctl(option, arg, 0, 0, 0))


def set_non_dumpable() -> None:
    if _prctl(PR_SET_DUMPABLE, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")


def is_dumpable() -> bool:
    return bool(_prctl(PR_GET_DUMPABLE, 0))


def set_child_subreaper() -> None:
    if _prctl(PR_SET_CHILD_SUBREAPER, 1) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER, 1) failed")


def load_verifier(path: Path) -> bytes:
    """Read the SHA-256 verifier (hex) of the backend's bearer secret."""
    raw = path.read_text(encoding="ascii").strip().lower()
    if len(raw) != VERIFIER_HEX_LEN or any(c not in "0123456789abcdef" for c in raw):
        raise VerifierError(f"{path} must hold a 64-character hex SHA-256 digest")
    return bytes.fromhex(raw)


def verify_bearer(authorization: str | None, verifier: bytes) -> bool:
    """Constant-time check of ``Authorization: Bearer <secret>`` against the verifier."""
    if not authorization or not authorization.startswith("Bearer "):
        return False
    token = authorization[len("Bearer ") :].encode("utf-8", "surrogateescape")
    if not token or len(token) > 256:
        return False
    return hmac.compare_digest(hashlib.sha256(token).digest(), verifier)


def scrubbed_env(
    source: Mapping[str, str] | None = None, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Environment for tool subprocesses: allowlisted keys plus explicit per-run values."""
    src = os.environ if source is None else source
    env = {k: v for k, v in src.items() if k in TOOL_ENV_ALLOWLIST}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    if extra:
        env.update(extra)
    return env
