"""Landlock confinement of tool processes (Phase 02 review, 3.3; proposed ADR-029).

Every tool process runs under the worker's UID (``cap_drop: ALL`` forbids a separate UID). Process
groups, file modes and ``PR_SET_DUMPABLE`` do not separate processes of the same UID. Landlock does:
an unprivileged process restricts itself, irreversibly, and every descendant inherits the domain
(https://docs.kernel.org/userspace-api/landlock.html). No capability, no new dependency (ctypes).

This file is both a module (the worker reads :func:`abi_version`) and a standalone launcher, run
as ``python -I -S confine.py --policy JSON -- argv...`` between ``fork`` and the tool: it applies
the ruleset to itself and then ``exec``\\s the tool, so no Python code runs in the worker between
``fork`` and ``exec``. Standard library only; it imports nothing from the engine.

Policy (allow-list; everything else handled is denied):

* filesystem: read+execute on system paths, read-only on the snapshot, read-write on the tool's
  own output/work/home/tmp directories, read/write on a few device files. Nothing on
  ``/workspaces`` itself (other jobs, uploads), ``/run/secrets``, ``/tmp`` or another tool's
  directories. Without ``REFER`` on the snapshot, files cannot be hard-linked or moved out of it;
  no write/truncate/remove/make right on it (ABI >= 3 handles truncate);
* network (ABI >= 4): TCP connect/bind denied except the ports in the policy;
* scopes (ABI >= 6): no signal to, and no abstract UNIX socket of, a process outside the domain
  (the worker, PID 1). Ptrace (hence ``/proc/<worker>/mem``, ``environ``, ``fd``) is always
  denied towards a less restricted process.

Not covered by Landlock (documented residual, mitigated elsewhere): ``chmod``/``chown``/
``utimes``/xattrs on readable files (the worker verifies and restores the snapshot metadata after
each tool, and stops the analysis if it cannot), UDP sockets (the scanner network has no route
out; DNS answers only service names).

Minimum ABI (Phase 03 preliminary correction): **6**. Analyses process untrusted code, so every
right above is required: filesystem with truncate (ABI 3), TCP rules (ABI 4) and the signal and
abstract-socket scopes (ABI 6). Below it the launcher exits 125 and the worker refuses new jobs
(``SANDBOX_UNAVAILABLE``); isolation is never reduced to fit an older kernel.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from dataclasses import asdict, dataclass, field

SYS_CREATE_RULESET = 444  # asm-generic numbering: identical on x86_64 and arm64
SYS_ADD_RULE = 445
SYS_RESTRICT_SELF = 446
CREATE_RULESET_VERSION = 1 << 0
RULE_PATH_BENEATH = 1
RULE_NET_PORT = 2
PR_SET_NO_NEW_PRIVS = 38

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13  # ABI 2
TRUNCATE = 1 << 14  # ABI 3
IOCTL_DEV = 1 << 15  # ABI 5
NET_BIND_TCP = 1 << 0  # ABI 4
NET_CONNECT_TCP = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0  # ABI 6
SCOPE_SIGNAL = 1 << 1

FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV
RO = READ_FILE | READ_DIR
RX = RO | EXECUTE
RW = RO | WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG | MAKE_SYM | REFER | TRUNCATE
DEV_RW = READ_FILE | WRITE_FILE

# The minimum the platform accepts for untrusted code: filesystem rules including truncate,
# TCP rules and the signal/abstract-socket scopes (ADR-029, Phase 03 preliminary correction).
MIN_ABI = 6
EXIT_UNAVAILABLE = 125
OOM_SCORE_ADJ = 1000
SYSTEM_RX = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/opt")
SYSTEM_RO = ("/proc", "/sys/fs/cgroup")
DEVICES = ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random")


class LandlockError(OSError):
    pass


class _RulesetAttr(ctypes.Structure):
    _fields_ = (
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    )


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = (("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32))


class _NetPortAttr(ctypes.Structure):
    _fields_ = (("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64))


@dataclass(frozen=True, slots=True)
class Policy:
    read_exec: tuple[str, ...] = SYSTEM_RX
    read_only: tuple[str, ...] = SYSTEM_RO
    read_write: tuple[str, ...] = ()
    devices: tuple[str, ...] = DEVICES
    connect_ports: tuple[int, ...] = ()
    extra_read_only: tuple[str, ...] = field(default=())

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str) -> Policy:
        data = json.loads(raw)
        return cls(
            read_exec=tuple(str(p) for p in data["read_exec"]),
            read_only=tuple(str(p) for p in data["read_only"]),
            read_write=tuple(str(p) for p in data["read_write"]),
            devices=tuple(str(p) for p in data["devices"]),
            connect_ports=tuple(int(p) for p in data["connect_ports"]),
            extra_read_only=tuple(str(p) for p in data["extra_read_only"]),
        )


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def abi_version() -> int:
    """The kernel's Landlock ABI (0 when Landlock is unavailable or blocked)."""
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    result = int(libc.syscall(SYS_CREATE_RULESET, None, ctypes.c_size_t(0), CREATE_RULESET_VERSION))
    return max(result, 0)


def handled_fs(abi: int) -> int:
    rights = (1 << 13) - 1  # EXECUTE .. MAKE_SYM (ABI 1)
    if abi >= 2:
        rights |= REFER
    if abi >= 3:
        rights |= TRUNCATE
    if abi >= 5:
        rights |= IOCTL_DEV
    return rights


def _check(result: int, what: str) -> int:
    if result < 0:
        err = ctypes.get_errno()
        raise LandlockError(err, f"{what}: {os.strerror(err)}")
    return result


def apply(policy: Policy, abi: int | None = None) -> int:
    """Restrict the calling process (and its future children). Returns the ABI used."""
    libc = _libc()
    libc.syscall.restype = ctypes.c_long
    abi = abi_version() if abi is None else abi
    if abi < MIN_ABI:
        raise LandlockError(0, f"Landlock ABI {abi} < {MIN_ABI}")
    fs = handled_fs(abi)
    attr = _RulesetAttr(
        handled_access_fs=fs,
        handled_access_net=(NET_BIND_TCP | NET_CONNECT_TCP) if abi >= 4 else 0,
        scoped=(SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL) if abi >= 6 else 0,
    )
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    ruleset = _check(
        int(libc.syscall(SYS_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size), 0)),
        "landlock_create_ruleset",
    )
    try:
        groups = (
            (policy.read_exec, RX),
            (policy.read_only + policy.extra_read_only, RO),
            (policy.read_write, RW),
            (policy.devices, DEV_RW),
        )
        for paths, rights in groups:
            for path in paths:
                _add_path(libc, ruleset, path, rights & fs)
        if abi >= 4:
            for port in policy.connect_ports:
                rule = _NetPortAttr(allowed_access=NET_CONNECT_TCP, port=port)
                _check(
                    int(libc.syscall(SYS_ADD_RULE, ruleset, RULE_NET_PORT, ctypes.byref(rule), 0)),
                    "landlock_add_rule(net)",
                )
        _check(int(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)), "prctl(NO_NEW_PRIVS)")
        _check(int(libc.syscall(SYS_RESTRICT_SELF, ruleset, 0)), "landlock_restrict_self")
    finally:
        os.close(ruleset)
    return abi


def _add_path(libc: ctypes.CDLL, ruleset: int, path: str, rights: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return  # optional system paths (/lib64 on arm64...)
    try:
        if not os.path.isdir(path):
            rights &= FILE_RIGHTS
        rule = _PathBeneathAttr(allowed_access=rights, parent_fd=fd)
        _check(
            int(libc.syscall(SYS_ADD_RULE, ruleset, RULE_PATH_BENEATH, ctypes.byref(rule), 0)),
            "landlock_add_rule(path)",
        )
    finally:
        os.close(fd)


def prefer_oom_kill() -> bool:
    """Make the tool the kernel OOM killer's first choice (``oom_score_adj`` 1000), so that a tool
    exceeding the container's memory dies instead of the worker. Raising the value needs no
    privilege; it is inherited by the tool's children. Best effort: returns False if refused."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write(str(OOM_SCORE_ADJ))
    except OSError:
        return False
    return True


def main(argv: list[str]) -> int:
    """``confine.py --policy JSON -- program args...``: confine, then exec the program."""
    if len(argv) < 4 or argv[0] != "--policy" or argv[2] != "--":
        print("dsp-confine: usage: --policy JSON -- program [args]", file=sys.stderr)
        return 64
    prefer_oom_kill()
    try:
        apply(Policy.from_json(argv[1]))
    except (OSError, ValueError, KeyError) as exc:
        # Fail closed: the tool never runs unconfined.
        print(f"dsp-confine: sandbox unavailable: {exc}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    program = argv[3:]
    os.execv(program[0], program)  # noqa: S606 - argv list, validated by the runner
    return 127  # pragma: no cover - execv does not return


if __name__ == "__main__":  # pragma: no cover - the launcher entry point (tested via main())
    sys.exit(main(sys.argv[1:]))
