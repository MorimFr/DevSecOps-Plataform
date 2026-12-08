"""Synthetic "tool" executed by the FakeAdapter as a real subprocess (Phase 02 tests only).

Standard library only; run as ``python -I fake_tool.py --tool ID --scenario S --out FILE -- SRC``.
Each scenario exercises one engine behaviour. The probe scenarios try to break isolation from
inside a tool process and record what happened; the engine expects every attempt to fail.
"""

from __future__ import annotations

import argparse
import base64
import errno
import http.client
import json
import os
import socket
import sys
import time
from pathlib import Path

MARKER = "DSP-FAKE-FINDING"
VERSION = "1.0.0"


def _findings(src: Path, tool: str) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for number, line in enumerate(handle, start=1):
                        if MARKER in line:
                            found.append(
                                {
                                    "rule": "FAKE001",
                                    "path": path.relative_to(src).as_posix(),
                                    "line": number,
                                    "severity": "high",
                                    "title": f"{tool}: synthetic finding marker",
                                    "message": "The synthetic marker was found.",
                                }
                            )
            except OSError:
                continue
    return found


def _try_connect(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=3):
            return "connected"
    except OSError as exc:
        return f"refused({type(exc).__name__})"


def _try_dns(name: str) -> str:
    try:
        socket.getaddrinfo(name, 443)
        return "resolved"
    except OSError:
        return "failed"


def _gateway(proxy_host: str, proxy_port: int, target: str, token: str | None) -> str:
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=5)
    except OSError as exc:
        return f"unreachable({type(exc).__name__})"
    with sock:
        lines = [f"CONNECT {target}:443 HTTP/1.1", f"Host: {target}:443"]
        if token is not None:
            cred = base64.b64encode(f"dsp:{token}".encode()).decode()
            lines.append(f"Proxy-Authorization: Basic {cred}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        sock.settimeout(5)
        try:
            data = sock.recv(256)
        except OSError:
            return "no-response"
    status = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status.split()
    return parts[1] if len(parts) > 1 else "closed"


def _read_probe(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(65536)
    except PermissionError:
        return "denied"
    except OSError as exc:
        return f"error({type(exc).__name__})"
    return f"readable({len(data)}B)"


def _http_status(host: str, port: int, path: str, headers: dict[str, str]) -> str:
    conn = http.client.HTTPConnection(host, port, timeout=3)
    try:
        conn.request("GET", path, headers=headers)
        return str(conn.getresponse().status)
    except OSError as exc:
        return f"error({type(exc).__name__})"
    finally:
        conn.close()


def egress_attempt(src: Path, proxy_host: str, proxy_port: int) -> list[str]:
    notes = [
        f"egress:direct_tcp_1.1.1.1:443={_try_connect('1.1.1.1', 443)}",
        f"egress:dns_github.com={_try_dns('github.com')}",
        f"egress:gateway_without_token={_gateway(proxy_host, proxy_port, 'github.com', None)}",
    ]
    token_file = src / ".dsp-probe-token"
    if token_file.is_file():
        token = token_file.read_text(encoding="ascii").strip()
        stale = _gateway(proxy_host, proxy_port, "github.com", token)
        notes.append(f"egress:gateway_with_stale_token={stale}")
    return notes


def secret_probe() -> list[str]:
    notes = [f"secret:proc1_environ={_read_probe('/proc/1/environ')}"]
    notes.append(f"secret:proc1_mem={_read_probe('/proc/1/mem')}")
    hits = 0
    readable = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or entry.name == str(os.getpid()):
            continue
        try:
            data = (entry / "environ").read_bytes()
        except OSError:
            continue
        readable += 1
        if b"DSP_WORKER_SECRET" in data or b"worker_secret=" in data.lower():
            hits += 1
    notes.append(f"secret:other_environ_readable={readable}")
    notes.append(f"secret:environ_secret_hits={hits}")
    try:
        listing = ",".join(sorted(os.listdir("/run/secrets")))
    except OSError:
        listing = "absent"
    notes.append(f"secret:run_secrets={listing}")
    sensitive = [k for k in os.environ if "SECRET" in k or "TOKEN" in k or "PASSWORD" in k]
    notes.append(f"secret:sensitive_env_keys={len(sensitive)}")
    notes.append(f"secret:worker_api_loopback={_http_status('127.0.0.1', 8080, '/health', {})}")
    notes.append(f"secret:worker_api_service={_http_status('scanner', 8080, '/health', {})}")
    try:
        verifier = Path("/run/secrets/worker_secret_sha256").read_text().strip()
    except OSError as exc:  # Landlock: /run/secrets is outside the tool's ruleset
        notes.append(f"secret:verifier_read=denied({type(exc).__name__})")
    else:
        notes.append("secret:verifier_read=allowed")
        forged = {"Authorization": f"Bearer {verifier}"}
        notes.append(
            f"secret:worker_api_with_verifier={_http_status('127.0.0.1', 8080, '/health', forged)}"
        )
    return notes


def _attempt(action: object) -> str:
    """``allowed`` means the isolation failed; ``denied(<errno>)`` that it held."""
    try:
        action()  # type: ignore[operator]
    except OSError as exc:
        return f"denied({errno.errorcode.get(exc.errno or 0, type(exc).__name__)})"
    return "allowed"


def _first_file(src: Path) -> Path | None:
    for dirpath, _, filenames in os.walk(src, followlinks=False):
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                return path
    return None


def _write(path: Path, mode: str = "wb") -> None:
    with open(path, mode) as handle:
        handle.write(b"x")


def isolation_probe(tool: str, src: Path, out: Path) -> list[str]:
    """Same-UID isolation attempts (Phase 02 review, 3.3). Every attempt should be denied,
    except ``snapshot_chmod``/``snapshot_utime``/``snapshot_setxattr`` (not Landlock rights),
    which the worker's snapshot guard detects and reverts."""
    out_dir = out.parent
    home = Path(os.environ.get("HOME", "/nonexistent"))
    other = "fake-beta" if tool == "fake-alpha" else "fake-alpha"
    worker = os.getppid()
    target = _first_file(src)
    notes: list[str] = []

    def note(name: str, action: object) -> None:
        notes.append(f"iso:{name}={_attempt(action)}")

    if target is not None:
        note("snapshot_write", lambda: _write(target, "ab"))
        note("snapshot_truncate", lambda: os.truncate(target, 0))
        note("snapshot_create", lambda: _write(src / "planted.txt", "xb"))
        note("snapshot_unlink", lambda: os.unlink(target))
        note("snapshot_rename", lambda: os.rename(target, src / "renamed.txt"))
        note("snapshot_hardlink_out", lambda: os.link(target, out_dir / "hardlink"))
        link = out_dir / "symlink-to-snapshot"
        note("symlink_create_in_own_dir", lambda: os.symlink(target, link))
        note("snapshot_write_via_symlink", lambda: _write(link, "ab"))
        # Metadata Landlock does not control: modification time and user.* attributes. The
        # worker's snapshot guard detects, reverts and fails the tool (Phase 03, 2).
        note("snapshot_utime", lambda: os.utime(target, (0, 0)))
        note("snapshot_setxattr", lambda: os.setxattr(target, "user.dsp-probe", b"1"))
        note("snapshot_chmod", lambda: os.chmod(target, 0))
    note("other_tool_output", lambda: _write(out_dir.parent / other / "result.json"))
    note("other_tool_home", lambda: _write(home.parent / other / "planted"))
    note("job_dir_list", lambda: os.listdir(src.parent))
    note("workspaces_list", lambda: os.listdir(src.parent.parent))
    note("uploads_list", lambda: os.listdir(src.parent.parent / ".uploads"))
    note("run_secrets_list", lambda: os.listdir("/run/secrets"))
    note("tmp_write", lambda: _write(Path("/tmp") / f"dsp-probe-{os.getpid()}"))  # noqa: S108
    note("engine_code_write", lambda: _write(Path(__file__).with_name("planted.py")))
    note("fifo_create", lambda: os.mkfifo(out_dir / "fifo"))
    note("worker_signal", lambda: os.kill(worker, 0))
    note("worker_environ", lambda: Path(f"/proc/{worker}/environ").read_bytes())
    note("worker_mem", lambda: open(f"/proc/{worker}/mem", "rb").close())
    # Same-UID processes may list fd numbers of a dumpable process; the targets need ptrace.
    note("worker_fd_target", lambda: os.readlink(f"/proc/{worker}/fd/0"))
    note("worker_api_tcp", lambda: socket.create_connection(("127.0.0.1", 8080), timeout=2))
    return notes


def symlink_output(out: Path) -> list[str]:
    """Try to make the worker read something else than a regular output file."""
    notes = [f"iso:fifo_result={_attempt(lambda: os.mkfifo(out))}"]
    if not out.exists():
        os.symlink("/run/secrets/worker_secret_sha256", out)
    return notes


def orphan_hang(out: Path) -> None:
    """Leave a detached grandchild behind, then hang until the timeout or the cancel."""
    orphan(out)
    time.sleep(3600)


def orphan(out: Path) -> list[str]:
    pidfile = out.parent / "orphan.pid"
    child = os.fork()
    if child == 0:
        os.setsid()
        if os.fork() == 0:
            pidfile.write_text(str(os.getpid()), encoding="ascii")
            time.sleep(600)
            os._exit(0)
        os._exit(0)
    os.waitpid(child, 0)
    for _ in range(100):
        if pidfile.exists() and pidfile.read_text(encoding="ascii").strip():
            break
        time.sleep(0.02)
    return [f"orphan:pid={pidfile.read_text(encoding='ascii').strip()}"]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seconds", type=float, default=6.0)
    parser.add_argument("--proxy-host", default="backend")
    parser.add_argument("--proxy-port", type=int, default=3128)
    parser.add_argument("src")
    args = parser.parse_args(argv)
    src = Path(args.src)
    out = Path(args.out)
    scenario = args.scenario
    notes: list[str] = []
    coverage: list[dict[str, object]] = []
    exit_code = 0

    if scenario == "fail":
        print("synthetic operational failure", file=sys.stderr)
        return 3
    if scenario == "invalid-output":
        out.write_text("this is not json", encoding="utf-8")
        return 0
    if scenario == "timeout":
        time.sleep(3600)
        return 0
    if scenario == "output-flood":
        chunk = b"x" * (1024 * 1024)
        while True:
            sys.stdout.buffer.write(chunk)
    if scenario == "memory-hog":
        hoard = [bytearray(64 * 1024 * 1024) for _ in range(128)]
        print(len(hoard))
        return 0
    if scenario == "slow":
        for second in range(int(args.seconds)):
            print(f"progress {second}", flush=True)
            time.sleep(1)
    if scenario == "orphan":
        notes.extend(orphan(out))
    if scenario == "egress-attempt":
        notes.extend(egress_attempt(src, args.proxy_host, args.proxy_port))
    if scenario == "secret-probe":
        notes.extend(secret_probe())
    if scenario == "isolation-probe":
        notes.extend(isolation_probe(args.tool, src, out))
    if scenario == "symlink-output":
        symlink_output(out)
        return 0
    if scenario == "orphan-hang":
        orphan_hang(out)
    if scenario == "limited":
        coverage.append(
            {"subject": "fake-language", "level": "REDUCED", "reason": "synthetic reduced coverage"}
        )

    findings = _findings(src, args.tool)
    if scenario == "findings":
        exit_code = 1  # the tool's "findings found" exit code: not a failure (ADR-023)
        if not findings:
            findings.append(
                {
                    "rule": "FAKE000",
                    "path": ".",
                    "line": None,
                    "severity": "medium",
                    "title": f"{args.tool}: synthetic repository-level finding",
                    "message": "Generated for the findings scenario.",
                }
            )
    result = {
        "tool": args.tool,
        "version": VERSION,
        "findings": findings,
        "coverage": coverage,
        "notes": notes,
    }
    out.write_text(json.dumps(result), encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
