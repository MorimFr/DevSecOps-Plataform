"""Synthetic "tool" executed by the FakeAdapter as a real subprocess (Phase 02 tests only).

Standard library only; run as ``python -I fake_tool.py --tool ID --scenario S --out FILE -- SRC``.
Each scenario exercises one engine behaviour. The probe scenarios try to break isolation from
inside a tool process and record what happened; the engine expects every attempt to fail.
"""

from __future__ import annotations

import argparse
import base64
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
    verifier = Path("/run/secrets/worker_secret_sha256")
    if verifier.is_file():
        forged = {"Authorization": f"Bearer {verifier.read_text().strip()}"}
        notes.append(
            f"secret:worker_api_with_verifier={_http_status('127.0.0.1', 8080, '/health', forged)}"
        )
    return notes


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
