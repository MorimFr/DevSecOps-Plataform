"""Acquisition stand-in for tests (test mode only): CONNECT through the backend gateway.

Plays the role git will play in Phase 04: opens a tunnel with the window token, completes a TLS
handshake with the target (no data is requested), writes ``connected`` to the marker file, and
either closes or (``--linger``) keeps the tunnel open until the far side closes it. With
``--linger`` it records when and how the tunnel ended: ST-NET-10 expects the gateway to cut it.

Standard library only; run as ``python -I egress_probe.py ...``.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import ssl
import sys
import time
from pathlib import Path


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy-host", required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--marker", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--linger", type=float, default=0.0)
    args = parser.parse_args(argv)
    token = Path(args.token_file).read_text(encoding="ascii").strip()
    result: dict[str, object] = {"target": args.target}
    try:
        raw = socket.create_connection((args.proxy_host, args.proxy_port), timeout=15)
    except OSError as exc:
        result["connect"] = f"unreachable({type(exc).__name__})"
        Path(args.result).write_text(json.dumps(result), encoding="utf-8")
        return 2
    cred = base64.b64encode(f"dsp:{token}".encode()).decode()
    request = (
        f"CONNECT {args.target}:443 HTTP/1.1\r\nHost: {args.target}:443\r\n"
        f"Proxy-Authorization: Basic {cred}\r\n\r\n"
    )
    raw.sendall(request.encode())
    reply = b""
    while b"\r\n\r\n" not in reply and len(reply) < 4096:
        chunk = raw.recv(1024)
        if not chunk:
            break
        reply += chunk
    status = reply.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    result["connect"] = status
    if " 200 " not in f"{status} ":
        Path(args.result).write_text(json.dumps(result), encoding="utf-8")
        raw.close()
        return 3
    context = ssl.create_default_context()
    tls = context.wrap_socket(raw, server_hostname=args.target)
    result["tls"] = tls.version()
    Path(args.marker).write_text(f"connected {time.time()}", encoding="ascii")
    if args.linger > 0:
        tls.settimeout(args.linger)
        started = time.time()
        try:
            while True:
                data = tls.recv(4096)
                if not data:
                    result["ended"] = "eof"
                    break
        except (OSError, ssl.SSLError) as exc:
            result["ended"] = type(exc).__name__
        result["held_seconds"] = round(time.time() - started, 3)
        result["closed_at"] = time.time()
    tls.close()
    Path(args.result).write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
