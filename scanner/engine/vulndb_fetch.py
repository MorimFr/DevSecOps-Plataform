"""Trivy vulnerability DB fetcher (maintenance window only, ADR-013, ADR-021).

Run by the worker as a confined tool process (Landlock: read-write on its staging and tmp
directories only, TCP connect to the gateway port only)::

    python -I vulndb_fetch.py --proxy-host backend --proxy-port 3128 --token-file F \
        --out STAGING --result R

* every connection is a CONNECT tunnel through the backend's egress gateway with the window
  token; the gateway itself allows only the fixed Trivy registries (``TRIVY_REGISTRIES``);
* the fetcher also refuses, on its own, any host outside ``REGISTRIES`` (redirects included)
  and never forwards a registry credential to another host;
* the OCI artifact ``trivy-db:2`` is fetched from ``mirror.gcr.io`` then ``ghcr.io`` (Trivy's
  own default order); the layer is verified against its manifest digest and size before use;
* the archive is extracted by hand: only ``trivy.db`` and ``metadata.json`` as regular files,
  each with a size cap, written with ``O_EXCL|O_NOFOLLOW``; everything else is ignored.

The worker validates the result again (bolt magic, schema version) before making it current.
Standard library only; it imports nothing from the engine.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import tarfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

SOURCES = (("mirror.gcr.io", "aquasec/trivy-db"), ("ghcr.io", "aquasecurity/trivy-db"))
REGISTRIES = frozenset({"mirror.gcr.io", "ghcr.io", "pkg-containers.githubusercontent.com"})
TAG = "2"
LAYER_TYPE = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
MANIFEST_TYPES = "application/vnd.oci.image.manifest.v1+json"
MAX_MANIFEST = 64 * 1024
MAX_LAYER = 512 * 1024 * 1024
MAX_DB = 4 * 1024 * 1024 * 1024
MAX_METADATA = 64 * 1024
MAX_REDIRECTS = 4
CHUNK = 1024 * 1024
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_CHALLENGE = re.compile(r'(\w+)="([^"]*)"')


class FetchError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class Tunnels:
    """One kept-alive HTTPS connection per host, each a CONNECT tunnel through the gateway."""

    def __init__(self, proxy_host: str, proxy_port: int, token: str) -> None:
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.auth = "Basic " + base64.b64encode(f"dsp:{token}".encode()).decode()
        self.context = ssl.create_default_context()
        self.connections: dict[str, http.client.HTTPSConnection] = {}

    def get(self, host: str) -> http.client.HTTPSConnection:
        if host not in REGISTRIES:
            raise FetchError("HOST_NOT_ALLOWED")
        conn = self.connections.get(host)
        if conn is None:
            conn = http.client.HTTPSConnection(
                self.proxy_host, self.proxy_port, timeout=60, context=self.context
            )
            conn.set_tunnel(host, 443, headers={"Proxy-Authorization": self.auth})
            self.connections[host] = conn
        return conn

    def drop(self, host: str) -> None:
        conn = self.connections.pop(host, None)
        if conn is not None:
            conn.close()

    def close(self) -> None:
        for host in list(self.connections):
            self.drop(host)


def _request(
    tunnels: Tunnels, url: str, headers: dict[str, str]
) -> tuple[http.client.HTTPResponse, str]:
    """GET ``url``, following redirects to allowed hosts only. Returns (response, final host)."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.port not in (None, 443):
            raise FetchError("URL_NOT_ALLOWED")
        host = parts.hostname
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        conn = tunnels.get(host)
        try:
            conn.request("GET", path or "/", headers={"Host": host, **headers})
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            tunnels.drop(host)
            raise FetchError(f"NETWORK:{type(exc).__name__}") from exc
        if resp.status in (301, 302, 303, 307, 308):
            location = resp.getheader("Location") or ""
            if len(resp.read(MAX_MANIFEST + 1)) > MAX_MANIFEST:
                tunnels.drop(host)  # an unexpected body: do not reuse the connection
            target = urljoin(url, location)
            if urlsplit(target).hostname != host:
                # Never forward a registry credential to another host.
                headers = {k: v for k, v in headers.items() if k.lower() != "authorization"}
            url = target
            continue
        return resp, host
    raise FetchError("TOO_MANY_REDIRECTS")


def _bearer(tunnels: Tunnels, challenge: str) -> str:
    params = dict(_CHALLENGE.findall(challenge))
    realm = params.get("realm", "")
    if not realm.startswith("https://") or urlsplit(realm).hostname not in REGISTRIES:
        raise FetchError("AUTH_REALM_NOT_ALLOWED")
    query = "&".join(f"{k}={params[k]}" for k in ("service", "scope") if k in params)
    resp, _ = _request(tunnels, f"{realm}?{query}" if query else realm, {})
    body = resp.read(MAX_MANIFEST + 1)
    if resp.status != 200 or len(body) > MAX_MANIFEST:
        raise FetchError(f"AUTH_HTTP_{resp.status}")
    data = json.loads(body)
    token = data.get("token") or data.get("access_token")
    if not isinstance(token, str) or not token:
        raise FetchError("AUTH_NO_TOKEN")
    return token


def _manifest(tunnels: Tunnels, registry: str, repo: str) -> tuple[dict[str, Any], dict[str, str]]:
    url = f"https://{registry}/v2/{repo}/manifests/{TAG}"
    headers = {"Accept": MANIFEST_TYPES}
    resp, _ = _request(tunnels, url, headers)
    if resp.status == 401:
        challenge = resp.getheader("WWW-Authenticate") or ""
        resp.read(MAX_MANIFEST)
        if not challenge.lower().startswith("bearer "):
            raise FetchError("AUTH_UNSUPPORTED")
        headers["Authorization"] = "Bearer " + _bearer(tunnels, challenge[7:])
        resp, _ = _request(tunnels, url, headers)
    body = resp.read(MAX_MANIFEST + 1)
    if resp.status != 200 or len(body) > MAX_MANIFEST:
        raise FetchError(f"MANIFEST_HTTP_{resp.status}")
    manifest = json.loads(body)
    if not isinstance(manifest, dict):
        raise FetchError("MANIFEST_INVALID")
    return manifest, headers


def _layer(manifest: dict[str, Any]) -> tuple[str, int]:
    layers = manifest.get("layers")
    if not isinstance(layers, list):
        raise FetchError("MANIFEST_INVALID")
    for layer in layers:
        if isinstance(layer, dict) and layer.get("mediaType") == LAYER_TYPE:
            digest, size = layer.get("digest"), layer.get("size")
            if isinstance(digest, str) and _DIGEST.match(digest) and isinstance(size, int):
                if 0 < size <= MAX_LAYER:
                    return digest, size
                raise FetchError("LAYER_TOO_LARGE")
    raise FetchError("LAYER_NOT_FOUND")


def _create(path: Path) -> int:
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)


def _download(
    tunnels: Tunnels, registry: str, repo: str, headers: dict[str, str], digest: str,
    size: int, target: Path,
) -> None:  # fmt: skip
    url = f"https://{registry}/v2/{repo}/blobs/{digest}"
    resp, _ = _request(tunnels, url, {k: v for k, v in headers.items() if k != "Accept"})
    if resp.status != 200:
        resp.read(64 * 1024)
        raise FetchError(f"BLOB_HTTP_{resp.status}")
    sha = hashlib.sha256()
    written = 0
    with os.fdopen(_create(target), "wb") as out:
        while True:
            chunk = resp.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > size:
                raise FetchError("BLOB_TOO_LARGE")
            sha.update(chunk)
            out.write(chunk)
    if written != size or f"sha256:{sha.hexdigest()}" != digest:
        raise FetchError("DIGEST_MISMATCH")


def _extract(archive: Path, db_dir: Path) -> None:
    wanted = {"trivy.db": MAX_DB, "metadata.json": MAX_METADATA}
    found: set[str] = set()
    db_dir.mkdir(mode=0o755)
    with tarfile.open(archive, mode="r:gz") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if name not in wanted or name in found or not member.isreg():
                continue
            if member.size > wanted[name]:
                raise FetchError("ARCHIVE_MEMBER_TOO_LARGE")
            source = tar.extractfile(member)
            if source is None:
                raise FetchError("ARCHIVE_INVALID")
            copied = 0
            with os.fdopen(_create(db_dir / name), "wb") as out:
                while True:
                    chunk = source.read(CHUNK)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > wanted[name]:
                        raise FetchError("ARCHIVE_MEMBER_TOO_LARGE")
                    out.write(chunk)
            found.add(name)
    if found != set(wanted):
        raise FetchError("ARCHIVE_INCOMPLETE")


def fetch(tunnels: Tunnels, out: Path) -> dict[str, Any]:
    errors: list[str] = []
    for registry, repo in SOURCES:
        archive = out / "db.tar.gz"
        try:
            manifest, headers = _manifest(tunnels, registry, repo)
            digest, size = _layer(manifest)
            _download(tunnels, registry, repo, headers, digest, size, archive)
            _extract(archive, out / "db")
        except (FetchError, ValueError, tarfile.TarError, OSError) as exc:
            code = exc.code if isinstance(exc, FetchError) else type(exc).__name__
            errors.append(f"{registry}:{code}"[:120])
            for leftover in (archive, out / "db" / "trivy.db", out / "db" / "metadata.json"):
                leftover.unlink(missing_ok=True)
            if (out / "db").is_dir():
                (out / "db").rmdir()
            continue
        finally:
            archive.unlink(missing_ok=True)
        info = {
            "digest": digest,
            "registry": registry,
            "size": size,
            "downloaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with os.fdopen(_create(out / "dsp.json"), "w", encoding="utf-8") as handle:
            json.dump(info, handle)
        return {"ok": True, **info, "errors": errors}
    return {"ok": False, "errors": errors}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy-host", required=True)
    parser.add_argument("--proxy-port", type=int, required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--result", required=True)
    args = parser.parse_args(argv)
    token_file = Path(args.token_file)
    token = token_file.read_text(encoding="ascii").strip()
    token_file.unlink(missing_ok=True)
    tunnels = Tunnels(args.proxy_host, args.proxy_port, token)
    try:
        result = fetch(tunnels, Path(args.out))
    finally:
        tunnels.close()
    Path(args.result).write_text(json.dumps(result), encoding="utf-8")
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
