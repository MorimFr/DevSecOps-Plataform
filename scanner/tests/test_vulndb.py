"""Trivy vulnerability DB in the tool cache (Phase 03, section 5; ADR-013/021): validation,
atomic promotion, freshness, and the fetcher's own checks (allowed hosts only, no credential on
a cross-host redirect, digest and size verified, only two regular files extracted). No network:
connections are scripted. Synthetic data only."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from engine import vulndb_fetch as fetcher
from engine.vulndb import BOLT_MAGIC, BOLT_MAGIC_OFFSET, VulnDbError, VulnDbStore, validate

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
DB_BYTES = b"\0" * BOLT_MAGIC_OFFSET + BOLT_MAGIC + b"synthetic bolt page" * 10


def metadata(updated: datetime = NOW - timedelta(hours=6), version: int = 2) -> bytes:
    stamp = updated.isoformat().replace("+00:00", "Z")
    later = (updated + timedelta(hours=24)).isoformat()
    return json.dumps({"Version": version, "UpdatedAt": stamp, "NextUpdate": later}).encode()


def make_version(root: Path, meta: bytes | None = None, db: bytes = DB_BYTES) -> Path:
    (root / "db").mkdir(parents=True)
    (root / "db" / "trivy.db").write_bytes(db)
    if meta is not None:
        (root / "db" / "metadata.json").write_bytes(meta)
    return root


# ------------------------------------------------------------------ validation
def test_validate_accepts_a_fresh_db(tmp_path: Path) -> None:
    info = validate(make_version(tmp_path / "v", metadata()), NOW)
    assert info.present and info.schema_version == 2 and not info.stale
    assert info.age_hours == 6.0


@pytest.mark.parametrize(
    ("meta", "db", "error"),
    [
        (None, DB_BYTES, "metadata.json missing"),
        (b"{nope", DB_BYTES, "metadata.json unreadable"),
        (b"[1]", DB_BYTES, "metadata.json unreadable"),
        (metadata(version=1), DB_BYTES, "incompatible DB schema (expected 2)"),
        (metadata(), b"not a bolt file at all, really not", "trivy.db invalid"),
    ],
)
def test_validate_rejects_missing_or_incompatible(
    tmp_path: Path, meta: bytes | None, db: bytes, error: str
) -> None:
    info = validate(make_version(tmp_path / "v", meta, db), NOW)
    assert not info.present and info.error == error


def test_validate_marks_old_or_undated_db_stale(tmp_path: Path) -> None:
    old = validate(make_version(tmp_path / "a", metadata(NOW - timedelta(days=8))), NOW)
    assert old.present and old.stale and old.age_hours == 192.0
    undated = make_version(tmp_path / "b", json.dumps({"Version": 2}).encode())
    assert validate(undated, NOW).stale


def test_validate_does_not_follow_links(tmp_path: Path) -> None:
    real = make_version(tmp_path / "real", metadata())
    linked = tmp_path / "linked" / "db"
    linked.mkdir(parents=True)
    (linked / "metadata.json").symlink_to(real / "db" / "metadata.json")
    (linked / "trivy.db").symlink_to(real / "db" / "trivy.db")
    assert not validate(tmp_path / "linked", NOW).present


# ------------------------------------------------------------------ store
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def staged(store: VulnDbStore, meta: bytes | None = None) -> Path:
    staging = store.new_staging()
    make_version(staging, meta if meta is not None else metadata(datetime.now(UTC)))
    return staging


def test_store_promotes_atomically_and_keeps_one_version(tmp_path: Path) -> None:
    store = VulnDbStore(tmp_path)
    assert store.current() is None
    assert store.info().error == "no vulnerability DB: run the update"
    info = store.promote(staged(store), DIGEST_A)
    assert info.present
    location = store.current()
    assert location is not None and location.cache_dir.name == "v-aaaaaaaaaaaa"
    store.promote(staged(store), DIGEST_B)
    names = sorted(p.name for p in store.root.iterdir())
    assert names == ["current", "v-bbbbbbbbbbbb"], "old version and staging removed"
    assert (store.root / "current").read_text(encoding="ascii").strip() == "v-bbbbbbbbbbbb"


def test_store_refuses_an_invalid_download(tmp_path: Path) -> None:
    store = VulnDbStore(tmp_path)
    store.promote(staged(store), DIGEST_A)
    bad = staged(store, metadata(version=3))
    with pytest.raises(VulnDbError) as exc:
        store.promote(bad, DIGEST_B)
    assert exc.value.code == "DB_INVALID"
    assert not bad.exists()
    location = store.current()
    assert location is not None and location.cache_dir.name == "v-aaaaaaaaaaaa", "kept"
    with pytest.raises(VulnDbError):
        store.promote(staged(store), "sha256:NOT-HEX")


def test_store_ignores_a_tampered_pointer(tmp_path: Path) -> None:
    store = VulnDbStore(tmp_path)
    store.promote(staged(store), DIGEST_A)
    (store.root / "current").write_text("../../etc\n", encoding="ascii")
    assert store.current() is None
    elsewhere = make_version(tmp_path / "elsewhere", metadata())
    (store.root / "v-cccccccccccc").symlink_to(elsewhere)
    (store.root / "current").write_text("v-cccccccccccc\n", encoding="ascii")
    assert store.current() is None
    assert store.info().error == "vulnerability DB missing: run the update"


def test_store_without_cache_volume(tmp_path: Path) -> None:
    store = VulnDbStore(tmp_path / "missing")
    assert store.info().error == "tool cache not mounted"


def test_stale_staging_is_removed(tmp_path: Path) -> None:
    store = VulnDbStore(tmp_path)
    first = store.new_staging()
    second = store.new_staging()
    assert not first.exists() and second.exists()


# ------------------------------------------------------------------ fetcher
class FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        self.status = status
        self._body = io.BytesIO(body)
        self._headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._body.read(n)

    def getheader(self, name: str) -> str | None:
        return self._headers.get(name)


class FakeConn:
    def __init__(self, routes: dict[str, FakeResponse], log: list[tuple[str, str, dict[str, str]]],
                 host: str):  # fmt: skip
        self.routes, self.log, self.host = routes, log, host
        self.path = ""

    def request(self, method: str, path: str, headers: dict[str, str]) -> None:
        self.path = path
        self.log.append((self.host, path, dict(headers)))

    def getresponse(self) -> FakeResponse:
        return self.routes.get(f"{self.host}{self.path}", FakeResponse(404))

    def close(self) -> None:
        return None


class ScriptedTunnels(fetcher.Tunnels):
    def __init__(self, routes: dict[str, FakeResponse]) -> None:
        super().__init__("backend", 3128, "window-token")
        self.routes = routes
        self.log: list[tuple[str, str, dict[str, str]]] = []

    def get(self, host: str) -> Any:
        if host not in fetcher.REGISTRIES:
            raise fetcher.FetchError("HOST_NOT_ALLOWED")
        return FakeConn(self.routes, self.log, host)


def test_tunnels_refuse_other_hosts() -> None:
    tunnels = fetcher.Tunnels("backend", 3128, "t")
    with pytest.raises(fetcher.FetchError) as exc:
        tunnels.get("example.com")
    assert exc.value.code == "HOST_NOT_ALLOWED"
    conn = tunnels.get("ghcr.io")
    assert conn.host == "backend" and conn.port == 3128  # every connection is a CONNECT tunnel
    tunnels.close()


def test_redirect_to_another_host_drops_the_credential() -> None:
    blob = "/v2/aquasecurity/trivy-db/blobs/x"
    tunnels = ScriptedTunnels({
        f"ghcr.io{blob}": FakeResponse(307, headers={
            "Location": "https://pkg-containers.githubusercontent.com/ghcr1/blobs/x?sig=1"}),
        "pkg-containers.githubusercontent.com/ghcr1/blobs/x?sig=1": FakeResponse(200, b"ok"),
    })  # fmt: skip
    resp, host = fetcher._request(tunnels, f"https://ghcr.io{blob}", {"Authorization": "Bearer s"})
    assert resp.status == 200 and host == "pkg-containers.githubusercontent.com"
    assert "Authorization" in tunnels.log[0][2]
    assert "Authorization" not in tunnels.log[1][2]


@pytest.mark.parametrize(
    ("location", "code"),
    [
        ("https://evil.example/x", "HOST_NOT_ALLOWED"),
        ("http://ghcr.io/x", "URL_NOT_ALLOWED"),
        ("https://ghcr.io:8443/x", "URL_NOT_ALLOWED"),
    ],
)
def test_redirects_outside_the_allowlist_are_refused(location: str, code: str) -> None:
    tunnels = ScriptedTunnels({"ghcr.io/a": FakeResponse(302, headers={"Location": location})})
    with pytest.raises(fetcher.FetchError) as exc:
        fetcher._request(tunnels, "https://ghcr.io/a", {})
    assert exc.value.code == code


def test_auth_realm_must_be_a_registry() -> None:
    tunnels = ScriptedTunnels({})
    with pytest.raises(fetcher.FetchError) as exc:
        fetcher._bearer(tunnels, 'realm="https://evil.example/token",service="ghcr.io"')
    assert exc.value.code == "AUTH_REALM_NOT_ALLOWED"


def test_layer_selection() -> None:
    good = {"mediaType": fetcher.LAYER_TYPE, "digest": DIGEST_A, "size": 10}
    assert fetcher._layer({"layers": [{"mediaType": "other"}, good]}) == (DIGEST_A, 10)
    for manifest, code in [
        ({"layers": []}, "LAYER_NOT_FOUND"),
        ({"layers": [{**good, "digest": "md5:x"}]}, "LAYER_NOT_FOUND"),
        ({"layers": [{**good, "size": fetcher.MAX_LAYER + 1}]}, "LAYER_TOO_LARGE"),
        ({}, "MANIFEST_INVALID"),
    ]:
        with pytest.raises(fetcher.FetchError) as exc:
            fetcher._layer(manifest)
        assert exc.value.code == code


def archive(members: list[tuple[str, bytes | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_download_verifies_digest_and_size(tmp_path: Path) -> None:
    body = archive([("trivy.db", DB_BYTES), ("metadata.json", metadata())])
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    path = "/v2/aquasec/trivy-db/blobs/" + digest
    tunnels = ScriptedTunnels({f"mirror.gcr.io{path}": FakeResponse(200, body)})
    target = tmp_path / "db.tar.gz"
    fetcher._download(tunnels, "mirror.gcr.io", "aquasec/trivy-db", {}, digest, len(body), target)
    assert target.read_bytes() == body
    for wrong_digest, size, code in [
        ("sha256:" + "0" * 64, len(body), "DIGEST_MISMATCH"),
        (digest, len(body) - 1, "BLOB_TOO_LARGE"),
    ]:
        target.unlink()
        tunnels.routes[f"mirror.gcr.io/v2/aquasec/trivy-db/blobs/{wrong_digest}"] = FakeResponse(
            200, body
        )
        with pytest.raises(fetcher.FetchError) as exc:
            fetcher._download(tunnels, "mirror.gcr.io", "aquasec/trivy-db", {}, wrong_digest,
                              size, target)  # fmt: skip
        assert exc.value.code == code


def test_extract_takes_only_the_two_regular_files(tmp_path: Path) -> None:
    path = tmp_path / "a.tar.gz"
    path.write_bytes(archive([
        ("../escape", b"x"), ("./trivy.db", DB_BYTES), ("metadata.json", metadata()),
        ("extra/trivy.db", b"y"), ("trivy.db", b"duplicate ignored"),
    ]))  # fmt: skip
    fetcher._extract(path, tmp_path / "db")
    assert sorted(p.name for p in (tmp_path / "db").iterdir()) == ["metadata.json", "trivy.db"]
    assert (tmp_path / "db" / "trivy.db").read_bytes() == DB_BYTES
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize(
    ("members", "code"),
    [
        ([("trivy.db", None), ("metadata.json", b"{}")], "ARCHIVE_INCOMPLETE"),
        ([("trivy.db", DB_BYTES)], "ARCHIVE_INCOMPLETE"),
        ([("trivy.db", DB_BYTES), ("metadata.json", b"x" * (fetcher.MAX_METADATA + 1))],
         "ARCHIVE_MEMBER_TOO_LARGE"),
    ],
)  # fmt: skip
def test_extract_refuses_links_missing_and_oversized(
    tmp_path: Path, members: list[tuple[str, bytes | None]], code: str
) -> None:
    path = tmp_path / "a.tar.gz"
    path.write_bytes(archive(members))
    with pytest.raises(fetcher.FetchError) as exc:
        fetcher._extract(path, tmp_path / "db")
    assert exc.value.code == code
