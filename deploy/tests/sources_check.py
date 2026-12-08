"""Phase 04 integration checks: source acquisition against the running stack (test overlay).

    DSP_COMPOSE_TEST=1 DSP_PUBLIC_PORT=3100 bash deploy/scripts/up.sh
    python deploy/tests/sources_check.py --port 3100 [--skip-network]

What it covers, end to end through nginx exactly as a browser would:

* sessions: cookie flags, writes refused without a session (ADR-024, Phase 04 task 1);
* OAuth endpoints without a registration: login refused, a forged callback redirected to the fixed
  error route, the callback's code and state absent from every log (ST-WEB-06/07 partial);
* ZIP: a synthetic archive extracted and analysed by the real tools; traversal and ratio bombs
  refused (ST-ZIP-02/03); the intake file gone after acquisition (ST-ZIP-06);
* local directory: the read-only fixture mount listed, analysed, never writable; unknown aliases
  and traversal paths refused (ST-PATH-01);
* Git URL (network): a public sample repository (github.com/octocat/Hello-World, no credential)
  cloned through the egress gateway with the history scan, the window closed before scanning;
  a random canary credential sent to a missing repository and absent from every log and response
  afterwards (ST-SEC-01); a host outside DSP_EGRESS_GIT_HOSTS refused before any window (P-01).

Real accounts are never used: GitHub App / Entra flows with real registrations are ST-PRV-03
(manual checklist). Synthetic data only, apart from the public sample repository. Standard library
only. Exit status 1 if any check fails.
"""

from __future__ import annotations

import argparse
import io
import secrets
import sys
import time
import uuid
import zipfile
from typing import Any

from engine_check import FAILURES, Api, check, container, docker

TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}
OK = {"COMPLETED", "PARTIAL"}
LIGHT = [{"id": "gitleaks"}, {"id": "semgrep"}]
PUBLIC_REPO = "https://github.com/octocat/Hello-World.git"
APP_PY = (
    '"""Synthetic sample (deliberately unsafe)."""\n\nimport subprocess\n\n\n'
    "def run(command: str) -> None:\n    subprocess.call(command, shell=True)\n"
)


def analyse(api: Api, source: dict[str, Any], tools: list[dict[str, Any]] | None = None,
            timeout: float = 900) -> dict[str, Any]:  # fmt: skip
    status, data = api.create({"source": source, "tools": tools or LIGHT})
    if status != 202:
        return {"state": "REFUSED", "status": status, "error_code": (data or {}).get("error")}
    return api.wait(data["id"], timeout)


def results(api: Api, view: dict[str, Any]) -> dict[str, Any]:
    status, data = api.request("GET", f"/api/analyses/{view.get('id')}/results")
    return data if status == 200 and isinstance(data, dict) else {}


def discard(api: Api, view: dict[str, Any]) -> None:
    if view.get("id"):
        api.request("POST", f"/api/analyses/{view['id']}/discard", {}, timeout=60)


def upload(api: Api, payload: bytes, name: str = "src.zip") -> tuple[int, Any]:
    boundary = "dspsources" + uuid.uuid4().hex
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    return api.request("POST", "/api/uploads", raw=body,
                       content_type=f"multipart/form-data; boundary={boundary}")  # fmt: skip


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def log_since(seconds: float = 5) -> str:
    """``docker logs --since`` value: a Unix timestamp. A date-time without a zone is read as the
    Docker client's local time, which on a host outside UTC selects the wrong window (and an
    empty log would let a "nothing leaked" check pass vacuously)."""
    return f"{time.time() - seconds:.0f}"


def workspace_entries() -> str:
    return docker("exec", container("scanner"), "sh", "-c", "ls -A /workspaces 2>&1")


# --------------------------------------------------------------------------- sessions
def sessions(port: int) -> None:
    print("\n== Sessions (ADR-024, Phase 04 task 1) ==")
    raw = Api(port, session=False)
    status = raw.new_session()
    cookie = raw.last_headers.get("set-cookie", "")
    check("POST /api/session -> 201 with the session cookie", status == 201 and bool(raw.cookie),
          status)  # fmt: skip
    attrs = {a.strip().lower() for a in cookie.split(";")[1:]}
    check("cookie is HttpOnly, SameSite=Lax, Path=/ (no Secure on loopback http)",
          {"httponly", "samesite=lax", "path=/"} <= attrs and "secure" not in attrs, sorted(attrs))  # fmt: skip
    status, body = raw.request("GET", "/api/providers")
    check("GET /api/providers sees the session", status == 200 and body.get("session") is True,
          status)  # fmt: skip
    status, body = raw.request("DELETE", "/api/session", {})
    cleared = raw.last_headers.get("set-cookie", "")
    check("DELETE /api/session -> 204 and the cookie cleared",
          status == 204 and "max-age=0" in cleared.lower(), (status, cleared))  # fmt: skip
    anonymous = Api(port, session=False)
    status, body = anonymous.request("POST", "/api/analyses", {"source": {"kind": "local",
                                                                          "alias": "fixture"}})  # fmt: skip
    check("write without a session -> 403 session_required",
          status == 403 and body == {"error": "session_required"}, (status, body))  # fmt: skip
    status, body = anonymous.request("POST", "/api/uploads", raw=b"--x--",
                                     content_type="multipart/form-data; boundary=x")  # fmt: skip
    check("upload without a session -> 403", status == 403, (status, body))


def oauth_without_registration(api: Api) -> None:
    print("\n== OAuth endpoints without a registration (ST-WEB-06/07 partial) ==")
    status, body = api.request("GET", "/api/providers")
    providers = body.get("providers", {}) if isinstance(body, dict) else {}
    check("test stack has no provider registration (no client ID or secret)",
          all(not p.get("configured") for p in providers.values()) and len(providers) == 2,
          providers)  # fmt: skip
    for provider in ("github", "azure-devops"):
        status, body = api.request("POST", f"/api/providers/{provider}/login", {})
        check(f"{provider}: login refused (PROVIDER_NOT_CONFIGURED)",
              status == 400 and body.get("error") == "PROVIDER_NOT_CONFIGURED", (status, body))  # fmt: skip
    code, state = f"canary-code-{secrets.token_hex(8)}", f"canary-state-{secrets.token_hex(8)}"
    since = log_since()
    status, _ = api.request("GET", f"/api/providers/github/callback?code={code}&state={state}")
    location = api.last_headers.get("location", "")
    check("forged callback -> 303 to the fixed error route",
          status == 303 and location == "/#/sources?provider=github&error=OAUTH_STATE_INVALID",
          (status, location))  # fmt: skip
    status, _ = api.request("GET", "/api/providers/github/callback?error=access_denied"
                                   "&error_description=%3Cscript%3E")  # fmt: skip
    location = api.last_headers.get("location", "")
    check("provider error -> fixed code, nothing echoed",
          location.endswith("error=OAUTH_DENIED") and "script" not in location, location)  # fmt: skip
    time.sleep(1)
    text = "".join(docker("logs", "--since", since, container(s), merge_stderr=True)
                   for s in ("frontend", "backend"))  # fmt: skip
    # Not vacuous: the window must hold nginx's line for the callback path and the backend's
    # refusal; only then does the absence of the code and the state mean something.
    check("callback code and state absent from the nginx and backend logs",
          code not in text and state not in text
          and "/api/providers/github/callback" in text and "oauth callback" in text,
          len(text))  # fmt: skip


# --------------------------------------------------------------------------- ZIP
def zip_sources(api: Api) -> None:
    print("\n== ZIP upload (safe extractor) ==")
    archive = zip_bytes({"src/app.py": APP_PY.encode(), "README.md": b"# synthetic\n"})
    status, data = upload(api, archive)
    if check("synthetic ZIP uploaded (201)", status == 201, (status, data)):
        view = analyse(api, {"kind": "upload", "upload_id": data["upload_id"]})
        res = results(api, view)
        inventory = res.get("inventory") or {}
        check("ZIP: analysis ended without error", view.get("state") in OK
              and view.get("error_code") is None, (view.get("state"), view.get("error_code")))  # fmt: skip
        check("ZIP: both files extracted into the snapshot", inventory.get("files") == 2, inventory)
        check("ZIP: semgrep analysed the extracted code",
              any(f["sources"][0]["tool"] == "semgrep" for f in res.get("findings", [])),
              len(res.get("findings", [])))  # fmt: skip
        intake = docker("exec", container("scanner"), "sh", "-c",
                        f"find /workspaces -name '*{data['upload_id']}*' 2>/dev/null | wc -l")  # fmt: skip
        check("ST-ZIP-06: upload intake removed after extraction", intake.strip() == "0", intake)
        discard(api, view)
        status, again = api.create({"source": {"kind": "upload", "upload_id": data["upload_id"]},
                                    "tools": LIGHT}, expect_ok=False)  # fmt: skip
        check("upload ID is single use", status == 400 and again.get("error") == "UPLOAD_NOT_FOUND",
              (status, again))  # fmt: skip

    hostile = {
        "ST-ZIP-02 traversal": (zip_bytes({"ok.txt": b"x", "../../evil.txt": b"x"}), "ZIP_UNSAFE_PATH"),
        "ST-ZIP-03 ratio bomb": (zip_bytes({"zeros.bin": b"\0" * (32 * 1024 * 1024)}),
                                 "ZIP_RATIO_EXCEEDED"),
        "corrupt archive": (b"PK\x03\x04" + secrets.token_bytes(64), "ZIP_INVALID"),
    }  # fmt: skip
    for label, (payload, code) in hostile.items():
        status, data = upload(api, payload)
        if not check(f"{label}: upload accepted for extraction", status == 201, (status, data)):
            continue
        view = analyse(api, {"kind": "upload", "upload_id": data["upload_id"]})
        check(f"{label}: refused by the extractor ({code})",
              view.get("state") == "FAILED" and view.get("error_code") == code,
              (view.get("state"), view.get("error_code")))  # fmt: skip
        discard(api, view)


# --------------------------------------------------------------------------- local
def local_sources(api: Api) -> None:
    print("\n== Local directory (read-only allowlist) ==")
    status, data = api.request("GET", "/api/sources/local")
    check("GET /api/sources/local lists the fixture alias (aliases only, no host path)",
          status == 200 and data == {"aliases": ["fixture"]}, (status, data))  # fmt: skip
    view = analyse(api, {"kind": "local", "alias": "fixture"})
    res = results(api, view)
    check("local: analysis ended without error", view.get("state") in OK
          and view.get("error_code") is None, (view.get("state"), view.get("error_code")))  # fmt: skip
    check("local: the fixture's files are in the snapshot",
          (res.get("inventory") or {}).get("files") == 2, res.get("inventory"))  # fmt: skip
    check("local: semgrep found the synthetic unsafe call",
          any(f["sources"][0]["tool"] == "semgrep" for f in res.get("findings", [])),
          len(res.get("findings", [])))  # fmt: skip
    discard(api, view)
    probe = docker("exec", container("scanner"), "sh", "-c",
                   "touch /mnt/sources/fixture/.dsp-write-probe 2>&1; echo rc=$?")  # fmt: skip
    check("local mount is read-only inside the scanner",
          "rc=0" not in probe and "read-only" in probe.lower(), probe.strip())  # fmt: skip
    for label, source, code in (
        ("unknown alias", {"kind": "local", "alias": "nothere"}, "LOCAL_SOURCE_NOT_FOUND"),
        ("ST-PATH-01 traversal", {"kind": "local", "alias": "fixture", "path": "../../etc"},
         "LOCAL_PATH_INVALID"),
    ):  # fmt: skip
        view = analyse(api, source)
        check(f"local {label} refused ({code})", view.get("error_code") == code,
              (view.get("state"), view.get("error_code")))  # fmt: skip
        discard(api, view)


# --------------------------------------------------------------------------- Git URL
def gateway(api: Api) -> dict[str, Any]:
    status, snap = api.request("GET", "/api/test/egress")
    return snap if status == 200 and isinstance(snap, dict) else {}


def git_sources(api: Api) -> None:
    print("\n== Git URL through the egress gateway ==")
    status, body = api.create({"source": {"kind": "git", "url": "https://gitlab.com/o/r.git"},
                               "tools": LIGHT}, expect_ok=False)  # fmt: skip
    check("P-01: host outside DSP_EGRESS_GIT_HOSTS refused before any window",
          status == 400 and body.get("error") == "EGRESS_HOST_NOT_ALLOWED"
          and gateway(api).get("window") is None, (status, body))  # fmt: skip
    status, body = api.create({"source": {"kind": "github", "owner": "octocat",
                                          "repo": "Hello-World"}, "tools": LIGHT},
                              expect_ok=False)  # fmt: skip
    check("GitHub source without a connection -> 401 PROVIDER_NOT_CONNECTED",
          status == 401 and body.get("error") == "PROVIDER_NOT_CONNECTED", (status, body))  # fmt: skip

    view = analyse(api, {"kind": "git", "url": PUBLIC_REPO, "history": True})
    res = results(api, view)
    timeline = " | ".join(view.get("timeline", []))
    check("public clone with history: analysis ended without error",
          view.get("state") in OK and view.get("error_code") is None,
          (view.get("state"), view.get("error_code")))  # fmt: skip
    check("acquisition window opened for github.com only, closed before SCANNING",
          "egress window opened for github.com" in timeline
          and timeline.find("egress window closed (acquisition finished)")
          < timeline.find("SCANNING"), timeline[:400])  # fmt: skip
    snap = gateway(api)
    check("gateway quiescent after the analysis (no window, 0 tunnels)",
          snap.get("window") is None and snap.get("open_tunnels") == 0, snap.get("open_tunnels"))  # fmt: skip
    rows = {(r["tool"], r["subject"]): r["level"] for r in res.get("coverage", [])}
    check("gitleaks scanned the git history (coverage git-history FULL)",
          rows.get(("gitleaks", "git-history")) == "FULL", rows)  # fmt: skip
    check("the snapshot holds the repository's files", (res.get("inventory") or {}).get("files", 0) >= 1,
          res.get("inventory"))  # fmt: skip
    discard(api, view)
    time.sleep(2)
    check("workspace wiped after discard", view.get("id", "-") not in workspace_entries(),
          workspace_entries().strip()[:200])  # fmt: skip

    canary = f"canary-git-{secrets.token_hex(12)}"
    since = log_since()
    missing = f"https://github.com/octocat/dsp-missing-{uuid.uuid4().hex[:12]}.git"
    status, data = api.create({"source": {"kind": "git", "url": missing,
                                          "credential": {"secret": canary}}, "tools": LIGHT})  # fmt: skip
    view = api.wait(data["id"], 300) if status == 202 else {}
    check("canary credential: the clone fails with a stable code",
          view.get("state") == "FAILED"
          and view.get("error_code") in {"GIT_AUTH_FAILED", "GIT_REPO_NOT_FOUND"},
          (view.get("state"), view.get("error_code")))  # fmt: skip
    _, listing = api.request("GET", "/api/analyses")
    _, single = api.request("GET", f"/api/analyses/{view.get('id')}")
    procs = docker("exec", container("scanner"), "sh", "-c",
                   "cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr '\\0' ' '")  # fmt: skip
    text = "".join(docker("logs", "--since", since, container(s), merge_stderr=True)
                   for s in ("frontend", "backend", "scanner"))  # fmt: skip
    check("ST-SEC-01: canary absent from API responses",
          canary not in str(data) + str(listing) + str(single), "")
    check("ST-SEC-01: canary absent from frontend, backend and scanner logs",
          canary not in text and f"/api/analyses/{view.get('id')}" in text, len(text))  # fmt: skip
    check("ST-SEC-01: canary absent from every scanner process (argv, environment)",
          canary not in procs, len(procs))  # fmt: skip
    discard(api, view)
    time.sleep(2)
    leftovers = docker("exec", container("scanner"), "sh", "-c",
                       f"grep -rl {canary} /workspaces /tmp 2>/dev/null | wc -l")  # fmt: skip
    check("ST-SEC-01: canary absent from the scanner's tmpfs after the purge",
          leftovers.strip() == "0", leftovers.strip())  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--skip-network", action="store_true",
                        help="leave out the clone of the public sample repository")  # fmt: skip
    args = parser.parse_args()
    api = Api(args.port)
    if not check("platform ready (test overlay)", api.wait_ready(180)):
        return 1
    status, cfg = api.request("GET", "/api/config")
    if not check("test mode active", status == 200 and cfg.get("test_mode") is True, cfg):
        return 1
    sessions(args.port)
    oauth_without_registration(api)
    zip_sources(api)
    api.wait_ready(60)
    local_sources(api)
    api.wait_ready(60)
    if not args.skip_network:
        git_sources(api)
    print()
    if FAILURES:
        print(f"[FAIL] {len(FAILURES)} check(s) failed: {FAILURES}")
        return 1
    print("[PASS] all source integration checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
