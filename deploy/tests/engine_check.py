"""Phase 02 integration checks against the running stack with the test overlay.

    DSP_COMPOSE_TEST=1 make up        (or deploy/scripts/up.sh with the overlay)
    python deploy/tests/engine_check.py --port 3100 [--skip-egress] [--skip-restarts] [--skip-sonar]

Standard library only. Synthetic sources and the fake adapters only (no real scanner, no real
repository, no credentials). Every request goes through the published entry point exactly as a
browser would (Origin + X-DSP-Request); container-level checks use `docker exec` on the `dsp`
project's own containers. `--skip-restarts` leaves out the checks that restart the dsp scanner
and backend containers; `--skip-sonar` the SonarQube cleanup checks (which pause and resume the
dsp SonarQube container). Exit status 1 if any check fails.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: object = "") -> bool:
    tag = "PASS" if condition else "FAIL"
    suffix = f" ({detail})" if detail != "" else ""
    print(f"[{tag}] {name}{suffix}", flush=True)
    if not condition:
        FAILURES.append(name)
    return condition


SESSION_PATH = "/api/session"
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class Api:
    """The platform API as the SPA uses it: Origin + X-DSP-Request on writes, and (Phase 04) the
    ``dsp_session`` cookie, created on the first write and re-created after a backend restart."""

    def __init__(self, port: int, *, session: bool = True) -> None:
        self.port = port
        self.origin = f"http://127.0.0.1:{port}"
        self.use_session = session
        self.cookie: str | None = None
        self.last_headers: dict[str, str] = {}

    def _send(
        self, method: str, path: str, data: bytes | None, content_type: str, timeout: float
    ) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        headers = {"Origin": self.origin, "X-DSP-Request": "1", "Sec-Fetch-Site": "same-origin"}
        if data is not None:
            headers["Content-Type"] = content_type
        if self.cookie:
            headers["Cookie"] = f"dsp_session={self.cookie}"
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read()
            self.last_headers = {k.lower(): v for k, v in resp.getheaders()}
            for name, value in resp.getheaders():
                if name.lower() == "set-cookie" and value.startswith("dsp_session="):
                    self.cookie = value.split(";", 1)[0].split("=", 1)[1] or None
        finally:
            conn.close()
        return resp.status, payload

    def new_session(self) -> int:
        self.cookie = None
        status, _ = self._send("POST", SESSION_PATH, b"{}", "application/json", 15)
        return status

    def request(
        self, method: str, path: str, body: Any = None, *, raw: bytes | None = None,
        content_type: str = "application/json", timeout: float = 30,
    ) -> tuple[int, Any]:  # fmt: skip
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
        write = method.upper() in WRITE_METHODS and path != SESSION_PATH
        if write and self.use_session and self.cookie is None:
            self.new_session()
        status, payload = self._send(method, path, data, content_type, timeout)
        if write and self.use_session and status == 403 and b"session_required" in payload:
            # The backend restarted (sessions live in its memory): a new session, one retry.
            self.new_session()
            status, payload = self._send(method, path, data, content_type, timeout)
        try:
            return status, json.loads(payload) if payload else None
        except ValueError:
            return status, payload.decode("utf-8", "replace")

    def create(self, body: dict[str, Any], *, expect_ok: bool = True) -> tuple[int, Any]:
        # The API rate limit (10/min, burst 5) is real: wait for a token instead of failing.
        for _ in range(30):
            status, data = self.request("POST", "/api/analyses", body)
            if status != 429:
                break
            time.sleep(3)
        if expect_ok and status != 202:
            print(f"       create -> {status} {data}", flush=True)
        return status, data

    def wait(self, analysis_id: str, timeout: float = 120) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        view: dict[str, Any] = {}
        while time.monotonic() < deadline:
            status, data = self.request("GET", f"/api/analyses/{analysis_id}")
            if status == 200:
                view = data
                if view["state"] in TERMINAL:
                    return view
            time.sleep(0.5)
        return view

    def sonar(self, path: str, timeout: float = 15) -> tuple[int, str]:
        """GET on the SonarQube origin (ADR-028 option C) exactly as a browser sends it."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Host": f"sonar.localhost:{self.port}"})
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def wait_ready(self, timeout: float = 180) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                status, data = self.request("GET", "/api/status", timeout=5)
                if status == 200 and data.get("ready") and data.get("active_analysis") is None:
                    return True
            except OSError:
                pass
            time.sleep(1)
        return False


def docker(*args: str, timeout: float = 60, merge_stderr: bool = False) -> str:
    """Run the Docker CLI on the dsp project's containers. A failed command is a harness failure,
    never an empty answer: an empty output must not let a negative check ("no tool process left",
    "no canary in the logs") pass vacuously. ``merge_stderr`` returns both streams (``docker logs``
    replays a container's stderr on its own stderr)."""
    out = subprocess.run(
        ["docker", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if out.returncode != 0:
        detail = (out.stderr or out.stdout or "").strip()[:300]
        check(f"harness: docker {args[0]} succeeded", False, (out.returncode, detail))
    return out.stdout.strip()


def logs(service: str) -> str:
    """Both output streams of one dsp container (leak checks read everything it printed)."""
    return docker("logs", container(service), timeout=120, merge_stderr=True)


def container(service: str) -> str:
    cid = docker("compose", "-p", os.environ.get("DSP_PROJECT", "dsp"), "ps", "-q", service)
    if not cid:
        check(f"harness: running dsp container '{service}' found", False)
    return cid


SCANNER_PROCS = (
    "import os\n"
    "pids=[p for p in os.listdir('/proc') if p.isdigit() and int(p)!=os.getpid()]\n"
    "rows=[]\n"
    "for p in pids:\n"
    "    try: rows.append(p+':'+open('/proc/'+p+'/cmdline','rb').read().replace(b'\\0',b' ')"
    ".decode()[:60])\n"
    "    except OSError: pass\n"
    "print(';'.join(rows))\n"
)


def scanner_processes() -> list[str]:
    """Processes in the scanner other than the worker (PID 1) and Docker's own health probe."""
    raw = docker("exec", container("scanner"), "python", "-c", SCANNER_PROCS)
    return [
        r for r in raw.split(";")
        if r and not r.startswith("1:") and r.split(":", 1)[1].strip() != "python -m engine.healthcheck"
    ]  # fmt: skip


def synthetic(files: dict[str, str]) -> dict[str, Any]:
    return {"kind": "synthetic", "files": [{"path": p, "content": c} for p, c in files.items()]}


def tools(**scenarios: str | None) -> list[dict[str, Any]]:
    out = []
    for name, scenario in scenarios.items():
        tool_id = "fake-" + name
        if scenario == "off":
            out.append({"id": tool_id, "selected": False})
        elif scenario is None:
            out.append({"id": tool_id})
        else:
            entry: dict[str, Any] = {"id": tool_id, "scenario": scenario}
            if scenario in {"timeout", "orphan-hang"}:
                entry["timeout_seconds"] = 3
            out.append(entry)
    return out


FILES = {"app/a.py": "print('synthetic')\n# TODO synthetic marker\n", "infra/main.tf": "# synthetic\n"}


def statuses(view: dict[str, Any]) -> dict[str, str]:
    return {t["id"]: t["status"] for t in view.get("tools", [])}


def tool_of(view: dict[str, Any], tool_id: str) -> dict[str, Any]:
    return next((t for t in view.get("tools", []) if t["id"] == tool_id), {})


def notes(view: dict[str, Any], tool_id: str) -> dict[str, str]:
    for tool in view.get("tools", []):
        if tool["id"] == tool_id:
            return dict(n.split("=", 1) for n in tool.get("notes", []) if "=" in n)
    return {}


def run(api: Api, label: str, files: dict[str, str], **scenarios: str | None) -> dict[str, Any]:
    status, data = api.create({"source": synthetic(files), "tools": tools(**scenarios)})
    if not check(f"{label}: analysis accepted (202)", status == 202, status):
        return {}
    view = api.wait(data["id"])
    return view


def outcomes(api: Api) -> None:
    print("\n== Outcomes and classification (ADR-023) ==")
    view = run(api, "completed", FILES, alpha="succeed", beta="findings", gamma="succeed")
    check("completed: state COMPLETED", view.get("state") == "COMPLETED", statuses(view))
    status, results = api.request("GET", f"/api/analyses/{view.get('id')}/results")
    check("completed: results served with the limitation notice",
          status == 200 and bool(results.get("notice")) and len(results["findings"]) >= 1,
          f"{status}, {len(results.get('findings', [])) if isinstance(results, dict) else '-'} findings")  # fmt: skip
    check("completed: findings never count as failures (exit 1 -> SUCCEEDED)",
          statuses(view).get("fake-beta") == "SUCCEEDED")  # fmt: skip

    view = run(api, "not-applicable", {"app/a.py": "x = 1\n"}, alpha="succeed", beta=None,
               gamma="off")  # fmt: skip
    s = statuses(view)
    check("not-applicable: COMPLETED with beta NOT_APPLICABLE, gamma NOT_SELECTED",
          view.get("state") == "COMPLETED" and s.get("fake-beta") == "NOT_APPLICABLE"
          and s.get("fake-gamma") == "NOT_SELECTED", s)  # fmt: skip

    view = run(api, "partial", FILES, alpha="succeed", beta="fail", gamma="succeed")
    check("partial: PARTIAL with beta FAILED", view.get("state") == "PARTIAL"
          and statuses(view).get("fake-beta") == "FAILED", statuses(view))  # fmt: skip

    view = run(api, "limited", FILES, alpha="limited", beta="succeed", gamma="succeed")
    alpha = tool_of(view, "fake-alpha")
    check("limited: PARTIAL with alpha LIMITED and REDUCED coverage",
          view.get("state") == "PARTIAL" and alpha.get("status") == "LIMITED"
          and any(c["level"] == "REDUCED" for c in alpha.get("coverage", [])), statuses(view))  # fmt: skip

    view = run(api, "failed", FILES, alpha="fail", beta="invalid-output", gamma="off")
    check("failed: FAILED when no selected tool succeeds", view.get("state") == "FAILED",
          statuses(view))  # fmt: skip

    view = run(api, "timeout", FILES, alpha="timeout", beta="succeed", gamma="off")
    check("timeout: PARTIAL with alpha TIMED_OUT", view.get("state") == "PARTIAL"
          and statuses(view).get("fake-alpha") == "TIMED_OUT", statuses(view))  # fmt: skip

    view = run(api, "isolation", FILES, alpha="output-flood", beta="memory-hog", gamma="succeed")
    s = statuses(view)
    check("isolation: output flood and memory hog fail alone, gamma SUCCEEDED, PARTIAL",
          view.get("state") == "PARTIAL" and s.get("fake-gamma") == "SUCCEEDED"
          and s.get("fake-alpha") in {"FAILED", "LIMITED"} and s.get("fake-beta") == "FAILED", s)  # fmt: skip
    health = docker("inspect", "-f", "{{.State.Health.Status}} {{.RestartCount}}", container("scanner"))
    check("isolation: scanner container healthy and not restarted", health == "healthy 0", health)

    view = run(api, "orphan", FILES, alpha="orphan", beta="off", gamma="off")
    pid = notes(view, "fake-alpha").get("orphan:pid", "?")
    procs = scanner_processes()
    check("orphan: the tool's detached grandchild was killed with its process group",
          view.get("state") in TERMINAL and not any(p.startswith(f"{pid}:") for p in procs),
          f"orphan pid {pid}; live {procs}")  # fmt: skip
    check("orphan: no process left in the scanner besides the worker", procs == [], procs)


def concurrency_cancel_sse(api: Api) -> None:
    print("\n== Concurrency, cancel, SSE ==")
    # Three slow tools (~6 s each): the analysis stays active long enough to observe and cancel.
    status, first = api.create({"source": synthetic(FILES), "tools": tools(alpha="slow", beta="slow", gamma="slow")})  # fmt: skip
    if not check("slow analysis accepted", status == 202, status):
        return
    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="succeed")},
                              expect_ok=False)  # fmt: skip
    check("second analysis while one is active -> 409 ANALYSIS_ACTIVE",
          status == 409 and isinstance(data, dict) and data.get("error") == "ANALYSIS_ACTIVE", (status, data))  # fmt: skip
    status, data = api.request("POST", f"/api/analyses/{first['id']}/discard", {})
    check("discard of an active analysis -> 409", status == 409, status)

    # SSE: read a few events from the live stream through nginx.
    conn = http.client.HTTPConnection("127.0.0.1", api.port, timeout=20)
    conn.request("GET", f"/api/analyses/{first['id']}/events",
                 headers={"Accept": "text/event-stream", "Sec-Fetch-Site": "same-origin"})  # fmt: skip
    resp = conn.getresponse()
    check("SSE: 200 text/event-stream", resp.status == 200
          and resp.getheader("Content-Type", "").startswith("text/event-stream"), resp.status)  # fmt: skip
    # The stream sends one event per change (plus keep-alives). After the first snapshot the next change is the
    # end of the running ~6 s tool, so the window must exceed one tool slot: 12 s, while the three tools take ~18 s.
    states: list[str] = []
    started = time.monotonic()
    while time.monotonic() - started < 12 and len(states) < 2:
        line = resp.fp.readline().decode("utf-8", "replace").strip()
        if line.startswith("data: {") and '"state"' in line:
            states.append(json.loads(line[6:])["state"])
    check("SSE: progress events received while the analysis runs", len(states) >= 2, states)

    status, before = api.request("GET", f"/api/analyses/{first['id']}")
    check("cancel precondition: analysis still active", before.get("state") not in TERMINAL,
          before.get("state"))  # fmt: skip
    status, view = api.request("POST", f"/api/analyses/{first['id']}/cancel", {})
    check("cancel accepted", status == 200, status)
    final: list[str] = []
    started = time.monotonic()
    while time.monotonic() - started < 20:
        line = resp.fp.readline().decode("utf-8", "replace").strip()
        if line.startswith("data: {") and '"state"' in line:
            final.append(json.loads(line[6:])["state"])
            if final[-1] in TERMINAL:
                break
    conn.close()
    check("SSE: terminal CANCELLED event delivered", bool(final) and final[-1] == "CANCELLED", final[-3:])
    view = api.wait(first["id"], timeout=30)
    s = statuses(view)
    check("cancel: CANCELLED, running/pending tools CANCELLED", view.get("state") == "CANCELLED"
          and "CANCELLED" in s.values() and "RUNNING" not in s.values(), s)  # fmt: skip
    time.sleep(1)
    procs = scanner_processes()
    check("cancel: no tool process left in the scanner", procs == [], procs)
    check("cancel: next analysis accepted immediately", api.wait_ready(30))


def secret_probe(api: Api) -> None:
    print("\n== Worker secret isolation from analysis subprocesses (correction 1.2) ==")
    view = run(api, "secret-probe", FILES, alpha="off", beta="off", gamma="secret-probe")
    n = notes(view, "fake-gamma")
    print(f"       probe notes: {n}")
    check("probe ran", view.get("state") == "COMPLETED", view.get("state"))
    check("tool cannot read the worker's /proc/1/environ", n.get("secret:proc1_environ") == "denied")
    check("tool cannot read the worker's /proc/1/mem",
          n.get("secret:proc1_mem", "").startswith(("denied", "error")))  # fmt: skip
    check("no readable environment holds a worker secret", n.get("secret:environ_secret_hits") == "0")
    check("tool cannot list /run/secrets (Landlock)", n.get("secret:run_secrets") == "absent",
          n.get("secret:run_secrets"))  # fmt: skip
    check("tool cannot read the worker-secret verifier (Landlock)",
          n.get("secret:verifier_read", "").startswith("denied"), n.get("secret:verifier_read"))  # fmt: skip
    check("tool environment has no SECRET/TOKEN/PASSWORD keys", n.get("secret:sensitive_env_keys") == "0")
    for key in ("worker_api_loopback", "worker_api_service"):
        # Landlock denies the TCP connect itself (ABI >= 4); the peer guard stays behind it.
        check(f"tool -> worker API refused ({key})",
              n.get(f"secret:{key}") in {"403", "404", "error(PermissionError)"},
              n.get(f"secret:{key}"))  # fmt: skip
    secret = (ROOT / "deploy/secrets/worker_secret").read_text(encoding="ascii").strip()
    status, results = api.request("GET", f"/api/analyses/{view.get('id')}/results")
    check("secret value absent from the whole analysis view and results",
          secret not in json.dumps(view) and secret not in json.dumps(results))  # fmt: skip


def egress(api: Api) -> None:
    print("\n== Egress gateway (ADR-021) ==")
    view = run(api, "ST-NET-02 egress during SCANNING", FILES, alpha="off", beta="off",
               gamma="egress-attempt")  # fmt: skip
    n = notes(view, "fake-gamma")
    print(f"       egress notes: {n}")
    check("ST-NET-01/02: direct TCP from a tool refused",
          not n.get("egress:direct_tcp_1.1.1.1:443", "connected").startswith("connected"))  # fmt: skip
    check("ST-NET-01/02: no external DNS for a tool", n.get("egress:dns_github.com") == "failed")
    check("ST-NET-02: gateway CONNECT during SCANNING refused",
          n.get("egress:gateway_without_token") in {"403", "407", "closed", "no-response"},
          n.get("egress:gateway_without_token"))  # fmt: skip

    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="succeed"),
                               "egress_probe_host": "example.com"}, expect_ok=False)  # fmt: skip
    check("ST-NET-09: host outside DSP_EGRESS_GIT_HOSTS rejected before any window",
          status == 400 and isinstance(data, dict) and data.get("error") == "EGRESS_HOST_NOT_ALLOWED",
          (status, data))  # fmt: skip
    status, snap = api.request("GET", "/api/test/egress")
    check("ST-NET-09: no window opened", status == 200 and snap.get("window") is None, snap.get("window"))

    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="succeed"),
                               "egress_probe_host": "github.com"})  # fmt: skip
    if check("ST-NET-06: acquisition through the gateway accepted", status == 202, status):
        view = api.wait(data["id"])
        status, snap = api.request("GET", "/api/test/egress")
        allowed = [d for d in snap.get("decisions", []) if d.get("decision") == "allowed"]
        check("ST-NET-06: CONNECT github.com:443 allowed inside the window",
              any(d.get("host") == "github.com" for d in allowed), allowed[-1:] or snap.get("decisions", [])[-3:])  # fmt: skip
        check("ST-NET-06: analysis COMPLETED after acquisition", view.get("state") == "COMPLETED",
              view.get("state"))  # fmt: skip
        check("ST-NET-06: window closed and zero tunnels after acquisition",
              snap.get("window") is None and snap.get("open_tunnels") == 0,
              (snap.get("window"), snap.get("open_tunnels")))  # fmt: skip

    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="succeed"),
                               "egress_probe_host": "github.com", "egress_probe_linger": True})  # fmt: skip
    if check("ST-NET-10: lingering tunnel analysis accepted", status == 202, status):
        view = api.wait(data["id"])
        status, snap = api.request("GET", "/api/test/egress")
        timeline = view.get("timeline", [])
        print(f"       timeline: {timeline}")
        last = (snap.get("closed_windows") or [{}])[-1]
        check("ST-NET-10: closing the window terminated the open tunnel",
              int(last.get("terminated", 0)) >= 1, last)  # fmt: skip
        cut = [d["ts"] for d in snap.get("decisions", [])
               if d.get("host") == "github.com" and d.get("decision") == "closed"]  # fmt: skip
        alpha = tool_of(view, "fake-alpha")
        started = alpha.get("started_at") or 0
        check("ST-NET-10: the tunnel ended before the first tool started",
              bool(cut) and started > 0 and cut[-1] <= started, (cut[-1:], started))  # fmt: skip
        check("ST-NET-10: zero tunnels after acquisition, analysis finished",
              snap.get("open_tunnels") == 0 and view.get("state") == "COMPLETED", view.get("state"))  # fmt: skip


def upload_discard_retention(api: Api) -> None:
    print("\n== Upload, discard, retention ==")
    boundary = "dspsynthetic" + uuid.uuid4().hex
    payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"s.zip\"\r\n"
               f"Content-Type: application/zip\r\n\r\n").encode() + b"PK\x05\x06" + b"\0" * 18 + \
        f"\r\n--{boundary}--\r\n".encode()  # fmt: skip
    status, data = api.request("POST", "/api/uploads", raw=payload,
                               content_type=f"multipart/form-data; boundary={boundary}")  # fmt: skip
    if check("upload accepted (201)", status == 201 and data.get("bytes") == 22, (status, data)):
        upload_id = data["upload_id"]
        status, created = api.create({"source": {"kind": "upload", "upload_id": upload_id},
                                      "tools": tools(alpha="succeed")})  # fmt: skip
        view = api.wait(created["id"]) if status == 202 else {}
        # Phase 04: the safe extractor accepts an empty archive and yields an empty snapshot. No tool is
        # applicable to it, so the analysis is FAILED with NO_VALID_RESULTS (ARCHITECTURE §5.1, ADR-023), never
        # an extractor error and never a COMPLETED analysis of nothing.
        alpha = tool_of(view, "fake-alpha")
        check("empty ZIP upload extracted: nothing applicable, FAILED with NO_VALID_RESULTS (ADR-023)",
              view.get("state") == "FAILED" and view.get("error_code") == "NO_VALID_RESULTS"
              and alpha.get("status") == "NOT_APPLICABLE" and alpha.get("reason") == "empty snapshot",
              (view.get("state"), view.get("error_code"), alpha.get("status"), alpha.get("reason")))  # fmt: skip
        status, data = api.create({"source": {"kind": "upload", "upload_id": upload_id},
                                   "tools": tools(alpha="succeed")}, expect_ok=False)  # fmt: skip
        check("upload id is single use", status == 400, (status, data))
    status, data = api.request("POST", "/api/uploads", raw=b"{}", content_type="application/json")
    check("upload without multipart refused", status in {400, 415}, status)

    view = run(api, "discard", FILES, alpha="succeed")
    status, _ = api.request("POST", f"/api/analyses/{view.get('id')}/discard", {})
    check("discard -> 204", status == 204, status)
    status, _ = api.request("GET", f"/api/analyses/{view.get('id')}")
    check("discarded analysis -> 404", status == 404, status)
    status, _ = api.request("GET", f"/api/analyses/{view.get('id')}/results")
    check("discarded results -> 404", status == 404, status)

    view = run(api, "retention", FILES, alpha="succeed")
    left = view.get("retention_seconds_left")
    check("retention countdown present (test overlay: 60 s)", isinstance(left, int) and 0 < left <= 60, left)
    time.sleep((left or 60) + 8)
    status, _ = api.request("GET", f"/api/analyses/{view.get('id')}")
    check("retention: analysis purged after expiry -> 404", status == 404, status)


# Metadata Landlock does not control (mode, times, user.* attributes): reverted by the snapshot
# guard. A symlink inside the tool's own directory is harmless.
ISO_ALLOWED = {"snapshot_chmod", "snapshot_utime", "snapshot_setxattr", "symlink_create_in_own_dir"}


def isolation(api: Api) -> None:
    print("\n== Same-UID isolation of tool processes (review 3.3, proposed ADR-029) ==")
    abi = docker("exec", container("scanner"), "python", "-c",
                 "from engine.sandbox.confine import abi_version; print(abi_version())")  # fmt: skip
    check("scanner kernel offers Landlock ABI >= 6 (fs + TCP + signal scope)",
          abi.isdigit() and int(abi) >= 6, abi)  # fmt: skip
    # beta is selected so that its directories exist: denials must come from Landlock (EACCES),
    # not from a missing path.
    view = run(api, "isolation-probe", FILES, alpha="isolation-probe", beta="succeed", gamma="succeed")
    n = {k[4:]: v for k, v in notes(view, "fake-alpha").items() if k.startswith("iso:")}
    print(f"       isolation notes: {n}")
    allowed = {k for k, v in n.items() if v == "allowed"}
    check("probe: only metadata changes (reverted) and a symlink in its own directory succeeded",
          bool(n) and allowed == ISO_ALLOWED, sorted(allowed))  # fmt: skip
    check("probe: another tool's output and home denied by Landlock (EACCES, paths exist)",
          n.get("other_tool_output") == n.get("other_tool_home") == "denied(EACCES)",
          (n.get("other_tool_output"), n.get("other_tool_home")))  # fmt: skip
    check("probe: signal to the worker denied by the Landlock scope",
          n.get("worker_signal") == "denied(EPERM)", n.get("worker_signal"))  # fmt: skip
    alpha = tool_of(view, "fake-alpha")
    guard = next((x for x in alpha.get("notes", []) if x.startswith("sandbox:snapshot_guard=")), "")
    check("probe: the guard reverted mode, mtime and xattr changes and discarded the probe's output",
          alpha.get("status") == "FAILED" and "altered the snapshot" in (alpha.get("reason") or "")
          and "unrestorable=0" in guard and all(f"{k}:" in guard for k in ("mode", "mtime", "xattr")),
          (alpha.get("status"), alpha.get("reason"), guard))  # fmt: skip
    check("probe: the next tools saw the intact snapshot (beta and gamma SUCCEEDED)",
          statuses(view).get("fake-beta") == statuses(view).get("fake-gamma") == "SUCCEEDED", statuses(view))  # fmt: skip
    check("probe: the scanner left no /tmp residue",
          docker("exec", container("scanner"), "sh", "-c", "ls /tmp | grep -c dsp-probe || true") == "0")  # fmt: skip

    view = run(api, "symlink-output", FILES, alpha="symlink-output", beta="off", gamma="off")
    alpha = tool_of(view, "fake-alpha")
    check("symlink/FIFO output: never followed, tool FAILED (no output file)",
          alpha.get("status") == "FAILED" and alpha.get("reason") == "no output file",
          (alpha.get("status"), alpha.get("reason")))  # fmt: skip
    secret = (ROOT / "deploy/secrets/worker_secret").read_text(encoding="ascii").strip()
    check("symlink/FIFO output: nothing secret in the view", secret not in json.dumps(view))

    view = run(api, "orphan-hang timeout", FILES, alpha="orphan-hang", beta="off", gamma="off")
    alpha = tool_of(view, "fake-alpha")
    time.sleep(1)
    procs = scanner_processes()
    check("orphan after timeout: TIMED_OUT, orphans killed, no process left",
          alpha.get("status") == "TIMED_OUT" and procs == []
          and any(x.startswith("sandbox:orphans_killed=") for x in alpha.get("notes", [])),
          (alpha.get("status"), procs))  # fmt: skip

    status, data = api.create({"source": synthetic(FILES), "tools": [
        {"id": "fake-alpha", "scenario": "orphan-hang", "timeout_seconds": 120},
        {"id": "fake-beta", "selected": False}, {"id": "fake-gamma", "selected": False}]})  # fmt: skip
    if check("orphan-hang (cancel) accepted", status == 202, status):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            _, cur = api.request("GET", f"/api/analyses/{data['id']}")
            if statuses(cur).get("fake-alpha") == "RUNNING":
                break
            time.sleep(0.3)
        time.sleep(2)
        api.request("POST", f"/api/analyses/{data['id']}/cancel", {})
        view = api.wait(data["id"], timeout=60)
        time.sleep(1)
        procs = scanner_processes()
        check("orphan after cancel: CANCELLED, no process left",
              view.get("state") == "CANCELLED" and procs == [], (view.get("state"), procs))  # fmt: skip
    api.wait_ready(60)
    residual = docker("exec", container("scanner"), "sh", "-c", "ls -A /workspaces | grep -v '^.uploads$' | wc -l")
    check("no residual workspace after the isolation runs (review 3.4)", residual == "0", residual)


SONAR_ADMIN = (
    "import json, sys, urllib.request, base64\n"
    "pw = sys.stdin.read().strip()\n"
    "auth = base64.b64encode(('admin:' + pw).encode()).decode()\n"
    "out = {}\n"
    "for key, path in (('projects', 'api/projects/search?q=dsp-&ps=500'),"
    " ('tokens', 'api/user_tokens/search?login=admin')):\n"
    "    req = urllib.request.Request('http://sonarqube:9000/sonarqube/' + path,"
    " headers={'Authorization': 'Basic ' + auth})\n"
    "    body = json.load(urllib.request.urlopen(req, timeout=10))\n"
    "    rows = body.get('components') or body.get('userTokens') or []\n"
    "    out[key] = sorted(r.get('key') or r.get('name') for r in rows"
    " if (r.get('key') or r.get('name') or '').startswith('dsp-'))\n"
    "print(json.dumps(out))\n"
)


def sonar_artefacts(strict: bool = True) -> dict[str, list[str]]:
    """dsp-* projects and tokens, as SonarQube's admin sees them (read from the backend, over
    `core`; the password goes through stdin, never argv). ``strict=False`` only inside polling
    loops, whose defaults treat an unreadable listing as "not yet absent"."""
    pw = (ROOT / "deploy/secrets/sonarqube_admin_password").read_bytes()
    out = subprocess.run(
        ["docker", "exec", "-i", container("backend"), "python", "-I", "-c", SONAR_ADMIN],
        input=pw, capture_output=True, timeout=60, check=False,
    )
    try:
        data = dict(json.loads(out.stdout.decode()))
        if out.returncode == 0 and isinstance(data.get("projects"), list):
            return data
    except ValueError:
        pass
    if not strict:
        return {"error": [out.stderr.decode(errors="replace")[-200:]]}
    # An unreadable listing must not let an "absent" check pass: it is a harness failure.
    check("harness: SonarQube artefact listing succeeded", False,
          (out.returncode, out.stderr.decode(errors="replace")[-200:]))  # fmt: skip
    return {"error": [out.stderr.decode(errors="replace")[-200:]]}


def probe_analysis(api: Api, label: str) -> str | None:
    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="succeed"),
                               "sonar_probe": True})  # fmt: skip
    if not check(f"{label}: probe analysis accepted", status == 202, status):
        return None
    view = api.wait(data["id"])
    check(f"{label}: probe project created",
          any("probe project created" in t for t in view.get("timeline", [])),
          view.get("timeline", [])[-2:])  # fmt: skip
    return str(data["id"])


def wait_for(cond: Callable[[], bool], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(2)
    return cond()


def sonar_cleanup(api: Api) -> None:
    print("\n== SonarQube origin and cleanup reliability (ADR-028 C, review 3.1) ==")
    status, body = api.sonar("/sonarqube/api/system/status")
    check("sonar origin serves SonarQube", status == 200 and '"UP"' in body, status)
    status, _ = api.sonar("/api/status")
    check("sonar origin never serves the platform API", status == 404, status)

    aid = probe_analysis(api, "discard")
    if aid:
        key = f"dsp-{aid}"
        arte = sonar_artefacts()
        check("discard: project and token exist before the discard",
              key in arte.get("projects", []) and key in arte.get("tokens", []), arte)  # fmt: skip
        status, _ = api.sonar(f"/sonarqube/api/components/show?component={key}")
        check("discard: project browsable anonymously on the sonar origin", status == 200, status)
        status, _ = api.request("POST", f"/api/analyses/{aid}/discard", {})
        check("discard: confirmed cleanup -> 204", status == 204, status)
        arte = sonar_artefacts()
        check("discard: project and token confirmed absent",
              key not in arte.get("projects", []) and key not in arte.get("tokens", []), arte)  # fmt: skip
        status, _ = api.sonar(f"/sonarqube/api/components/show?component={key}")
        check("discard: project no longer visible", status == 404, status)

    aid = probe_analysis(api, "unavailable")
    if aid:
        key = f"dsp-{aid}"
        sq = container("sonarqube")
        docker("pause", sq)
        try:
            status, data = api.request("POST", f"/api/analyses/{aid}/discard", {}, timeout=60)
            check("unavailable: discard reports the pending cleanup (202)",
                  status == 202 and isinstance(data, dict) and data.get("cleanup") == "PENDING"
                  and "sonarqube" in data.get("pending", []), (status, data))  # fmt: skip
            status, data = api.request("GET", f"/api/analyses/{aid}")
            check("unavailable: discarded analysis -> 410 ANALYSIS_DISCARDED",
                  status == 410 and isinstance(data, dict) and data.get("error") == "ANALYSIS_DISCARDED",
                  (status, data))  # fmt: skip
            status, data = api.request("GET", f"/api/analyses/{aid}/results")
            check("unavailable: results of a discarded analysis are not served", status == 410, status)
            _, st = api.request("GET", "/api/status")
            check("unavailable: /api/status reports the pending cleanup",
                  st.get("cleanup", {}).get("pending", 0) >= 1, st.get("cleanup"))  # fmt: skip
            status, _ = api.sonar(f"/sonarqube/api/components/show?component={key}", timeout=20)
            check("unavailable: sonar origin closed while the cleanup is pending (503)", status == 503, status)
        finally:
            docker("unpause", sq)
        ok = wait_for(lambda: api.request("GET", "/api/status")[1].get("cleanup", {}).get("pending") == 0
                      and key not in sonar_artefacts(strict=False).get("projects", [key]), 300)  # fmt: skip
        check("recovery: cleanup reconciled after SonarQube came back", ok, sonar_artefacts())
        ok = wait_for(lambda: api.sonar("/sonarqube/api/system/status")[0] == 200, 120)
        check("recovery: sonar origin reopened", ok)
        ok = wait_for(lambda: api.request("GET", f"/api/analyses/{aid}")[0] == 404, 60)
        check("recovery: discarded analysis settled (404)", ok)

    aid = probe_analysis(api, "expiry")
    if aid:
        key = f"dsp-{aid}"
        ok = wait_for(lambda: api.request("GET", f"/api/analyses/{aid}")[0] == 404
                      and key not in sonar_artefacts(strict=False).get("projects", [key]), 150)  # fmt: skip
        check("expiry: analysis purged and its project confirmed deleted", ok, sonar_artefacts())

    # A reconciliation sweep while two analyses are retained (SonarQube briefly unavailable, then
    # re-verified): their projects must survive it. Retention is 60 s in the test overlay.
    first = probe_analysis(api, "retention-boundary")
    second = probe_analysis(api, "retention-boundary-2")
    if first and second:
        keys = {f"dsp-{first}", f"dsp-{second}"}
        sq = container("sonarqube")
        docker("pause", sq)
        try:
            down = wait_for(lambda: api.request("GET", "/api/status")[1]
                            .get("sonarqube", {}).get("state") == "unavailable", 30)  # fmt: skip
        finally:
            docker("unpause", sq)
        check("sweep precondition: the gate saw SonarQube unavailable", down)
        ready = wait_for(lambda: api.request("GET", "/api/status")[1]
                         .get("sonarqube", {}).get("open") is True, 60)  # fmt: skip
        alive = all(api.request("GET", f"/api/analyses/{a}")[0] == 200 for a in (first, second))
        arte = sonar_artefacts()
        check("re-verification sweep kept the projects of retained analyses",
              ready and alive and keys <= set(arte.get("projects", [])), (ready, alive, arte))  # fmt: skip
        docker("restart", "-t", "0", container("backend"), timeout=120)
        api.wait_ready(180)
        ok = wait_for(lambda: not sonar_artefacts(strict=False).get("projects", ["?"])
                      and not sonar_artefacts(strict=False).get("tokens", ["?"]), 180)  # fmt: skip
        check("backend restart: every orphaned dsp-* project and token swept", ok, sonar_artefacts())
        ok = wait_for(lambda: api.sonar("/sonarqube/api/system/status")[0] == 200, 120)
        check("backend restart: sonar origin reopened after the reconciliation", ok)

def restarts(api: Api) -> None:
    print("\n== Crash recovery (dsp containers only) ==")
    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="slow", beta="slow")})
    if check("slow analysis for the scanner crash", status == 202, status):
        time.sleep(2)
        docker("restart", "-t", "0", container("scanner"), timeout=120)
        view = api.wait(data["id"], timeout=90)
        check("scanner restart mid-analysis -> FAILED (SCANNER_RESTARTED or unavailable)",
              view.get("state") == "FAILED", (view.get("state"), view.get("error_code")))  # fmt: skip
        check("platform ready again after the scanner restart", api.wait_ready(120))

    status, data = api.create({"source": synthetic(FILES), "tools": tools(alpha="slow", beta="slow")})
    if check("slow analysis for the backend crash", status == 202, status):
        time.sleep(2)
        docker("restart", "-t", "0", container("backend"), timeout=120)
        ok = api.wait_ready(180)
        check("backend restart: ready again (startup reconciliation done)", ok)
        status, _ = api.request("GET", f"/api/analyses/{data['id']}")
        check("backend restart: in-memory analysis gone (no permanent history)", status == 404, status)
        time.sleep(1)
        check("backend restart: scanner jobs purged, no tool process left", scanner_processes() == [],
              scanner_processes())  # fmt: skip
        workspaces = docker("exec", container("scanner"), "sh", "-c", "ls -A /workspaces | wc -l")
        check("backend restart: scanner workspaces wiped", workspaces == "0", workspaces)
        view = run(api, "after restarts", FILES, alpha="succeed")
        check("after restarts: a new analysis completes", view.get("state") == "COMPLETED", view.get("state"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--skip-egress", action="store_true")
    parser.add_argument("--skip-restarts", action="store_true")
    parser.add_argument("--skip-sonar", action="store_true")
    args = parser.parse_args()
    api = Api(args.port)
    if not check("platform ready (test overlay)", api.wait_ready(120)):
        return 1
    status, cfg = api.request("GET", "/api/config")
    if not check("test mode active", status == 200 and cfg.get("test_mode") is True, cfg):
        return 1
    check("public origin and OAuth redirect URIs follow DSP_PUBLIC_PORT",
          cfg.get("public_origin") == api.origin
          and all(u.startswith(api.origin + "/") for u in cfg.get("oauth_redirect_uris", {}).values()),
          cfg.get("oauth_redirect_uris"))  # fmt: skip
    status, adapters = api.request("GET", "/api/scanners")
    check("fake adapters registered", status == 200 and {a["id"] for a in adapters}
          >= {"fake-alpha", "fake-beta", "fake-gamma"}, status)  # fmt: skip
    check("/api/config links the SonarQube origin (ADR-028 C)",
          cfg.get("sonarqube_url") == f"http://sonar.localhost:{args.port}/sonarqube/",
          cfg.get("sonarqube_url"))  # fmt: skip
    steps: list[Callable[[Api], None]] = [outcomes, concurrency_cancel_sse, secret_probe, isolation]
    if not args.skip_egress:
        steps.append(egress)
    steps.append(upload_discard_retention)
    if not args.skip_restarts:
        steps.append(restarts)
    if not args.skip_sonar and not args.skip_restarts:
        steps.append(sonar_cleanup)
    for step in steps:
        step(api)
        api.wait_ready(60)
    print()
    if FAILURES:
        print(f"[FAIL] {len(FAILURES)} check(s) failed: {FAILURES}")
        return 1
    print("[PASS] all engine integration checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
